package service

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"
	"github.com/irvanmalik48/realm-api/internal/model"
	"github.com/irvanmalik48/realm-api/internal/repository"
	"github.com/irvanmalik48/realm-api/internal/storage"
)

// Limits on what one account can store in notes.
const (
	maxNotesPerUser      = 5000
	maxNoteTitleLength   = 200
	maxNoteContentLength = 200_000
	maxNoteTags          = 10
	maxNoteTagLength     = 40
	maxNoteSearchLength  = 200
	maxNoteListLimit     = 100

	// MaxNoteImageBytes is the largest picture a note takes.
	MaxNoteImageBytes = 4 << 20
	// maxNoteImagesPerUser is what all pictures of one account may add up to.
	maxNoteImagesPerUser = 500 << 20

	noteTrashRetention = 30 * 24 * time.Hour
	// unusedImageRetention leaves time to undo an edit that took a picture out of a note.
	unusedImageRetention = 7 * 24 * time.Hour
	imagePurgeBatch      = 500
)

var (
	ErrNoteText        = errors.New("notes must be valid UTF-8 text")
	ErrNoteTitleLong   = fmt.Errorf("a title cannot be longer than %d characters", maxNoteTitleLength)
	ErrNoteContentLong = fmt.Errorf("a note cannot be longer than %d characters", maxNoteContentLength)
	ErrNoteTags        = fmt.Errorf("a note takes up to %d tags of at most %d characters", maxNoteTags, maxNoteTagLength)
	ErrNoteVersion     = errors.New("the version this change is based on is required")
	ErrNoteImageLarge  = errors.New("the image must not be larger than 4 MB")
	ErrNoteImage       = errors.New("the file must be a PNG, JPEG, GIF or WebP image of at most 4096x4096 pixels")
)

// IsNoteInputError reports whether err says what is wrong with the request.
func IsNoteInputError(err error) bool {
	return slices.ContainsFunc([]error{
		ErrNoteText, ErrNoteTitleLong, ErrNoteContentLong, ErrNoteTags, ErrNoteVersion, ErrNoteImage,
	}, func(target error) bool { return errors.Is(err, target) })
}

// NoteService manages the notes of the given user, and never anybody else's.
type NoteService interface {
	List(ctx context.Context, userID uuid.UUID, filter model.NoteFilter) (*model.NotesListResponse, error)
	Tags(ctx context.Context, userID uuid.UUID) ([]model.NoteTag, error)
	Get(ctx context.Context, userID, id uuid.UUID) (*model.Note, error)
	Create(ctx context.Context, userID uuid.UUID, input *model.NoteInput) (*model.Note, error)
	Update(ctx context.Context, userID, id uuid.UUID, input *model.NoteInput) (*model.Note, error)
	Trash(ctx context.Context, userID, id uuid.UUID) error
	Restore(ctx context.Context, userID, id uuid.UUID) (*model.Note, error)
	Delete(ctx context.Context, userID, id uuid.UUID) error
	AddImage(ctx context.Context, userID uuid.UUID, filename string, data []byte) (*model.NoteImage, error)
	OpenImage(ctx context.Context, userID, id uuid.UUID) (*model.FileRecord, io.ReadCloser, error)
	// Purge empties old trash and removes images no note shows any more.
	Purge(ctx context.Context) (notes, images int64, err error)
}

type noteService struct {
	repo  repository.NoteRepository
	files StorageService
}

func NewNoteService(repo repository.NoteRepository, files StorageService) NoteService {
	return &noteService{repo: repo, files: files}
}

// storable reports whether PostgreSQL can keep the text, which excludes the NUL character.
func storable(s string) bool {
	return utf8.ValidString(s) && !strings.ContainsRune(s, 0)
}

func cleanTags(tags []string) ([]string, error) {
	clean := []string{}
	for _, tag := range tags {
		tag = strings.ToLower(strings.Join(strings.Fields(strings.TrimLeft(strings.TrimSpace(tag), "#")), "-"))
		if tag == "" || slices.Contains(clean, tag) {
			continue
		}
		if !storable(tag) {
			return nil, ErrNoteText
		}
		if utf8.RuneCountInString(tag) > maxNoteTagLength || strings.Contains(tag, ",") {
			return nil, ErrNoteTags
		}
		clean = append(clean, tag)
	}
	if len(clean) > maxNoteTags {
		return nil, ErrNoteTags
	}
	return clean, nil
}

// checkNote validates and normalizes the input in place.
func checkNote(input *model.NoteInput) error {
	if input.Title != nil {
		title := strings.Join(strings.Fields(*input.Title), " ")
		if !storable(title) {
			return ErrNoteText
		}
		if utf8.RuneCountInString(title) > maxNoteTitleLength {
			return ErrNoteTitleLong
		}
		input.Title = &title
	}
	if input.Content != nil {
		if !storable(*input.Content) {
			return ErrNoteText
		}
		if utf8.RuneCountInString(*input.Content) > maxNoteContentLength {
			return ErrNoteContentLong
		}
	}
	if input.Tags != nil {
		tags, err := cleanTags(*input.Tags)
		if err != nil {
			return err
		}
		input.Tags = &tags
	}
	return nil
}

func (s *noteService) List(ctx context.Context, userID uuid.UUID, filter model.NoteFilter) (*model.NotesListResponse, error) {
	filter.Search = strings.TrimSpace(filter.Search)
	filter.Tag = strings.ToLower(strings.TrimSpace(filter.Tag))
	if !storable(filter.Search) || !storable(filter.Tag) {
		return nil, ErrNoteText
	}
	if utf8.RuneCountInString(filter.Search) > maxNoteSearchLength {
		filter.Search = string([]rune(filter.Search)[:maxNoteSearchLength])
	}
	if filter.Limit <= 0 || filter.Limit > maxNoteListLimit {
		filter.Limit = maxNoteListLimit
	}
	filter.Offset = max(filter.Offset, 0)
	notes, total, err := s.repo.List(ctx, userID, filter)
	if err != nil {
		return nil, err
	}
	return &model.NotesListResponse{Notes: notes, Total: total}, nil
}

func (s *noteService) Tags(ctx context.Context, userID uuid.UUID) ([]model.NoteTag, error) {
	return s.repo.Tags(ctx, userID)
}

func (s *noteService) Get(ctx context.Context, userID, id uuid.UUID) (*model.Note, error) {
	return s.repo.Get(ctx, userID, id)
}

func (s *noteService) Create(ctx context.Context, userID uuid.UUID, input *model.NoteInput) (*model.Note, error) {
	if err := checkNote(input); err != nil {
		return nil, err
	}
	note := &model.Note{Tags: []string{}}
	if input.Title != nil {
		note.Title = *input.Title
	}
	if input.Content != nil {
		note.Content = *input.Content
	}
	if input.Tags != nil {
		note.Tags = *input.Tags
	}
	if input.IsPinned != nil {
		note.IsPinned = *input.IsPinned
	}
	return s.repo.Create(ctx, userID, note, maxNotesPerUser)
}

func (s *noteService) Update(ctx context.Context, userID, id uuid.UUID, input *model.NoteInput) (*model.Note, error) {
	if err := checkNote(input); err != nil {
		return nil, err
	}
	if input.Version == nil && (input.Title != nil || input.Content != nil || input.Tags != nil) {
		return nil, ErrNoteVersion
	}
	return s.repo.Update(ctx, userID, id, input)
}

func (s *noteService) Trash(ctx context.Context, userID, id uuid.UUID) error {
	return s.repo.Trash(ctx, userID, id)
}

func (s *noteService) Restore(ctx context.Context, userID, id uuid.UUID) (*model.Note, error) {
	return s.repo.Restore(ctx, userID, id)
}

func (s *noteService) Delete(ctx context.Context, userID, id uuid.UUID) error {
	return s.repo.Delete(ctx, userID, id)
}

func (s *noteService) AddImage(ctx context.Context, userID uuid.UUID, filename string, data []byte) (*model.NoteImage, error) {
	if len(data) > MaxNoteImageBytes {
		return nil, ErrNoteImageLarge
	}
	// What the file is follows from its content, never from what the sender calls it
	contentType := http.DetectContentType(data)
	if !storage.IsImageMime(contentType) {
		return nil, ErrNoteImage
	}
	if _, err := storage.ProcessImage(bytes.NewReader(data)); err != nil {
		return nil, ErrNoteImage
	}

	file, err := s.files.UploadPrivate(ctx, filename, bytes.NewReader(data), contentType)
	if err != nil {
		return nil, err
	}
	if err := s.repo.AddImage(ctx, userID, file.ID, file.OriginalSize, maxNoteImagesPerUser); err != nil {
		if delErr := s.files.Delete(context.WithoutCancel(ctx), file.ID); delErr != nil {
			slog.Warn("Could not remove refused note image", "file_id", file.ID, "error", delErr)
		}
		return nil, err
	}
	return &model.NoteImage{
		ID:     file.ID,
		URL:    "/v1/notes/images/" + file.ID.String(),
		Size:   file.OriginalSize,
		Width:  file.Width,
		Height: file.Height,
	}, nil
}

func (s *noteService) OpenImage(ctx context.Context, userID, id uuid.UUID) (*model.FileRecord, io.ReadCloser, error) {
	owns, err := s.repo.OwnsImage(ctx, userID, id)
	if err != nil {
		return nil, nil, err
	}
	if !owns {
		return nil, nil, repository.ErrRecordNotFound
	}
	return s.files.Get(ctx, id)
}

func (s *noteService) Purge(ctx context.Context) (notes, images int64, err error) {
	notes, err = s.repo.DeleteTrashedBefore(ctx, time.Now().Add(-noteTrashRetention))
	if err != nil {
		return 0, 0, err
	}
	if err := s.repo.MarkUnusedImages(ctx); err != nil {
		return notes, 0, err
	}
	ids, err := s.repo.RemovableImages(ctx, time.Now().Add(-unusedImageRetention), imagePurgeBatch)
	if err != nil {
		return notes, 0, err
	}
	var failed error
	for _, id := range ids {
		if err := s.files.Delete(ctx, id); err != nil && !errors.Is(err, repository.ErrRecordNotFound) {
			failed = errors.Join(failed, fmt.Errorf("remove note image %s: %w", id, err))
			continue
		}
		images++
	}
	return notes, images, failed
}
