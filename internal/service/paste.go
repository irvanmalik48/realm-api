package service

import (
	"context"
	"errors"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"
	"github.com/irvanmalik48/realm-api/internal/clientip"
	"github.com/irvanmalik48/realm-api/internal/model"
	"github.com/irvanmalik48/realm-api/internal/ratelimit"
	"github.com/irvanmalik48/realm-api/internal/repository"
	"github.com/irvanmalik48/realm-api/internal/security"
)

var (
	ErrEmptyPasteContent = errors.New("paste content cannot be empty")
	ErrPasteTooLarge     = errors.New("paste content exceeds maximum allowed size (10MB)")
	ErrPasteNotText      = errors.New("paste content must be valid UTF-8 text")
	ErrPasteTitleTooLong = errors.New("paste title cannot be longer than 255 characters")
	ErrInvalidSyntax     = errors.New("paste syntax cannot be longer than 50 characters")
	ErrInvalidExpiry     = errors.New("invalid paste expiration: use burn, never, 10m, 1h, 1d, 7d, 30d or a future time")
	ErrPasswordRequired  = security.ErrPasswordRequired
	ErrInvalidPassword   = security.ErrInvalidPassword
	ErrPastePasswordLong = errors.New("paste password cannot be longer than 1024 bytes")
	ErrTooManyGuesses    = errors.New("too many wrong passwords for this paste; wait a minute and try again")
	ErrPasteQuota        = errors.New("too much text was pasted from your address; please try again later")
	// ErrBusy is returned when a request waited too long for a scarce resource.
	ErrBusy = errors.New("the server is busy; please try again in a moment")
)

const (
	maxPasteSizeBytes   = 10 * 1024 * 1024 // 10MB limit for text snippet
	maxPasteTitleLength = 255              // pastes.title column
	maxPasteSyntaxLen   = 50               // pastes.syntax column
	maxPastePasswordLen = 1024

	// Expired pastes stay for a while so their links answer "expired" instead of "not found".
	expiredPasteRetention = 7 * 24 * time.Hour
)

// IsPasteInputError reports whether err means the caller sent an invalid paste.
func IsPasteInputError(err error) bool {
	return errors.Is(err, ErrEmptyPasteContent) || errors.Is(err, ErrPasteNotText) ||
		errors.Is(err, ErrPasteTitleTooLong) || errors.Is(err, ErrInvalidSyntax) || errors.Is(err, ErrInvalidExpiry) ||
		errors.Is(err, ErrPastePasswordLong)
}

type PasteService interface {
	CreatePaste(ctx context.Context, req *model.CreatePasteRequest, userID *uuid.UUID) (*model.Paste, error)
	GetPasteBySlug(ctx context.Context, slug string, password string) (*model.Paste, error)
	// PreviewPaste is GetPasteBySlug, except that a burn-after-read paste comes back without
	// its content and stays readable. Pages use it to ask before the only view is spent.
	PreviewPaste(ctx context.Context, slug string, password string) (*model.Paste, error)
	GetRawContent(ctx context.Context, slug string, password string) (string, error)
	ListPastes(ctx context.Context, search, syntax string, isPublicOnly *bool, userID *uuid.UUID, limit, offset int) (*model.PastesListResponse, error)
	DeletePaste(ctx context.Context, slug string) error
	// PurgeExpired deletes pastes whose expiration passed more than a week ago.
	PurgeExpired(ctx context.Context) (int64, error)
}

const (
	viewIncrementTimeout  = 5 * time.Second
	maxPendingViewUpdates = 64
)

type pasteService struct {
	repo    repository.PasteRepository
	limiter *ratelimit.Limiter
	// viewSlots bounds in-flight background view-count updates so a slow
	// database cannot accumulate one goroutine per page view.
	viewSlots chan struct{}
}

// NewPasteService builds the service. With a limiter, wrong paste passwords are limited.
func NewPasteService(repo repository.PasteRepository, limiter ...*ratelimit.Limiter) PasteService {
	s := &pasteService{
		repo:      repo,
		viewSlots: make(chan struct{}, maxPendingViewUpdates),
	}
	if len(limiter) > 0 {
		s.limiter = limiter[0]
	}
	return s
}

// incrementViewsAsync records a view in the background with a timeout,
// dropping the update when too many are already pending.
func (s *pasteService) incrementViewsAsync(ctx context.Context, slug string) {
	select {
	case s.viewSlots <- struct{}{}:
	default:
		return
	}

	go func(bgCtx context.Context) {
		defer func() { <-s.viewSlots }()
		updateCtx, cancel := context.WithTimeout(bgCtx, viewIncrementTimeout)
		defer cancel()
		_ = s.repo.IncrementViews(updateCtx, slug)
	}(context.WithoutCancel(ctx))
}

func parseTTL(ttl string) (*time.Time, error) {
	ttl = strings.TrimSpace(strings.ToLower(ttl))
	if ttl == "" || ttl == "never" || ttl == "0" || ttl == "burn" {
		return nil, nil
	}

	var d time.Duration
	switch ttl {
	case "10m":
		d = 10 * time.Minute
	case "1h":
		d = 1 * time.Hour
	case "1d", "24h":
		d = 24 * time.Hour
	case "7d", "1w":
		d = 7 * 24 * time.Hour
	case "30d", "1m":
		d = 30 * 24 * time.Hour
	case "365d", "1y":
		d = 365 * 24 * time.Hour
	default:
		parsed, err := time.ParseDuration(ttl)
		if err != nil || parsed <= 0 {
			return nil, ErrInvalidExpiry
		}
		d = parsed
	}

	exp := time.Now().Add(d)
	return &exp, nil
}

func (s *pasteService) CreatePaste(ctx context.Context, req *model.CreatePasteRequest, userID *uuid.UUID) (*model.Paste, error) {
	content := req.Content
	if strings.TrimSpace(content) == "" {
		return nil, ErrEmptyPasteContent
	}
	if len(content) > maxPasteSizeBytes {
		return nil, ErrPasteTooLarge
	}
	// PostgreSQL text columns reject invalid UTF-8 and NUL bytes
	if !utf8.ValidString(content) || strings.ContainsRune(content, 0) {
		return nil, ErrPasteNotText
	}

	syntax := strings.ToLower(strings.TrimSpace(req.Syntax))
	if syntax == "" {
		syntax = "plaintext"
	}
	if utf8.RuneCountInString(syntax) > maxPasteSyntaxLen {
		return nil, ErrInvalidSyntax
	}

	title := strings.TrimSpace(req.Title)
	if utf8.RuneCountInString(title) > maxPasteTitleLength {
		return nil, ErrPasteTitleTooLong
	}

	isPublic := true
	if req.IsPublic != nil {
		isPublic = *req.IsPublic
	}

	var expiresAt *time.Time
	if req.ExpiresAt != nil && !req.ExpiresAt.IsZero() {
		if req.ExpiresAt.Before(time.Now()) {
			return nil, ErrInvalidExpiry
		}
		expiresAt = req.ExpiresAt
	} else {
		var err error
		if expiresAt, err = parseTTL(req.TTL); err != nil {
			return nil, err
		}
	}

	client, _ := clientip.FromContext(ctx)
	if wait, ok := s.limiter.CheckAmount(client, len(content), ratelimit.PasteBytes); !ok {
		return nil, &ratelimit.Exceeded{Reason: ErrPasteQuota, Wait: wait}
	}

	isEncrypted := false
	storedContent := content
	if password := strings.TrimSpace(req.Password); password != "" {
		if len(password) > maxPastePasswordLen {
			return nil, ErrPastePasswordLong
		}
		release, ok := security.AcquireKDF(ctx)
		if !ok {
			return nil, ErrBusy
		}
		encryptedPayload, err := security.EncryptPaste(content, password)
		release()
		if err != nil {
			return nil, err
		}
		storedContent = encryptedPayload
		isEncrypted = true
	}

	burnAfterRead := false
	if req.BurnAfterRead != nil && *req.BurnAfterRead {
		burnAfterRead = true
	} else if strings.EqualFold(strings.TrimSpace(req.TTL), "burn") {
		burnAfterRead = true
	}

	paste := &model.Paste{
		Title:         title,
		Content:       storedContent,
		Syntax:        syntax,
		UserID:        userID,
		IsPublic:      isPublic,
		IsEncrypted:   isEncrypted,
		BurnAfterRead: burnAfterRead,
		ExpiresAt:     expiresAt,
	}

	created, err := s.repo.CreatePaste(ctx, paste)
	if err != nil {
		return nil, err
	}

	// For the creator upon creation, return the original content
	if isEncrypted {
		created.Content = content
	}
	created.Size = len(content)

	return created, nil
}

func (s *pasteService) GetPasteBySlug(ctx context.Context, slug string, password string) (*model.Paste, error) {
	return s.readPaste(ctx, slug, password, false)
}

func (s *pasteService) PreviewPaste(ctx context.Context, slug string, password string) (*model.Paste, error) {
	return s.readPaste(ctx, slug, password, true)
}

// readPaste loads and, given a password, decrypts a paste. A burn-after-read paste is only
// consumed once its content is actually handed over: a locked view or a wrong password
// leaves it in place.
func (s *pasteService) readPaste(ctx context.Context, slug, password string, holdBurn bool) (*model.Paste, error) {
	slug = strings.TrimSpace(slug)
	if slug == "" {
		return nil, repository.ErrPasteNotFound
	}

	p, err := s.repo.GetPasteBySlug(ctx, slug)
	if err != nil {
		return nil, err
	}
	p.Size = len(p.Content)

	if holdBurn && p.BurnAfterRead {
		p.Content = ""
		return p, nil
	}

	if p.IsEncrypted {
		// Creation trims the password, so reading has to as well
		password = strings.TrimSpace(password)
		if password == "" {
			// Password not supplied: return empty content to signal lock without exposing raw ciphertext
			p.Content = ""
			return p, nil
		}

		decrypted, err := s.decrypt(ctx, p, password)
		if err != nil {
			return nil, err
		}
		p.Content = decrypted
		p.Size = len(decrypted)
	}

	if p.BurnAfterRead {
		consumed, err := s.repo.ConsumeBurnPaste(ctx, slug)
		if err != nil {
			return nil, err
		}
		if !consumed {
			// Another reader got here first
			return nil, repository.ErrPasteNotFound
		}
		return p, nil
	}

	s.incrementViewsAsync(ctx, slug)
	return p, nil
}

// decrypt opens a protected paste. Wrong passwords count per caller and paste, so nobody
// can lock other readers out.
func (s *pasteService) decrypt(ctx context.Context, p *model.Paste, password string) (string, error) {
	if len(password) > maxPastePasswordLen {
		return "", ErrInvalidPassword
	}
	rule := ratelimit.PastePerClient
	if client, _ := clientip.FromContext(ctx); !client.Vouched {
		rule = ratelimit.PasteShared
	}
	attempt := ratelimit.Attempt{Key: "paste|" + p.Slug + "|" + clientKey(ctx), Rule: rule}
	if err := s.limiter.Guess(ErrTooManyGuesses, attempt); err != nil {
		return "", err
	}
	release, ok := security.AcquireKDF(ctx)
	if !ok {
		s.limiter.Correct(attempt)
		return "", ErrBusy
	}
	defer release()
	content, err := security.DecryptPaste(p.Content, password)
	if err != nil {
		return "", err
	}
	s.limiter.Correct(attempt)
	return content, nil
}

func (s *pasteService) GetRawContent(ctx context.Context, slug string, password string) (string, error) {
	p, err := s.readPaste(ctx, slug, password, false)
	if err != nil {
		return "", err
	}
	if p.IsEncrypted && strings.TrimSpace(password) == "" {
		return "", ErrPasswordRequired
	}
	return p.Content, nil
}

func (s *pasteService) PurgeExpired(ctx context.Context) (int64, error) {
	return s.repo.DeleteExpiredBefore(ctx, time.Now().Add(-expiredPasteRetention))
}

func (s *pasteService) ListPastes(ctx context.Context, search, syntax string, isPublicOnly *bool, userID *uuid.UUID, limit, offset int) (*model.PastesListResponse, error) {
	return s.repo.ListPastes(ctx, search, syntax, isPublicOnly, userID, limit, offset)
}

func (s *pasteService) DeletePaste(ctx context.Context, slug string) error {
	slug = strings.TrimSpace(slug)
	if slug == "" {
		return repository.ErrPasteNotFound
	}
	return s.repo.DeletePaste(ctx, slug)
}
