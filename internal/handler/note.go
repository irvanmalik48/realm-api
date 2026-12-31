package handler

import (
	"errors"
	"io"
	"log"
	"mime"
	"net/http"

	"github.com/gofiber/fiber/v2"
	"github.com/google/uuid"
	"github.com/irvanmalik48/realm-api/internal/model"
	"github.com/irvanmalik48/realm-api/internal/repository"
	"github.com/irvanmalik48/realm-api/internal/service"
	"github.com/irvanmalik48/realm-api/internal/storage"
)

// CodeNoteConflict tells editors that a newer version of the note exists.
const CodeNoteConflict = "note_conflict"

// NoteHandler serves the caller's own notes. Every route needs a signed-in user, and
// somebody else's note or image looks the same as one that does not exist.
type NoteHandler struct {
	svc service.NoteService
}

func NewNoteHandler(svc service.NoteService) *NoteHandler {
	return &NoteHandler{svc: svc}
}

func noteError(c *fiber.Ctx, op string, err error) error {
	switch {
	case errors.Is(err, repository.ErrNoteNotFound):
		return ErrorResponse(c, "Note not found", http.StatusNotFound)
	case errors.Is(err, repository.ErrRecordNotFound), errors.Is(err, storage.ErrFileNotFound):
		return ErrorResponse(c, "Image not found", http.StatusNotFound)
	case errors.Is(err, repository.ErrNoteConflict):
		return JSONResponse(c, ErrorResponsePayload{
			Error: err.Error(), Status: "error", Code: CodeNoteConflict,
		}, http.StatusConflict, 0)
	case errors.Is(err, repository.ErrNoteQuota):
		return ErrorResponse(c, "Your notes have reached their storage limit. Delete some to make room.", http.StatusInsufficientStorage)
	case errors.Is(err, service.ErrNoteImageLarge):
		return ErrorResponse(c, err.Error(), http.StatusRequestEntityTooLarge)
	case service.IsNoteInputError(err):
		return ErrorResponse(c, err.Error(), http.StatusBadRequest)
	}
	log.Printf("[Notes] could not %s: %v", op, err)
	return ErrorResponse(c, "An internal error occurred. Please try again later.", http.StatusInternalServerError)
}

// owner returns the signed-in user, and keeps the answer out of every cache.
func owner(c *fiber.Ctx) uuid.UUID {
	c.Set(fiber.HeaderCacheControl, "private, no-store")
	userID, _ := getUserIDFromLocals(c)
	return userID
}

// noteID reads the id of the note or image; one that is not a UUID cannot exist.
func noteID(c *fiber.Ctx, missing error) (uuid.UUID, error) {
	id, err := uuid.Parse(c.Params("id"))
	if err != nil {
		return uuid.Nil, missing
	}
	return id, nil
}

func (h *NoteHandler) List(c *fiber.Ctx) error {
	notes, err := h.svc.List(c.Context(), owner(c), model.NoteFilter{
		Search: c.Query("q"),
		Tag:    c.Query("tag"),
		Trash:  c.QueryBool("trash"),
		Limit:  c.QueryInt("limit"),
		Offset: c.QueryInt("offset"),
	})
	if err != nil {
		return noteError(c, "list notes", err)
	}
	return c.JSON(notes)
}

func (h *NoteHandler) Tags(c *fiber.Ctx) error {
	tags, err := h.svc.Tags(c.Context(), owner(c))
	if err != nil {
		return noteError(c, "list tags", err)
	}
	return c.JSON(fiber.Map{"tags": tags})
}

func (h *NoteHandler) Get(c *fiber.Ctx) error {
	id, err := noteID(c, repository.ErrNoteNotFound)
	if err != nil {
		return noteError(c, "read note", err)
	}
	note, err := h.svc.Get(c.Context(), owner(c), id)
	if err != nil {
		return noteError(c, "read note", err)
	}
	return c.JSON(note)
}

func (h *NoteHandler) Create(c *fiber.Ctx) error {
	var input model.NoteInput
	if err := c.BodyParser(&input); err != nil {
		return ErrorResponse(c, "Invalid request body. Expected JSON.", http.StatusBadRequest)
	}
	note, err := h.svc.Create(c.Context(), owner(c), &input)
	if err != nil {
		return noteError(c, "create note", err)
	}
	return c.Status(http.StatusCreated).JSON(note)
}

func (h *NoteHandler) Update(c *fiber.Ctx) error {
	id, err := noteID(c, repository.ErrNoteNotFound)
	if err != nil {
		return noteError(c, "update note", err)
	}
	var input model.NoteInput
	if err := c.BodyParser(&input); err != nil {
		return ErrorResponse(c, "Invalid request body. Expected JSON.", http.StatusBadRequest)
	}
	note, err := h.svc.Update(c.Context(), owner(c), id, &input)
	if err != nil {
		return noteError(c, "update note", err)
	}
	return c.JSON(note)
}

// Delete moves a note to the trash, or removes it for good with ?permanent=true, which
// only works on a note that is in the trash already.
func (h *NoteHandler) Delete(c *fiber.Ctx) error {
	id, err := noteID(c, repository.ErrNoteNotFound)
	if err != nil {
		return noteError(c, "delete note", err)
	}
	message := "Note moved to the trash"
	if c.QueryBool("permanent") {
		message = "Note deleted"
		err = h.svc.Delete(c.Context(), owner(c), id)
	} else {
		err = h.svc.Trash(c.Context(), owner(c), id)
	}
	if err != nil {
		return noteError(c, "delete note", err)
	}
	return c.JSON(fiber.Map{"status": "success", "message": message})
}

func (h *NoteHandler) Restore(c *fiber.Ctx) error {
	id, err := noteID(c, repository.ErrNoteNotFound)
	if err != nil {
		return noteError(c, "restore note", err)
	}
	note, err := h.svc.Restore(c.Context(), owner(c), id)
	if err != nil {
		return noteError(c, "restore note", err)
	}
	return c.JSON(note)
}

func (h *NoteHandler) UploadImage(c *fiber.Ctx) error {
	userID := owner(c)
	header, err := c.FormFile("file")
	if err != nil {
		return ErrorResponse(c, "No image uploaded. Please provide a 'file' form field.", http.StatusBadRequest)
	}
	if header.Size > service.MaxNoteImageBytes {
		return noteError(c, "store image", service.ErrNoteImageLarge)
	}
	file, err := header.Open()
	if err != nil {
		return noteError(c, "open image upload", err)
	}
	defer func() { _ = file.Close() }()
	data, err := io.ReadAll(file)
	if err != nil {
		return noteError(c, "read image upload", err)
	}
	image, err := h.svc.AddImage(c.Context(), userID, header.Filename, data)
	if err != nil {
		return noteError(c, "store image", err)
	}
	return c.Status(http.StatusCreated).JSON(image)
}

func (h *NoteHandler) GetImage(c *fiber.Ctx) error {
	userID := owner(c)
	id, err := noteID(c, repository.ErrRecordNotFound)
	if err != nil {
		return noteError(c, "read image", err)
	}
	record, stream, err := h.svc.OpenImage(c.Context(), userID, id)
	if err != nil {
		return noteError(c, "read image", err)
	}

	// An image never changes, but it may only stay in its owner's own browser
	c.Set(fiber.HeaderCacheControl, "private, max-age=31536000, immutable")
	c.Set(fiber.HeaderContentType, record.ContentType)
	c.Set(fiber.HeaderXContentTypeOptions, "nosniff")
	c.Set(fiber.HeaderContentSecurityPolicy, "default-src 'none'; sandbox")
	if disposition := mime.FormatMediaType("inline", map[string]string{"filename": record.Filename}); disposition != "" {
		c.Set(fiber.HeaderContentDisposition, disposition)
	}
	return c.SendStream(stream)
}
