package handler

import (
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"strings"

	"github.com/gofiber/fiber/v2"
	"github.com/google/uuid"
	"github.com/irvanmalik48/realm-api/internal/config"
	"github.com/irvanmalik48/realm-api/internal/model"
	"github.com/irvanmalik48/realm-api/internal/repository"
	"github.com/irvanmalik48/realm-api/internal/service"
)

type PasteHandler struct {
	cfg *config.Config
	svc service.PasteService
}

func NewPasteHandler(cfg *config.Config, svc service.PasteService) *PasteHandler {
	return &PasteHandler{
		cfg: cfg,
		svc: svc,
	}
}

func isCLIClient(c *fiber.Ctx) bool {
	ua := strings.ToLower(c.Get("User-Agent"))
	if strings.HasPrefix(ua, "curl/") || strings.HasPrefix(ua, "wget/") || strings.HasPrefix(ua, "httpie/") {
		return true
	}
	accept := c.Get("Accept")
	return strings.Contains(accept, "text/plain") && !strings.Contains(accept, "text/html") && !strings.Contains(accept, "application/json")
}

// formContent reads the paste from the "c", "content" or "file" form field, sent either as
// text or as a file part ("curl -F c=@main.go").
func formContent(c *fiber.Ctx) (string, error) {
	for _, name := range []string{"c", "content", "file"} {
		if val := c.FormValue(name); val != "" {
			return val, nil
		}
		header, err := c.FormFile(name)
		if err != nil {
			continue // No such file part
		}
		file, err := header.Open()
		if err != nil {
			return "", err
		}
		data, err := io.ReadAll(file)
		_ = file.Close()
		if err != nil {
			return "", err
		}
		return string(data), nil
	}
	return "", nil
}

func (h *PasteHandler) CreatePaste(c *fiber.Ctx) error {
	var req model.CreatePasteRequest
	contentType := c.Get("Content-Type")

	if strings.Contains(contentType, "application/json") {
		if err := c.BodyParser(&req); err != nil {
			return ErrorResponse(c, "Invalid request payload", http.StatusBadRequest)
		}
	} else {
		// Non-JSON input: CLI piping, plain text, or multipart form-data
		_ = c.BodyParser(&req)
		form, err := formContent(c)
		if err != nil {
			return ErrorResponse(c, "Could not read the uploaded file", http.StatusBadRequest)
		}
		if form != "" {
			req.Content = form
		} else if req.Content == "" && !strings.Contains(contentType, "multipart/form-data") {
			req.Content = string(c.Body())
		}

		if t := c.FormValue("title"); t != "" {
			req.Title = t
		}
		if s := c.FormValue("syntax"); s != "" {
			req.Syntax = s
		}
		if ttl := c.FormValue("ttl"); ttl != "" {
			req.TTL = ttl
		}
		if p := c.FormValue("password"); p != "" {
			req.Password = p
		}
		if c.FormValue("burn") == "true" || c.Query("burn") == "true" {
			burnTrue := true
			req.BurnAfterRead = &burnTrue
		}
	}

	var userID *uuid.UUID
	if val := c.Locals("user_id"); val != nil {
		if id, ok := val.(uuid.UUID); ok && id != uuid.Nil {
			userID = &id
		}
	}

	paste, err := h.svc.CreatePaste(c.Context(), &req, userID)
	if err != nil {
		if done, resp := refused(c, err); done {
			return resp
		}
		if service.IsPasteInputError(err) {
			return ErrorResponse(c, err.Error(), http.StatusBadRequest)
		}
		if errors.Is(err, service.ErrPasteTooLarge) {
			return ErrorResponse(c, err.Error(), http.StatusRequestEntityTooLarge)
		}
		log.Printf("[Pastebin] CreatePaste error: %v\n", err)
		return ErrorResponse(c, "Failed to create paste", http.StatusInternalServerError)
	}

	if isCLIClient(c) {
		baseURL := h.cfg.FrontendURL
		if baseURL == "" {
			baseURL = c.BaseURL()
		}
		baseURL = strings.TrimRight(baseURL, "/")
		c.Set("Content-Type", "text/plain; charset=utf-8")
		return c.Status(http.StatusCreated).SendString(fmt.Sprintf("%s/%s\n", baseURL, paste.Slug))
	}

	return JSONResponse(c, paste, http.StatusCreated, 0)
}

func getPastePassword(c *fiber.Ctx) string {
	if pass := c.Get("X-Paste-Password"); pass != "" {
		return pass
	}
	return c.Query("password")
}

func (h *PasteHandler) GetPaste(c *fiber.Ctx) error {
	if isCLIClient(c) {
		return h.GetRawPaste(c)
	}

	slug := c.Params("slug")
	if slug == "" {
		return ErrorResponse(c, "Paste slug is required", http.StatusBadRequest)
	}

	password := getPastePassword(c)
	read := h.svc.GetPasteBySlug
	// HEAD never shows the content, so it must not use up the only view either
	if c.Query("hold_burn") == "true" || c.Method() == fiber.MethodHead {
		read = h.svc.PreviewPaste
	}
	paste, err := read(c.Context(), slug, password)
	if err != nil {
		if done, resp := refused(c, err); done {
			return resp
		}
		if errors.Is(err, repository.ErrPasteNotFound) {
			return ErrorResponse(c, "Paste not found", http.StatusNotFound)
		}
		if errors.Is(err, repository.ErrPasteExpired) {
			return ErrorResponse(c, "Paste has expired", http.StatusGone)
		}
		if errors.Is(err, service.ErrInvalidPassword) {
			return ErrorResponse(c, "Invalid password for encrypted paste", http.StatusUnauthorized)
		}
		log.Printf("[Pastebin] GetPaste error for slug %q: %v\n", slug, err)
		return ErrorResponse(c, "Failed to retrieve paste", http.StatusInternalServerError)
	}

	setPasteCachePolicy(c)
	return JSONResponse(c, paste, http.StatusOK, 0)
}

// setPasteCachePolicy keeps decrypted and single-view content out of shared caches.
func setPasteCachePolicy(c *fiber.Ctx) {
	c.Set("Cache-Control", "private, no-store")
}

func (h *PasteHandler) GetRawPaste(c *fiber.Ctx) error {
	slug := c.Params("slug")
	if slug == "" {
		return c.Status(http.StatusBadRequest).SendString("Paste slug is required")
	}

	password := getPastePassword(c)
	var content string
	var err error
	if c.Method() == fiber.MethodHead {
		// HEAD never shows the content, so it must not use up the only view
		var paste *model.Paste
		if paste, err = h.svc.PreviewPaste(c.Context(), slug, password); err == nil {
			content = paste.Content
		}
	} else {
		content, err = h.svc.GetRawContent(c.Context(), slug, password)
	}
	if err != nil {
		if done, resp := refused(c, err); done {
			return resp
		}
		if errors.Is(err, repository.ErrPasteNotFound) {
			return c.Status(http.StatusNotFound).SendString("Paste not found")
		}
		if errors.Is(err, repository.ErrPasteExpired) {
			return c.Status(http.StatusGone).SendString("Paste has expired")
		}
		if errors.Is(err, service.ErrPasswordRequired) {
			return c.Status(http.StatusUnauthorized).SendString("Password required for encrypted paste")
		}
		if errors.Is(err, service.ErrInvalidPassword) {
			return c.Status(http.StatusUnauthorized).SendString("Invalid password for encrypted paste")
		}
		log.Printf("[Pastebin] GetRawPaste error for slug %q: %v\n", slug, err)
		return c.Status(http.StatusInternalServerError).SendString("Failed to retrieve paste content")
	}

	c.Set("Content-Type", "text/plain; charset=utf-8")
	c.Set("X-Content-Type-Options", "nosniff")
	setPasteCachePolicy(c)
	return c.SendString(content)
}

func (h *PasteHandler) ListPastes(c *fiber.Ctx) error {
	search := c.Query("search")
	syntax := c.Query("syntax")
	limit := c.QueryInt("limit", 50)
	offset := c.QueryInt("offset", 0)

	var isPublicOnly *bool
	if pub := c.Query("public"); pub != "" {
		val := pub == "true" || pub == "1"
		isPublicOnly = &val
	}

	var userID *uuid.UUID
	if userParam := c.Query("user_id"); userParam != "" {
		if uid, err := uuid.Parse(userParam); err == nil {
			userID = &uid
		}
	}

	// Unlisted pastes are only for people who hold their link, their author and staff
	if !canReadPrivate(c) {
		callerID, _ := c.Locals("user_id").(uuid.UUID)
		ownPastes := userID != nil && callerID != uuid.Nil && *userID == callerID
		if !ownPastes {
			publicOnly := true
			isPublicOnly = &publicOnly
		}
	}

	res, err := h.svc.ListPastes(c.Context(), search, syntax, isPublicOnly, userID, limit, offset)
	if err != nil {
		log.Printf("[Pastebin] ListPastes error: %v\n", err)
		return ErrorResponse(c, "Failed to retrieve pastes", http.StatusInternalServerError)
	}

	return JSONResponse(c, res, http.StatusOK, 0)
}

func (h *PasteHandler) DeletePaste(c *fiber.Ctx) error {
	slug := c.Params("slug")
	if slug == "" {
		return ErrorResponse(c, "Paste slug is required", http.StatusBadRequest)
	}

	if err := h.svc.DeletePaste(c.Context(), slug); err != nil {
		if errors.Is(err, repository.ErrPasteNotFound) {
			return ErrorResponse(c, "Paste not found", http.StatusNotFound)
		}
		log.Printf("[Pastebin] DeletePaste error for slug %q: %v\n", slug, err)
		return ErrorResponse(c, "Failed to delete paste", http.StatusInternalServerError)
	}

	return JSONResponse(c, fiber.Map{"status": "success", "message": "Paste deleted"}, http.StatusOK, 0)
}
