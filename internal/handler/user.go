package handler

import (
	"context"
	"errors"
	"log"
	"net/http"
	"strings"

	"github.com/gofiber/fiber/v2"
	"github.com/google/uuid"
	"github.com/irvanmalik48/realm-api/internal/config"
	"github.com/irvanmalik48/realm-api/internal/model"
	"github.com/irvanmalik48/realm-api/internal/repository"
)

type UserHandler struct {
	cfg       *config.Config
	userRepo  repository.UserRepository
	adminRepo repository.AdminRepository
	revoker   SessionRevoker
}

func NewUserHandler(cfg *config.Config, userRepo repository.UserRepository) *UserHandler {
	return &UserHandler{
		cfg:      cfg,
		userRepo: userRepo,
	}
}

// SessionRevoker signs a user out of every session.
type SessionRevoker interface {
	LogoutOthers(ctx context.Context, userID uuid.UUID, exceptSessionID string) error
}

// SetAdminRepo enables protection of administrator accounts from edits by non-superadmins.
func (h *UserHandler) SetAdminRepo(repo repository.AdminRepository) {
	h.adminRepo = repo
}

// SetSessionRevoker makes deactivation and email changes sign the user out everywhere.
func (h *UserHandler) SetSessionRevoker(r SessionRevoker) {
	h.revoker = r
}

// PrivateReadLocal is set by the permission middleware on public read routes when the caller
// may also see what the public cannot, such as drafts and unlisted pastes.
const PrivateReadLocal = "caller_reads_private"

func canReadPrivate(c *fiber.Ctx) bool {
	allowed, ok := c.Locals(PrivateReadLocal).(bool)
	return ok && allowed
}

// SuperadminLocal is set by the permission middleware when the user may do everything.
const SuperadminLocal = "caller_is_superadmin"

// callerIsSuperadmin reports whether the request was made by a superadmin session or a wildcard API token.
func callerIsSuperadmin(c *fiber.Ctx) bool {
	if super, ok := c.Locals(SuperadminLocal).(bool); ok && super {
		return true
	}
	if tok, ok := c.Locals("token").(*model.APIToken); ok && tok != nil {
		for _, s := range tok.Scopes {
			if s == "*" {
				return true
			}
		}
	}
	return false
}

// guardAdminTarget prevents non-superadmins from taking over or disabling administrator accounts
// (for example by changing a superadmin's email to one they control and signing in via OAuth).
// When it reports false the response is already written and the caller must stop.
func (h *UserHandler) guardAdminTarget(c *fiber.Ctx, targetID uuid.UUID) (bool, error) {
	if h.adminRepo == nil || callerIsSuperadmin(c) {
		return true, nil
	}
	privileged, err := h.adminRepo.HoldsPrivileges(c.Context(), targetID)
	if err != nil {
		log.Printf("[Users] privilege lookup for %s: %v\n", targetID, err)
		return false, ErrorResponse(c, "Permissions are temporarily unavailable", http.StatusServiceUnavailable)
	}
	if privileged {
		return false, ErrorResponse(c, "Only a superadmin can modify or delete administrator accounts", http.StatusForbidden)
	}
	return true, nil
}

type ListUsersResponse struct {
	Status string          `json:"status"`
	Users  []model.UserDTO `json:"users"`
	Total  int             `json:"total"`
	Limit  int             `json:"limit"`
	Offset int             `json:"offset"`
}

func (h *UserHandler) ListUsers(c *fiber.Ctx) error {
	search := c.Query("search")
	provider := c.Query("provider")
	limit := c.QueryInt("limit", 20)
	offset := c.QueryInt("offset", 0)

	users, total, err := h.userRepo.ListUsers(c.Context(), search, provider, limit, offset)
	if err != nil {
		log.Printf("[Users] ListUsers error: %v\n", err)
		return ErrorResponse(c, "Failed to retrieve users", http.StatusInternalServerError)
	}

	return JSONResponse(c, ListUsersResponse{
		Status: "success",
		Users:  users,
		Total:  total,
		Limit:  limit,
		Offset: offset,
	}, http.StatusOK, 0)
}

func (h *UserHandler) DeleteUser(c *fiber.Ctx) error {
	idParam := c.Params("id")
	if idParam == "" {
		return ErrorResponse(c, "User ID is required", http.StatusBadRequest)
	}

	id, err := uuid.Parse(idParam)
	if err != nil {
		return ErrorResponse(c, "Invalid user ID", http.StatusBadRequest)
	}

	if ok, err := h.guardAdminTarget(c, id); !ok {
		return err
	}

	if err := h.userRepo.DeleteUser(c.Context(), id); err != nil {
		if errors.Is(err, repository.ErrUserNotFound) {
			return ErrorResponse(c, "User not found", http.StatusNotFound)
		}
		if err.Error() == "cannot delete superadmin user" {
			return ErrorResponse(c, "Cannot delete a superadmin user", http.StatusForbidden)
		}
		log.Printf("[Users] DeleteUser error: %v\n", err)
		return ErrorResponse(c, "Failed to delete user", http.StatusInternalServerError)
	}

	return JSONResponse(c, fiber.Map{
		"status":  "success",
		"message": "User deleted successfully",
	}, http.StatusOK, 0)
}

func (h *UserHandler) UpdateUser(c *fiber.Ctx) error {
	idParam := c.Params("id")
	if idParam == "" {
		return ErrorResponse(c, "User ID is required", http.StatusBadRequest)
	}

	id, err := uuid.Parse(idParam)
	if err != nil {
		return ErrorResponse(c, "Invalid user ID", http.StatusBadRequest)
	}

	var input model.UpdateUserInput
	if err := c.BodyParser(&input); err != nil {
		return ErrorResponse(c, "Invalid request body", http.StatusBadRequest)
	}

	if ok, err := h.guardAdminTarget(c, id); !ok {
		return err
	}

	updatedUser, err := h.userRepo.UpdateUser(c.Context(), id, input)
	if err != nil {
		if errors.Is(err, repository.ErrUserNotFound) {
			return ErrorResponse(c, "User not found", http.StatusNotFound)
		}
		if errors.Is(err, repository.ErrUserAlreadyExists) {
			return ErrorResponse(c, "Username or email is already taken", http.StatusConflict)
		}
		if err.Error() == "cannot deactivate a superadmin account" {
			return ErrorResponse(c, "Cannot deactivate a superadmin account", http.StatusForbidden)
		}
		log.Printf("[Users] UpdateUser error: %v\n", err)
		return ErrorResponse(c, "Failed to update user", http.StatusInternalServerError)
	}

	// Deactivation or an email change must end every existing session of that user
	emailChanged := input.Email != nil && strings.TrimSpace(*input.Email) != ""
	deactivated := input.IsActive != nil && !*input.IsActive
	if (emailChanged || deactivated) && h.revoker != nil {
		if err := h.revoker.LogoutOthers(c.Context(), updatedUser.ID, ""); err != nil {
			log.Printf("[Users] failed to revoke sessions for %s: %v\n", updatedUser.ID, err)
		}
	}

	accounts, _ := h.userRepo.GetOAuthAccounts(c.Context(), updatedUser.ID)
	dto := updatedUser.ToDTOWithAccounts(accounts)

	return JSONResponse(c, fiber.Map{
		"status": "success",
		"user":   dto,
	}, http.StatusOK, 0)
}
