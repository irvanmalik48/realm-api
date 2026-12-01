package middleware

import (
	"context"
	"errors"
	"net/http"
	"strings"

	"github.com/gofiber/fiber/v2"
	"github.com/google/uuid"
	"github.com/irvanmalik48/realm-api/internal/handler"
)

// ErrBearerRejected marks a bearer token that is simply invalid, as opposed to a failure
// to check it.
var ErrBearerRejected = errors.New("bearer token rejected")

// BearerVerifier resolves a bearer token (an OIDC access token) to its user.
type BearerVerifier func(ctx context.Context, raw string) (uuid.UUID, error)

// RequireBearerUser authenticates the request with an OIDC access token in the
// Authorization header and stores the user id for handler.BearerUserID. Cookies are never
// consulted, so these routes cannot be driven cross-site.
func RequireBearerUser(verify BearerVerifier) fiber.Handler {
	return func(c *fiber.Ctx) error {
		header := c.Get(fiber.HeaderAuthorization)
		raw, ok := strings.CutPrefix(header, "Bearer ")
		if !ok || strings.TrimSpace(raw) == "" {
			return handler.ErrorResponse(c, "Bearer access token required", http.StatusUnauthorized)
		}
		userID, err := verify(c.UserContext(), strings.TrimSpace(raw))
		if err != nil {
			if errors.Is(err, ErrBearerRejected) {
				return handler.ErrorResponse(c, "Invalid or expired access token", http.StatusUnauthorized)
			}
			return handler.ErrorResponse(c, "Authentication service temporarily unavailable", http.StatusServiceUnavailable)
		}
		handler.SetBearerUserID(c, userID)
		return c.Next()
	}
}
