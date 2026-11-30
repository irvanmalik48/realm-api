package middleware

import (
	"errors"
	"net/http"
	"strings"

	"github.com/gofiber/fiber/v2"
	"github.com/google/uuid"
	"github.com/irvanmalik48/realm-api/internal/auth"
	"github.com/irvanmalik48/realm-api/internal/handler"
	"github.com/irvanmalik48/realm-api/internal/model"
)

const authCookieName = "realm_auth_token"

// ExtractUserRawToken extracts token from Bearer auth, X-Auth-Token header, or realm_auth_token cookie
func ExtractUserRawToken(c *fiber.Ctx) string {
	tok, _ := extractUserToken(c)
	return tok
}

// extractUserToken also reports whether the token came from a cookie (ambient credential).
func extractUserToken(c *fiber.Ctx) (string, bool) {
	authHeader := c.Get("Authorization")
	if strings.HasPrefix(authHeader, "Bearer ") {
		return strings.TrimSpace(strings.TrimPrefix(authHeader, "Bearer ")), false
	}

	if tok := c.Get("X-Auth-Token"); tok != "" {
		return strings.TrimSpace(tok), false
	}

	if tok := c.Cookies(authCookieName); tok != "" {
		return strings.TrimSpace(tok), true
	}

	return "", false
}

// csrfBlocked blocks state-changing requests that authenticate only through an ambient cookie
// unless they carry a custom header, which a cross-site form or image cannot set.
// It reports whether the request was rejected (a response has already been written).
func csrfBlocked(c *fiber.Ctx, fromCookie bool) bool {
	if !fromCookie {
		return false
	}
	switch c.Method() {
	case fiber.MethodGet, fiber.MethodHead, fiber.MethodOptions:
		return false
	}
	if c.Get("X-Realm-Request") == "" && c.Get("X-Requested-With") == "" {
		_ = handler.ErrorResponse(c, "Missing required request security header", http.StatusForbidden)
		return true
	}
	return false
}

func sessionErrorResponse(c *fiber.Ctx, err error) error {
	switch {
	case errors.Is(err, auth.ErrSessionUnavailable):
		return handler.ErrorResponse(c, "Authentication service temporarily unavailable", http.StatusServiceUnavailable)
	case errors.Is(err, auth.ErrWrongPurpose):
		return handler.ErrorResponse(c, "Unauthorized: token is not valid for this endpoint", http.StatusUnauthorized)
	default:
		return handler.ErrorResponse(c, "Unauthorized: invalid or expired session", http.StatusUnauthorized)
	}
}

func setUserLocals(c *fiber.Ctx, claims *model.UserClaims, userID uuid.UUID) {
	c.Locals("user_claims", claims)
	c.Locals("user_id", userID)
	c.Locals("session_id", claims.Session())
	c.SetUserContext(auth.WithSessionID(c.UserContext(), claims.Session()))
}

// RequireUserAuth validates a PASETO session token for protected user endpoints.
// Only "auth" tokens are accepted unless other purposes are listed explicitly.
func RequireUserAuth(pasetoSvc auth.PasetoService, purposes ...string) fiber.Handler {
	return func(c *fiber.Ctx) error {
		rawToken, fromCookie := extractUserToken(c)
		if rawToken == "" {
			return handler.ErrorResponse(c, "Unauthorized: missing authentication token", http.StatusUnauthorized)
		}

		if pasetoSvc == nil {
			return handler.ErrorResponse(c, "Authentication service unavailable", http.StatusServiceUnavailable)
		}

		if csrfBlocked(c, fromCookie) {
			return nil
		}

		claims, err := pasetoSvc.VerifySession(c.Context(), rawToken, purposes...)
		if err != nil {
			return sessionErrorResponse(c, err)
		}

		userID, err := uuid.Parse(claims.ID)
		if err != nil {
			return handler.ErrorResponse(c, "Unauthorized: invalid user identifier in token", http.StatusUnauthorized)
		}

		setUserLocals(c, claims, userID)
		return c.Next()
	}
}

// OptionalUserAuth extracts user claims if present, but does not block request if missing or invalid
func OptionalUserAuth(pasetoSvc auth.PasetoService) fiber.Handler {
	return func(c *fiber.Ctx) error {
		rawToken := ExtractUserRawToken(c)
		if rawToken != "" && pasetoSvc != nil {
			if claims, err := pasetoSvc.VerifySession(c.Context(), rawToken); err == nil {
				if userID, err := uuid.Parse(claims.ID); err == nil {
					setUserLocals(c, claims, userID)
				}
			}
		}
		return c.Next()
	}
}

// GetAuthenticatedUser helper retrieves claims from fiber context
func GetAuthenticatedUser(c *fiber.Ctx) *model.UserClaims {
	val := c.Locals("user_claims")
	if claims, ok := val.(*model.UserClaims); ok {
		return claims
	}
	return nil
}

// GetAuthenticatedUserID helper retrieves user UUID from fiber context
func GetAuthenticatedUserID(c *fiber.Ctx) (uuid.UUID, bool) {
	val := c.Locals("user_id")
	if id, ok := val.(uuid.UUID); ok {
		return id, true
	}
	return uuid.Nil, false
}
