package middleware

import (
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/gofiber/fiber/v2"
	"github.com/google/uuid"
	"github.com/irvanmalik48/realm-api/internal/auth"
	"github.com/irvanmalik48/realm-api/internal/handler"
	"github.com/irvanmalik48/realm-api/internal/model"
	"github.com/irvanmalik48/realm-api/internal/repository"
	"github.com/irvanmalik48/realm-api/internal/service"
)

// ExtractRawToken reads token from Authorization Bearer header, X-API-Token, or X-API-Key
func ExtractRawToken(c *fiber.Ctx) string {
	authHeader := c.Get("Authorization")
	if strings.HasPrefix(authHeader, "Bearer ") {
		return strings.TrimSpace(strings.TrimPrefix(authHeader, "Bearer "))
	}

	if tok := c.Get("X-API-Token"); tok != "" {
		return strings.TrimSpace(tok)
	}

	if tok := c.Get("X-API-Key"); tok != "" {
		return strings.TrimSpace(tok)
	}

	return ""
}

// RequireToken validates API token and checks for required scopes with per-token rate limiting
func RequireToken(svc service.TokenService, limiter *auth.TokenRateLimiter, requiredScopes ...string) fiber.Handler {
	return func(c *fiber.Ctx) error {
		rawToken := ExtractRawToken(c)

		if rawToken == "" {
			return handler.ErrorResponse(c, "Unauthorized: missing API token", http.StatusUnauthorized)
		}

		if svc == nil {
			return handler.ErrorResponse(c, "Authentication service unavailable", http.StatusServiceUnavailable)
		}

		token, err := svc.Verify(c.Context(), rawToken)
		if err != nil {
			if errors.Is(err, service.ErrTokenExpired) {
				return handler.ErrorResponse(c, "Unauthorized: API token has expired", http.StatusUnauthorized)
			}
			if errors.Is(err, service.ErrTokenRevoked) {
				return handler.ErrorResponse(c, "Unauthorized: API token has been revoked", http.StatusUnauthorized)
			}
			return handler.ErrorResponse(c, "Unauthorized: invalid API token", http.StatusUnauthorized)
		}

		// Apply rate limit for authenticated token
		if limiter != nil {
			allowed, remaining, resetEpoch := limiter.Allow(token.ID.String(), token.RateLimitRPM)
			c.Set("X-RateLimit-Limit", strconv.Itoa(token.RateLimitRPM))
			c.Set("X-RateLimit-Remaining", strconv.Itoa(remaining))
			c.Set("X-RateLimit-Reset", strconv.FormatInt(resetEpoch, 10))

			if !allowed {
				return handler.TooManyRequests(c, "Too many requests. Rate limit quota exceeded.", time.Until(time.Unix(resetEpoch, 0)))
			}
		}

		// Verify scopes if required
		for _, requiredScope := range requiredScopes {
			if !svc.HasScope(token, requiredScope) {
				return handler.ErrorResponse(c, "Forbidden: token lacks required scope '"+requiredScope+"'", http.StatusForbidden)
			}
		}

		c.Locals("token", token)
		return c.Next()
	}
}

// RequireTokenOrUserAuth validates either an API token (with required scopes) or a valid PASETO user session with admin verification
func RequireTokenOrUserAuth(svc service.TokenService, pasetoSvc auth.PasetoService, adminRepo repository.AdminRepository, limiter *auth.TokenRateLimiter, requiredScopes ...string) fiber.Handler {
	return requireTokenOrUserAuth(svc, pasetoSvc, adminRepo, limiter, []string{auth.PurposeAuth}, requiredScopes)
}

// RequireTokenOrUploadAuth is RequireTokenOrUserAuth that additionally accepts short-lived "upload" tokens,
// which browsers may hold instead of the full session token.
func RequireTokenOrUploadAuth(svc service.TokenService, pasetoSvc auth.PasetoService, adminRepo repository.AdminRepository, limiter *auth.TokenRateLimiter, requiredScopes ...string) fiber.Handler {
	return requireTokenOrUserAuth(svc, pasetoSvc, adminRepo, limiter, []string{auth.PurposeAuth, auth.PurposeUpload}, requiredScopes)
}

func requireTokenOrUserAuth(svc service.TokenService, pasetoSvc auth.PasetoService, adminRepo repository.AdminRepository, limiter *auth.TokenRateLimiter, purposes []string, requiredScopes []string) fiber.Handler {
	return func(c *fiber.Ctx) error {
		rawToken := ExtractRawToken(c)
		fromCookie := false
		if rawToken == "" {
			rawToken, fromCookie = extractUserToken(c)
		}

		if rawToken == "" {
			return handler.ErrorResponse(c, "Unauthorized: missing authentication token", http.StatusUnauthorized)
		}

		// 1. Check API token
		if strings.HasPrefix(rawToken, "realm_tok_") {
			if svc == nil {
				return handler.ErrorResponse(c, "Authentication service unavailable", http.StatusServiceUnavailable)
			}

			token, err := svc.Verify(c.Context(), rawToken)
			if err != nil {
				if errors.Is(err, service.ErrTokenExpired) {
					return handler.ErrorResponse(c, "Unauthorized: API token has expired", http.StatusUnauthorized)
				}
				if errors.Is(err, service.ErrTokenRevoked) {
					return handler.ErrorResponse(c, "Unauthorized: API token has been revoked", http.StatusUnauthorized)
				}
				return handler.ErrorResponse(c, "Unauthorized: invalid API token", http.StatusUnauthorized)
			}

			if limiter != nil {
				allowed, remaining, resetEpoch := limiter.Allow(token.ID.String(), token.RateLimitRPM)
				c.Set("X-RateLimit-Limit", strconv.Itoa(token.RateLimitRPM))
				c.Set("X-RateLimit-Remaining", strconv.Itoa(remaining))
				c.Set("X-RateLimit-Reset", strconv.FormatInt(resetEpoch, 10))

				if !allowed {
					return handler.TooManyRequests(c, "Too many requests. Rate limit quota exceeded.", time.Until(time.Unix(resetEpoch, 0)))
				}
			}

			for _, requiredScope := range requiredScopes {
				if !svc.HasScope(token, requiredScope) {
					return handler.ErrorResponse(c, "Forbidden: token lacks required scope '"+requiredScope+"'", http.StatusForbidden)
				}
			}

			c.Locals("token", token)
			return c.Next()
		}

		// 2. Check User Auth (PASETO) token
		if pasetoSvc != nil {
			if csrfBlocked(c, fromCookie) {
				return nil
			}
			claims, err := pasetoSvc.VerifySession(c.Context(), rawToken, purposes...)
			if err != nil && (errors.Is(err, auth.ErrSessionUnavailable) || errors.Is(err, auth.ErrWrongPurpose)) {
				return sessionErrorResponse(c, err)
			}
			if err == nil && claims != nil {
				userID, err := uuid.Parse(claims.ID)
				if err == nil {
					// Verify administrator permissions if requiredScopes are specified
					if len(requiredScopes) > 0 {
						if adminRepo == nil {
							return handler.ErrorResponse(c, "Forbidden: administrator verification unavailable", http.StatusForbidden)
						}

						allowed, err := repository.UserHasAnyPermission(c.Context(), adminRepo, userID, requiredScopes)
						if err != nil {
							return handler.ErrorResponse(c, "Permissions are temporarily unavailable", http.StatusServiceUnavailable)
						}
						if !allowed {
							return handler.ErrorResponse(c, "Forbidden: account lacks required permission", http.StatusForbidden)
						}
						// Handlers that protect administrator accounts need to know whether the caller may do everything.
						if super, err := repository.UserHasAnyPermission(c.Context(), adminRepo, userID, []string{"*"}); err == nil && super {
							c.Locals(handler.SuperadminLocal, true)
						}
					}

					setUserLocals(c, claims, userID)
					return c.Next()
				}
			}
		}

		return handler.ErrorResponse(c, "Unauthorized: invalid or expired authentication token", http.StatusUnauthorized)
	}
}

// OptionalToken extracts and verifies token if provided, attaching rate limit headers without blocking unauthenticated requests
func OptionalToken(svc service.TokenService, limiter *auth.TokenRateLimiter) fiber.Handler {
	return func(c *fiber.Ctx) error {
		rawToken := ExtractRawToken(c)
		if rawToken == "" || svc == nil {
			return c.Next()
		}

		token, err := svc.Verify(c.Context(), rawToken)
		if err == nil && token != nil {
			c.Locals("token", token)
			if limiter != nil {
				allowed, remaining, resetEpoch := limiter.Allow(token.ID.String(), token.RateLimitRPM)
				c.Set("X-RateLimit-Limit", strconv.Itoa(token.RateLimitRPM))
				c.Set("X-RateLimit-Remaining", strconv.Itoa(remaining))
				c.Set("X-RateLimit-Reset", strconv.FormatInt(resetEpoch, 10))

				if !allowed {
					return handler.TooManyRequests(c, "Too many requests. Rate limit quota exceeded.", time.Until(time.Unix(resetEpoch, 0)))
				}
			}
		}

		return c.Next()
	}
}

// OptionalPermission never rejects a request. It marks callers holding any of the scopes, so
// a public read route can also show them drafts or unlisted items. It relies on
// OptionalUserAuth and OptionalToken having run first.
func OptionalPermission(svc service.TokenService, adminRepo repository.AdminRepository, scopes ...string) fiber.Handler {
	return func(c *fiber.Ctx) error {
		if token := GetAuthenticatedToken(c); token != nil {
			for _, scope := range scopes {
				if svc.HasScope(token, scope) {
					c.Locals(handler.PrivateReadLocal, true)
					break
				}
			}
			return c.Next()
		}

		if userID, ok := GetAuthenticatedUserID(c); ok && adminRepo != nil {
			allowed, err := repository.UserHasAnyPermission(c.Context(), adminRepo, userID, scopes)
			if err != nil {
				// Answering with only public items would look like the private ones are gone
				return handler.ErrorResponse(c, "Permissions are temporarily unavailable", http.StatusServiceUnavailable)
			}
			c.Locals(handler.PrivateReadLocal, allowed)
		}
		return c.Next()
	}
}

// GetAuthenticatedToken helper retrieves token from fiber context
func GetAuthenticatedToken(c *fiber.Ctx) *model.APIToken {
	val := c.Locals("token")
	if tok, ok := val.(*model.APIToken); ok {
		return tok
	}
	return nil
}
