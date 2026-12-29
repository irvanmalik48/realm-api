package middleware

import (
	"net/netip"
	"net/url"
	"strings"

	"github.com/gofiber/fiber/v2"
	"github.com/irvanmalik48/realm-api/internal/clientip"
	"github.com/irvanmalik48/realm-api/internal/handler"
	"github.com/irvanmalik48/realm-api/internal/model"
	"github.com/irvanmalik48/realm-api/internal/ratelimit"
)

// ResolveClient works out who is calling and makes it available to handlers and services.
func ResolveClient(resolver *clientip.Resolver) fiber.Handler {
	return func(c *fiber.Ctx) error {
		peer, _ := netip.AddrFromSlice(c.Context().RemoteIP())
		login := oauthClient(c)
		client := resolver.Resolve(c.Context(), peer, func(name string) string {
			value := c.Get(name)
			// An app names visitors for its own token calls only
			if name == clientip.HeaderApp && login != "" && clientip.AppID(value) != login {
				return ""
			}
			return value
		})
		clientip.SetLocal(c.Locals, client)
		return c.Next()
	}
}

// oauthClient is the client id that a call to a token endpoint signs in with, if any.
func oauthClient(c *fiber.Ctx) string {
	if c.Method() != fiber.MethodPost || !strings.HasPrefix(strings.ToLower(c.Path()), "/oauth2/") {
		return ""
	}
	if id := clientip.AppID(c.Get(fiber.HeaderAuthorization)); id != "" {
		if plain, err := url.QueryUnescape(id); err == nil {
			return plain
		}
		return id
	}
	return c.FormValue("client_id")
}

// Client returns what ResolveClient found.
func Client(c *fiber.Ctx) clientip.Client {
	client, _ := clientip.FromContext(c.Context())
	return client
}

// Limit refuses requests over any of the policies. Policies counted per account need the
// authentication middleware to run first.
func Limit(limiter *ratelimit.Limiter, message string, policies ...ratelimit.Policy) fiber.Handler {
	return func(c *fiber.Ctx) error {
		if wait, ok := limiter.Check(Client(c), callerID(c), policies...); !ok {
			return handler.TooManyRequests(c, message, wait)
		}
		return c.Next()
	}
}

func callerID(c *fiber.Ctx) string {
	if id, ok := GetAuthenticatedUserID(c); ok {
		return id.String()
	}
	if token, ok := c.Locals("token").(*model.APIToken); ok && token != nil {
		return token.ID.String()
	}
	return ""
}
