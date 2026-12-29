package middleware

import (
	"net/netip"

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
		client := resolver.Resolve(c.Context(), peer, func(name string) string { return c.Get(name) })
		clientip.SetLocal(c.Locals, client)
		return c.Next()
	}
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
