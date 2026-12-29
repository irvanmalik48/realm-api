package middleware

import (
	"net/http"

	"github.com/gofiber/fiber/v2"
	"github.com/irvanmalik48/realm-api/internal/handler"
)

// PlainBodies refuses compressed request bodies. Fiber unpacks them without a size limit,
// so a few kilobytes could otherwise fill the memory. No realm app sends them.
func PlainBodies() fiber.Handler {
	return func(c *fiber.Ctx) error {
		if encoding := c.Get(fiber.HeaderContentEncoding); encoding != "" && encoding != "identity" {
			return handler.ErrorResponse(c, "Compressed request bodies are not supported", http.StatusUnsupportedMediaType)
		}
		return c.Next()
	}
}

// SecurityHeaders sets headers that are right for every response.
func SecurityHeaders() fiber.Handler {
	return func(c *fiber.Ctx) error {
		c.Set(fiber.HeaderXContentTypeOptions, "nosniff")
		c.Set(fiber.HeaderXFrameOptions, "DENY")
		c.Set(fiber.HeaderReferrerPolicy, "strict-origin-when-cross-origin")
		return c.Next()
	}
}
