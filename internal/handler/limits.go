package handler

import (
	"errors"
	"net/http"
	"strconv"
	"time"

	"github.com/gofiber/fiber/v2"
	"github.com/irvanmalik48/realm-api/internal/clientip"
	"github.com/irvanmalik48/realm-api/internal/ratelimit"
	"github.com/irvanmalik48/realm-api/internal/service"
)

// CodeReauthRequired tells apps to send the user through a fresh sign-in and retry.
const CodeReauthRequired = "reauth_required"

// TooManyRequests answers 429 and says when to try again.
func TooManyRequests(c *fiber.Ctx, message string, wait time.Duration) error {
	c.Set(fiber.HeaderRetryAfter, strconv.Itoa(ratelimit.RetryAfter(wait)))
	return ErrorResponse(c, message, http.StatusTooManyRequests)
}

// refused answers errors any protected operation can return: a limit that was reached or
// a sign-in that is too old. It reports whether err was one of them.
func refused(c *fiber.Ctx, err error) (bool, error) {
	var exceeded *ratelimit.Exceeded
	switch {
	case errors.As(err, &exceeded):
		return true, TooManyRequests(c, exceeded.Error(), exceeded.Wait)
	case errors.Is(err, service.ErrReauthRequired):
		return true, JSONResponse(c, ErrorResponsePayload{
			Error: err.Error(), Status: "error", Code: CodeReauthRequired,
		}, http.StatusForbidden, 0)
	case errors.Is(err, service.ErrBusy):
		c.Set(fiber.HeaderRetryAfter, "5")
		return true, ErrorResponse(c, err.Error(), http.StatusServiceUnavailable)
	}
	return false, nil
}

// clientAddr is the visitor's address as far as it is known.
func clientAddr(c *fiber.Ctx) string {
	if client, ok := clientip.FromContext(c.Context()); ok {
		return client.String()
	}
	return c.IP()
}
