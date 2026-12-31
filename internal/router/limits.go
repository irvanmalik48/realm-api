package router

import (
	"net/http"
	"strings"
	"time"

	"github.com/gofiber/fiber/v2"
	"github.com/irvanmalik48/realm-api/internal/middleware"
	"github.com/irvanmalik48/realm-api/internal/ratelimit"
	"github.com/valyala/fasthttp"
)

const (
	megabyte = 1024 * 1024

	readTimeout  = 30 * time.Second
	writeTimeout = 2 * time.Minute
	// idleTimeout is longer than the reverse proxy keeps its own idle connections (2 minutes),
	// so the proxy never reuses one that is just being closed here.
	idleTimeout = 3 * time.Minute

	transferTimeout = 10 * time.Minute
	streamTimeout   = time.Hour
	maxConnections  = 4096
)

// requestConfig sets body size and timeouts from the request line and headers, before any
// of the body is read. Only the routes that take files or long texts get large bodies.
func requestConfig(uploadLimit int) func(*fasthttp.RequestHeader) fasthttp.RequestConfig {
	return func(h *fasthttp.RequestHeader) fasthttp.RequestConfig {
		path, _, _ := strings.Cut(strings.ToLower(string(h.RequestURI())), "?")
		path = strings.TrimRight(path, "/")
		cfg := fasthttp.RequestConfig{MaxRequestBodySize: megabyte}

		if string(h.Method()) == http.MethodGet {
			switch {
			case strings.HasSuffix(path, "/stream"):
				cfg.WriteTimeout = streamTimeout
			case strings.HasPrefix(path, "/v1/storage/"), strings.HasPrefix(path, "/v1/pastes/"),
				strings.HasPrefix(path, "/v1/notes/images/"):
				cfg.WriteTimeout = transferTimeout
			}
			return cfg
		}

		switch {
		case path == "/v1/storage/upload":
			cfg.MaxRequestBodySize = uploadLimit
		case path == "/v1/auth/avatar":
			cfg.MaxRequestBodySize = 3 * megabyte
		case path == "/v1/pastes":
			// Ten megabytes of text can double in size as JSON
			cfg.MaxRequestBodySize = 22 * megabyte
		case path == "/v1/storage/image-metadata", path == "/v1/media/image-metadata":
			cfg.MaxRequestBodySize = 16 * megabyte
		case path == "/v1/notes/images":
			cfg.MaxRequestBodySize = 5 * megabyte
		case strings.HasPrefix(path, "/v1/notes"):
			// 200,000 characters can take four bytes each, and more as JSON
			cfg.MaxRequestBodySize = 2 * megabyte
		case strings.HasPrefix(path, "/v1/posts"):
			cfg.MaxRequestBodySize = 8 * megabyte
		default:
			return cfg
		}
		cfg.MaxRequestBodySize = min(cfg.MaxRequestBodySize, uploadLimit)
		cfg.ReadTimeout = transferTimeout
		return cfg
	}
}

const tooManyRequests = "Too many requests. Please try again later."

// isPublicRead reports whether the request reads a stored file or the health status.
func isPublicRead(method, path string) bool {
	if method != http.MethodGet && method != http.MethodHead {
		return false
	}
	path = strings.TrimRight(strings.ToLower(path), "/")
	return path == "/health" || path == "/v1/health" ||
		(strings.HasPrefix(path, "/v1/storage/") && path != "/v1/storage/image-metadata")
}

// adminLimit counts reads and writes of a mixed admin group separately.
func adminLimit(limiter *ratelimit.Limiter) fiber.Handler {
	read := middleware.Limit(limiter, tooManyRequests, ratelimit.AdminRead)
	write := middleware.Limit(limiter, tooManyRequests, ratelimit.AdminWrite)
	return func(c *fiber.Ctx) error {
		if c.Method() == http.MethodGet || c.Method() == http.MethodHead {
			return read(c)
		}
		return write(c)
	}
}

func isNoteSearch(c *fiber.Ctx) bool {
	return strings.TrimSpace(c.Query("q")) != ""
}

// onlyIf runs the handler for the requests that applies picks and lets all others pass.
func onlyIf(applies func(*fiber.Ctx) bool, h fiber.Handler) fiber.Handler {
	return func(c *fiber.Ctx) error {
		if applies(c) {
			return h(c)
		}
		return c.Next()
	}
}
