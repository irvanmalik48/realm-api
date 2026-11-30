package test

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gofiber/fiber/v2"
	"github.com/irvanmalik48/realm-api/internal/config"
	"github.com/irvanmalik48/realm-api/internal/handler"
	"github.com/irvanmalik48/realm-api/internal/router"
	"github.com/valyala/fasthttp"
)

func TestHealthHandler(t *testing.T) {
	cfg := &config.Config{Environment: "test"}
	app := router.New(cfg, nil)

	// Test GET /health
	req := httptest.NewRequest(http.MethodGet, "/health", nil)
	resp, err := app.Test(req, -1)
	if err != nil {
		t.Fatalf("health request error: %v", err)
	}

	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected status 200 OK, got %d", resp.StatusCode)
	}

	body, _ := io.ReadAll(resp.Body)
	var healthResp handler.HealthResponse
	if err := json.Unmarshal(body, &healthResp); err != nil {
		t.Fatalf("failed to parse JSON response: %v", err)
	}

	if healthResp.Status != "healthy" {
		t.Errorf("expected status 'healthy', got '%s'", healthResp.Status)
	}
	if healthResp.Service != "realm-api" {
		t.Errorf("expected service 'realm-api', got '%s'", healthResp.Service)
	}

	// Test GET /v1/health
	reqV1 := httptest.NewRequest(http.MethodGet, "/v1/health", nil)
	respV1, err := app.Test(reqV1, -1)
	if err != nil {
		t.Fatalf("v1 health request error: %v", err)
	}
	if respV1.StatusCode != http.StatusOK {
		t.Fatalf("expected status 200 OK for /v1/health, got %d", respV1.StatusCode)
	}

	// Detailed telemetry endpoints require an admin session or API token with system:telemetry
	for _, path := range []string{"/telemetry", "/v1/telemetry", "/health/stream", "/v1/telemetry/stream"} {
		r := httptest.NewRequest(http.MethodGet, path, nil)
		rs, err := app.Test(r, -1)
		if err != nil {
			t.Fatalf("%s request error: %v", path, err)
		}
		if rs.StatusCode != http.StatusUnauthorized {
			t.Fatalf("expected 401 for unauthenticated %s, got %d", path, rs.StatusCode)
		}
	}

	// Handler output itself (behind the auth middleware)
	telApp := fiber.New()
	telApp.Get("/telemetry", handler.NewHealthHandler(nil).Telemetry)
	reqTel := httptest.NewRequest(http.MethodGet, "/telemetry", nil)
	respTel, err := telApp.Test(reqTel, -1)
	if err != nil {
		t.Fatalf("telemetry request error: %v", err)
	}
	if respTel.StatusCode != http.StatusOK {
		t.Fatalf("expected status 200 OK for /telemetry handler, got %d", respTel.StatusCode)
	}

	bodyTel, _ := io.ReadAll(respTel.Body)
	var telResp handler.DetailedTelemetryResponse
	if err := json.Unmarshal(bodyTel, &telResp); err != nil {
		t.Fatalf("failed to parse telemetry JSON response: %v", err)
	}
	if telResp.Status != "healthy" {
		t.Errorf("expected telemetry status 'healthy', got '%s'", telResp.Status)
	}
	if telResp.CPU.CoreCount <= 0 {
		t.Errorf("expected positive core count in telemetry, got %d", telResp.CPU.CoreCount)
	}

	// Test GET /health/stream SSE setup
	healthHdlr := handler.NewHealthHandler(nil)
	testApp := fiber.New()
	fiberCtx := testApp.AcquireCtx(&fasthttp.RequestCtx{})
	defer testApp.ReleaseCtx(fiberCtx)

	if err := healthHdlr.Stream(fiberCtx); err != nil {
		t.Fatalf("health stream returned error: %v", err)
	}
	if ct := string(fiberCtx.Response().Header.ContentType()); ct != "text/event-stream" {
		t.Errorf("expected Content-Type text/event-stream, got %s", ct)
	}
	if cc := string(fiberCtx.Response().Header.Peek("Cache-Control")); cc != "no-cache, no-transform" {
		t.Errorf("expected Cache-Control no-cache, no-transform, got %s", cc)
	}
}
