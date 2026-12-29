package test

import (
	"bytes"
	"encoding/json"
	"image"
	"image/png"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gofiber/fiber/v2"
	"github.com/irvanmalik48/realm-api/internal/config"
	"github.com/irvanmalik48/realm-api/internal/handler"
	"github.com/irvanmalik48/realm-api/internal/middleware"
	"github.com/irvanmalik48/realm-api/internal/service"
	"github.com/irvanmalik48/realm-api/internal/storage"
)

func pngOf(t *testing.T, width, height int) []byte {
	t.Helper()
	var buf bytes.Buffer
	if err := png.Encode(&buf, image.NewGray(image.Rect(0, 0, width, height))); err != nil {
		t.Fatalf("encode png: %v", err)
	}
	return buf.Bytes()
}

func avatarRequest(t *testing.T, token string, data []byte) *http.Request {
	t.Helper()
	var body bytes.Buffer
	form := multipart.NewWriter(&body)
	part, err := form.CreateFormFile("file", "me.png")
	if err != nil {
		t.Fatalf("form file: %v", err)
	}
	_, _ = part.Write(data)
	_ = form.Close()
	req := httptest.NewRequest(http.MethodPost, "/v1/auth/avatar", &body)
	req.Header.Set("Content-Type", form.FormDataContentType())
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	return req
}

func TestAvatar_Upload(t *testing.T) {
	env := newSecurityEnv(t)
	cfg := &config.Config{MaxUploadSizeMB: 10, OIDCIssuer: "https://api.example", StorageDir: t.TempDir()}
	engine, err := storage.NewZstdEngine(cfg.StorageDir)
	if err != nil {
		t.Fatalf("engine: %v", err)
	}
	files := newMockStorageRepo()
	hdlr := handler.NewAuthHandler(cfg, env.svc, env.oauth, env.paseto)
	hdlr.SetStorage(service.NewStorageService(cfg, files, engine))
	env.app = fiber.New(fiber.Config{BodyLimit: 10 << 20})
	env.app.Post("/v1/auth/avatar", middleware.RequireUserAuth(env.paseto), hdlr.UploadAvatar)

	// An ordinary account, without any admin permission
	user := env.register(t, "picture@example.com", "picture")

	rejected := []struct {
		name  string
		token string
		data  []byte
		want  int
	}{
		{"signed out", "", pngOf(t, 8, 8), http.StatusUnauthorized},
		{"not an image", user.Token, []byte("<html><script>alert(1)</script></html>"), http.StatusBadRequest},
		{"truncated image", user.Token, pngOf(t, 64, 64)[:40], http.StatusBadRequest},
		{"too many pixels", user.Token, pngOf(t, 5000, 1), http.StatusBadRequest},
		{"too large", user.Token, append(pngOf(t, 8, 8), make([]byte, 2<<20)...), http.StatusRequestEntityTooLarge},
	}
	for _, tc := range rejected {
		if r := env.do(t, avatarRequest(t, tc.token, tc.data)); r.StatusCode != tc.want {
			t.Errorf("%s: expected %d, got %d", tc.name, tc.want, r.StatusCode)
		}
	}
	if len(files.records) != 0 {
		t.Fatalf("rejected uploads must not be stored, found %d", len(files.records))
	}

	r := env.do(t, avatarRequest(t, user.Token, pngOf(t, 8, 8)))
	var body struct {
		User struct {
			AvatarURL string `json:"avatar_url"`
		} `json:"user"`
	}
	_ = json.NewDecoder(r.Body).Decode(&body)
	if r.StatusCode != http.StatusOK || !strings.HasPrefix(body.User.AvatarURL, "https://api.example/v1/storage/") {
		t.Fatalf("expected the stored picture's full URL, got %d %q", r.StatusCode, body.User.AvatarURL)
	}
	stored := env.repo.usersByID[user.User.ID].AvatarURL
	if stored == nil || *stored != body.User.AvatarURL {
		t.Fatalf("the account must keep the new picture, got %v", stored)
	}
}
