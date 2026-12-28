package test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gofiber/fiber/v2"
	"github.com/google/uuid"
	"github.com/irvanmalik48/realm-api/internal/config"
	"github.com/irvanmalik48/realm-api/internal/handler"
	"github.com/irvanmalik48/realm-api/internal/model"
	"github.com/irvanmalik48/realm-api/internal/repository"
	"github.com/irvanmalik48/realm-api/internal/service"
	realmv1 "github.com/irvanmalik48/realm-api/pkg/pb/realm/v1"
	"google.golang.org/grpc/metadata"
)

func createTestPaste(t *testing.T, svc service.PasteService, req *model.CreatePasteRequest, owner *uuid.UUID) *model.Paste {
	t.Helper()
	paste, err := svc.CreatePaste(context.Background(), req, owner)
	if err != nil {
		t.Fatalf("create paste: %v", err)
	}
	return paste
}

func TestPasteService_BurnSurvivesLockedReads(t *testing.T) {
	svc := service.NewPasteService(newMockPasteRepository())
	ctx := context.Background()
	paste := createTestPaste(t, svc, &model.CreatePasteRequest{Content: "secret", TTL: "burn", Password: "pw"}, nil)

	locked, err := svc.GetPasteBySlug(ctx, paste.Slug, "")
	if err != nil || locked.Content != "" {
		t.Fatalf("locked read: content %q, err %v", locked.Content, err)
	}
	if _, err := svc.GetPasteBySlug(ctx, paste.Slug, "wrong"); !errors.Is(err, service.ErrInvalidPassword) {
		t.Fatalf("wrong password: got %v", err)
	}
	if _, err := svc.GetRawContent(ctx, paste.Slug, ""); !errors.Is(err, service.ErrPasswordRequired) {
		t.Fatalf("raw without password: got %v", err)
	}
	// Creation trims the password, so surrounding spaces must not lock the reader out
	read, err := svc.GetPasteBySlug(ctx, paste.Slug, " pw ")
	if err != nil || read.Content != "secret" {
		t.Fatalf("unlock: %+v, err %v", read, err)
	}
	if _, err := svc.GetPasteBySlug(ctx, paste.Slug, "pw"); !errors.Is(err, repository.ErrPasteNotFound) {
		t.Fatalf("second read: got %v", err)
	}
}

func TestPasteService_PreviewHoldsBurn(t *testing.T) {
	svc := service.NewPasteService(newMockPasteRepository())
	ctx := context.Background()
	paste := createTestPaste(t, svc, &model.CreatePasteRequest{Content: "secret", TTL: "burn"}, nil)

	for range 2 {
		preview, err := svc.PreviewPaste(ctx, paste.Slug, "")
		if err != nil || preview.Content != "" || !preview.BurnAfterRead {
			t.Fatalf("preview: %+v, err %v", preview, err)
		}
	}
	if content, err := svc.GetRawContent(ctx, paste.Slug, ""); err != nil || content != "secret" {
		t.Fatalf("read after preview: %q, err %v", content, err)
	}
}

func TestPasteService_BurnHasOneReader(t *testing.T) {
	svc := service.NewPasteService(newMockPasteRepository())
	paste := createTestPaste(t, svc, &model.CreatePasteRequest{Content: "secret", TTL: "burn"}, nil)

	var wins atomic.Int32
	var wg sync.WaitGroup
	for range 20 {
		wg.Go(func() {
			if _, err := svc.GetPasteBySlug(context.Background(), paste.Slug, ""); err == nil {
				wins.Add(1)
			}
		})
	}
	wg.Wait()
	if wins.Load() != 1 {
		t.Errorf("expected exactly one reader to get the content, got %d", wins.Load())
	}
}

func TestPasteService_RejectsInvalidInput(t *testing.T) {
	svc := service.NewPasteService(newMockPasteRepository())
	past := time.Now().Add(-time.Hour)
	cases := map[string]struct {
		want error
		req  model.CreatePasteRequest
	}{
		"unknown ttl":     {service.ErrInvalidExpiry, model.CreatePasteRequest{Content: "x", TTL: "soon"}},
		"negative ttl":    {service.ErrInvalidExpiry, model.CreatePasteRequest{Content: "x", TTL: "-1h"}},
		"past expires_at": {service.ErrInvalidExpiry, model.CreatePasteRequest{Content: "x", ExpiresAt: &past}},
		"nul byte":        {service.ErrPasteNotText, model.CreatePasteRequest{Content: "a\x00b"}},
		"invalid utf-8":   {service.ErrPasteNotText, model.CreatePasteRequest{Content: "\xff\xfe"}},
		"long title":      {service.ErrPasteTitleTooLong, model.CreatePasteRequest{Content: "x", Title: strings.Repeat("é", 256)}},
		"long syntax":     {service.ErrInvalidSyntax, model.CreatePasteRequest{Content: "x", Syntax: strings.Repeat("a", 51)}},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			_, err := svc.CreatePaste(context.Background(), &tc.req, nil)
			if !errors.Is(err, tc.want) || !service.IsPasteInputError(err) {
				t.Errorf("got %v, want %v", err, tc.want)
			}
		})
	}
	// The longest title that fits the column is counted in characters, not bytes
	createTestPaste(t, svc, &model.CreatePasteRequest{Content: "x", Title: strings.Repeat("é", 255), TTL: "never"}, nil)
}

func TestPasteService_PurgeKeepsRecentlyExpired(t *testing.T) {
	repo := newMockPasteRepository()
	svc := service.NewPasteService(repo)
	recent := createTestPaste(t, svc, &model.CreatePasteRequest{Content: "recent"}, nil)
	old := createTestPaste(t, svc, &model.CreatePasteRequest{Content: "old"}, nil)
	keep := createTestPaste(t, svc, &model.CreatePasteRequest{Content: "keep"}, nil)
	anHourAgo, aMonthAgo := time.Now().Add(-time.Hour), time.Now().AddDate(0, -1, 0)
	repo.pastes[recent.Slug].ExpiresAt = &anHourAgo
	repo.pastes[old.Slug].ExpiresAt = &aMonthAgo

	removed, err := svc.PurgeExpired(context.Background())
	if err != nil || removed != 1 {
		t.Fatalf("removed %d, err %v", removed, err)
	}
	if _, err := svc.GetPasteBySlug(context.Background(), recent.Slug, ""); !errors.Is(err, repository.ErrPasteExpired) {
		t.Errorf("recently expired paste: got %v", err)
	}
	if _, err := svc.GetPasteBySlug(context.Background(), keep.Slug, ""); err != nil {
		t.Errorf("paste without expiry: got %v", err)
	}
}

func newPasteTestApp(svc service.PasteService, locals map[string]any) *fiber.App {
	app := fiber.New()
	app.Use(func(c *fiber.Ctx) error {
		for k, v := range locals {
			c.Locals(k, v)
		}
		return c.Next()
	})
	hdlr := handler.NewPasteHandler(&config.Config{Environment: "test"}, svc)
	app.Get("/pastes", hdlr.ListPastes)
	app.Post("/pastes", hdlr.CreatePaste)
	app.Get("/pastes/:slug", hdlr.GetPaste)
	app.Get("/pastes/:slug/raw", hdlr.GetRawPaste)
	return app
}

func doPasteRequest(t *testing.T, app *fiber.App, req *http.Request) (int, string) {
	t.Helper()
	resp, err := app.Test(req, -1)
	if err != nil {
		t.Fatalf("%s %s: %v", req.Method, req.URL, err)
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return resp.StatusCode, string(body)
}

func TestPasteHandler_ListHidesUnlisted(t *testing.T) {
	svc := service.NewPasteService(newMockPasteRepository())
	owner := uuid.New()
	unlisted := false
	createTestPaste(t, svc, &model.CreatePasteRequest{Content: "x", Title: "public-one"}, &owner)
	createTestPaste(t, svc, &model.CreatePasteRequest{Content: "x", Title: "unlisted-one", IsPublic: &unlisted}, &owner)

	cases := map[string]struct {
		locals map[string]any
		query  string
		sees   bool
	}{
		"anonymous":                {nil, "", false},
		"anonymous, public=false":  {nil, "?public=false", false},
		"anonymous, author filter": {nil, "?user_id=" + owner.String(), false},
		"other user, author":       {map[string]any{"user_id": uuid.New()}, "?user_id=" + owner.String(), false},
		"author's own list":        {map[string]any{"user_id": owner}, "?user_id=" + owner.String(), true},
		"staff":                    {map[string]any{handler.PrivateReadLocal: true}, "", true},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			status, body := doPasteRequest(t, newPasteTestApp(svc, tc.locals), httptest.NewRequest(http.MethodGet, "/pastes"+tc.query, nil))
			if status != http.StatusOK || !strings.Contains(body, "public-one") {
				t.Fatalf("status %d, body %s", status, body)
			}
			if got := strings.Contains(body, "unlisted-one"); got != tc.sees {
				t.Errorf("sees unlisted paste = %v, want %v", got, tc.sees)
			}
		})
	}
}

func TestPasteHandler_HeadAndHoldKeepBurnPaste(t *testing.T) {
	svc := service.NewPasteService(newMockPasteRepository())
	app := newPasteTestApp(svc, nil)
	paste := createTestPaste(t, svc, &model.CreatePasteRequest{Content: "only once", TTL: "burn"}, nil)

	for _, req := range []*http.Request{
		httptest.NewRequest(http.MethodHead, "/pastes/"+paste.Slug, nil),
		httptest.NewRequest(http.MethodHead, "/pastes/"+paste.Slug+"/raw", nil),
		httptest.NewRequest(http.MethodGet, "/pastes/"+paste.Slug+"?hold_burn=true", nil),
	} {
		status, body := doPasteRequest(t, app, req)
		if status != http.StatusOK || strings.Contains(body, "only once") {
			t.Fatalf("%s %s: status %d, body %s", req.Method, req.URL, status, body)
		}
	}
	if status, body := doPasteRequest(t, app, httptest.NewRequest(http.MethodGet, "/pastes/"+paste.Slug, nil)); status != http.StatusOK || !strings.Contains(body, "only once") {
		t.Fatalf("read: status %d, body %s", status, body)
	}
	if status, _ := doPasteRequest(t, app, httptest.NewRequest(http.MethodGet, "/pastes/"+paste.Slug, nil)); status != http.StatusNotFound {
		t.Fatalf("second read: status %d", status)
	}
}

func TestPasteHandler_MultipartFile(t *testing.T) {
	app := newPasteTestApp(service.NewPasteService(newMockPasteRepository()), nil)
	var buf bytes.Buffer
	form := multipart.NewWriter(&buf)
	part, err := form.CreateFormFile("c", "main.go")
	if err != nil {
		t.Fatal(err)
	}
	_, _ = part.Write([]byte("  package main\n"))
	_ = form.WriteField("title", "main.go")
	_ = form.Close()

	req := httptest.NewRequest(http.MethodPost, "/pastes", &buf)
	req.Header.Set("Content-Type", form.FormDataContentType())
	status, body := doPasteRequest(t, app, req)
	var created model.Paste
	if err := json.Unmarshal([]byte(body), &created); err != nil {
		t.Fatalf("status %d, body %s: %v", status, body, err)
	}
	if status != http.StatusCreated || created.Content != "  package main\n" || created.Title != "main.go" || created.Size != 15 {
		t.Errorf("status %d, paste %+v", status, created)
	}
}

func TestGRPCPasteService_BurnAndVisibility(t *testing.T) {
	conn, cleanup, rawToken := setupGRPCTestServer(t)
	defer cleanup()
	client := realmv1.NewPasteServiceClient(conn)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	burn, err := client.CreatePaste(ctx, &realmv1.CreatePasteRequest{Content: "once", BurnAfterRead: true})
	if err != nil || !burn.GetBurnAfterRead() || burn.GetSize() != 4 {
		t.Fatalf("create: %+v, err %v", burn, err)
	}
	held, err := client.GetPaste(ctx, &realmv1.GetPasteRequest{Slug: burn.GetSlug(), HoldBurn: true})
	if err != nil || held.GetContent() != "" || !held.GetBurnAfterRead() {
		t.Fatalf("hold: %+v, err %v", held, err)
	}
	read, err := client.GetPaste(ctx, &realmv1.GetPasteRequest{Slug: burn.GetSlug()})
	if err != nil || read.GetContent() != "once" {
		t.Fatalf("read: %+v, err %v", read, err)
	}

	unlisted := false
	if _, err := client.CreatePaste(ctx, &realmv1.CreatePasteRequest{Content: "x", IsPublic: &unlisted}); err != nil {
		t.Fatal(err)
	}
	anonymous, err := client.ListPastes(ctx, &realmv1.ListPastesRequest{})
	if err != nil || anonymous.GetTotal() != 0 {
		t.Errorf("anonymous list: %+v, err %v", anonymous, err)
	}
	staffCtx := metadata.AppendToOutgoingContext(ctx, "authorization", "Bearer "+rawToken)
	staff, err := client.ListPastes(staffCtx, &realmv1.ListPastesRequest{})
	if err != nil || staff.GetTotal() != 1 {
		t.Errorf("token list: %+v, err %v", staff, err)
	}
}
