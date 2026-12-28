package test

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gofiber/fiber/v2"
	"github.com/google/uuid"
	"github.com/irvanmalik48/realm-api/internal/config"
	"github.com/irvanmalik48/realm-api/internal/handler"
	"github.com/irvanmalik48/realm-api/internal/middleware"
	"github.com/irvanmalik48/realm-api/internal/model"
	"github.com/irvanmalik48/realm-api/internal/repository"
	"github.com/irvanmalik48/realm-api/internal/service"
)

type stubPermissions struct {
	repository.AdminRepository
	err     error
	allowed bool
}

func (s stubPermissions) HasAnyPermission(context.Context, uuid.UUID, []string) (bool, error) {
	return s.allowed, s.err
}

// stubPostService records whether the handler asked for published posts only.
type stubPostService struct {
	service.PostService
	listPublished *bool
	getPublished  bool
}

func (s *stubPostService) ListPosts(_ context.Context, publishedOnly *bool, _, _ string, _, _ int) (*model.PostsListResponse, error) {
	s.listPublished = publishedOnly
	return &model.PostsListResponse{}, nil
}

func (s *stubPostService) GetPostBySlug(_ context.Context, _ string, publishedOnly bool) (*model.Post, error) {
	s.getPublished = publishedOnly
	return &model.Post{}, nil
}

func TestDraftsNeedPermission(t *testing.T) {
	user := uuid.New()
	writer := &model.APIToken{Scopes: []string{"posts:write"}}
	reader := &model.APIToken{Scopes: []string{"storage:write"}}

	cases := map[string]struct {
		user   *uuid.UUID
		token  *model.APIToken
		perms  stubPermissions
		status int
		drafts bool
	}{
		"anonymous":               {status: http.StatusOK},
		"plain user":              {user: &user, status: http.StatusOK},
		"staff":                   {user: &user, perms: stubPermissions{allowed: true}, status: http.StatusOK, drafts: true},
		"token with scope":        {token: writer, status: http.StatusOK, drafts: true},
		"token without scope":     {token: reader, status: http.StatusOK},
		"permissions unavailable": {user: &user, perms: stubPermissions{err: errors.New("down")}, status: http.StatusServiceUnavailable},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			posts := &stubPostService{}
			hdlr := handler.NewPostHandler(&config.Config{}, posts)
			app := fiber.New()
			app.Use(func(c *fiber.Ctx) error {
				if tc.user != nil {
					c.Locals("user_id", *tc.user)
				}
				if tc.token != nil {
					c.Locals("token", tc.token)
				}
				return c.Next()
			}, middleware.OptionalPermission(service.NewTokenService(nil, nil, nil), tc.perms, "posts:read", "posts:write"))
			app.Get("/posts", hdlr.ListPosts)
			app.Get("/posts/:slug", hdlr.GetPost)

			for _, url := range []string{"/posts?published=false", "/posts/draft?include_drafts=true"} {
				if status, body := doPasteRequest(t, app, httptest.NewRequest(http.MethodGet, url, nil)); status != tc.status {
					t.Fatalf("%s: status %d, body %s", url, status, body)
				}
			}
			if tc.status != http.StatusOK {
				return
			}
			if got := posts.listPublished != nil && !*posts.listPublished; got != tc.drafts {
				t.Errorf("list includes drafts = %v, want %v", got, tc.drafts)
			}
			if got := !posts.getPublished; got != tc.drafts {
				t.Errorf("get includes drafts = %v, want %v", got, tc.drafts)
			}
		})
	}
}
