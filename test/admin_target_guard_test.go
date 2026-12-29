package test

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/gofiber/fiber/v2"
	"github.com/google/uuid"
	"github.com/irvanmalik48/realm-api/internal/config"
	"github.com/irvanmalik48/realm-api/internal/database"
	"github.com/irvanmalik48/realm-api/internal/handler"
	"github.com/irvanmalik48/realm-api/internal/model"
	"github.com/irvanmalik48/realm-api/internal/repository"
)

type stubAdmins struct {
	repository.AdminRepository
	err     error
	adminID uuid.UUID
}

func (s stubAdmins) HoldsPrivileges(_ context.Context, id uuid.UUID) (bool, error) {
	return s.err == nil && id == s.adminID, s.err
}

func TestOnlySuperadminsChangeAdministrators(t *testing.T) {
	cases := map[string]struct {
		lookupErr   error
		targetAdmin bool
		superadmin  bool
		status      int
	}{
		"manager on plain user":    {status: http.StatusOK},
		"manager on administrator": {targetAdmin: true, status: http.StatusForbidden},
		"superadmin":               {targetAdmin: true, superadmin: true, status: http.StatusOK},
		"admin lookup fails":       {lookupErr: errors.New("down"), status: http.StatusServiceUnavailable},
	}
	for name, tc := range cases {
		for _, method := range []string{http.MethodPatch, http.MethodDelete} {
			t.Run(name+" "+method, func(t *testing.T) {
				repo := newMockUserRepo()
				target := &model.User{ID: uuid.New(), Email: "target@example.test", Username: "target", Provider: "local"}
				if err := repo.Create(context.Background(), target); err != nil {
					t.Fatal(err)
				}
				admins := stubAdmins{err: tc.lookupErr}
				if tc.targetAdmin {
					admins.adminID = target.ID
				}
				hdlr := handler.NewUserHandler(&config.Config{}, repo)
				hdlr.SetAdminRepo(admins)
				app := fiber.New()
				app.Use(func(c *fiber.Ctx) error {
					c.Locals(handler.SuperadminLocal, tc.superadmin)
					return c.Next()
				})
				app.Patch("/v1/users/:id", hdlr.UpdateUser)
				app.Delete("/v1/users/:id", hdlr.DeleteUser)

				req := httptest.NewRequest(method, "/v1/users/"+target.ID.String(), strings.NewReader(`{"email":"new@example.test"}`))
				req.Header.Set("Content-Type", "application/json")
				if status, body := doPasteRequest(t, app, req); status != tc.status {
					t.Errorf("status %d, want %d, body %s", status, tc.status, body)
				}
				after, err := repo.GetByID(context.Background(), target.ID)
				unchanged := err == nil && after.Email == "target@example.test"
				if unchanged != (tc.status != http.StatusOK) {
					t.Errorf("target unchanged = %v with status %d", unchanged, tc.status)
				}
			})
		}
	}
}

// TestAdministratorProtectionInPostgres covers every way a user can hold privileges.
func TestAdministratorProtectionInPostgres(t *testing.T) {
	dsn := os.Getenv("REALM_TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("REALM_TEST_DATABASE_URL not set")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	db, err := database.Connect(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(db.Close)

	const assign = `INSERT INTO authz_role_assignments (user_id, role_id, expires_at)
		SELECT $1, id, %EXPIRY% FROM authz_roles WHERE key = 'superadmin'`
	cases := map[string]struct {
		setup      string
		superadmin bool
		patch      int
		remove     int
	}{
		"plain user":      {patch: http.StatusOK, remove: http.StatusOK},
		"legacy admin":    {setup: `INSERT INTO admin_users (user_id, permissions) VALUES ($1, ARRAY['posts:write'])`, patch: http.StatusForbidden, remove: http.StatusForbidden},
		"role holder":     {setup: strings.Replace(assign, "%EXPIRY%", "NULL", 1), patch: http.StatusForbidden, remove: http.StatusForbidden},
		"allow rule":      {setup: `INSERT INTO authz_user_overrides (user_id, effect, rule) VALUES ($1, 'allow', '{"action":"read","subject":"api:logs"}')`, patch: http.StatusForbidden, remove: http.StatusForbidden},
		"deny rule":       {setup: `INSERT INTO authz_user_overrides (user_id, effect, rule) VALUES ($1, 'deny', '{"action":"read","subject":"api:logs"}')`, patch: http.StatusOK, remove: http.StatusOK},
		"superadmin edit": {setup: strings.Replace(assign, "%EXPIRY%", "NULL", 1), superadmin: true, patch: http.StatusOK, remove: http.StatusForbidden},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			suffix := uuid.NewString()[:8]
			email := "target-" + suffix + "@example.test"
			var id uuid.UUID
			if err := db.Pool.QueryRow(ctx, `INSERT INTO users (email, username, full_name) VALUES ($1, $2, 'Target') RETURNING id`,
				email, "target_"+suffix).Scan(&id); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _, _ = db.Pool.Exec(context.Background(), `DELETE FROM users WHERE id = $1`, id) })
			if tc.setup != "" {
				if _, err := db.Pool.Exec(ctx, tc.setup, id); err != nil {
					t.Fatal(err)
				}
			}

			hdlr := handler.NewUserHandler(&config.Config{}, repository.NewUserRepository(db))
			hdlr.SetAdminRepo(repository.NewAdminRepository(db))
			app := fiber.New()
			app.Use(func(c *fiber.Ctx) error {
				c.Locals(handler.SuperadminLocal, tc.superadmin)
				return c.Next()
			})
			app.Patch("/v1/users/:id", hdlr.UpdateUser)
			app.Delete("/v1/users/:id", hdlr.DeleteUser)

			newEmail := "new-" + email
			req := httptest.NewRequest(http.MethodPatch, "/v1/users/"+id.String(), strings.NewReader(`{"email":"`+newEmail+`"}`))
			req.Header.Set("Content-Type", "application/json")
			if status, body := doPasteRequest(t, app, req); status != tc.patch {
				t.Errorf("edit: status %d, want %d, body %s", status, tc.patch, body)
			}
			var stored string
			if err := db.Pool.QueryRow(ctx, `SELECT email FROM users WHERE id = $1`, id).Scan(&stored); err != nil {
				t.Fatal(err)
			}
			if changed := stored == newEmail; changed != (tc.patch == http.StatusOK) {
				t.Errorf("email changed = %v with status %d", changed, tc.patch)
			}

			if status, body := doPasteRequest(t, app, httptest.NewRequest(http.MethodDelete, "/v1/users/"+id.String(), nil)); status != tc.remove {
				t.Errorf("delete: status %d, want %d, body %s", status, tc.remove, body)
			}
			var exists bool
			if err := db.Pool.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM users WHERE id = $1)`, id).Scan(&exists); err != nil {
				t.Fatal(err)
			}
			if exists == (tc.remove == http.StatusOK) {
				t.Errorf("account exists = %v with status %d", exists, tc.remove)
			}
		})
	}
}
