package test

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/gofiber/fiber/v2"
	"github.com/google/uuid"
	"github.com/irvanmalik48/realm-api/internal/database"
	"github.com/irvanmalik48/realm-api/internal/handler"
	"github.com/irvanmalik48/realm-api/internal/middleware"
	"github.com/irvanmalik48/realm-api/internal/repository"
	"github.com/irvanmalik48/realm-api/internal/service"
)

type authzAPI struct {
	t   *testing.T
	app *fiber.App
}

func (a *authzAPI) do(method, path, token string, body any) (int, map[string]any) {
	a.t.Helper()
	var reader io.Reader
	if body != nil {
		raw, _ := json.Marshal(body)
		reader = strings.NewReader(string(raw))
	}
	req := httptest.NewRequest(method, path, reader)
	req.Header.Set("Content-Type", "application/json")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := a.app.Test(req, 10000)
	if err != nil {
		a.t.Fatal(err)
	}
	defer resp.Body.Close()
	out := map[string]any{}
	_ = json.NewDecoder(resp.Body).Decode(&out)
	return resp.StatusCode, out
}

// TestAuthzAdminAPI exercises the permission admin API against Postgres. Tokens are
// stubbed: the verifier maps fixed strings to users.
func TestAuthzAdminAPI(t *testing.T) {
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

	suffix := uuid.NewString()[:8]
	newUser := func(name string) uuid.UUID {
		var id uuid.UUID
		if err := db.Pool.QueryRow(ctx, `INSERT INTO users (email, username, full_name) VALUES ($1, $2, $3) RETURNING id`,
			name+"-"+suffix+"@example.test", name+"_"+suffix, name).Scan(&id); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _, _ = db.Pool.Exec(context.Background(), `DELETE FROM users WHERE id = $1`, id) })
		return id
	}
	owner, manager, bob := newUser("owner"), newUser("manager"), newUser("bob")
	if _, err := db.Pool.Exec(ctx, `INSERT INTO admin_users (user_id, is_superadmin, permissions) VALUES ($1, true, ARRAY['*'])`, owner); err != nil {
		t.Fatal(err)
	}
	if err := db.SyncLegacyAdminRoles(ctx); err != nil {
		t.Fatal(err)
	}

	tokens := map[string]uuid.UUID{"owner": owner, "manager": manager, "bob": bob}
	verify := func(_ context.Context, raw string) (uuid.UUID, error) {
		if id, ok := tokens[raw]; ok {
			return id, nil
		}
		return uuid.Nil, middleware.ErrBearerRejected
	}
	app := fiber.New()
	h := handler.NewAuthzHandler(repository.NewAuthzAdminRepository(db), repository.NewUserRepository(db),
		service.NewAuthzService(repository.NewAuthzRepository(db)), "realm-portal")
	h.Register(app.Group("/v1/authz", middleware.RequireBearerUser(verify)))
	api := &authzAPI{t: t, app: app}

	var createdRoles []string
	t.Cleanup(func() {
		for _, id := range createdRoles {
			_, _ = db.Pool.Exec(context.Background(), `DELETE FROM authz_roles WHERE id = $1`, id)
		}
	})
	createRole := func(token string, body map[string]any) (int, map[string]any) {
		status, out := api.do(http.MethodPost, "/v1/authz/roles", token, body)
		if role, ok := out["role"].(map[string]any); ok {
			createdRoles = append(createdRoles, role["id"].(string))
		}
		return status, out
	}
	roleID := func(out map[string]any) string { return out["role"].(map[string]any)["id"].(string) }

	if status, _ := api.do(http.MethodGet, "/v1/authz/roles", "", nil); status != http.StatusUnauthorized {
		t.Fatalf("no token: %d", status)
	}
	if status, _ := api.do(http.MethodGet, "/v1/authz/roles", "bob", nil); status != http.StatusForbidden {
		t.Fatalf("plain user listed roles: %d", status)
	}

	// The superadmin creates an app role; invalid rules and reserved keys are refused.
	if status, _ := createRole("owner", map[string]any{"key": "hq:bad-" + suffix, "client_id": "realm-hq", "name": "Bad",
		"rules": []any{map[string]any{"action": "read", "subject": "hq:Post", "conditions": map[string]any{"title": map[string]any{"$regex": "x"}}}}}); status != http.StatusBadRequest {
		t.Fatalf("invalid rule accepted: %d", status)
	}
	if status, _ := createRole("owner", map[string]any{"key": "superadmin", "name": "Nope", "rules": []any{}}); status != http.StatusBadRequest {
		t.Fatalf("reserved key accepted: %d", status)
	}
	status, out := createRole("owner", map[string]any{"key": "hq:editor-" + suffix, "client_id": "realm-hq", "name": "Editor",
		"rules": []any{map[string]any{"action": []string{"read", "update"}, "subject": "hq:Post", "conditions": map[string]any{"authorId": "${user.id}"}}}})
	if status != http.StatusCreated {
		t.Fatalf("create role: %d %v", status, out)
	}
	editorRole := roleID(out)

	// A delegated admin may only hand out realm-hq roles to other people.
	status, out = createRole("owner", map[string]any{"key": "portal:hq-access-" + suffix, "client_id": "realm-portal", "name": "HQ access admin",
		"rules": []any{
			map[string]any{"action": "read", "subject": []string{"portal:Role", "portal:User"}},
			map[string]any{"action": []string{"create", "delete"}, "subject": "portal:RoleAssignment", "conditions": map[string]any{"roleClientId": "realm-hq"}},
		}})
	if status != http.StatusCreated {
		t.Fatalf("create admin role: %d %v", status, out)
	}
	if status, out := api.do(http.MethodPost, "/v1/authz/assignments", "owner", map[string]any{"user_id": manager, "role_id": roleID(out)}); status != http.StatusCreated {
		t.Fatalf("assign admin role: %d %v", status, out)
	}

	status, out = api.do(http.MethodPost, "/v1/authz/assignments", "manager", map[string]any{"user_id": bob, "role_id": editorRole})
	if status != http.StatusCreated {
		t.Fatalf("manager assigning hq role: %d %v", status, out)
	}
	bobAssignment := out["assignment"].(map[string]any)["id"].(string)

	var superadminRole string
	if err := db.Pool.QueryRow(ctx, `SELECT id FROM authz_roles WHERE key = 'superadmin'`).Scan(&superadminRole); err != nil {
		t.Fatal(err)
	}
	if status, _ := api.do(http.MethodPost, "/v1/authz/assignments", "manager", map[string]any{"user_id": bob, "role_id": superadminRole}); status != http.StatusForbidden {
		t.Fatalf("manager granted superadmin: %d", status)
	}
	if status, out := api.do(http.MethodPost, "/v1/authz/assignments", "manager", map[string]any{"user_id": manager, "role_id": editorRole}); status != http.StatusForbidden || out["error"] != "You cannot change your own access" {
		t.Fatalf("manager changed own access: %d %v", status, out)
	}
	if status, _ := api.do(http.MethodPut, "/v1/authz/roles/"+superadminRole, "owner", map[string]any{"name": "x", "rules": []any{}}); status != http.StatusConflict {
		t.Fatalf("system role edited: %d", status)
	}

	// Simulator and ability reflect the new grant, with ${user.id} resolved.
	sim := map[string]any{"user_id": bob, "client_id": "realm-hq", "action": "update", "subject": "hq:Post", "object": map[string]any{"authorId": bob.String()}}
	if status, out := api.do(http.MethodPost, "/v1/authz/simulate", "owner", sim); status != http.StatusOK || out["allowed"] != true {
		t.Fatalf("simulate allowed: %d %v", status, out)
	}
	if status, _ := api.do(http.MethodPost, "/v1/authz/simulate", "manager", sim); status != http.StatusForbidden {
		t.Fatalf("manager used the simulator without permission: %d", status)
	}
	status, out = api.do(http.MethodGet, "/v1/authz/ability?client_id=realm-hq", "bob", nil)
	raw, _ := json.Marshal(out["rules"])
	if status != http.StatusOK || !strings.Contains(string(raw), bob.String()) {
		t.Fatalf("ability: %d %s", status, raw)
	}

	// A deny override wins over the role.
	status, out = api.do(http.MethodPost, "/v1/authz/overrides", "owner", map[string]any{"user_id": bob, "client_id": "realm-hq", "effect": "deny",
		"rule": map[string]any{"action": "update", "subject": "hq:Post"}, "reason": "suspended from editing"})
	if status != http.StatusCreated {
		t.Fatalf("create override: %d %v", status, out)
	}
	if _, out := api.do(http.MethodPost, "/v1/authz/simulate", "owner", sim); out["allowed"] != false {
		t.Fatalf("deny override ignored: %v", out)
	}

	status, out = api.do(http.MethodGet, "/v1/authz/users/"+bob.String(), "owner", nil)
	if status != http.StatusOK || len(out["assignments"].([]any)) != 1 || len(out["overrides"].([]any)) != 1 {
		t.Fatalf("user access: %d %v", status, out)
	}
	if status, _ := api.do(http.MethodDelete, "/v1/authz/assignments/"+bobAssignment, "manager", nil); status != http.StatusOK {
		t.Fatalf("manager removing hq assignment: %d", status)
	}

	status, out = api.do(http.MethodGet, "/v1/authz/audit", "owner", nil)
	entries, _ := out["entries"].([]any)
	if status != http.StatusOK || len(entries) < 4 {
		t.Fatalf("audit: %d %d entries", status, len(entries))
	}
	if status, _ := api.do(http.MethodGet, "/v1/authz/audit", "manager", nil); status != http.StatusForbidden {
		t.Fatalf("manager read the audit log: %d", status)
	}

	// Sync must not remove assignments an admin made.
	if _, err := db.Pool.Exec(ctx, `INSERT INTO authz_role_assignments (user_id, role_id, created_by) VALUES ($1, $2, $3)`, bob, superadminRole, owner); err != nil {
		t.Fatal(err)
	}
	if err := db.SyncLegacyAdminRoles(ctx); err != nil {
		t.Fatal(err)
	}
	var kept bool
	if err := db.Pool.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM authz_role_assignments WHERE user_id = $1 AND role_id = $2)`, bob, superadminRole).Scan(&kept); err != nil || !kept {
		t.Fatalf("sync removed an admin-made assignment: %v", err)
	}
}
