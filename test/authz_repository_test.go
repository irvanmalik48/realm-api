package test

import (
	"context"
	"os"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/irvanmalik48/realm-api/internal/authz"
	"github.com/irvanmalik48/realm-api/internal/database"
	"github.com/irvanmalik48/realm-api/internal/repository"
)

// TestAuthzRepositoryIntegration runs against a real Postgres when
// REALM_TEST_DATABASE_URL is set, e.g. a throwaway postgres:15-alpine container.
func TestAuthzRepositoryIntegration(t *testing.T) {
	dsn := os.Getenv("REALM_TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("REALM_TEST_DATABASE_URL not set")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	db, err := database.Connect(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(db.Close)

	newUser := func(name string) uuid.UUID {
		t.Helper()
		var id uuid.UUID
		suffix := uuid.NewString()[:8]
		err := db.Pool.QueryRow(ctx,
			`INSERT INTO users (email, username, full_name) VALUES ($1, $2, $3) RETURNING id`,
			name+"-"+suffix+"@example.test", name+"_"+suffix, name).Scan(&id)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _, _ = db.Pool.Exec(context.Background(), `DELETE FROM users WHERE id = $1`, id) })
		return id
	}
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := db.Pool.Exec(ctx, sql, args...); err != nil {
			t.Fatalf("%s: %v", sql, err)
		}
	}

	moderator := newUser("moderator")
	owner := newUser("owner")
	exec(`INSERT INTO admin_users (user_id, permissions) VALUES ($1, ARRAY['comments:moderate', 'storage:*'])`, moderator)
	exec(`INSERT INTO admin_users (user_id, is_superadmin, permissions) VALUES ($1, true, ARRAY['*'])`, owner)

	if err := db.SyncLegacyAdminRoles(ctx); err != nil {
		t.Fatal(err)
	}
	if err := db.SyncLegacyAdminRoles(ctx); err != nil {
		t.Fatalf("sync must be idempotent: %v", err)
	}

	repo := repository.NewAuthzRepository(db)
	compile := func(userID uuid.UUID, clientID string) (*authz.Ability, *authz.Layers) {
		t.Helper()
		layers, err := repo.LoadLayers(ctx, userID, clientID)
		if err != nil {
			t.Fatal(err)
		}
		ability, _, err := authz.Compile(layers, map[string]any{"user": map[string]any{"id": userID.String()}})
		if err != nil {
			t.Fatal(err)
		}
		return ability, layers
	}

	ability, layers := compile(moderator, "")
	if layers.Superadmin {
		t.Error("moderator must not be superadmin")
	}
	if !ability.Can("moderate", authz.Type("api:comments"), "") || !ability.Can("delete", authz.Type("api:storage"), "") {
		t.Error("legacy scopes were not mirrored")
	}
	if ability.Can("read", authz.Type("api:tokens"), "") {
		t.Error("moderator gained an unrelated scope")
	}

	ownerAbility, ownerLayers := compile(owner, "")
	if !ownerLayers.Superadmin || !ownerAbility.Can("manage", authz.Type("all"), "") {
		t.Error("superadmin was not mirrored")
	}

	// Removing a legacy scope removes the mirrored assignment on the next sync.
	exec(`UPDATE admin_users SET permissions = ARRAY['comments:moderate'] WHERE user_id = $1`, moderator)
	if err := db.SyncLegacyAdminRoles(ctx); err != nil {
		t.Fatal(err)
	}
	if ability, _ = compile(moderator, ""); ability.Can("delete", authz.Type("api:storage"), "") {
		t.Error("revoked legacy scope is still granted")
	}

	// App roles, scoped grants, expiry and overrides.
	var editorRole, reviewerRole uuid.UUID
	if err := db.Pool.QueryRow(ctx, `INSERT INTO authz_roles (key, client_id, name, rules) VALUES ($1, 'realm-hq', 'Editor',
		'[{"action":["read","update"],"subject":"hq:Post","conditions":{"authorId":"${user.id}"}}]') RETURNING id`,
		"hq:editor:"+uuid.NewString()[:8]).Scan(&editorRole); err != nil {
		t.Fatal(err)
	}
	if err := db.Pool.QueryRow(ctx, `INSERT INTO authz_roles (key, client_id, name, rules) VALUES ($1, 'realm-hq', 'Reviewer',
		'[{"action":"publish","subject":"hq:Post"}]') RETURNING id`, "hq:reviewer:"+uuid.NewString()[:8]).Scan(&reviewerRole); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = db.Pool.Exec(context.Background(), `DELETE FROM authz_roles WHERE id = ANY($1)`, []uuid.UUID{editorRole, reviewerRole})
	})

	exec(`INSERT INTO authz_role_assignments (user_id, role_id) VALUES ($1, $2)`, moderator, editorRole)
	exec(`INSERT INTO authz_role_assignments (user_id, role_id, scope) VALUES ($1, $2, '{"tags":"go"}')`, moderator, reviewerRole)
	exec(`INSERT INTO authz_role_assignments (user_id, role_id, scope, expires_at) VALUES ($1, $2, '{"tags":"rust"}', NOW() - INTERVAL '1 minute')`, moderator, reviewerRole)
	exec(`INSERT INTO authz_user_overrides (user_id, client_id, effect, rule) VALUES ($1, 'realm-hq', 'deny', '{"action":"update","subject":"hq:Post","fields":["slug"]}')`, moderator)

	hq, hqLayers := compile(moderator, "realm-hq")
	if len(hqLayers.App) != 1 || len(hqLayers.Scoped) != 1 || len(hqLayers.Deny) != 1 {
		t.Fatalf("unexpected layers: app=%d scoped=%d deny=%d", len(hqLayers.App), len(hqLayers.Scoped), len(hqLayers.Deny))
	}
	own := authz.Object("hq:Post", map[string]any{"authorId": moderator.String(), "tags": []string{"go"}})
	if !hq.Can("update", own, "title") || hq.Can("update", own, "slug") {
		t.Error("app role or deny override not applied")
	}
	if !hq.Can("publish", own, "") {
		t.Error("scoped grant not applied inside scope")
	}
	if hq.Can("publish", authz.Object("hq:Post", map[string]any{"tags": []string{"rust"}}), "") {
		t.Error("expired or out-of-scope grant applied")
	}

	other, _ := compile(moderator, "realm-pbin")
	if other.Can("publish", own, "") {
		t.Error("realm-hq role leaked into another client")
	}
}
