package authz

import (
	"errors"
	"testing"
)

func editorRole() Grant {
	return Grant{Role: "hq:editor", Rules: []Rule{
		{Action: StringList{"read", "create"}, Subject: StringList{"hq:Post"}},
		{Action: StringList{"update"}, Subject: StringList{"hq:Post"}, Fields: StringList{"title", "body", "tags"}, Conditions: map[string]any{"authorId": "${user.id}"}},
	}}
}

func TestCompileLayerOrder(t *testing.T) {
	layers := &Layers{
		Global: []Grant{{Role: "member", Rules: []Rule{{Action: StringList{"read"}, Subject: StringList{"portal:Account"}, Conditions: map[string]any{"id": "${user.id}"}}}}},
		App:    []Grant{editorRole()},
		Allow:  []Rule{{Action: StringList{"publish"}, Subject: StringList{"hq:Post"}, Inverted: true}},
		Deny:   []Rule{{Action: StringList{"create"}, Subject: StringList{"hq:Post"}}},
	}
	ability, rules, err := Compile(layers, map[string]any{"user": map[string]any{"id": "u1"}})
	if err != nil {
		t.Fatal(err)
	}
	if len(rules) == 0 || rules[2].Conditions["authorId"] != "u1" {
		t.Fatalf("variables were not interpolated: %+v", rules)
	}
	checks := []struct {
		subject Subject
		name    string
		action  string
		field   string
		want    bool
	}{
		{Object("portal:Account", map[string]any{"id": "u1"}), "own account", "read", "", true},
		{Object("portal:Account", map[string]any{"id": "u2"}), "other account", "read", "", false},
		{Object("hq:Post", map[string]any{"authorId": "u1"}), "own post title", "update", "title", true},
		{Object("hq:Post", map[string]any{"authorId": "u1"}), "own post slug", "update", "slug", false},
		{Object("hq:Post", map[string]any{"authorId": "u2"}), "other post", "update", "title", false},
		{Type("hq:Post"), "allow layer cannot invert", "publish", "", true},
		{Type("hq:Post"), "deny layer is always inverted", "create", "", false},
	}
	for _, c := range checks {
		if got := ability.Can(c.action, c.subject, c.field); got != c.want {
			t.Errorf("%s: got %v, want %v", c.name, got, c.want)
		}
	}
}

func TestCompileScopedGrant(t *testing.T) {
	scoped := editorRole()
	scoped.Scope = map[string]any{"tags": "go"}
	ability, _, err := Compile(&Layers{Scoped: []Grant{scoped}}, map[string]any{"user": map[string]any{"id": "u1"}})
	if err != nil {
		t.Fatal(err)
	}
	if !ability.Can("read", Object("hq:Post", map[string]any{"tags": []any{"go"}}), "") {
		t.Error("expected read inside scope")
	}
	if ability.Can("read", Object("hq:Post", map[string]any{"tags": []any{"rust"}}), "") {
		t.Error("expected no read outside scope")
	}
	if !ability.Can("update", Object("hq:Post", map[string]any{"tags": []any{"go"}, "authorId": "u1"}), "title") {
		t.Error("expected scoped update on own post")
	}
	if ability.Can("update", Object("hq:Post", map[string]any{"tags": []any{"web"}, "authorId": "u1"}), "title") {
		t.Error("expected no update on own post outside scope")
	}
}

func TestMergeConditions(t *testing.T) {
	merged, err := mergeConditions(
		map[string]any{"level": map[string]any{"$gte": 2}, "authorId": "u1"},
		map[string]any{"level": map[string]any{"$lt": 5}, "teamId": "core"},
	)
	if err != nil {
		t.Fatal(err)
	}
	level, _ := merged["level"].(map[string]any)
	if level["$gte"] != float64(2) || level["$lt"] != float64(5) || merged["authorId"] != "u1" || merged["teamId"] != "core" {
		t.Fatalf("unexpected merge: %+v", merged)
	}

	if _, err := mergeConditions(map[string]any{"teamId": "core"}, map[string]any{"teamId": "web"}); !errors.Is(err, ErrScopeConflict) {
		t.Fatalf("got %v, want ErrScopeConflict", err)
	}
	same, err := mergeConditions(map[string]any{"teamId": "core"}, map[string]any{"teamId": "core"})
	if err != nil {
		t.Fatal(err)
	}
	if ops, _ := same["teamId"].(map[string]any); ops["$eq"] != "core" {
		t.Fatalf("unexpected merge: %+v", same)
	}
}

func TestGuardrailsCannotBeOutranked(t *testing.T) {
	everything := []Rule{{Action: StringList{"manage"}, Subject: StringList{"all"}}}
	vars := map[string]any{"user": map[string]any{"id": "u1"}}

	admin, _, err := Compile(&Layers{Global: []Grant{{Role: "staff", Rules: everything}}, Allow: everything}, vars)
	if err != nil {
		t.Fatal(err)
	}
	if admin.Can("update", Object("portal:RoleAssignment", map[string]any{"userId": "u1", "roleKey": "hq:editor"}), "") {
		t.Error("user changed their own role assignment")
	}
	if admin.Can("create", Object("portal:RoleAssignment", map[string]any{"userId": "u2", "roleKey": "superadmin"}), "") {
		t.Error("non-superadmin granted superadmin")
	}
	if admin.Can("delete", Object("portal:Role", map[string]any{"key": "superadmin"}), "") {
		t.Error("non-superadmin deleted the superadmin role")
	}
	if !admin.Can("create", Object("portal:RoleAssignment", map[string]any{"userId": "u2", "roleKey": "hq:editor"}), "") {
		t.Error("staff should manage other users' ordinary roles")
	}

	super, _, err := Compile(&Layers{Global: []Grant{{Role: "superadmin", Rules: everything}}, Superadmin: true}, vars)
	if err != nil {
		t.Fatal(err)
	}
	if !super.Can("create", Object("portal:RoleAssignment", map[string]any{"userId": "u2", "roleKey": "superadmin"}), "") {
		t.Error("superadmin should grant superadmin to others")
	}
	if super.Can("delete", Object("portal:RoleAssignment", map[string]any{"userId": "u1", "roleKey": "superadmin"}), "") {
		t.Error("superadmin removed their own assignment")
	}
}

func TestCompileRejectsInvalidRoleRules(t *testing.T) {
	bad := Grant{Role: "broken", Rules: []Rule{{Action: StringList{"read"}, Conditions: map[string]any{"x": map[string]any{"$regex": "a"}}}}}
	vars := map[string]any{"user": map[string]any{"id": "u1"}}
	if _, _, err := Compile(&Layers{App: []Grant{bad}}, vars); !errors.Is(err, ErrInvalidConditions) {
		t.Fatalf("got %v, want ErrInvalidConditions", err)
	}
}
