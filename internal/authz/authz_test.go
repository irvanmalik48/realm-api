package authz

import (
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"
)

func TestNewAbilityRejectsInvalidRules(t *testing.T) {
	cases := map[string]string{
		"missing action":           `{"subject":"a"}`,
		"empty fields":             `{"action":"read","subject":"a","fields":[]}`,
		"top-level operator":       `{"action":"read","subject":"a","conditions":{"$or":[{"a":1}]}}`,
		"regex":                    `{"action":"read","subject":"a","conditions":{"name":{"$regex":"^a"}}}`,
		"where":                    `{"action":"read","subject":"a","conditions":{"x":{"$where":"1"}}}`,
		"object equality":          `{"action":"read","subject":"a","conditions":{"author":{"id":"u1"}}}`,
		"mixed operator and field": `{"action":"read","subject":"a","conditions":{"x":{"$eq":1,"y":2}}}`,
		"array equality":           `{"action":"read","subject":"a","conditions":{"tags":["a"]}}`,
		"in without array":         `{"action":"read","subject":"a","conditions":{"x":{"$in":"a"}}}`,
		"in with object item":      `{"action":"read","subject":"a","conditions":{"x":{"$in":[{"a":1}]}}}`,
		"gt with bool":             `{"action":"read","subject":"a","conditions":{"x":{"$gt":true}}}`,
		"exists with string":       `{"action":"read","subject":"a","conditions":{"x":{"$exists":"yes"}}}`,
		"size with string":         `{"action":"read","subject":"a","conditions":{"x":{"$size":"2"}}}`,
		"empty elemMatch":          `{"action":"read","subject":"a","conditions":{"x":{"$elemMatch":{}}}}`,
		"elemMatch bad nested":     `{"action":"read","subject":"a","conditions":{"x":{"$elemMatch":{"$regex":"a"}}}}`,
	}
	for name, raw := range cases {
		t.Run(name, func(t *testing.T) {
			var r Rule
			if err := json.Unmarshal([]byte(raw), &r); err != nil {
				t.Fatal(err)
			}
			if _, err := NewAbility([]Rule{r}); err == nil {
				t.Fatalf("expected %s to be rejected", raw)
			}
		})
	}
}

func TestInvalidConditionsWrapSentinel(t *testing.T) {
	err := ValidateRule(&Rule{Action: StringList{"read"}, Conditions: map[string]any{"x": map[string]any{"$regex": "a"}}})
	if !errors.Is(err, ErrInvalidConditions) {
		t.Fatalf("got %v, want ErrInvalidConditions", err)
	}
}

func TestStringListJSON(t *testing.T) {
	var r Rule
	if err := json.Unmarshal([]byte(`{"action":"read","subject":["a","b"]}`), &r); err != nil {
		t.Fatal(err)
	}
	if len(r.Action) != 1 || r.Action[0] != "read" || len(r.Subject) != 2 {
		t.Fatalf("unexpected decode: %+v", r)
	}
	out, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	if got, want := string(out), `{"action":"read","subject":["a","b"]}`; got != want {
		t.Fatalf("got %s, want %s", got, want)
	}
}

func TestObjectNormalizesGoValues(t *testing.T) {
	id := uuid.MustParse("6f1c2a52-6b0c-4d1a-9a59-1c6f0e8f9b10")
	when := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	ability, err := NewAbility([]Rule{{
		Action:  StringList{"update"},
		Subject: StringList{"hq:Post"},
		Conditions: map[string]any{
			"authorId":  id.String(),
			"views":     map[string]any{"$gte": 10},
			"createdAt": map[string]any{"$lt": float64(when.Add(time.Hour).UnixMilli())},
			"tags":      "go",
		},
	}})
	if err != nil {
		t.Fatal(err)
	}
	post := Object("hq:Post", map[string]any{
		"authorId":  id,
		"views":     int64(12),
		"createdAt": when,
		"tags":      []string{"web", "go"},
	})
	if !ability.Can("update", post, "") {
		t.Fatal("expected normalized Go values to match")
	}
}

func TestInterpolate(t *testing.T) {
	rules := []Rule{
		{Action: StringList{"update"}, Subject: StringList{"hq:Post"}, Conditions: map[string]any{"authorId": "${user.id}"}},
		{Action: StringList{"read"}, Subject: StringList{"hq:Post"}, Conditions: map[string]any{"teamId": map[string]any{"$in": "${user.teams}"}}},
		{Action: StringList{"read"}, Subject: StringList{"hq:File"}, Conditions: map[string]any{"path": "users/${user.id}/avatar"}},
		{Action: StringList{"read"}, Subject: StringList{"hq:Tag"}},
	}
	out, err := Interpolate(rules, map[string]any{"user": map[string]any{"id": "u1", "teams": []string{"core", "web"}}})
	if err != nil {
		t.Fatal(err)
	}
	if rules[0].Conditions["authorId"] != "${user.id}" {
		t.Fatal("Interpolate modified its input")
	}
	ability, err := NewAbility(out)
	if err != nil {
		t.Fatal(err)
	}
	checks := []struct {
		subject Subject
		action  string
		want    bool
	}{
		{Object("hq:Post", map[string]any{"authorId": "u1"}), "update", true},
		{Object("hq:Post", map[string]any{"authorId": "u2"}), "update", false},
		{Object("hq:Post", map[string]any{"teamId": "web"}), "read", true},
		{Object("hq:Post", map[string]any{"teamId": "ops"}), "read", false},
		{Object("hq:File", map[string]any{"path": "users/u1/avatar"}), "read", true},
		{Type("hq:Tag"), "read", true},
	}
	for i, c := range checks {
		if got := ability.Can(c.action, c.subject, ""); got != c.want {
			t.Errorf("check %d: got %v, want %v", i, got, c.want)
		}
	}
}

func TestInterpolateFailsClosedOnUnknownVariable(t *testing.T) {
	_, err := Interpolate([]Rule{{Action: StringList{"read"}, Conditions: map[string]any{"orgId": "${user.orgId}"}}},
		map[string]any{"user": map[string]any{"id": "u1"}})
	if !errors.Is(err, ErrUnknownVariable) {
		t.Fatalf("got %v, want ErrUnknownVariable", err)
	}
}

func TestRelevantRuleReturnsDecidingRule(t *testing.T) {
	ability, err := NewAbility([]Rule{
		{Action: StringList{"manage"}, Subject: StringList{"all"}},
		{Action: StringList{"delete"}, Subject: StringList{"portal:User"}, Inverted: true, Reason: "users are deactivated, not deleted"},
	})
	if err != nil {
		t.Fatal(err)
	}
	r := ability.RelevantRule("delete", Type("portal:User"), "")
	if r == nil || r.Reason != "users are deactivated, not deleted" {
		t.Fatalf("unexpected rule %+v", r)
	}
	var nilAbility *Ability
	if nilAbility.Can("read", Type("a"), "") {
		t.Fatal("nil ability must deny")
	}
}
