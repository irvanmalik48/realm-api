package authz

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

// The fixtures in testdata/conformance are the contract with @casl/ability: every
// expected value was confirmed against CASL v6, and realm-portal runs the same files
// through createMongoAbility. Change them only together with both implementations.

type conformanceSuite struct {
	Description string            `json:"description"`
	Cases       []conformanceCase `json:"cases"`
}

type conformanceCase struct {
	Name   string             `json:"name"`
	Rules  []Rule             `json:"rules"`
	Checks []conformanceCheck `json:"checks"`
}

type conformanceCheck struct {
	Object   map[string]any `json:"object"`
	Action   string         `json:"action"`
	Subject  string         `json:"subject"`
	Field    string         `json:"field"`
	Expected bool           `json:"expected"`
}

func TestConformance(t *testing.T) {
	files, err := filepath.Glob(filepath.Join("testdata", "conformance", "*.json"))
	if err != nil {
		t.Fatal(err)
	}
	if len(files) == 0 {
		t.Fatal("no conformance fixtures found")
	}
	for _, file := range files {
		raw, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		var suite conformanceSuite
		if err := json.Unmarshal(raw, &suite); err != nil {
			t.Fatalf("%s: %v", file, err)
		}
		for _, c := range suite.Cases {
			t.Run(filepath.Base(file)+"/"+c.Name, func(t *testing.T) {
				ability, err := NewAbility(c.Rules)
				if err != nil {
					t.Fatalf("NewAbility: %v", err)
				}
				for i, chk := range c.Checks {
					subject := Type(chk.Subject)
					if chk.Object != nil {
						subject = Object(chk.Subject, chk.Object)
					}
					if got := ability.Can(chk.Action, subject, chk.Field); got != chk.Expected {
						t.Errorf("check %d (%s %s field=%q object=%v): got %v, want %v",
							i, chk.Action, chk.Subject, chk.Field, chk.Object, got, chk.Expected)
					}
				}
			})
		}
	}
}
