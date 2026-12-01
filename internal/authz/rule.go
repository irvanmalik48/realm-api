// Package authz evaluates permission rules written in CASL's raw rule format.
//
// Rules are stored and shipped as the same JSON that @casl/ability consumes, so a
// Next.js client can build a matching ability for UI gating while this package stays
// the only enforcer. Evaluation follows CASL v6 semantics for the subset of MongoDB
// query operators listed in [SupportedOperators]; the shared fixtures under
// testdata/conformance keep both sides in step.
package authz

import (
	"bytes"
	"encoding/json"
)

const (
	// AnyAction matches every action, mirroring CASL's "manage".
	AnyAction = "manage"
	// AnySubject matches every subject type, mirroring CASL's "all".
	AnySubject = "all"
)

// StringList is a JSON value that may be written either as a single string or as an
// array of strings, as CASL accepts for action, subject and fields.
type StringList []string

// UnmarshalJSON accepts "x" or ["x", "y"].
func (l *StringList) UnmarshalJSON(data []byte) error {
	data = bytes.TrimSpace(data)
	if len(data) > 0 && data[0] == '"' {
		var s string
		if err := json.Unmarshal(data, &s); err != nil {
			return err
		}
		*l = StringList{s}
		return nil
	}
	var arr []string
	if err := json.Unmarshal(data, &arr); err != nil {
		return err
	}
	if arr == nil {
		*l = nil
		return nil
	}
	*l = arr
	return nil
}

// MarshalJSON writes a single entry as a bare string and anything else as an array.
func (l StringList) MarshalJSON() ([]byte, error) {
	if len(l) == 1 {
		return json.Marshal(l[0])
	}
	return json.Marshal([]string(l))
}

func (l StringList) contains(v string) bool {
	for _, s := range l {
		if s == v {
			return true
		}
	}
	return false
}

// Rule is one CASL raw rule. Later rules take precedence over earlier ones.
type Rule struct {
	Conditions map[string]any `json:"conditions,omitempty"`
	Reason     string         `json:"reason,omitempty"`
	Action     StringList     `json:"action"`
	Subject    StringList     `json:"subject,omitempty"`
	Fields     StringList     `json:"fields,omitempty"`
	Inverted   bool           `json:"inverted,omitempty"`
}

func (r *Rule) matchesAction(action string) bool {
	return r.Action.contains(action) || r.Action.contains(AnyAction)
}

func (r *Rule) matchesSubjectType(subjectType string) bool {
	if len(r.Subject) == 0 {
		return true
	}
	return r.Subject.contains(subjectType) || r.Subject.contains(AnySubject)
}
