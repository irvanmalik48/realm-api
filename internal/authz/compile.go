package authz

import (
	"errors"
	"fmt"
	"reflect"
)

// ErrScopeConflict reports a scoped grant whose scope sets the same operator on the
// same field as one of the role's own rules, which cannot be merged into one query.
var ErrScopeConflict = errors.New("scope conflicts with rule conditions")

// Grant is one role held by a user: the role's rules, optionally narrowed to a set of
// resources by Scope (e.g. {"tags": "go"}), which is ANDed into every rule.
type Grant struct {
	Scope map[string]any
	Role  string
	Rules []Rule
}

// Layers holds everything that contributes to one user's ability for one app. Compile
// applies them in field order, so later layers override earlier ones.
type Layers struct {
	// Global holds realm-wide roles such as member, staff or superadmin.
	Global []Grant
	// App holds roles defined for the client app being compiled for.
	App []Grant
	// Scoped holds roles bound to a resource scope.
	Scoped []Grant
	// Allow holds rules granted directly to the user.
	Allow []Rule
	// Deny holds rules revoked directly from the user; they are always inverted.
	Deny []Rule
	// Superadmin marks a user allowed past the superadmin guardrail.
	Superadmin bool
}

// Compile flattens layers into one ordered rule set, appends the system guardrails,
// interpolates ${...} variables and returns the ability alongside the final rules
// (which are what a CASL client should receive).
func Compile(layers *Layers, vars map[string]any) (*Ability, []Rule, error) {
	if layers == nil {
		layers = &Layers{}
	}
	var rules []Rule
	for _, group := range [][]Grant{layers.Global, layers.App, layers.Scoped} {
		for i := range group {
			grantRules, err := grantRules(&group[i])
			if err != nil {
				return nil, nil, err
			}
			rules = append(rules, grantRules...)
		}
	}
	for _, r := range layers.Allow {
		r.Inverted = false
		rules = append(rules, r)
	}
	for _, r := range layers.Deny {
		r.Inverted = true
		rules = append(rules, r)
	}
	rules = append(rules, Guardrails(layers.Superadmin)...)

	rules, err := Interpolate(rules, vars)
	if err != nil {
		return nil, nil, err
	}
	ability, err := NewAbility(rules)
	if err != nil {
		return nil, nil, err
	}
	return ability, ability.Rules(), nil
}

func grantRules(g *Grant) ([]Rule, error) {
	out := make([]Rule, 0, len(g.Rules))
	for i := range g.Rules {
		r := g.Rules[i]
		if len(g.Scope) > 0 {
			merged, err := mergeConditions(r.Conditions, g.Scope)
			if err != nil {
				return nil, fmt.Errorf("role %q rule %d: %w", g.Role, i, err)
			}
			r.Conditions = merged
		}
		out = append(out, r)
	}
	return out, nil
}

// mergeConditions ANDs two condition documents. CASL's matcher has no $and, so fields
// present in both are merged operator by operator; the same operator twice on one
// field is a conflict unless both values are identical.
func mergeConditions(a, b map[string]any) (map[string]any, error) {
	a, _ = Normalize(a).(map[string]any)
	b, _ = Normalize(b).(map[string]any)
	out := make(map[string]any, len(a)+len(b))
	for k, v := range a {
		out[k] = v
	}
	for k, bv := range b {
		av, ok := out[k]
		if !ok {
			out[k] = bv
			continue
		}
		ops := asOperators(av)
		for op, v := range asOperators(bv) {
			if existing, dup := ops[op]; dup && !reflect.DeepEqual(existing, v) {
				return nil, fmt.Errorf("%w: field %q, operator %s", ErrScopeConflict, k, op)
			}
			ops[op] = v
		}
		out[k] = ops
	}
	return out, nil
}

func asOperators(v any) map[string]any {
	if m, ok := v.(map[string]any); ok && hasOperator(m) {
		out := make(map[string]any, len(m))
		for k, val := range m {
			out[k] = val
		}
		return out
	}
	return map[string]any{"$eq": v}
}

// Guardrails are rules that no role or override can outrank, because Compile always
// appends them last. They stop users from changing their own access and keep the
// superadmin role in superadmin hands.
func Guardrails(superadmin bool) []Rule {
	rules := []Rule{{
		Action:     StringList{"create", "update", "delete"},
		Subject:    StringList{"portal:RoleAssignment", "portal:UserOverride"},
		Conditions: map[string]any{"userId": "${user.id}"},
		Inverted:   true,
		Reason:     "You cannot change your own access",
	}}
	if !superadmin {
		rules = append(rules,
			Rule{
				Action:     StringList{"create", "update", "delete"},
				Subject:    StringList{"portal:RoleAssignment"},
				Conditions: map[string]any{"roleKey": "superadmin"},
				Inverted:   true,
				Reason:     "Only superadmins can grant or revoke superadmin",
			},
			Rule{
				Action:     StringList{"update", "delete"},
				Subject:    StringList{"portal:Role"},
				Conditions: map[string]any{"key": "superadmin"},
				Inverted:   true,
				Reason:     "Only superadmins can change the superadmin role",
			},
		)
	}
	return rules
}
