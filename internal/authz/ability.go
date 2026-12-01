package authz

import (
	"errors"
	"fmt"
)

// ErrInvalidRule reports a rule that cannot be compiled.
var ErrInvalidRule = errors.New("invalid rule")

// Subject is what a permission check is about: a bare type ("may I create posts at
// all?") or a specific object of that type ("may I edit this post?").
type Subject struct {
	attrs       map[string]any
	subjectType string
}

// Type returns a type-level subject. Conditional rules apply to type-level checks the
// way CASL applies them: an allow with conditions grants, a deny with conditions does not.
func Type(subjectType string) Subject {
	return Subject{subjectType: subjectType}
}

// Object returns an object-level subject whose attributes are matched against rule
// conditions. Attributes are normalized with [Normalize].
func Object(subjectType string, attrs map[string]any) Subject {
	normalized, _ := Normalize(attrs).(map[string]any)
	if normalized == nil {
		normalized = map[string]any{}
	}
	return Subject{subjectType: subjectType, attrs: normalized}
}

// SubjectType returns the subject's type, or [AnySubject] when none was given.
func (s Subject) SubjectType() string {
	if s.subjectType == "" {
		return AnySubject
	}
	return s.subjectType
}

func (s Subject) isObject() bool {
	return s.attrs != nil
}

type compiledRule struct {
	cond   condition
	fields fieldMatcher
	rule   Rule
}

func (r *compiledRule) matchesConditions(s Subject) bool {
	if r.rule.Conditions == nil {
		return true
	}
	if !s.isObject() {
		return !r.rule.Inverted
	}
	return r.cond.match(s.attrs)
}

func (r *compiledRule) matchesField(field string) bool {
	if r.rule.Fields == nil {
		return true
	}
	if field == "" {
		return !r.rule.Inverted
	}
	return r.fields(field)
}

// Ability answers permission checks for one compiled rule set.
type Ability struct {
	rules     []*compiledRule
	hasFields bool
}

// NewAbility validates and compiles rules. Any invalid rule fails the whole set, so a
// typo can never silently widen or narrow access.
func NewAbility(rules []Rule) (*Ability, error) {
	a := &Ability{rules: make([]*compiledRule, 0, len(rules))}
	for i := range rules {
		cr, err := compileRule(&rules[i])
		if err != nil {
			return nil, fmt.Errorf("rule %d: %w", i, err)
		}
		if cr.rule.Fields != nil {
			a.hasFields = true
		}
		a.rules = append(a.rules, cr)
	}
	return a, nil
}

// ValidateRule reports whether a rule would compile.
func ValidateRule(rule *Rule) error {
	_, err := compileRule(rule)
	return err
}

func compileRule(rule *Rule) (*compiledRule, error) {
	if len(rule.Action) == 0 {
		return nil, fmt.Errorf("%w: action is required", ErrInvalidRule)
	}
	for _, a := range rule.Action {
		if a == "" {
			return nil, fmt.Errorf("%w: action must not be empty", ErrInvalidRule)
		}
	}
	for _, s := range rule.Subject {
		if s == "" {
			return nil, fmt.Errorf("%w: subject must not be empty", ErrInvalidRule)
		}
	}
	cr := &compiledRule{rule: *rule}
	if rule.Fields != nil {
		if len(rule.Fields) == 0 {
			return nil, fmt.Errorf("%w: fields cannot be an empty array", ErrInvalidRule)
		}
		m, err := newFieldMatcher(rule.Fields)
		if err != nil {
			return nil, fmt.Errorf("%w: fields: %v", ErrInvalidRule, err)
		}
		cr.fields = m
	}
	if rule.Conditions != nil {
		normalized, _ := Normalize(rule.Conditions).(map[string]any)
		cond, err := parseConditions(normalized)
		if err != nil {
			return nil, err
		}
		cr.rule.Conditions = normalized
		cr.cond = cond
	}
	return cr, nil
}

// rulesFor returns the rules that could apply, highest precedence (latest) first.
func (a *Ability) rulesFor(action, subjectType, field string) []*compiledRule {
	var out []*compiledRule
	for i := len(a.rules) - 1; i >= 0; i-- {
		r := a.rules[i]
		if !r.rule.matchesAction(action) || !r.rule.matchesSubjectType(subjectType) {
			continue
		}
		if a.hasFields && !r.matchesField(field) {
			continue
		}
		out = append(out, r)
	}
	return out
}

// RelevantRule returns the rule that decides the check, or nil when none applies.
func (a *Ability) RelevantRule(action string, subject Subject, field string) *Rule {
	if a == nil {
		return nil
	}
	for _, r := range a.rulesFor(action, subject.SubjectType(), field) {
		if r.matchesConditions(subject) {
			rule := r.rule
			return &rule
		}
	}
	return nil
}

// Can reports whether action is allowed on subject, optionally on one field of it.
// Pass an empty field to check the subject as a whole.
func (a *Ability) Can(action string, subject Subject, field string) bool {
	r := a.RelevantRule(action, subject, field)
	return r != nil && !r.Inverted
}

// Rules returns a copy of the compiled rules in their original order, suitable for
// sending to a CASL client.
func (a *Ability) Rules() []Rule {
	if a == nil {
		return nil
	}
	out := make([]Rule, len(a.rules))
	for i, r := range a.rules {
		out[i] = r.rule
	}
	return out
}
