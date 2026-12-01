package authz

import (
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"
)

// ErrUnknownVariable reports a ${...} placeholder with no value. Interpolation fails
// closed rather than leaving the placeholder in place.
var ErrUnknownVariable = errors.New("unknown rule variable")

var placeholder = regexp.MustCompile(`\$\{([A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)*)\}`)

// Interpolate replaces ${path} placeholders in rule conditions with values from vars,
// e.g. {"authorId": "${user.id}"}. A string that is exactly one placeholder takes the
// variable's value as is (so arrays and numbers survive); placeholders inside longer
// strings are replaced with the value's text. The input rules are not modified.
func Interpolate(rules []Rule, vars map[string]any) ([]Rule, error) {
	normalizedVars, _ := Normalize(vars).(map[string]any)
	out := make([]Rule, len(rules))
	for i := range rules {
		out[i] = rules[i]
		if rules[i].Conditions == nil {
			continue
		}
		cond, err := interpolateValue(Normalize(rules[i].Conditions), normalizedVars)
		if err != nil {
			return nil, fmt.Errorf("rule %d: %w", i, err)
		}
		out[i].Conditions, _ = cond.(map[string]any)
	}
	return out, nil
}

func interpolateValue(v any, vars map[string]any) (any, error) {
	switch t := v.(type) {
	case string:
		return interpolateString(t, vars)
	case map[string]any:
		out := make(map[string]any, len(t))
		for k, val := range t {
			iv, err := interpolateValue(val, vars)
			if err != nil {
				return nil, err
			}
			out[k] = iv
		}
		return out, nil
	case []any:
		out := make([]any, len(t))
		for i, val := range t {
			iv, err := interpolateValue(val, vars)
			if err != nil {
				return nil, err
			}
			out[i] = iv
		}
		return out, nil
	default:
		return v, nil
	}
}

func interpolateString(s string, vars map[string]any) (any, error) {
	if loc := placeholder.FindStringSubmatchIndex(s); loc != nil && loc[0] == 0 && loc[1] == len(s) {
		return lookupVar(vars, s[loc[2]:loc[3]])
	}
	var firstErr error
	result := placeholder.ReplaceAllStringFunc(s, func(m string) string {
		val, err := lookupVar(vars, m[2:len(m)-1])
		if err != nil {
			if firstErr == nil {
				firstErr = err
			}
			return m
		}
		return scalarText(val)
	})
	if firstErr != nil {
		return nil, firstErr
	}
	return result, nil
}

func lookupVar(vars map[string]any, path string) (any, error) {
	var current any = vars
	for _, part := range strings.Split(path, ".") {
		m, ok := current.(map[string]any)
		if !ok {
			return nil, fmt.Errorf("%w: %s", ErrUnknownVariable, path)
		}
		current, ok = m[part]
		if !ok {
			return nil, fmt.Errorf("%w: %s", ErrUnknownVariable, path)
		}
	}
	return current, nil
}

func scalarText(v any) string {
	switch t := v.(type) {
	case string:
		return t
	case float64:
		return strconv.FormatFloat(t, 'f', -1, 64)
	case bool:
		return strconv.FormatBool(t)
	case nil:
		return "null"
	default:
		return fmt.Sprint(t)
	}
}
