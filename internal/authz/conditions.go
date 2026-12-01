package authz

import (
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"
)

// SupportedOperators lists the MongoDB query operators rules may use. $regex, $where,
// $mod and the logical operators are left out on purpose: they are either unsafe to
// evaluate server-side or unsupported by CASL's default matcher.
var SupportedOperators = []string{
	"$eq", "$ne", "$in", "$nin", "$all",
	"$gt", "$gte", "$lt", "$lte",
	"$exists", "$size", "$elemMatch",
}

var supportedOperatorSet = func() map[string]struct{} {
	m := make(map[string]struct{}, len(SupportedOperators))
	for _, op := range SupportedOperators {
		m[op] = struct{}{}
	}
	return m
}()

// ErrInvalidConditions reports a conditions object this package refuses to evaluate.
var ErrInvalidConditions = errors.New("invalid rule conditions")

// itself marks a condition that applies to the value under test rather than a field
// of it, as $elemMatch with bare operators does.
const itself = "\x00itself"

// condition is a parsed query node evaluated against a normalized value.
type condition interface {
	match(value any) bool
}

type andCondition []condition

func (c andCondition) match(value any) bool {
	for _, sub := range c {
		if !sub.match(value) {
			return false
		}
	}
	return true
}

type fieldCondition struct {
	value any
	sub   condition
	field string
	op    string
}

// parseConditions parses a top-level conditions document. Keys are visited in sorted
// order so error messages are stable; evaluation is an AND and order-independent.
func parseConditions(doc map[string]any) (condition, error) {
	keys := sortedKeys(doc)
	out := make(andCondition, 0, len(keys))
	for _, key := range keys {
		if strings.HasPrefix(key, "$") {
			return nil, fmt.Errorf("%w: operator %q is not allowed at document level", ErrInvalidConditions, key)
		}
		conds, err := parseField(key, doc[key])
		if err != nil {
			return nil, err
		}
		out = append(out, conds...)
	}
	return out, nil
}

func parseField(field string, value any) ([]condition, error) {
	obj, isObj := value.(map[string]any)
	if !isObj {
		if err := requireScalar(field, "$eq", value); err != nil {
			return nil, err
		}
		return []condition{&fieldCondition{field: field, op: "$eq", value: value}}, nil
	}
	if len(obj) == 0 || !hasOperator(obj) {
		return nil, fmt.Errorf("%w: field %q compares against an object; use operators instead", ErrInvalidConditions, field)
	}

	keys := sortedKeys(obj)
	out := make([]condition, 0, len(keys))
	for _, op := range keys {
		if _, ok := supportedOperatorSet[op]; !ok {
			return nil, fmt.Errorf("%w: field %q uses unsupported operator %q", ErrInvalidConditions, field, op)
		}
		c, err := parseOperator(field, op, obj[op])
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, nil
}

func parseOperator(field, op string, value any) (condition, error) {
	switch op {
	case "$eq", "$ne":
		if err := requireScalar(field, op, value); err != nil {
			return nil, err
		}
	case "$in", "$nin", "$all":
		arr, ok := value.([]any)
		if !ok {
			return nil, fmt.Errorf("%w: %s on %q expects an array", ErrInvalidConditions, op, field)
		}
		for _, item := range arr {
			if err := requireScalar(field, op, item); err != nil {
				return nil, err
			}
		}
	case "$gt", "$gte", "$lt", "$lte":
		switch value.(type) {
		case string, float64:
		default:
			return nil, fmt.Errorf("%w: %s on %q expects a string or number", ErrInvalidConditions, op, field)
		}
	case "$exists":
		if _, ok := value.(bool); !ok {
			return nil, fmt.Errorf("%w: $exists on %q expects a boolean", ErrInvalidConditions, field)
		}
	case "$size":
		if _, ok := value.(float64); !ok {
			return nil, fmt.Errorf("%w: $size on %q expects a number", ErrInvalidConditions, field)
		}
	case "$elemMatch":
		obj, ok := value.(map[string]any)
		if !ok || len(obj) == 0 {
			return nil, fmt.Errorf("%w: $elemMatch on %q expects a non-empty object", ErrInvalidConditions, field)
		}
		var sub condition
		if hasOperator(obj) {
			conds, err := parseField(itself, obj)
			if err != nil {
				return nil, err
			}
			sub = andCondition(conds)
		} else {
			parsed, err := parseConditions(obj)
			if err != nil {
				return nil, err
			}
			sub = parsed
		}
		return &fieldCondition{field: field, op: op, sub: sub}, nil
	}
	return &fieldCondition{field: field, op: op, value: value}, nil
}

func requireScalar(field, op string, value any) error {
	switch value.(type) {
	case nil, string, float64, bool:
		return nil
	default:
		return fmt.Errorf("%w: %s on %q expects a string, number, boolean or null", ErrInvalidConditions, op, field)
	}
}

// hasOperator mirrors ucast's hasOperators: any key that is a known operator.
func hasOperator(obj map[string]any) bool {
	for k := range obj {
		if strings.HasPrefix(k, "$") {
			return true
		}
	}
	return false
}

func sortedKeys(m map[string]any) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

func (c *fieldCondition) match(object any) bool {
	switch c.op {
	case "$eq":
		return c.eq(object)
	case "$ne":
		return !c.eq(object)
	case "$in":
		return c.anyValue(object, c.within)
	case "$nin":
		return !c.anyValue(object, c.within)
	case "$all":
		arr, ok := getField(object, c.field).([]any)
		if !ok {
			return false
		}
		for _, want := range c.value.([]any) {
			if !includes(arr, want) {
				return false
			}
		}
		return true
	case "$gt":
		return c.anyValue(object, func(v any) bool { return compareValues(v, c.value) == 1 })
	case "$gte":
		return c.anyValue(object, func(v any) bool { return compareValues(v, c.value) >= 0 })
	case "$lt":
		return c.anyValue(object, func(v any) bool { return compareValues(v, c.value) == -1 })
	case "$lte":
		return c.anyValue(object, func(v any) bool { return compareValues(v, c.value) <= 0 })
	case "$exists":
		return c.exists(object)
	case "$size":
		return c.size(object)
	case "$elemMatch":
		arr, ok := getField(object, c.field).([]any)
		if !ok {
			return false
		}
		for _, item := range arr {
			if c.sub.match(item) {
				return true
			}
		}
		return false
	default:
		return false
	}
}

// eq ports @ucast/js eq: an array field matches when it contains the value.
func (c *fieldCondition) eq(object any) bool {
	v := getField(object, c.field)
	if arr, ok := v.([]any); ok {
		return includes(arr, c.value)
	}
	return compareValues(v, c.value) == 0
}

func (c *fieldCondition) within(v any) bool {
	return includes(c.value.([]any), v)
}

// anyValue ports ucast's testValueOrArray: an array field passes when any item does.
func (c *fieldCondition) anyValue(object any, test func(any) bool) bool {
	v := getField(object, c.field)
	if arr, ok := v.([]any); ok {
		for _, item := range arr {
			if test(item) {
				return true
			}
		}
		return false
	}
	return test(v)
}

func (c *fieldCondition) exists(object any) bool {
	want := c.value.(bool)
	if c.field == itself {
		return !isUndefined(object) == want
	}
	parent, key := fieldCursor(object, c.field)
	test := func(p any) bool {
		if p == nil || isUndefined(p) {
			return truthy(p) == want
		}
		return hasOwn(p, key) == want
	}
	if arr, ok := parent.([]any); ok && !isNumericKey(key) {
		for _, item := range arr {
			if test(item) {
				return true
			}
		}
		return false
	}
	return test(parent)
}

func (c *fieldCondition) size(object any) bool {
	want := c.value.(float64)
	test := func(v any) bool {
		arr, ok := v.([]any)
		return ok && float64(len(arr)) == want
	}
	if c.field == itself {
		return test(object)
	}
	parent, key := fieldCursor(object, c.field)
	if arr, ok := parent.([]any); ok && !isNumericKey(key) {
		for _, item := range arr {
			if test(getField(item, key)) {
				return true
			}
		}
		return false
	}
	return test(getField(parent, key))
}

func includes(arr []any, v any) bool {
	for _, item := range arr {
		if compareValues(item, v) == 0 {
			return true
		}
	}
	return false
}

// getField ports ucast's getObjectField: dotted paths, mapping over arrays for
// non-numeric segments and flattening the results one level.
func getField(object any, field string) any {
	if field == itself {
		return object
	}
	if !strings.Contains(field, ".") {
		return getProp(object, field)
	}
	parts := strings.Split(field, ".")
	current := object
	for i, part := range parts {
		current = getProp(current, part)
		if !truthy(current) || !isObjectLike(current) {
			if i < len(parts)-1 {
				return undefined
			}
			return current
		}
	}
	return current
}

func getProp(object any, key string) any {
	if arr, ok := object.([]any); ok && !isNumericKey(key) {
		var out []any
		for _, item := range arr {
			v := ownProp(item, key)
			if isUndefined(v) {
				continue
			}
			if nested, ok := v.([]any); ok {
				out = append(out, nested...)
			} else {
				out = append(out, v)
			}
		}
		if out == nil {
			out = []any{}
		}
		return out
	}
	return ownProp(object, key)
}

func ownProp(object any, key string) any {
	switch t := object.(type) {
	case map[string]any:
		if v, ok := t[key]; ok {
			return v
		}
	case []any:
		if i, err := strconv.Atoi(key); err == nil && i >= 0 && i < len(t) {
			return t[i]
		}
	}
	return undefined
}

func hasOwn(object any, key string) bool {
	switch t := object.(type) {
	case map[string]any:
		_, ok := t[key]
		return ok
	case []any:
		i, err := strconv.Atoi(key)
		return err == nil && i >= 0 && i < len(t)
	default:
		return false
	}
}

func fieldCursor(object any, field string) (any, string) {
	idx := strings.LastIndex(field, ".")
	if idx == -1 {
		return object, field
	}
	return getField(object, field[:idx]), field[idx+1:]
}

// isNumericKey mirrors !Number.isNaN(Number(key)).
func isNumericKey(key string) bool {
	n := toNumber(key)
	return n == n
}
