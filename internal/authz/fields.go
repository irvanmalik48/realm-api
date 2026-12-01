package authz

import (
	"regexp"
	"strings"
)

// fieldMatcher reproduces @casl/ability's fieldPatternMatcher: exact names unless a
// pattern contains "*", where "*" matches one path segment and "**" any depth.
type fieldMatcher func(field string) bool

var (
	fieldSpecialChars = regexp.MustCompile(`[-/\\^$+?.()|\[\]{}]`)
	fieldAnyPattern   = regexp.MustCompile(`\.?\*+\.?`)
	fieldStars        = regexp.MustCompile(`\*+`)
)

func newFieldMatcher(fields []string) (fieldMatcher, error) {
	hasWildcard := false
	for _, f := range fields {
		if strings.Contains(f, "*") {
			hasWildcard = true
			break
		}
	}
	if !hasWildcard {
		set := make(map[string]struct{}, len(fields))
		for _, f := range fields {
			set[f] = struct{}{}
		}
		return func(field string) bool {
			_, ok := set[field]
			return ok
		}, nil
	}

	patterns := make([]string, 0, len(fields))
	for _, f := range fields {
		patterns = append(patterns, fieldPattern(f))
	}
	pattern := patterns[0]
	if len(patterns) > 1 {
		pattern = "(?:" + strings.Join(patterns, "|") + ")"
	}
	re, err := regexp.Compile("^" + pattern + "$")
	if err != nil {
		return nil, err
	}
	return re.MatchString, nil
}

// fieldPattern ports CASL's createPattern for a single field: escape regexp specials
// (keeping dots that touch a star), then turn each star run into a segment matcher.
func fieldPattern(field string) string {
	escaped := replaceWithIndex(fieldSpecialChars, field, func(match string, index int) string {
		if match == "." && ((index > 0 && field[index-1] == '*') || (index+1 < len(field) && field[index+1] == '*')) {
			return match
		}
		return `\` + match
	})

	return replaceWithIndex(fieldAnyPattern, escaped, func(match string, index int) string {
		quantifier := "*"
		if escaped[0] == '*' || (match[0] == '.' && match[len(match)-1] == '.') {
			quantifier = "+"
		}
		matcher := "[^.]"
		if strings.Contains(match, "**") {
			matcher = "."
		}
		p := strings.ReplaceAll(match, ".", `\.`)
		loc := fieldStars.FindStringIndex(p)
		p = p[:loc[0]] + matcher + quantifier + p[loc[1]:]
		if index+len(match) == len(escaped) {
			return "(?:" + p + ")?"
		}
		return p
	})
}

// replaceWithIndex is regexp.ReplaceAllStringFunc with the match offset, which the CASL
// callbacks depend on.
func replaceWithIndex(re *regexp.Regexp, s string, fn func(match string, index int) string) string {
	locs := re.FindAllStringIndex(s, -1)
	if locs == nil {
		return s
	}
	var b strings.Builder
	last := 0
	for _, loc := range locs {
		b.WriteString(s[last:loc[0]])
		b.WriteString(fn(s[loc[0]:loc[1]], loc[0]))
		last = loc[1]
	}
	b.WriteString(s[last:])
	return b.String()
}
