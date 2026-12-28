package repository

import "strings"

var likeEscaper = strings.NewReplacer(`\`, `\\`, "%", `\%`, "_", `\_`)

// likePattern builds a "contains" pattern for LIKE and ILIKE that matches the search term
// literally, so "%" and "_" typed by a user are not wildcards.
func likePattern(search string) string {
	return "%" + likeEscaper.Replace(search) + "%"
}
