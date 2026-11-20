// Package utf8cut shortens a string to a number of bytes without ending inside a character.
package utf8cut

import "unicode/utf8"

// Cut returns s whole when it is at most max bytes, else its longest prefix of at most max bytes that ends on a character boundary.
func Cut(s string, max int) string { //nolint:revive // max is the cap's natural name
	if len(s) <= max {
		return s
	}
	end := max
	for end > 0 && !utf8.RuneStart(s[end]) {
		end--
	}
	return s[:end]
}
