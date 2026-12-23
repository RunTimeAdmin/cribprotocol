// Package textrule holds the one rule for characters crib never accepts in a name and never
// prints as is, so the sidecar, path and signed-note checks cannot drift apart.
package textrule

import (
	"unicode"
	"unicode/utf8"
)

// Unsafe reports controls (escape sequences), format characters (bidi overrides, zero-width),
// the line and paragraph separators, and U+FFFD. Go's decoder substitutes U+FFFD where other
// parsers keep the original bytes, so the same bytes could mean different text.
func Unsafe(r rune) bool {
	return unicode.IsControl(r) || unicode.Is(unicode.Cf, r) || r == 0x2028 || r == 0x2029 || r == utf8.RuneError
}

// ValidName is the signed-note rule for key names, also applied to log origins and witness
// names so they fit on one policy line: non-empty, at most 256 bytes, valid UTF-8, no spaces,
// no '+' and nothing Unsafe.
func ValidName(s string) bool {
	if s == "" || len(s) > 256 || !utf8.ValidString(s) {
		return false
	}
	for _, r := range s {
		if r == '+' || unicode.IsSpace(r) || Unsafe(r) {
			return false
		}
	}
	return true
}
