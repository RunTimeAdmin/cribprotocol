package attest

import (
	"strings"
	"unicode"
	"unicode/utf8"
)

// Clean makes untrusted text safe to print to a terminal: control characters (including
// escape sequences), bidi and other invisible formatting characters, and invalid UTF-8 all
// become '?', so a sidecar cannot recolour, hide or reorder what the verifier prints.
func Clean(s string) string {
	var b strings.Builder
	for len(s) > 0 {
		r, size := utf8.DecodeRuneInString(s)
		s = s[size:]
		if r == utf8.RuneError && size <= 1 || unicode.IsControl(r) || unicode.Is(unicode.Cf, r) || r == 0x2028 || r == 0x2029 {
			b.WriteByte('?')
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}
