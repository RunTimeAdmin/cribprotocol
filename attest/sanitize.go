package attest

import (
	"strings"
	"unicode/utf8"

	"github.com/RunTimeAdmin/cribprotocol/internal/textrule"
)

// Clean makes untrusted text safe to print to a terminal: control characters (including
// escape sequences), bidi and other invisible formatting characters, and invalid UTF-8 all
// become '?', so a sidecar cannot recolour, hide or reorder what the verifier prints.
func Clean(s string) string {
	var b strings.Builder
	for len(s) > 0 {
		r, size := utf8.DecodeRuneInString(s)
		s = s[size:]
		// A literal U+FFFD (valid UTF-8, size 3) is printed as is; names refuse it, but printing
		// it hides nothing.
		if r == utf8.RuneError && size <= 1 || r != utf8.RuneError && textrule.Unsafe(r) {
			b.WriteByte('?')
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}
