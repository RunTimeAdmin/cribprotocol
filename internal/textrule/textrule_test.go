package textrule

import "testing"

func TestValidName(t *testing.T) {
	for _, tc := range []struct {
		name string
		ok   bool
	}{
		{"cribprotocol.com/log/test", true},
		{"witness.example/w1", true},
		{"", false},
		{"a b", false},
		{"a+b", false},
		{"a\tb", false},
		{"a\u2028b", false},
		{"a\u202eb", false}, // bidi override
		{"a\u200bb", false}, // zero-width space
		{"a\ufffdb", false},
		{"a\xffb", false},
		{string(make([]byte, 257)), false},
	} {
		if got := ValidName(tc.name); got != tc.ok {
			t.Errorf("ValidName(%q) = %v, want %v", tc.name, got, tc.ok)
		}
	}
}
