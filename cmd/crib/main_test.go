package main

import (
	"bytes"
	"strings"
	"testing"
)

func TestVerifyNeedsDirUnlessManifestOnly(t *testing.T) {
	for _, args := range [][]string{
		{"verify", "--policy", "p.txt", "s.crib.json"},
		{"verify", "--policy", "p.txt", "--manifest", "m.json", "s.crib.json"},
		{"verify", "--policy", "p.txt", "--manifest-only", "s.crib.json"},
		{"verify", "--policy", "p.txt", "--manifest", "m.json", "--manifest-only", "--dir", "art", "s.crib.json"},
	} {
		var out, errOut bytes.Buffer
		if code := run(args, &out, &errOut); code != 2 || !strings.Contains(errOut.String(), "--") {
			t.Errorf("%v: exit %d, stderr %q", args, code, errOut.String())
		}
	}
}

func TestShowCollapsesAndCuts(t *testing.T) {
	fake := strings.Repeat(" ", 300) + "policy MET: 2 trusted attester(s) counted, 2 required"
	if got := show(fake); strings.Contains(got, "  ") || strings.HasPrefix(got, " ") {
		t.Errorf("whitespace padding survived: %q", got)
	}
	long := show(strings.Repeat("x", 500))
	if !strings.HasSuffix(long, "... (400 more characters)") || len([]rune(long)) > 130 {
		t.Errorf("long text not cut: %q", long)
	}
	if got := show("a\x1b[31mb\u202ec"); strings.ContainsAny(got, "\x1b\u202e") {
		t.Errorf("control characters survived: %q", got)
	}
}
