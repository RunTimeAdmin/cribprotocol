package tlog

import (
	"os"
	"path/filepath"
	"testing"
)

// A damaged state file must refuse, never pass as "first run" or as a match.
func TestStateFileDamage(t *testing.T) {
	k := pubOf(newKey(t))
	entries := []Hash{entry("a"), entry("b")}
	path := filepath.Join(t.TempDir(), "state.json")

	if st, err := LoadState(path); st != nil || err != nil {
		t.Fatalf("no state file: %v, %v; want nil, nil", st, err)
	}
	if err := SaveState(path, origin, k, 2, TreeHash(entries)); err != nil {
		t.Fatal(err)
	}
	st, err := LoadState(path)
	if err != nil || st.CheckExtends(origin, k, entries) != nil {
		t.Fatalf("state does not accept the log it recorded: %v", err)
	}

	bad := *st
	bad.Root = "not base64"
	if bad.CheckExtends(origin, k, entries) == nil {
		t.Error("corrupt root accepted")
	}
	if os.WriteFile(path, []byte("{not json"), 0o644) != nil {
		t.Fatal("writing")
	}
	if _, err := LoadState(path); err == nil {
		t.Error("garbage state file read as no state")
	}
}
