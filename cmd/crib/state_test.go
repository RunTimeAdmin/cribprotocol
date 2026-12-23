package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/RunTimeAdmin/cribprotocol/tlog"
)

// verify --state remembers the last log checkpoint this verifier accepted and refuses a log that
// does not extend it (external security review, I-1).
func TestVerifyState(t *testing.T) {
	w := newWorld(t)
	alice := key(t)
	s1, s2 := w.sign(alice, "one"), w.sign(alice, "two")
	w.publish(s1)

	dir := t.TempDir()
	sidecar, pol, state := filepath.Join(dir, "a.crib.json"), filepath.Join(dir, "policy.txt"), filepath.Join(dir, "state.json")
	text := pubStr(alice) + "\nlog " + testOrigin + " " + pubStr(w.op) + "\n"
	if os.WriteFile(sidecar, s1, 0o644) != nil || os.WriteFile(pol, []byte(text), 0o644) != nil {
		t.Fatal("writing test files")
	}
	verify := func(logDir string, extra ...string) (int, string) {
		var out, errOut strings.Builder
		args := append([]string{"verify", "--policy", pol, "--dir", w.art, "--log", logDir}, extra...)
		code := run(append(args, sidecar), &out, &errOut)
		return code, out.String() + errOut.String()
	}
	stateSize := func() uint64 {
		st, err := tlog.LoadState(state)
		if err != nil || st == nil {
			t.Fatalf("state file: %v", err)
		}
		return st.Size
	}

	if code, out := verify(w.log, "--state", state); code != 0 || !strings.Contains(out, "first run; recorded checkpoint 1") {
		t.Fatalf("first run: exit %d\n%s", code, out)
	}
	w.publish(s2)
	if code, out := verify(w.log, "--state", state); code != 0 || !strings.Contains(out, "extends the 1 entries you saw last time; recorded checkpoint 2") {
		t.Fatalf("grown log: exit %d\n%s", code, out)
	}

	// Other logs under the same origin and key: each is valid on its own, so only the state
	// file can tell this verifier it is being shown a different history.
	other := func(docs ...[]byte) string {
		o := *w
		o.log = filepath.Join(t.TempDir(), "log")
		if _, err := tlog.Init(o.log, testOrigin, w.op); err != nil {
			t.Fatal(err)
		}
		o.publish(docs...)
		return o.log
	}
	for name, c := range map[string]struct {
		log  string
		want string
	}{
		"rewritten": {other(s2, s1), "history was rewritten"},
		"shrank":    {other(s1), "shrank from 2 to 1"},
	} {
		code, out := verify(c.log, "--state", state)
		if code != 2 || !strings.Contains(out, c.want) || !strings.Contains(out, "not the log you saw last time") {
			t.Errorf("%s: exit %d\n%s", name, code, out)
		}
		if code, _ := verify(c.log); code != 0 {
			t.Errorf("%s: the log should verify on its own, without --state: exit %d", name, code)
		}
	}
	if stateSize() != 2 {
		t.Fatal("a refused run changed the state file")
	}

	// A state file for another log key is refused, not overwritten.
	w2 := newWorld(t)
	w2.publish(s1)
	if err := os.WriteFile(pol, []byte(pubStr(alice)+"\nlog "+testOrigin+" "+pubStr(w2.op)+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if code, out := verify(w2.log, "--state", state); code != 2 || !strings.Contains(out, "different log or log key") {
		t.Fatalf("state for another log key: exit %d\n%s", code, out)
	}
	if stateSize() != 2 {
		t.Fatal("a refused run changed the state file")
	}

	var out, errOut strings.Builder
	if code := run([]string{"verify", "--policy", pol, "--dir", w.art, "--state", state, sidecar}, &out, &errOut); code != 2 {
		t.Fatalf("--state without --log: exit %d", code)
	}
}

// Discovery with no --manifest is a usage mistake. It is refused before the log is read, so it
// prints nothing and writes no --state file (outside code review, R2).
func TestVerifyDiscoveryNeedsManifestFirst(t *testing.T) {
	w := newWorld(t)
	alice := key(t)
	w.publish(w.sign(alice, "one"))

	dir := t.TempDir()
	pol, state := filepath.Join(dir, "policy.txt"), filepath.Join(dir, "state.json")
	text := pubStr(alice) + "\nlog " + testOrigin + " " + pubStr(w.op) + "\n"
	if os.WriteFile(pol, []byte(text), 0o644) != nil {
		t.Fatal("writing the policy")
	}
	var out, errOut strings.Builder
	code := run([]string{"verify", "--policy", pol, "--dir", w.art, "--log", w.log, "--state", state}, &out, &errOut)
	if code != 2 || !strings.Contains(errOut.String(), "needs --manifest") {
		t.Fatalf("exit %d\nstdout: %s\nstderr: %s", code, out.String(), errOut.String())
	}
	if out.Len() != 0 {
		t.Errorf("printed before refusing:\n%s", out.String())
	}
	if _, err := os.Stat(state); !os.IsNotExist(err) {
		t.Errorf("the state file was written: %v", err)
	}
}
