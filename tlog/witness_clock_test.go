package tlog

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// A witness whose clock steps backwards must not cosign: its later checkpoint would carry an
// earlier time, and entries in both would report a bound earlier than the truth (fresh-look
// review, N-L-1).
func TestWitnessRefusesBackwardsClock(t *testing.T) {
	l := newLog(t, "a")
	if _, err := l.cosign(5000); err != nil {
		t.Fatal(err)
	}
	l.add(t, "b")
	if _, err := l.cosign(4000); err == nil || !strings.Contains(err.Error(), "before this witness's last cosignature") {
		t.Fatalf("cosign with the clock 1000 s back: %v, want a refusal", err)
	}
	if _, err := l.cosign(5000); err != nil {
		t.Fatalf("cosign at the same time as the last one: %v", err)
	}
}

// The state file remembers the last time even if the operator removes fresh/, which would
// otherwise hide the witness's newest cosignature from it. (A stripped checkpoint line is
// refused on its own; see TestWitnessRefusesStrippedCosignature.)
func TestWitnessRemembersLastTimeInState(t *testing.T) {
	l := newLog(t, "a")
	if _, err := l.cosign(5000); err != nil {
		t.Fatal(err)
	}
	if _, err := l.cosign(7000); err != nil { // a refresh, in fresh/1
		t.Fatal(err)
	}
	if err := os.RemoveAll(filepath.Join(l.dir, freshDir)); err != nil {
		t.Fatal(err)
	}
	l.add(t, "b")
	if _, err := l.cosign(6000); err == nil || !strings.Contains(err.Error(), "before this witness's last cosignature") {
		t.Fatalf("cosigned with the clock before a refresh the operator removed: %v", err)
	}
}

// A refresh that writes nothing because the clock has not moved is an error, not a success,
// so a stuck clock does not look healthy (N-I-4).
func TestRefreshWithStuckClockIsAnError(t *testing.T) {
	l := newLog(t, "a")
	if _, err := l.cosign(5000); err != nil {
		t.Fatal(err)
	}
	if refreshed, err := l.cosign(5000); err == nil {
		t.Fatalf("refresh with a stuck clock: refreshed=%v, no error", refreshed)
	}
	if refreshed, err := l.cosign(5001); err != nil || !refreshed {
		t.Fatalf("refresh one second later: refreshed=%v err=%v", refreshed, err)
	}
	st, err := LoadState(l.state)
	if err != nil || st.LastCosigned != 5001 {
		t.Fatalf("state %+v (%v), want last_cosigned 5001", st, err)
	}
}

// A verifier ignores a cosignature timed earlier than the same witness's cosignature on a
// smaller checkpoint, so a witness that cosigned anyway cannot pull a bound earlier.
func TestLookupIgnoresBackwardsCosignature(t *testing.T) {
	l := newLog(t, "a")
	if _, err := l.cosign(5000); err != nil {
		t.Fatal(err)
	}
	l.add(t, "b")
	n, _, err := ReadCheckpoint(l.dir, 2)
	if err != nil {
		t.Fatal(err)
	}
	n.Sigs = append(n.Sigs, mustCosign("witness-b", l.witness, n.Text, 1000))
	if err := os.WriteFile(checkpointPath(l.dir, 2), n.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}
	v, err := OpenView(l.dir, origin, pubOf(l.op), []Witness{{Name: "witness-b", Key: pubOf(l.witness)}})
	if err != nil {
		t.Fatal(err)
	}
	if inc := v.Lookup(entry("a"), testNow); !inc.Witnessed || inc.At.Unix() != 5000 {
		t.Fatalf("entry a: %+v, want the first cosignature at 5000, not the backwards one at 1000", inc)
	}
	if inc := v.Lookup(entry("b"), testNow); inc.Witnessed {
		t.Fatalf("entry b: %+v, want no time bound from the backwards cosignature", inc)
	}
}
