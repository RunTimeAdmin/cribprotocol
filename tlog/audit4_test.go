package tlog

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

// Findings from the fourth audit (2026-12-15).

// A clock that was ahead, on a log that has not grown since: --clock-checked must get the
// witness going again, and verifiers must see it as fresh, though its cosignature on the
// checkpoint itself still names the ahead time.
func TestClockWasAheadRecoversOnIdleLog(t *testing.T) {
	const ahead, right = 900000, 5000
	l := newLog(t, "a")
	if _, err := l.cosign(ahead); err != nil {
		t.Fatal(err)
	}
	if _, err := l.cosign(right); err == nil || !strings.Contains(err.Error(), "--clock-checked") {
		t.Fatalf("cosign with the clock behind: %v, want a refusal naming --clock-checked", err)
	}
	if refreshed, err := l.cosignWith(right, ahead, false); err != nil || !refreshed {
		t.Fatalf("--clock-checked with no new entries: refreshed=%v err=%v", refreshed, err)
	}
	if refreshed, err := l.cosign(right + 100); err != nil || !refreshed {
		t.Fatalf("the next run, with no flag: refreshed=%v err=%v", refreshed, err)
	}
	if _, err := l.cosign(right + 100); err == nil || !strings.Contains(err.Error(), "has not moved past") {
		t.Fatalf("a stuck clock after the reset: %v, want a refusal", err)
	}
	if _, err := l.cosign(right + 50); err == nil || !strings.Contains(err.Error(), "before this witness's last cosignature") {
		t.Fatalf("a clock back again after the reset: %v, want a refusal", err)
	}
	v, err := OpenView(l.dir, origin, pubOf(l.op), []Witness{{Name: "witness-b", Key: pubOf(l.witness)}})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(right+200, 0)
	if n := v.FreshWitnesses(now, time.Hour); n != 1 {
		t.Fatalf("%d fresh witnesses after the recovery, want 1", n)
	}
	if got := v.Latest(now)["witness-b"].Unix(); got != right+100 {
		t.Fatalf("freshness time %d, want %d", got, right+100)
	}
	if n := v.FreshWitnesses(now.Add(2*time.Hour), time.Hour); n != 0 {
		t.Fatalf("%d fresh witnesses two hours later, want 0", n)
	}
	// No time before the real one is ever reported.
	if inc := v.Lookup(entry("a"), time.Unix(ahead+1000, 0)); !inc.Witnessed || inc.At.Unix() != ahead {
		t.Fatalf("bound once the ahead time has passed: %+v, want %d", inc, ahead)
	}
}

// The same when the ahead time is in fresh/, from a refresh: the confirmed time replaces it.
func TestClockWasAheadInRefreshRecovers(t *testing.T) {
	const ahead, right = 100000, 6000 // under the 48 hours that would stop the witness
	l := newLog(t, "a")
	for _, at := range []int64{5000, ahead} {
		if _, err := l.cosign(at); err != nil {
			t.Fatal(err)
		}
	}
	if refreshed, err := l.cosignWith(right, ahead, false); err != nil || !refreshed {
		t.Fatalf("--clock-checked: refreshed=%v err=%v", refreshed, err)
	}
	cp, _, err := ReadCheckpoint(l.dir, 1)
	if err != nil {
		t.Fatal(err)
	}
	n, err := ReadFresh(l.dir, 1, cp.Text)
	if err != nil {
		t.Fatal(err)
	}
	if at, ok := n.CosignedBy("witness-b", pubOf(l.witness)); !ok || at != right {
		t.Fatalf("fresh/1 has time %d (%v), want %d", at, ok, right)
	}
}

// A clock at or before 1970 must not be signed: as an unsigned time it is billions of years ahead.
func TestWitnessRefusesClockBefore1970(t *testing.T) {
	l := newLog(t, "a")
	for _, at := range []int64{0, -1, -100} {
		if _, err := l.cosign(at); err == nil || !strings.Contains(err.Error(), "1970") {
			t.Fatalf("cosign at %d: %v, want a refusal", at, err)
		}
	}
	if st, err := LoadState(l.state); st != nil || err != nil {
		t.Fatalf("a refused run wrote state %+v (%v)", st, err)
	}
	if _, err := l.cosign(5000); err != nil {
		t.Fatalf("cosign with a right clock afterwards: %v", err)
	}
}

// SPEC 7.1: witnesses as well as readers refuse a log whose checkpoints total more than the cap.
func TestWitnessRefusesPastCheckpointLimit(t *testing.T) {
	l := newLog(t, "a")
	l.add(t, "b")
	l.add(t, "c")
	defer func(old int) { maxCheckpointBytes = old }(maxCheckpointBytes)
	maxCheckpointBytes = 400
	if _, err := l.cosign(5000); err == nil || !strings.Contains(err.Error(), "checkpoints total") {
		t.Fatalf("cosigned a log past the checkpoint limit: %v", err)
	}
	maxCheckpointBytes = 1 << 20
	if _, err := l.cosign(5000); err != nil {
		t.Fatal(err)
	}
}

// Each confirmed reset adds to the state file; many of them must not make it unreadable.
func TestStateFileHoldsManyClockResets(t *testing.T) {
	l := newLog(t, "a")
	if _, err := l.cosign(1800000000); err != nil {
		t.Fatal(err)
	}
	st, err := LoadState(l.state)
	if err != nil {
		t.Fatal(err)
	}
	for i := uint64(0); i < 1000; i++ {
		st.ClockResets = append(st.ClockResets, ClockReset{From: 1700000000 + i, To: 1700000001 + i})
	}
	if err := saveState(l.state, *st); err != nil {
		t.Fatal(err)
	}
	l.add(t, "b")
	if _, err := l.cosign(1800000100); err != nil {
		t.Fatalf("after %d resets: %v", len(st.ClockResets), err)
	}
	if got, err := LoadState(l.state); err != nil || fmt.Sprint(got.ClockResets) != fmt.Sprint(st.ClockResets) {
		t.Fatalf("the resets did not survive a run: %v", err)
	}
}

// Rewritten log files keep mode 0644, so a web server can serve the log; the witness's state
// file stays private.
func TestRewrittenFileModes(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows has no such modes")
	}
	l := newLog(t, "a")
	l.add(t, "b")
	for _, at := range []int64{5000, 6000} { // the checkpoint, then fresh/
		if _, err := l.cosign(at); err != nil {
			t.Fatal(err)
		}
	}
	for path, want := range map[string]os.FileMode{
		filepath.Join(l.dir, entriesFile): 0o644, checkpointPath(l.dir, 2): 0o644, freshPath(l.dir, 2): 0o644, l.state: 0o600,
	} {
		if fi, err := os.Stat(path); err != nil || fi.Mode().Perm() != want {
			t.Errorf("%s: mode %v (%v), want %v", filepath.Base(path), fi.Mode().Perm(), err, want)
		}
	}
}
