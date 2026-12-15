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

// The other tests in this package use times just after 1970, for short numbers.
var realMinClock = minWitnessClock

func init() { minWitnessClock = time.Unix(1, 0) }

// A clock before any crib log must not be signed. On a first run nothing else catches a dead
// clock, and before 1970 an unsigned time wraps to one billions of years ahead.
func TestWitnessRefusesClockBeforeAnyLog(t *testing.T) {
	defer func(old time.Time) { minWitnessClock = old }(minWitnessClock)
	minWitnessClock = realMinClock
	l := newLog(t, "a")
	for _, at := range []int64{-100, -1, 0, 60, realMinClock.Unix() - 1} {
		if _, err := l.cosign(at); err == nil || !strings.Contains(err.Error(), "before any crib log") {
			t.Fatalf("cosign at %d: %v, want a refusal", at, err)
		}
	}
	if st, err := LoadState(l.state); st != nil || err != nil {
		t.Fatalf("a refused run wrote state %+v (%v)", st, err)
	}
	if _, err := l.cosign(realMinClock.Unix()); err != nil {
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
	// Just under the cap until this witness adds its own line.
	total := 0
	for _, size := range []uint64{0, 1, 2, 3} {
		n, _, err := ReadCheckpoint(l.dir, size)
		if err != nil {
			t.Fatal(err)
		}
		total += len(n.Bytes())
	}
	maxCheckpointBytes = total + 10
	if _, err := l.cosign(5000); err == nil || !strings.Contains(err.Error(), "checkpoints total") {
		t.Fatalf("cosigned past the checkpoint limit with its own line: %v", err)
	}
	maxCheckpointBytes = 1 << 20
	if _, err := l.cosign(5000); err != nil {
		t.Fatal(err)
	}
}

// wantReadable fails unless a reader accepts the log.
func wantReadable(t *testing.T, l *testLog) {
	t.Helper()
	if _, err := OpenView(l.dir, origin, pubOf(l.op), nil); err != nil {
		t.Fatalf("readers refuse the log: %v", err)
	}
}

// pad adds junk signature lines to the note at path until it has total lines.
func pad(t *testing.T, path string, total int) {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	n, err := ParseNote(data)
	if err != nil {
		t.Fatal(err)
	}
	for i := len(n.Sigs); i < total; i++ {
		n.Sigs = append(n.Sigs, SigLine{Name: fmt.Sprintf("junk-%d", i), Blob: make([]byte, 72)})
	}
	if err := os.WriteFile(path, n.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}
}

// Signature lines are unsigned, so a relay can fill a checkpoint with junk up to the limit. The
// witness must not write the line that makes the log unreadable for everyone.
func TestWitnessNeverMakesNoteUnreadable(t *testing.T) {
	l := newLog(t, "a")
	cp := checkpointPath(l.dir, 1)
	clean, _ := os.ReadFile(cp)
	pad(t, cp, maxSigLines)
	if _, err := l.cosign(5000); err == nil || !strings.Contains(err.Error(), "too many signatures") {
		t.Fatalf("cosigned a full checkpoint: %v", err)
	}
	wantReadable(t, l)
	if err := os.WriteFile(cp, clean, 0o644); err != nil {
		t.Fatal(err)
	}
	for _, at := range []int64{5000, 6000} {
		if _, err := l.cosign(at); err != nil {
			t.Fatal(err)
		}
	}
	// In fresh/ nothing needs keeping, so a full file without this witness's line is rebuilt.
	if err := os.WriteFile(freshPath(l.dir, 1), clean, 0o644); err != nil {
		t.Fatal(err)
	}
	pad(t, freshPath(l.dir, 1), maxSigLines)
	if _, err := l.cosign(7000); err != nil {
		t.Fatalf("refresh with a full fresh/ file: %v", err)
	}
	wantReadable(t, l)
}

// An older checkpoint the log key signed over other entries is proof of a fork: readers refuse
// the log, so the witness must too.
func TestWitnessRefusesForkedOlderCheckpoint(t *testing.T) {
	l := newLog(t, "a")
	l.add(t, "b")
	forked, err := signCheckpoint(Checkpoint{Origin: origin, Size: 1, Root: TreeHash([]Hash{entry("other")})}, l.op)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(checkpointPath(l.dir, 1), forked.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := l.cosign(5000); err == nil || !strings.Contains(err.Error(), "checkpoint 1 does not match entries.txt") {
		t.Fatalf("cosigned over a forked checkpoint: %v", err)
	}
}

// Readers refuse a log with a damaged fresh/ file, so a first cosignature repairs it as a
// refresh does. A file where the folder belongs is refused on every system.
func TestFirstCosignatureRepairsFresh(t *testing.T) {
	l := newLog(t, "a")
	if err := os.Mkdir(filepath.Join(l.dir, freshDir), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(freshPath(l.dir, 1), []byte("junk"), 0o644); err != nil {
		t.Fatal(err)
	}
	if refreshed, err := l.cosign(5000); err != nil || refreshed {
		t.Fatalf("refreshed=%v err=%v", refreshed, err)
	}
	wantReadable(t, l)

	l = newLog(t, "a")
	if err := os.WriteFile(filepath.Join(l.dir, freshDir), nil, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenView(l.dir, origin, pubOf(l.op), nil); err == nil || !strings.Contains(err.Error(), "not a folder") {
		t.Fatalf("a file named fresh: %v, want a refusal", err)
	}
	if _, err := l.cosign(5000); err == nil || !strings.Contains(err.Error(), "not a folder") {
		t.Fatalf("cosign with a file named fresh: %v, want a refusal", err)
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
