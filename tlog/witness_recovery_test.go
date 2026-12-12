package tlog

import (
	"encoding/base64"
	"os"
	"strings"
	"testing"
	"time"
)

// Findings from the third fresh look (N3-L-1): ways a witness got stuck with no way out.

func (l *testLog) cosignWith(at int64, checked int64, resubmit bool) (bool, error) {
	in := CosignInput{Dir: l.dir, Origin: origin, LogKey: pubOf(l.op), Name: "witness-b", Key: l.witness, StatePath: l.state,
		Now: time.Unix(at, 0), Resubmit: resubmit}
	if checked != 0 {
		in.ClockChecked = time.Unix(checked, 0)
	}
	_, refreshed, err := CosignLatest(in)
	return refreshed, err
}

// A clock that was ahead: the operator confirms the time shown, the witness cosigns again
// with the right clock, and later runs need nothing. A verifier's bounds stay true.
func TestClockWasAheadRecovers(t *testing.T) {
	const ahead, right = 900000, 5000
	l := newLog(t, "a")
	if _, err := l.cosign(ahead); err != nil {
		t.Fatal(err)
	}
	l.add(t, "b")
	if _, err := l.cosign(right); err == nil || !strings.Contains(err.Error(), "--clock-checked 1970-01-11T10:00:00Z") {
		t.Fatalf("cosign with the clock behind the last cosignature: %v, want a refusal naming --clock-checked", err)
	}
	if _, err := l.cosignWith(right, ahead-1, false); err == nil || !strings.Contains(err.Error(), "--clock-checked names") {
		t.Fatalf("--clock-checked with the wrong time: %v, want a refusal", err)
	}
	if _, err := l.cosignWith(right, ahead, false); err != nil {
		t.Fatalf("--clock-checked with the time shown: %v", err)
	}
	l.add(t, "c")
	if _, err := l.cosign(right + 100); err != nil {
		t.Fatalf("the next run, with no flag: %v", err)
	}
	st, err := LoadState(l.state)
	if err != nil || len(st.ClockResets) != 1 || st.ClockResets[0] != (ClockReset{From: right, To: ahead}) {
		t.Fatalf("state %+v (%v), want one reset from %d to %d", st, err, right, ahead)
	}
	// A backwards clock after the reset still stops the witness.
	l.add(t, "d")
	if _, err := l.cosign(right + 50); err == nil || !strings.Contains(err.Error(), "before this witness's last cosignature") {
		t.Fatalf("clock back again after a reset: %v, want a refusal", err)
	}

	v, err := OpenView(l.dir, origin, pubOf(l.op), []Witness{{Name: "witness-b", Key: pubOf(l.witness)}})
	if err != nil {
		t.Fatal(err)
	}
	// Before the ahead time arrives, verifiers ignore it and use the right ones.
	if inc := v.Lookup(entry("b"), time.Unix(right+1000, 0)); !inc.Witnessed || inc.At.Unix() != right {
		t.Fatalf("entry b before the ahead time: %+v, want the bound %d", inc, right)
	}
	// After it, the ahead cosignature counts and the later-made ones under it are skipped:
	// bounds get later, never earlier than the truth.
	for _, e := range []string{"a", "b", "c"} {
		if inc := v.Lookup(entry(e), time.Unix(ahead+1000, 0)); inc.Witnessed && inc.At.Unix() < right {
			t.Fatalf("entry %s after the ahead time: %+v, a bound before any real cosignature", e, inc)
		}
	}
}

// A clock that jumps far forward stops the witness until the operator confirms it.
func TestClockJumpNeedsCheck(t *testing.T) {
	l := newLog(t, "a")
	if _, err := l.cosign(5000); err != nil {
		t.Fatal(err)
	}
	far := int64(5000 + 49*3600)
	if _, err := l.cosign(far); err == nil || !strings.Contains(err.Error(), "more than 48 hours after") {
		t.Fatalf("cosign 49 hours later: %v, want a refusal", err)
	}
	if _, err := l.cosign(5000 + 47*3600); err != nil {
		t.Fatalf("cosign 47 hours later: %v", err)
	}
	if _, err := l.cosign(5000 + 47*3600 + 49*3600); err == nil {
		t.Fatal("a second 49-hour jump was not refused")
	}
	if _, err := l.cosignWith(5000+47*3600+49*3600, 5000+47*3600, false); err != nil {
		t.Fatalf("--clock-checked with the time shown: %v", err)
	}
	// A flag left in a script does not wave through the next jump.
	if _, err := l.cosignWith(5000+47*3600+98*3600, 5000+47*3600, false); err == nil || !strings.Contains(err.Error(), "--clock-checked names") {
		t.Fatalf("stale --clock-checked on a new jump: %v, want a refusal", err)
	}
}

// A pull request with the first cosignature was closed unmerged: the log never got it. With
// --resubmit the witness puts it back, with its original time, and carries on.
func TestResubmitAfterUnmergedCosignature(t *testing.T) {
	l := newLog(t, "a")
	before, err := os.ReadFile(checkpointPath(l.dir, 1))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := l.cosign(5000); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(checkpointPath(l.dir, 1), before, 0o644); err != nil { // the pull request never merged
		t.Fatal(err)
	}
	l.add(t, "b")
	if _, err := l.cosign(6000); err == nil || !strings.Contains(err.Error(), "has been removed") || !strings.Contains(err.Error(), "--resubmit") {
		t.Fatalf("cosign without the last cosignature in the log: %v, want a refusal naming --resubmit", err)
	}
	if _, err := l.cosignWith(6000, 0, true); err != nil {
		t.Fatalf("--resubmit: %v", err)
	}
	for size, want := range map[uint64]uint64{1: 5000, 2: 6000} {
		n, _, err := ReadCheckpoint(l.dir, size)
		if err != nil {
			t.Fatal(err)
		}
		if got, ok := n.CosignedBy("witness-b", pubOf(l.witness)); !ok || got != want {
			t.Fatalf("checkpoint %d: cosigned at %d (%v), want %d", size, got, ok, want)
		}
	}
}

// --resubmit also covers a checkpoint that was not cosigned past (same size), turning the run
// into a refresh, and does nothing when the cosignature is there.
func TestResubmitOnLatestCheckpoint(t *testing.T) {
	l := newLog(t, "a")
	before, _ := os.ReadFile(checkpointPath(l.dir, 1))
	if _, err := l.cosign(5000); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(checkpointPath(l.dir, 1), before, 0o644); err != nil {
		t.Fatal(err)
	}
	refreshed, err := l.cosignWith(6000, 0, true)
	if err != nil || !refreshed {
		t.Fatalf("--resubmit on the latest checkpoint: refreshed=%v err=%v, want a refresh", refreshed, err)
	}
	if refreshed, err := l.cosignWith(7000, 0, true); err != nil || !refreshed {
		t.Fatalf("--resubmit with nothing missing: refreshed=%v err=%v", refreshed, err)
	}
}

// A line under the witness's name and key that does not verify is named as such, and
// --resubmit replaces it with the real cosignature.
func TestDecoyLineNamedAndResubmitted(t *testing.T) {
	l := newLog(t, "a")
	if _, err := l.cosign(5000); err != nil {
		t.Fatal(err)
	}
	n, _, err := ReadCheckpoint(l.dir, 1)
	if err != nil {
		t.Fatal(err)
	}
	for i := range n.Sigs {
		if n.Sigs[i].Name == "witness-b" {
			n.Sigs[i].Blob = append([]byte(nil), n.Sigs[i].Blob...)
			n.Sigs[i].Blob[20] ^= 1
		}
	}
	if err := os.WriteFile(checkpointPath(l.dir, 1), n.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}
	l.add(t, "b")
	if _, err := l.cosign(6000); err == nil || !strings.Contains(err.Error(), "has been replaced by a line") {
		t.Fatalf("cosign with a decoy in place of the last cosignature: %v, want it named", err)
	}
	if _, err := l.cosignWith(6000, 0, true); err != nil {
		t.Fatalf("--resubmit over a decoy: %v", err)
	}
	n, _, _ = ReadCheckpoint(l.dir, 1)
	if got, ok := n.CosignedBy("witness-b", pubOf(l.witness)); !ok || got != 5000 {
		t.Fatalf("checkpoint 1 after --resubmit: %d %v, want the cosignature at 5000", got, ok)
	}
}

// A state file from before this change has no copy to put back: --resubmit says so.
func TestResubmitWithoutCopy(t *testing.T) {
	l := newLog(t, "a")
	before, _ := os.ReadFile(checkpointPath(l.dir, 1))
	if _, err := l.cosign(5000); err != nil {
		t.Fatal(err)
	}
	st, _ := LoadState(l.state)
	st.Cosignature = ""
	if err := saveState(l.state, *st); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(checkpointPath(l.dir, 1), before, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := l.cosignWith(6000, 0, true); err == nil || !strings.Contains(err.Error(), "holds no copy") {
		t.Fatalf("--resubmit with no copy in the state: %v", err)
	}
}

// A copy in the state file that does not verify on the checkpoint is not put back.
func TestResubmitRefusesBadCopy(t *testing.T) {
	l := newLog(t, "a")
	before, _ := os.ReadFile(checkpointPath(l.dir, 1))
	if _, err := l.cosign(5000); err != nil {
		t.Fatal(err)
	}
	st, _ := LoadState(l.state)
	st.Cosignature = base64.StdEncoding.EncodeToString(mustCosign("witness-b", l.witness, "other text\n", 5000).Blob)
	if err := saveState(l.state, *st); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(checkpointPath(l.dir, 1), before, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := l.cosignWith(6000, 0, true); err == nil || !strings.Contains(err.Error(), "does not verify on checkpoint 1") {
		t.Fatalf("--resubmit with a copy of another checkpoint's cosignature: %v", err)
	}
	if after, _ := os.ReadFile(checkpointPath(l.dir, 1)); string(after) != string(before) {
		t.Fatal("checkpoint 1 was rewritten with a cosignature that does not verify")
	}
}
