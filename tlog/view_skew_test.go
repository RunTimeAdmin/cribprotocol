package tlog

import (
	"math"
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"
)

// A trusted witness with a broken clock must not set the time bound: a cosignature far in the
// future proves nothing, and one past math.MaxInt64 would wrap to a date before 1970 and win
// as the earliest (review item I-3).
func TestLookupIgnoresFutureCosignatures(t *testing.T) {
	l := newLog(t, "a")
	if _, err := l.cosign(2000); err != nil {
		t.Fatal(err)
	}
	broken := newKey(t)
	n, _, err := ReadCheckpoint(l.dir, 1)
	if err != nil {
		t.Fatal(err)
	}
	for i, at := range []uint64{math.MaxUint64, uint64(math.MaxInt64) + 1, uint64(testNow.Add(time.Hour).Unix())} {
		n.Sigs = append(n.Sigs, mustCosign("broken-"+strconv.Itoa(i), broken, n.Text, at))
	}
	if err := os.WriteFile(checkpointPath(l.dir, 1), n.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}
	trusted := []Witness{{Name: "witness-b", Key: pubOf(l.witness)}}
	for _, s := range n.Sigs[2:] {
		trusted = append(trusted, Witness{Name: s.Name, Key: pubOf(broken)})
	}
	v, err := OpenView(l.dir, origin, pubOf(l.op), trusted)
	if err != nil {
		t.Fatal(err)
	}
	if inc := v.Lookup(entry("a"), testNow); !inc.Witnessed || inc.At.Unix() != 2000 || inc.By != "witness-b" {
		t.Fatalf("time bound %+v, want witness-b at 2000", inc)
	}
	// Seen from before every cosignature, nothing proves the entry existed yet.
	if inc := v.Lookup(entry("a"), time.Unix(1000, 0)); inc.Witnessed {
		t.Fatalf("time bound %+v from a clock before every cosignature", inc)
	}
	// Within the allowed skew, a cosignature slightly ahead still counts.
	if inc := v.Lookup(entry("a"), time.Unix(2000-60, 0)); !inc.Witnessed || inc.At.Unix() != 2000 {
		t.Fatalf("time bound %+v, want the cosignature one minute ahead", inc)
	}
}

// A cosignature at 2^63 or later on the latest checkpoint is a newest time far in the future,
// so the witness is not fresh. A plain conversion wrapped it to a date long past, and an older
// refresh then made the witness look fresh.
func TestFreshnessWithFarFutureCosignature(t *testing.T) {
	l := newLog(t, "a")
	n, _, err := ReadCheckpoint(l.dir, 1)
	if err != nil {
		t.Fatal(err)
	}
	f := &Note{Text: n.Text, Sigs: []SigLine{n.Sigs[0], mustCosign("witness-b", l.witness, n.Text, 3000)}}
	n.Sigs = append(n.Sigs, mustCosign("witness-b", l.witness, n.Text, 1<<63))
	if err := os.WriteFile(checkpointPath(l.dir, 1), n.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(l.dir, freshDir), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(freshPath(l.dir, 1), f.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}
	v, err := OpenView(l.dir, origin, pubOf(l.op), []Witness{{Name: "witness-b", Key: pubOf(l.witness)}})
	if err != nil {
		t.Fatal(err)
	}
	if got := v.FreshWitnesses(time.Unix(3000, 0), time.Hour); got != 1 {
		t.Fatalf("%d fresh witnesses, want 1: the far-future time is left out, the refresh at 3000 counts", got)
	}
	if got := v.FreshWitnesses(time.Unix(3000, 0).Add(2*time.Hour), time.Hour); got != 0 {
		t.Fatalf("%d fresh witnesses two hours later, want 0: the far-future time must not count", got)
	}
}
