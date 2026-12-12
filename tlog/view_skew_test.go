package tlog

import (
	"math"
	"os"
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
