package tlog

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
	"time"

	tdnote "github.com/transparency-dev/formats/note"
	"golang.org/x/mod/sumdb/note"
)

// A witness refresh must never move the time bound: the first cosignature on a checkpoint stays
// in checkpoints/<size>, and refreshes go to fresh/<size>, where they count toward freshness only.
// (External security review of 8adb855, finding L-2.)
func TestRefreshKeepsEarliestCosignature(t *testing.T) {
	l := newLog(t, "a", "b")
	if refreshed, err := l.cosign(1000); err != nil || refreshed {
		t.Fatalf("first cosign: refreshed=%v err=%v", refreshed, err)
	}
	before, _ := os.ReadFile(checkpointPath(l.dir, 2))
	if refreshed, err := l.cosign(5000); err != nil || !refreshed {
		t.Fatalf("second cosign: refreshed=%v err=%v", refreshed, err)
	}
	// A clock that went backwards must not replace the newer refresh: the witness refuses.
	if _, err := l.cosign(3000); err == nil {
		t.Fatal("a witness whose clock went backwards cosigned")
	}
	after, _ := os.ReadFile(checkpointPath(l.dir, 2))
	if !bytes.Equal(before, after) {
		t.Fatal("a refresh rewrote the checkpoint, where the first cosignature lives")
	}

	trusted := []Witness{{Name: "witness-b", Key: pubOf(l.witness)}}
	v, err := OpenView(l.dir, origin, pubOf(l.op), trusted)
	if err != nil {
		t.Fatal(err)
	}
	if inc := v.Lookup(entry("a"), testNow); !inc.Witnessed || inc.At.Unix() != 1000 {
		t.Fatalf("time bound after refreshes: %+v, want the first cosignature at 1000", inc)
	}
	if got := v.Latest(testNow)["witness-b"].Unix(); got != 5000 {
		t.Fatalf("freshness time %d, want the newest refresh at 5000", got)
	}
	if n := v.FreshWitnesses(time.Unix(5000, 0), time.Hour); n != 1 {
		t.Fatalf("refreshed witness not counted as fresh: %d", n)
	}

	// The refresh file is a standalone signed note other implementations can read: the log's
	// signature and the witness's cosignature, over the checkpoint's exact text.
	data, err := os.ReadFile(freshPath(l.dir, 2))
	if err != nil {
		t.Fatal(err)
	}
	logV, _ := note.NewVerifier(vkey(origin, algEd25519, pubOf(l.op)))
	witV, _ := tdnote.NewVerifierForCosignatureV1(vkey("witness-b", algEd25519, pubOf(l.witness)))
	n, err := note.Open(data, note.VerifierList(logV, witV))
	if err != nil || len(n.Sigs) != 2 {
		t.Fatalf("reference implementations rejected the refresh file: %v", err)
	}
	for _, s := range n.Sigs {
		if s.Name == "witness-b" {
			if ts, err := tdnote.CoSigV1Timestamp(s); err != nil || ts.Unix() != 5000 {
				t.Fatalf("refresh timestamp read back as %v (%v)", ts, err)
			}
		}
	}
}

// After the log grows, the witness's first cosignature on the new checkpoint is its freshness,
// and the old refresh file changes nothing: entries keep the bound of the first checkpoint that
// covered them.
func TestRefreshThenGrowth(t *testing.T) {
	l := newLog(t, "a", "b")
	l.cosign(1000)
	l.cosign(5000) // writes fresh/2
	l.add(t, "c")
	if refreshed, err := l.cosign(6000); err != nil || refreshed {
		t.Fatalf("cosign after growth: refreshed=%v err=%v", refreshed, err)
	}
	v, err := OpenView(l.dir, origin, pubOf(l.op), []Witness{{Name: "witness-b", Key: pubOf(l.witness)}})
	if err != nil {
		t.Fatal(err)
	}
	if a, c := v.Lookup(entry("a"), testNow), v.Lookup(entry("c"), testNow); a.At.Unix() != 1000 || c.At.Unix() != 6000 {
		t.Fatalf("bounds a=%v c=%v, want 1000 and 6000", a.At.Unix(), c.At.Unix())
	}
	if got := v.Latest(testNow)["witness-b"].Unix(); got != 6000 {
		t.Fatalf("freshness %d, want 6000 from the new checkpoint", got)
	}
}

// A refresh file that is not a copy of the latest checkpoint, or does not parse, makes the whole
// log unreadable, like any other broken part of it.
func TestFreshFileTampering(t *testing.T) {
	l := newLog(t, "a", "b")
	l.cosign(1000)
	l.cosign(5000)
	other := newLog(t, "x", "y")
	other.cosign(1000)
	other.cosign(5000)
	foreign, _ := os.ReadFile(freshPath(other.dir, 2))
	for name, data := range map[string][]byte{
		"another log's refresh file": foreign,
		"garbage":                    []byte("not a note\n"),
	} {
		if err := os.WriteFile(freshPath(l.dir, 2), data, 0o644); err != nil {
			t.Fatal(err)
		}
		if _, err := OpenView(l.dir, origin, pubOf(l.op), nil); err == nil {
			t.Errorf("%s: log opened", name)
		}
	}
	// The witness rebuilds a broken refresh file rather than being blocked by it.
	if _, err := l.cosign(7000); err != nil {
		t.Fatal(err)
	}
	v, err := OpenView(l.dir, origin, pubOf(l.op), []Witness{{Name: "witness-b", Key: pubOf(l.witness)}})
	if err != nil || v.Latest(testNow)["witness-b"].Unix() != 7000 {
		t.Fatalf("after the witness rebuilt it: %v", err)
	}
}

// A line that carries the witness's name and key hash but does not verify must not stop the
// witness from placing its first cosignature: readers try only the first matching line.
func TestDecoyLineReplacedByFirstCosignature(t *testing.T) {
	l := newLog(t, "a")
	n, _, err := ReadCheckpoint(l.dir, 1)
	if err != nil {
		t.Fatal(err)
	}
	n.Sigs = append(n.Sigs, SigLine{Name: "witness-b", KeyHash: keyHash("witness-b", algCosignV1, pubOf(l.witness)), Blob: make([]byte, 72)})
	if err := os.WriteFile(checkpointPath(l.dir, 1), n.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}
	if refreshed, err := l.cosign(1000); err != nil || refreshed {
		t.Fatalf("cosign over a decoy: refreshed=%v err=%v", refreshed, err)
	}
	v, err := OpenView(l.dir, origin, pubOf(l.op), []Witness{{Name: "witness-b", Key: pubOf(l.witness)}})
	if err != nil || v.Lookup(entry("a"), testNow).At.Unix() != 1000 {
		t.Fatalf("first cosignature not placed over the decoy: %v", err)
	}
}

// A pulled log could make fresh/ a link to somewhere else: the witness must not write through
// it, and readers must not follow it.
func TestFreshDirLinkRefused(t *testing.T) {
	l := newLog(t, "a")
	l.cosign(1000)
	elsewhere := t.TempDir()
	if err := os.Symlink(elsewhere, filepath.Join(l.dir, freshDir)); err != nil {
		t.Skipf("cannot make a symlink here: %v", err)
	}
	if _, err := l.cosign(2000); err == nil {
		t.Error("witness refreshed through a linked fresh/ folder")
	}
	if des, _ := os.ReadDir(elsewhere); len(des) != 0 {
		t.Error("witness wrote outside the log")
	}
	if _, err := OpenView(l.dir, origin, pubOf(l.op), nil); err == nil {
		t.Error("log with a linked fresh/ folder opened")
	}
}
