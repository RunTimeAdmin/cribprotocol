package tlog

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Two runs of one witness at once could each rewrite the checkpoint and drop the other's line,
// so a second run refuses while the first holds the lock (third review, S-5).
func TestWitnessRefusesSecondRunAtOnce(t *testing.T) {
	l := newLog(t, "a")
	release, err := lockWitness(l.state)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := l.cosign(5000); err == nil || !strings.Contains(err.Error(), "another run of this witness") {
		t.Fatalf("cosigned while another run held the lock: %v", err)
	}
	release()
	if _, err := l.cosign(5000); err != nil {
		t.Fatalf("cosign after the other run finished: %v", err)
	}
}

// A checkpoint or fresh copy replaced by a link to a file outside the log is refused, not
// read through (third review, S-4).
func TestLogReadsRefuseLinkedFiles(t *testing.T) {
	l := newLog(t, "a")
	if _, err := l.cosign(5000); err != nil {
		t.Fatal(err)
	}
	if _, err := l.cosign(6000); err != nil { // writes fresh/1
		t.Fatal(err)
	}
	elsewhere := t.TempDir()
	for _, rel := range []string{filepath.Join(checkpointsDir, "1"), filepath.Join(freshDir, "1")} {
		path := filepath.Join(l.dir, rel)
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		outside := filepath.Join(elsewhere, filepath.Base(filepath.Dir(rel)))
		if err := os.WriteFile(outside, data, 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.Remove(path); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(outside, path); err != nil {
			t.Skipf("cannot make symlinks here: %v", err)
		}
	}
	if _, _, err := ReadCheckpoint(l.dir, 1); err == nil {
		t.Error("read checkpoints/1 through a link")
	}
	n, err := os.ReadFile(filepath.Join(elsewhere, checkpointsDir))
	if err != nil {
		t.Fatal(err)
	}
	note, err := ParseNote(n)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ReadFresh(l.dir, 1, note.Text); err == nil {
		t.Error("read fresh/1 through a link")
	}
}

// ReadCheckpoint refuses a checkpoints folder that is a link even when called directly, without
// Sizes first, and refuses a checkpoint over the note size limit.
func TestReadCheckpointRefusesLinkedFolderAndOversize(t *testing.T) {
	l := newLog(t, "a")
	if _, err := l.cosign(5000); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(l.dir, checkpointsDir, "1")
	if err := os.WriteFile(path, make([]byte, maxNoteBytes+1), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, _, err := ReadCheckpoint(l.dir, 1); err == nil || !strings.Contains(err.Error(), "larger than") {
		t.Errorf("read an oversize checkpoint: %v", err)
	}

	moved := filepath.Join(t.TempDir(), "elsewhere")
	if err := os.Rename(filepath.Join(l.dir, checkpointsDir), moved); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(moved, filepath.Join(l.dir, checkpointsDir)); err != nil {
		t.Skipf("cannot make symlinks here: %v", err)
	}
	if _, _, err := ReadCheckpoint(l.dir, 1); err == nil || !strings.Contains(err.Error(), "is a link or not a folder") {
		t.Errorf("read through a linked checkpoints folder: %v", err)
	}
}
