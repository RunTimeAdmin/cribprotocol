package tlog

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Findings from the third review (2026-12-12).

// A witness refuses a log that no longer has the checkpoint it cosigned last time (S-3).
// Readers cannot tell a deleted checkpoint from one never written, since one add can skip sizes.
func TestWitnessRefusesDeletedCheckpoint(t *testing.T) {
	l := newLog(t, "a")
	if _, err := l.cosign(5000); err != nil {
		t.Fatal(err)
	}
	l.add(t, "b")
	if err := os.Remove(checkpointPath(l.dir, 1)); err != nil {
		t.Fatal(err)
	}
	if _, err := l.cosign(6000); err == nil || !strings.Contains(err.Error(), "is gone") {
		t.Fatalf("cosigned a log missing the checkpoint it cosigned before: %v", err)
	}
}

// The same when the checkpoint is there but the witness's own line was stripped from it (S-3).
func TestWitnessRefusesStrippedCosignature(t *testing.T) {
	l := newLog(t, "a")
	if _, err := l.cosign(5000); err != nil {
		t.Fatal(err)
	}
	n, _, err := ReadCheckpoint(l.dir, 1)
	if err != nil {
		t.Fatal(err)
	}
	n.Sigs = n.Sigs[:1] // the log's own signature only
	if err := os.WriteFile(checkpointPath(l.dir, 1), n.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}
	l.add(t, "b")
	if _, err := l.cosign(6000); err == nil || !strings.Contains(err.Error(), "has been removed") {
		t.Fatalf("cosigned a log that removed this witness's cosignature: %v", err)
	}
}

// A log cannot have more checkpoints than sizes 0..entries, and the count is refused before
// any checkpoint is read (S-13).
func TestViewRefusesMoreCheckpointsThanEntries(t *testing.T) {
	l := newLog(t, "a")
	for _, s := range []uint64{5, 7} {
		if err := os.WriteFile(checkpointPath(l.dir, s), []byte("junk"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := OpenView(l.dir, origin, pubOf(l.op), nil); err == nil || !strings.Contains(err.Error(), "at most one per size") {
		t.Fatalf("log with 4 checkpoints for 1 entry: %v", err)
	}
}

// An entry published as both kinds is refused by readers, so the writer's total refuses it too (S-14).
func TestPublishedBytesRefusesBothKinds(t *testing.T) {
	dir := t.TempDir()
	a := entry("a")
	if WritePublished(dir, KindSidecar, a, []byte("12345")) != nil || WritePublished(dir, KindWithdrawal, a, []byte("123")) != nil {
		t.Fatal("writing documents")
	}
	if _, err := PublishedBytes(dir, []Hash{a}); err == nil || !strings.Contains(err.Error(), "both") {
		t.Fatalf("entry published as both kinds: %v", err)
	}
}

// An add that stopped after replacing entries.txt is reported with the repair, not as a
// generic mismatch (S-6).
func TestAddExplainsStoppedAdd(t *testing.T) {
	l := newLog(t, "a")
	f, err := os.OpenFile(filepath.Join(l.dir, entriesFile), os.O_APPEND|os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	f.WriteString(hexLine(entry("b")))
	f.Close()
	if _, _, err := Add(l.dir, l.op, []Hash{entry("c")}); err == nil || !strings.Contains(err.Error(), "Keep only the first 1 lines") {
		t.Fatalf("add after a stopped add: %v", err)
	}
}

// RemoveUnlogged takes back documents whose entries are not logged and keeps the rest (S-6).
func TestRemoveUnlogged(t *testing.T) {
	l := newLog(t, "a")
	a, b := entry("a"), entry("b")
	if WritePublished(l.dir, KindSidecar, a, []byte("1")) != nil || WritePublished(l.dir, KindWithdrawal, b, []byte("2")) != nil {
		t.Fatal("writing documents")
	}
	if err := RemoveUnlogged(l.dir, map[Hash]Kind{a: KindSidecar, b: KindWithdrawal}); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(publishedPath(l.dir, KindSidecar, a)); err != nil {
		t.Errorf("the logged entry's document was removed: %v", err)
	}
	if _, err := os.Stat(publishedPath(l.dir, KindWithdrawal, b)); !os.IsNotExist(err) {
		t.Errorf("the unlogged document was kept: %v", err)
	}
}
