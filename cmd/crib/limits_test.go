package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/RunTimeAdmin/cribprotocol/tlog"
)

// Log cost limits (external security review, L-3): log add keeps a log within its limits and
// writes nothing when it refuses, and readers refuse a log past them.

func writeDocs(t *testing.T, docs ...[]byte) []string {
	t.Helper()
	dir := t.TempDir()
	var paths []string
	for i, d := range docs {
		p := filepath.Join(dir, string(rune('a'+i))+".crib.json")
		if err := os.WriteFile(p, d, 0o644); err != nil {
			t.Fatal(err)
		}
		paths = append(paths, p)
	}
	return paths
}

// logState is what a refused add must leave unchanged: the entries and the published files.
func logState(t *testing.T, dir string) string {
	t.Helper()
	var b strings.Builder
	entries, _ := os.ReadFile(filepath.Join(dir, "entries.txt"))
	b.Write(entries)
	for _, kind := range []tlog.Kind{tlog.KindSidecar, tlog.KindWithdrawal} {
		des, _ := os.ReadDir(filepath.Join(dir, string(kind)))
		for _, de := range des {
			b.WriteString(string(kind) + "/" + de.Name() + "\n")
		}
	}
	return b.String()
}

func TestLogAddRefusesLargeDocument(t *testing.T) {
	w := newWorld(t)
	paths := writeDocs(t, w.sign(key(t), ""), bytes.Repeat([]byte{' '}, tlog.MaxDocBytes+1))
	before := logState(t, w.log)
	if _, _, err := logAdd(w.log, w.op, paths); err == nil || !strings.Contains(err.Error(), "MiB a log accepts") {
		t.Fatalf("document over the cap accepted: %v", err)
	}
	if logState(t, w.log) != before {
		t.Fatal("a refused add wrote to the log")
	}
}

func TestLogAddKeepsWithinBudget(t *testing.T) {
	w := newWorld(t)
	a, b, c := w.sign(key(t), ""), w.sign(key(t), ""), w.sign(key(t), "")
	defer func(old int64) { logBudget = old }(logBudget)
	logBudget = int64(len(a) + len(b) + len(c)/2)

	if added, _, err := logAdd(w.log, w.op, writeDocs(t, a, b, a)); err != nil || added != 2 {
		t.Fatalf("add within the budget: added %d, %v", added, err)
	}
	// Re-adding a logged document costs nothing; a new one past the budget is refused whole.
	before := logState(t, w.log)
	if _, _, err := logAdd(w.log, w.op, writeDocs(t, a, c)); err == nil || !strings.Contains(err.Error(), "the log is full") {
		t.Fatalf("add past the budget accepted: %v", err)
	}
	if logState(t, w.log) != before {
		t.Fatal("a refused add wrote to the log")
	}
	if added, _, err := logAdd(w.log, w.op, writeDocs(t, b)); err != nil || added != 0 {
		t.Fatalf("re-adding a logged document: added %d, %v", added, err)
	}
}

func TestLogAddWritesNothingOnBadDocument(t *testing.T) {
	w := newWorld(t)
	before := logState(t, w.log)
	if _, _, err := logAdd(w.log, w.op, writeDocs(t, w.sign(key(t), ""), []byte(`{"not":"a sidecar"}`))); err == nil {
		t.Fatal("an invalid document was logged")
	}
	if logState(t, w.log) != before {
		t.Fatal("the good document was published although the add was refused")
	}
}

func TestReaderRefusesLogPastBudget(t *testing.T) {
	w := newWorld(t)
	a, b := w.sign(key(t), ""), w.sign(key(t), "")
	w.publish(a, b)
	defer func(old int64) { logBudget = old }(logBudget)
	logBudget = int64(len(a) + len(b))
	if _, err := w.book(); err != nil {
		t.Fatalf("log at the budget refused: %v", err)
	}
	logBudget--
	if _, err := w.book(); err == nil || !strings.Contains(err.Error(), "total more than") {
		t.Fatalf("log past the budget read: %v", err)
	}
}

// An add that the log refuses after the documents were published takes them back, so a
// refused add leaves the folder as it was (third review, S-6).
func TestLogAddRemovesDocumentsWhenAddFails(t *testing.T) {
	w := newWorld(t)
	// A stray checkpoint at the next size makes tlog.Add refuse after publishing.
	if err := os.WriteFile(filepath.Join(w.log, "checkpoints", "1"), []byte("junk"), 0o644); err != nil {
		t.Fatal(err)
	}
	before := logState(t, w.log)
	if _, _, err := logAdd(w.log, w.op, writeDocs(t, w.sign(key(t), ""))); err == nil {
		t.Fatal("add over a stray checkpoint accepted")
	}
	if logState(t, w.log) != before {
		t.Fatal("a refused add left its document in the log")
	}
}

// Two adds at once would both sign a checkpoint over the same old entries, a forked log, so an
// add refuses while another run holds the log's lock, and writes nothing.
func TestLogAddRefusesWhileLocked(t *testing.T) {
	w := newWorld(t)
	doc := writeDocs(t, w.sign(key(t), ""))
	release, err := tlog.LockLog(w.log)
	if err != nil {
		t.Fatal(err)
	}
	before := logState(t, w.log)
	if _, _, err := logAdd(w.log, w.op, doc); err == nil || !strings.Contains(err.Error(), "another run holds") {
		release()
		t.Fatalf("added while another run held the lock: %v", err)
	}
	if logState(t, w.log) != before {
		t.Fatal("a refused add wrote to the log")
	}
	release()
	if added, _, err := logAdd(w.log, w.op, doc); err != nil || added != 1 {
		t.Fatalf("add after the other run finished: %d, %v", added, err)
	}
}
