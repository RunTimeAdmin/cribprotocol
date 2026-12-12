package tlog

import (
	"bytes"
	"os"
	"strconv"
	"strings"
	"testing"
)

// Limits that bound what a log can make its readers do (external security review, L-3).

func TestWritePublishedRefusesLargeDocument(t *testing.T) {
	dir := t.TempDir()
	err := WritePublished(dir, KindSidecar, entry("big"), bytes.Repeat([]byte{'x'}, MaxDocBytes+1))
	if err == nil || !strings.Contains(err.Error(), "MiB a log accepts") {
		t.Fatalf("document over %d bytes accepted: %v", MaxDocBytes, err)
	}
	if err := WritePublished(dir, KindSidecar, entry("ok"), bytes.Repeat([]byte{'x'}, MaxDocBytes)); err != nil {
		t.Fatalf("document at the limit refused: %v", err)
	}
}

func TestPublishedBytes(t *testing.T) {
	dir := t.TempDir()
	a, b := entry("a"), entry("b")
	if WritePublished(dir, KindSidecar, a, []byte("12345")) != nil || WritePublished(dir, KindWithdrawal, b, []byte("123")) != nil {
		t.Fatal("writing documents")
	}
	if n, err := PublishedBytes(dir, []Hash{a, b}); err != nil || n != 8 {
		t.Fatalf("PublishedBytes = %d, %v; want 8", n, err)
	}
	if _, err := PublishedBytes(dir, []Hash{a, entry("missing")}); err == nil {
		t.Error("entry with no document counted as zero bytes")
	}
	// A folder in a document's place is not a document, whatever size it reports.
	c := entry("c")
	if err := os.Mkdir(publishedPath(dir, KindSidecar, c), 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := PublishedBytes(dir, []Hash{c}); err == nil {
		t.Error("a folder counted as a published document")
	}
}

func TestEntryLimit(t *testing.T) {
	l := newLog(t)
	hs := make([]Hash, maxEntries)
	for i := range hs {
		hs[i] = entry(strconv.Itoa(i))
	}
	if _, _, err := Add(l.dir, l.op, hs); err != nil {
		t.Fatalf("a log of exactly %d entries refused: %v", maxEntries, err)
	}
	if _, _, err := Add(l.dir, l.op, []Hash{entry("one too many")}); err == nil {
		t.Fatalf("a log grew past %d entries", maxEntries)
	}
	if _, err := OpenView(l.dir, origin, pubOf(l.op), nil); err != nil {
		t.Fatalf("a full log no longer reads: %v", err)
	}
}

func TestCheckpointBytesLimit(t *testing.T) {
	l := newLog(t, "a")
	l.add(t, "b")
	l.add(t, "c")
	defer func(old int) { maxCheckpointBytes = old }(maxCheckpointBytes)
	maxCheckpointBytes = 400 // the four checkpoints (sizes 0 to 3) are about 200 bytes each
	if _, err := OpenView(l.dir, origin, pubOf(l.op), nil); err == nil || !strings.Contains(err.Error(), "checkpoints total") {
		t.Fatalf("log past the checkpoint budget opened: %v", err)
	}
	maxCheckpointBytes = 1 << 20
	if _, err := OpenView(l.dir, origin, pubOf(l.op), nil); err != nil {
		t.Fatal(err)
	}
}
