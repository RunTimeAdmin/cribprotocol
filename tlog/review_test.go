package tlog

import (
	"crypto/sha256"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Tests for the phase 2 security review findings (2026-12-12).

func TestTreeBuilderMatchesTreeHash(t *testing.T) {
	var entries []Hash
	var b treeBuilder
	for n := 0; n <= 70; n++ {
		if b.root() != TreeHash(entries) {
			t.Fatalf("size %d: builder root differs", n)
		}
		e := sha256.Sum256([]byte{byte(n)})
		entries = append(entries, e)
		b.add(e)
	}
}

func TestNoteRefusesCarriageReturn(t *testing.T) {
	body := Checkpoint{Origin: origin, Size: 1, Root: entry("a")}.Body()
	good := (&Note{Text: body, Sigs: []SigLine{mustSignNote(origin, newKey(t), body)}}).Bytes()
	bad := strings.Replace(string(good), "\n", "\r\n", 1)
	if _, err := ParseNote([]byte(bad)); err == nil {
		t.Error("note with a carriage return accepted")
	}
	crSig := strings.TrimSuffix(string(good), "\n") + "\r\n"
	if _, err := ParseNote([]byte(crSig)); err == nil {
		t.Error("signature line ending in CR accepted")
	}
}

// Only the first line naming a key is tried, so decoys cannot multiply verification work.
func TestOnlyFirstMatchingSignatureLine(t *testing.T) {
	k := newKey(t)
	body := Checkpoint{Origin: origin, Size: 1, Root: entry("a")}.Body()
	real := mustSignNote(origin, k, body)
	decoy := real
	decoy.Blob = make([]byte, len(real.Blob))
	if !(&Note{Text: body, Sigs: []SigLine{real, decoy}}).SignedBy(origin, pubOf(k)) {
		t.Error("real line first: not accepted")
	}
	if (&Note{Text: body, Sigs: []SigLine{decoy, real}}).SignedBy(origin, pubOf(k)) {
		t.Error("decoy line first: the later real line was still tried")
	}
}

func TestAddRefusesStrayCheckpoint(t *testing.T) {
	l := newLog(t, "a")
	before, _ := os.ReadFile(filepath.Join(l.dir, entriesFile))
	if err := os.WriteFile(checkpointPath(l.dir, 2), []byte("junk"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, _, err := Add(l.dir, l.op, []Hash{entry("b")}); err == nil {
		t.Fatal("Add wrote over a stray checkpoint")
	}
	after, _ := os.ReadFile(filepath.Join(l.dir, entriesFile))
	if string(before) != string(after) {
		t.Fatal("Add changed entries.txt before refusing")
	}
}

func TestLogRefusesSymlinkedFiles(t *testing.T) {
	l := newLog(t, "a")
	elsewhere := t.TempDir()
	path := filepath.Join(l.dir, entriesFile)
	data, _ := os.ReadFile(path)
	os.WriteFile(filepath.Join(elsewhere, entriesFile), data, 0o644)
	os.Remove(path)
	if err := os.Symlink(filepath.Join(elsewhere, entriesFile), path); err != nil {
		t.Skipf("cannot make symlinks here: %v", err)
	}
	if _, err := ReadEntries(l.dir); err == nil {
		t.Error("read entries.txt through a symlink")
	}
}
