package main

import (
	"path/filepath"
	"testing"

	"github.com/RunTimeAdmin/cribprotocol/attest"
)

// The passphrase file check must pass a file only its owner can read, and flag one that
// others can (fresh-look review, N-I-2).
func TestOthersCanRead(t *testing.T) {
	path := filepath.Join(t.TempDir(), "passphrase.txt")
	if err := attest.WriteKeyFile(path, []byte("correct horse\n")); err != nil {
		t.Fatal(err)
	}
	if open, err := othersCanRead(path); err != nil || open {
		t.Fatalf("owner-only file: open=%v err=%v, want false", open, err)
	}
	openToEveryone(t, path)
	if open, err := othersCanRead(path); err != nil || !open {
		t.Fatalf("file everyone can read: open=%v err=%v, want true", open, err)
	}
}
