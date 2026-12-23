package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/RunTimeAdmin/cribprotocol/attest"
)

// A passphrase file may end in one newline, from an editor, which is not part of the passphrase.
func TestPassphraseFile(t *testing.T) {
	p := filepath.Join(t.TempDir(), "pass.txt")
	t.Setenv(passphraseEnv, p)
	// Created owner-only; the writes below replace the contents and keep the permissions.
	if err := attest.WriteKeyFile(p, nil); err != nil {
		t.Fatal(err)
	}
	for content, want := range map[string]string{
		"hunter2":     "hunter2",
		"hunter2\n":   "hunter2",
		"hunter2\r\n": "hunter2",
		" hunter2 \n": " hunter2 ",
		"hunter2\n\n": "hunter2\n",
		"two words\n": "two words",
	} {
		if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		if got, err := readPassphrase("", false); err != nil || got != want {
			t.Errorf("%q: got %q, %v; want %q", content, got, err, want)
		}
	}
	for _, content := range []string{"", "\n", "\r\n"} {
		if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := readPassphrase("", false); err == nil {
			t.Errorf("%q: empty passphrase accepted", content)
		}
	}
	t.Setenv(passphraseEnv, filepath.Join(t.TempDir(), "missing"))
	if _, err := readPassphrase("", false); err == nil {
		t.Error("missing passphrase file accepted")
	}
}

// A passphrase file others can read is refused, not just warned about: anyone who can read it
// can decrypt the key (review R11).
func TestPassphraseFileOthersCanRead(t *testing.T) {
	p := filepath.Join(t.TempDir(), "pass.txt")
	if err := attest.WriteKeyFile(p, []byte("hunter2\n")); err != nil {
		t.Fatal(err)
	}
	t.Setenv(passphraseEnv, p)
	if got, err := readPassphrase("", false); err != nil || got != "hunter2" {
		t.Fatalf("owner-only file: got %q, %v", got, err)
	}
	openToEveryone(t, p)
	if _, err := readPassphrase("", false); err == nil || !strings.Contains(err.Error(), "can be read by other users") {
		t.Fatalf("file everyone can read: %v, want a refusal", err)
	}
}
