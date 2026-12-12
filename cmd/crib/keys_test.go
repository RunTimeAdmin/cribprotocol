package main

import (
	"os"
	"path/filepath"
	"testing"
)

// A passphrase file may end in one newline, from an editor, which is not part of the passphrase.
func TestPassphraseFile(t *testing.T) {
	p := filepath.Join(t.TempDir(), "pass.txt")
	t.Setenv(passphraseEnv, p)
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
