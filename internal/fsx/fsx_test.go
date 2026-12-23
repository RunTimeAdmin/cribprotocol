package fsx

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"testing"
)

// CreateNew refuses to overwrite and says so with fs.ErrExist, which WritePublished relies on
// to tell "already published" apart from a failed write.
func TestCreateNew(t *testing.T) {
	path := filepath.Join(t.TempDir(), "a")
	if err := CreateNew(path, []byte("one"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := CreateNew(path, []byte("two"), 0o644); !errors.Is(err, fs.ErrExist) {
		t.Fatalf("second create: %v, want fs.ErrExist", err)
	}
	if got, _ := os.ReadFile(path); string(got) != "one" {
		t.Fatalf("file holds %q", got)
	}
}

func TestReplaceAtomic(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "a")
	for _, s := range []string{"one", "two"} {
		if err := ReplaceAtomic(path, []byte(s), 0o644); err != nil {
			t.Fatal(err)
		}
		if got, _ := os.ReadFile(path); string(got) != s {
			t.Fatalf("file holds %q, want %q", got, s)
		}
	}
	if left, _ := filepath.Glob(filepath.Join(dir, ".tmp-*")); len(left) != 0 {
		t.Fatalf("temp files left behind: %v", left)
	}
}
