package attest

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// A file replaced after the folder was listed is refused rather than hashed, so a pass covers
// the file the walk saw (third review, S-1).
func TestHashRefusesFileSwappedAfterListing(t *testing.T) {
	fx := newFixture(t)
	f, err := openFolder(fx.dir)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	swap := filepath.Join(fx.dir, "swap.tmp")
	if err := os.WriteFile(swap, []byte("other bytes"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(swap, filepath.Join(fx.dir, "model.safetensors")); err != nil {
		t.Fatal(err)
	}
	if _, err := f.hash("model.safetensors"); err == nil || !strings.Contains(err.Error(), "changed after the folder was listed") {
		t.Fatalf("hashed a file swapped in after the walk: %v", err)
	}
	if _, err := f.hash("config.json"); err != nil {
		t.Fatalf("an unchanged file: %v", err)
	}
}

// A file replaced after the walk by a link out of the folder is not followed.
func TestHashRefusesLinkSwappedAfterListing(t *testing.T) {
	fx := newFixture(t)
	f, err := openFolder(fx.dir)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	outside := filepath.Join(t.TempDir(), "weights")
	if err := os.WriteFile(outside, []byte("weights-bytes"), 0o644); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(fx.dir, "model.safetensors")
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, path); err != nil {
		t.Skipf("cannot create symlinks here: %v", err)
	}
	if _, err := f.hash("model.safetensors"); err == nil {
		t.Fatal("hashed through a link that leaves the folder")
	}
}
