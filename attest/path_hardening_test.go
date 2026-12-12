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

// Hashing several files at once gives the same answers as one at a time, including the
// refusal of a file swapped in after the walk.
func TestParallelHashMatchesAndRefusesSwap(t *testing.T) {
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
	var subjects []Subject
	for _, mf := range fx.manifest.Files {
		subjects = append(subjects, Subject{Name: mf.Path, Digest: map[string]string{"sha256": mf.SHA256}})
	}
	problems := f.checkSubjects(subjects)
	if len(problems) != 1 || !strings.Contains(problems[0], "model.safetensors: the file changed after the folder was listed") {
		t.Fatalf("problems: %q", problems)
	}
	if _, cached := f.hashes["model.safetensors"]; cached {
		t.Fatal("a refused file's hash was kept")
	}
	if len(f.hashes) != 2 {
		t.Fatalf("expected the two unchanged files hashed, got %d", len(f.hashes))
	}
}
