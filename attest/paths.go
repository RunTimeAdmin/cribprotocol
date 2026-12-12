package attest

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"unicode"
	"unicode/utf8"
)

// ValidSubjectName accepts a relative, forward-slash path that means the same file on Windows,
// macOS and Linux and cannot leave the folder it is resolved in. Names come from untrusted
// sidecars and manifests, so anything ambiguous is refused rather than cleaned up.
// shortcut: no Unicode normalization check, so NFC and NFD spellings of one name are distinct subjects; add an NFC requirement if a real archive has non-ASCII names.
func ValidSubjectName(name string) error {
	if name == "" || len(name) > 1024 {
		return errors.New("name must be 1 to 1024 bytes")
	}
	if !utf8.ValidString(name) {
		return errors.New("name is not valid UTF-8")
	}
	for _, r := range name {
		// U+FFFD is refused because Go's decoder turns a lone surrogate escape into it while
		// other parsers keep the surrogate, so the same bytes would name different files.
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) || r == 0x2028 || r == 0x2029 || r == utf8.RuneError {
			return fmt.Errorf("name %q has a control or formatting character", name)
		}
		if strings.ContainsRune(`\:*?"<>|`, r) {
			return fmt.Errorf("name %q has a character Windows cannot use in a path", name)
		}
	}
	if strings.HasPrefix(name, "/") {
		return fmt.Errorf("name %q is absolute", name)
	}
	for _, seg := range strings.Split(name, "/") {
		if seg == "" || seg == "." || seg == ".." {
			return fmt.Errorf("name %q has an empty, . or .. segment", name)
		}
		if strings.HasSuffix(seg, ".") || strings.HasSuffix(seg, " ") {
			return fmt.Errorf("name %q has a segment ending in a dot or space", name)
		}
		if windowsReserved(seg) {
			return fmt.Errorf("name %q uses a reserved Windows device name", name)
		}
	}
	return nil
}

func windowsReserved(seg string) bool {
	base := strings.ToUpper(seg)
	if i := strings.IndexByte(base, '.'); i >= 0 {
		base = base[:i]
	}
	base = strings.TrimRight(base, " ") // "CON .txt" is the console too
	switch base {
	case "CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$":
		return true
	}
	if strings.HasPrefix(base, "COM") || strings.HasPrefix(base, "LPT") {
		switch base[3:] {
		case "0", "1", "2", "3", "4", "5", "6", "7", "8", "9", "¹", "²", "³": // superscript 1-3 count too
			return true
		}
	}
	return false
}

// folder is a directory of artifact files. It lists names once and hashes each file at most
// once, so several sidecars about one large model do not re-read it.
type folder struct {
	root   *os.Root // pins the folder: opens through it cannot leave it
	names  map[string]bool
	info   map[string]fs.FileInfo // what the walk saw, so hash can check it opened that file
	hashes map[string]string
}

// openFolder lists every regular file under dir. Symlinks are refused.
// shortcut: Hugging Face cache snapshots are symlinks into ../../blobs; add an opt-in to follow them when step 5 needs it.
func openFolder(dir string) (*folder, error) {
	abs, err := filepath.Abs(dir)
	if err != nil {
		return nil, err
	}
	resolved, err := filepath.EvalSymlinks(abs)
	if err != nil {
		return nil, err
	}
	root, err := os.OpenRoot(resolved)
	if err != nil {
		return nil, err
	}
	f := &folder{root: root, names: map[string]bool{}, info: map[string]fs.FileInfo{}, hashes: map[string]string{}}
	err = fs.WalkDir(root.FS(), ".", func(name string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			// A .git folder can carry hooks or config that run commands, so it is never skipped
			// quietly: crib refuses the folder instead of reporting it as fully attested.
			if d.Name() == ".git" {
				return fmt.Errorf("%s is a .git folder; point crib at the artifact files, not a git checkout", name)
			}
			return nil
		}
		if d.Type()&fs.ModeSymlink != 0 {
			return fmt.Errorf("%s is a symlink; crib does not follow symlinks yet", name)
		}
		if !d.Type().IsRegular() {
			return fmt.Errorf("%s is not a regular file", name)
		}
		if err := ValidSubjectName(name); err != nil {
			return err
		}
		if len(f.names) >= maxSubjects {
			return fmt.Errorf("%s has more than %d files", dir, maxSubjects)
		}
		fi, err := root.Lstat(name)
		if err != nil {
			return err
		}
		f.names[name], f.info[name] = true, fi
		return nil
	})
	if err == nil && len(f.names) == 0 {
		err = fmt.Errorf("%s has no files", dir)
	}
	if err != nil {
		root.Close()
		return nil, err
	}
	return f, nil
}

// Close releases the folder's handle.
func (f *folder) Close() error { return f.root.Close() }

func (f *folder) sortedNames() []string {
	out := make([]string, 0, len(f.names))
	for n := range f.names {
		out = append(out, n)
	}
	sort.Strings(out)
	return out
}

// hash returns the SHA-256 of the named file. The name must have been listed by openFolder,
// which keeps every read inside the folder: a name from a sidecar never reaches the filesystem
// unless the walk already found that exact file. The open goes through the folder's root, so a
// link swapped in since the walk cannot lead outside it, and the opened file must be the one
// the walk listed. A file changed in place while it is hashed is not caught: a pass covers the
// bytes read during the verify, not the folder afterwards.
func (f *folder) hash(name string) (string, error) {
	if h, ok := f.hashes[name]; ok {
		return h, nil
	}
	if !f.names[name] {
		return "", errors.New("not in folder")
	}
	sum, err := f.hashFile(name)
	if err != nil {
		return "", err
	}
	f.hashes[name] = sum
	return sum, nil
}

// prehash hashes the listed files that are not hashed yet, several at once: SHA-256 runs at a
// few hundred MB/s a core on CPUs without SHA extensions, slower than a fast disk, so a model
// in many shards hashes faster in parallel. Failures are left for hash to retry and report.
func (f *folder) prehash(names []string) {
	var todo []string
	for _, n := range names {
		if _, ok := f.hashes[n]; !ok && f.names[n] {
			todo = append(todo, n)
		}
	}
	workers := min(runtime.GOMAXPROCS(0), len(todo))
	if workers < 2 {
		return
	}
	sums := make([]string, len(todo))
	next := make(chan int)
	var wg sync.WaitGroup
	for range workers {
		wg.Go(func() {
			for i := range next {
				sums[i], _ = f.hashFile(todo[i])
			}
		})
	}
	for i := range todo {
		next <- i
	}
	close(next)
	wg.Wait()
	for i, n := range todo {
		if sums[i] != "" {
			f.hashes[n] = sums[i]
		}
	}
}

// hashFile reads and hashes one listed file. It only reads the folder, so several can run at
// once; the caller stores the result.
func (f *folder) hashFile(name string) (string, error) {
	fh, err := f.root.Open(name)
	if err != nil {
		return "", err
	}
	defer fh.Close()
	got, err := fh.Stat()
	if err != nil {
		return "", err
	}
	if !got.Mode().IsRegular() || !os.SameFile(f.info[name], got) {
		return "", errors.New("the file changed after the folder was listed")
	}
	h := sha256.New()
	if _, err := io.Copy(h, fh); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// checkSubjects compares each subject with the folder and reports files that are missing,
// differ, or sit in the folder without being attested.
func (f *folder) checkSubjects(subjects []Subject) []string {
	var problems []string
	attested := make(map[string]bool, len(subjects))
	names := make([]string, len(subjects))
	for i, s := range subjects {
		names[i] = s.Name
	}
	f.prehash(names)
	for _, s := range subjects {
		attested[s.Name] = true
		got, err := f.hash(s.Name)
		switch {
		case err != nil:
			problems = append(problems, fmt.Sprintf("%s: %v", s.Name, err))
		case got != s.Digest["sha256"]:
			problems = append(problems, fmt.Sprintf("%s: sha256 does not match", s.Name))
		}
	}
	for _, n := range f.sortedNames() {
		if !attested[n] {
			problems = append(problems, fmt.Sprintf("%s: in folder but not attested", n))
		}
	}
	return problems
}
