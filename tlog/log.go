package tlog

import (
	"crypto"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"github.com/RunTimeAdmin/cribprotocol/internal/edsign"
)

// A log is a plain folder, meant to be a git repo that peers mirror:
//
//	entries.txt          one entry per line: 64 lowercase hex, the SHA-256 of a sidecar's DSSE payload
//	checkpoints/<size>   the signed checkpoint for the first <size> entries, plus any witness cosignatures
//
// Entries are payload hashes, not sidecar file hashes: JSON whitespace lets one signed claim be
// saved as many different files, but the signed payload bytes are fixed.

const (
	entriesFile    = "entries.txt"
	checkpointsDir = "checkpoints"
	maxEntries     = MaxEntries
)

// Init creates an empty log in dir with a signed size-0 checkpoint. It refuses to touch a
// folder that already holds a log.
func Init(dir, origin string, signer crypto.Signer) (Checkpoint, error) {
	if !ValidName(origin) {
		return Checkpoint{}, errors.New("origin must be non-empty with no spaces, '+' or control characters")
	}
	// Signed before anything is written, so a signer that fails leaves no half-made log.
	cp := Checkpoint{Origin: origin, Size: 0, Root: TreeHash(nil)}
	n, err := signCheckpoint(cp, signer)
	if err != nil {
		return Checkpoint{}, err
	}
	if err := os.MkdirAll(filepath.Join(dir, checkpointsDir), 0o755); err != nil {
		return Checkpoint{}, err
	}
	f, err := os.OpenFile(filepath.Join(dir, entriesFile), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
	if err != nil {
		return Checkpoint{}, fmt.Errorf("%s already holds a log or cannot be written: %w", dir, err)
	}
	if err := f.Close(); err != nil {
		os.Remove(filepath.Join(dir, entriesFile))
		return Checkpoint{}, err
	}
	if err := writeNewCheckpoint(dir, cp.Size, n); err != nil {
		// Without its checkpoint the folder is not a log, and entries.txt would stop a retry.
		os.Remove(filepath.Join(dir, entriesFile))
		return Checkpoint{}, err
	}
	return cp, nil
}

// Add appends entries not already in the log and signs a checkpoint for the new size.
// Before appending it checks that the latest checkpoint is this key's and matches the entries.
func Add(dir string, signer crypto.Signer, add []Hash) (added int, cp Checkpoint, err error) {
	pub, err := edsign.Public(signer)
	if err != nil {
		return 0, cp, err
	}
	entries, err := ReadEntries(dir)
	if err != nil {
		return 0, cp, err
	}
	n, cp, err := Latest(dir)
	if err != nil {
		return 0, cp, err
	}
	if !n.SignedBy(cp.Origin, pub) {
		return 0, cp, errors.New("the latest checkpoint is not signed by this key")
	}
	if cp.Size < uint64(len(entries)) && TreeHash(entries[:cp.Size]) == cp.Root {
		// entries.txt is replaced before the new checkpoint is written, so an add that stopped
		// in between leaves exactly this. Signing the extra entries here would sign whatever is
		// in the file now, so the operator decides.
		return 0, cp, fmt.Errorf("entries.txt has %d entries but the latest checkpoint covers %d: an earlier add stopped before writing its checkpoint. Keep only the first %d lines of entries.txt and run the add again", len(entries), cp.Size, cp.Size)
	}
	if cp.Size != uint64(len(entries)) || TreeHash(entries) != cp.Root {
		return 0, cp, errors.New("entries.txt does not match the latest checkpoint; refusing to append")
	}
	seen := make(map[Hash]bool, len(entries))
	for _, e := range entries {
		seen[e] = true
	}
	for _, h := range add {
		if !seen[h] {
			seen[h] = true
			entries = append(entries, h)
			added++
		}
	}
	if added == 0 {
		return 0, cp, nil
	}
	if len(entries) > maxEntries {
		return 0, cp, fmt.Errorf("log would exceed %d entries", maxEntries)
	}
	var b strings.Builder
	for _, e := range entries {
		b.WriteString(hex.EncodeToString(e[:]))
		b.WriteByte('\n')
	}
	cp = Checkpoint{Origin: cp.Origin, Size: uint64(len(entries)), Root: TreeHash(entries)}
	// Check before replacing entries.txt: a stray checkpoint file at the new size would
	// otherwise leave entries that no checkpoint covers, and every later add would refuse.
	if _, err := os.Lstat(checkpointPath(dir, cp.Size)); !errors.Is(err, fs.ErrNotExist) {
		return 0, cp, fmt.Errorf("checkpoints/%d already exists; refusing to append", cp.Size)
	}
	// Signed before entries.txt changes: a signer that fails here leaves the log as it was.
	signed, err := signCheckpoint(cp, signer)
	if err != nil {
		return 0, cp, err
	}
	if err := writeAtomic(filepath.Join(dir, entriesFile), []byte(b.String()), 0o644); err != nil {
		return 0, cp, err
	}
	return added, cp, writeNewCheckpoint(dir, cp.Size, signed)
}

// signCheckpoint returns cp as a note signed by the log key.
func signCheckpoint(cp Checkpoint, signer crypto.Signer) (*Note, error) {
	n := &Note{Text: cp.Body()}
	sig, err := SignNote(cp.Origin, signer, n.Text)
	if err != nil {
		return nil, err
	}
	n.Sigs = append(n.Sigs, sig)
	return n, nil
}

func writeNewCheckpoint(dir string, size uint64, n *Note) error {
	path := checkpointPath(dir, size)
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
	if err != nil {
		return fmt.Errorf("checkpoint for size %d: %w", size, err)
	}
	_, werr := f.Write(n.Bytes())
	if cerr := f.Close(); werr == nil {
		werr = cerr
	}
	if werr != nil {
		os.Remove(path) // created above; a partial checkpoint would block the next try
	}
	return werr
}

func checkpointPath(dir string, size uint64) string {
	return filepath.Join(dir, checkpointsDir, strconv.FormatUint(size, 10))
}

// ReadEntries reads entries.txt strictly: every line 64 lowercase hex, newline-terminated.
func ReadEntries(dir string) ([]Hash, error) {
	data, err := readLogFile(dir, entriesFile, maxEntries*65)
	if err != nil {
		return nil, err
	}
	if len(data) == 0 {
		return nil, nil
	}
	if data[len(data)-1] != '\n' {
		return nil, errors.New("entries.txt does not end with a newline")
	}
	lines := strings.Split(strings.TrimSuffix(string(data), "\n"), "\n")
	out := make([]Hash, len(lines))
	seen := make(map[Hash]struct{}, len(lines))
	for i, l := range lines {
		b, err := hex.DecodeString(l)
		if err != nil || len(b) != 32 || hex.EncodeToString(b) != l {
			return nil, fmt.Errorf("entries.txt line %d is not 64 lowercase hex", i+1)
		}
		copy(out[i][:], b)
		// Entries are unique: a repeated one would make every reader re-read its document.
		if _, dup := seen[out[i]]; dup {
			return nil, fmt.Errorf("entries.txt line %d repeats an earlier entry", i+1)
		}
		seen[out[i]] = struct{}{}
	}
	return out, nil
}

// Sizes lists the checkpoint sizes present, ascending. Any other file in checkpoints/ is an error.
func Sizes(dir string) ([]uint64, error) {
	if err := refuseSymlink(filepath.Join(dir, checkpointsDir)); err != nil {
		return nil, err
	}
	des, err := os.ReadDir(filepath.Join(dir, checkpointsDir))
	if err != nil {
		return nil, err
	}
	sizes := make([]uint64, 0, len(des))
	for _, de := range des {
		s, err := strconv.ParseUint(de.Name(), 10, 64)
		if err != nil || strconv.FormatUint(s, 10) != de.Name() || !de.Type().IsRegular() {
			return nil, fmt.Errorf("unexpected entry %q in checkpoints/", de.Name())
		}
		sizes = append(sizes, s)
	}
	if len(sizes) == 0 {
		return nil, errors.New("log has no checkpoints")
	}
	// Sizes are distinct and none is past the last entry, so a log has at most maxEntries+1.
	// Refused here, before any is read, so a folder of tiny files cannot force a read of each.
	if len(sizes) > maxEntries+1 {
		return nil, fmt.Errorf("log has %d checkpoints, more than a log of %d entries can", len(sizes), maxEntries)
	}
	sort.Slice(sizes, func(i, j int) bool { return sizes[i] < sizes[j] })
	return sizes, nil
}

// ReadCheckpoint parses checkpoints/<size> and checks its body names that size.
func ReadCheckpoint(dir string, size uint64) (*Note, Checkpoint, error) {
	cps, err := openCheckpoints(dir)
	if err != nil {
		return nil, Checkpoint{}, err
	}
	defer cps.Close()
	return readCheckpoint(cps, size)
}

// openCheckpoints opens checkpoints/ as a root, once for a pass over many checkpoints. Opening
// a file through it costs one handle, against several for readLogFile, which matters on
// Windows, where every open is slow.
func openCheckpoints(dir string) (*os.Root, error) {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	fi, err := root.Lstat(checkpointsDir)
	if err != nil {
		return nil, err
	}
	if !fi.IsDir() {
		return nil, fmt.Errorf("%s is a link or not a folder; refusing it", checkpointsDir)
	}
	return root.OpenRoot(checkpointsDir)
}

// readCheckpoint reads one checkpoint through cps. A link that leads out of checkpoints/ is
// refused by the root. One that stays inside reaches another checkpoint, whose body names a
// different size, which is refused below.
func readCheckpoint(cps *os.Root, size uint64) (*Note, Checkpoint, error) {
	f, err := cps.Open(strconv.FormatUint(size, 10))
	if err != nil {
		return nil, Checkpoint{}, err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return nil, Checkpoint{}, err
	}
	if !fi.Mode().IsRegular() {
		return nil, Checkpoint{}, fmt.Errorf("checkpoints/%d is not a regular file", size)
	}
	data, err := io.ReadAll(io.LimitReader(f, maxNoteBytes+1))
	if err != nil {
		return nil, Checkpoint{}, err
	}
	if len(data) > maxNoteBytes {
		return nil, Checkpoint{}, fmt.Errorf("checkpoints/%d is larger than %d bytes", size, maxNoteBytes)
	}
	n, err := ParseNote(data)
	if err != nil {
		return nil, Checkpoint{}, fmt.Errorf("checkpoint %d: %w", size, err)
	}
	cp, err := ParseBody(n.Text)
	if err != nil {
		return nil, Checkpoint{}, fmt.Errorf("checkpoint %d: %w", size, err)
	}
	if cp.Size != size {
		return nil, Checkpoint{}, fmt.Errorf("checkpoints/%d holds a checkpoint for size %d", size, cp.Size)
	}
	return n, cp, nil
}

// Latest returns the checkpoint with the largest size.
func Latest(dir string) (*Note, Checkpoint, error) {
	sizes, err := Sizes(dir)
	if err != nil {
		return nil, Checkpoint{}, err
	}
	return ReadCheckpoint(dir, sizes[len(sizes)-1])
}

func readLimited(path string, max int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, max+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > max {
		return nil, fmt.Errorf("%s is larger than %d bytes", path, max)
	}
	return data, nil
}

// readLogFile reads rel, a path inside the log folder dir, through an os.Root: no link, and no
// swap between the check and the open, can lead the read outside the folder. The file itself
// must not be a link, and the file opened must be the one checked.
func readLogFile(dir, rel string, max int64) ([]byte, error) {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	checked, err := root.Lstat(rel)
	if err != nil {
		return nil, err
	}
	if checked.Mode()&fs.ModeSymlink != 0 || checked.Mode()&fs.ModeIrregular != 0 {
		return nil, fmt.Errorf("%s is a link; refusing it", filepath.Base(rel))
	}
	f, err := root.Open(rel)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	opened, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !opened.Mode().IsRegular() || !os.SameFile(checked, opened) {
		return nil, fmt.Errorf("%s changed while it was being read", filepath.ToSlash(rel))
	}
	data, err := io.ReadAll(io.LimitReader(f, max+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > max {
		return nil, fmt.Errorf("%s is larger than %d bytes", filepath.ToSlash(rel), max)
	}
	return data, nil
}

// writeAtomic replaces path with data via a temp file in the same folder, so a crash never
// leaves half a file. os.Rename replaces the target on Windows too. The temp file
// starts at 0600, which would stop a web server from reading a log it serves, so any other perm
// is set on it. A drive that has no modes (FAT) may refuse that, and has nothing to fix.
func writeAtomic(path string, data []byte, perm os.FileMode) error {
	f, err := os.CreateTemp(filepath.Dir(path), ".tmp-*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	_, err = f.Write(data)
	if err == nil && perm != 0o600 {
		_ = f.Chmod(perm)
	}
	if err != nil {
		f.Close()
		os.Remove(tmp)
		return err
	}
	if err := f.Close(); err != nil {
		os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		os.Remove(tmp)
		return err
	}
	return nil
}

// refuseSymlink stops a pulled log repo from pointing the log's files somewhere else.
func refuseSymlink(path string) error {
	fi, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if fi.Mode()&fs.ModeSymlink != 0 || fi.Mode()&fs.ModeIrregular != 0 {
		return fmt.Errorf("%s is a link; refusing it", filepath.Base(path))
	}
	return nil
}
