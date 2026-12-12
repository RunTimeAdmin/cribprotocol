package tlog

import (
	"bytes"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
)

// Every entry's document is published in the log folder next to entries.txt:
//
//	sidecars/<entry hex>.crib.json      a sidecar whose payload SHA-256 is the entry
//	withdrawals/<entry hex>.crib.json   a withdrawal, likewise
//
// So the log is also where verifiers find sidecars, and an operator cannot log a hash while
// keeping the sidecar back to publish later. tlog stores and finds the files; the caller checks
// what is in them (see CosignInput.CheckEntries).
type Kind string

const (
	KindSidecar    Kind = "sidecars"
	KindWithdrawal Kind = "withdrawals"
)

// Limits on what a log may hold, so a log cannot make its readers do unbounded work. Every
// reader reads every published document on every run, and the log is append-only, so anything
// past these would be a permanent cost. A log that reaches one is full: its operator starts a
// new log under a new origin.
const (
	// MaxDocBytes caps one published document: about 20,000 files' worth of subjects.
	MaxDocBytes = 4 << 20
	// MaxPublishedBytes caps all of a log's published documents together.
	MaxPublishedBytes = 256 << 20
	// MaxEntries caps a log's entries.
	MaxEntries = 1 << 16
)

func publishedPath(dir string, kind Kind, h Hash) string {
	return filepath.Join(dir, string(kind), hex.EncodeToString(h[:])+".crib.json")
}

// WritePublished stores data as the document for entry h. If the same bytes are already
// there it does nothing; different bytes for the same entry are refused.
func WritePublished(dir string, kind Kind, h Hash, data []byte) error {
	if kind != KindSidecar && kind != KindWithdrawal {
		return fmt.Errorf("unknown document kind %q", kind)
	}
	if len(data) > MaxDocBytes {
		return fmt.Errorf("document is larger than the %d MiB a log accepts", MaxDocBytes>>20)
	}
	if err := os.MkdirAll(filepath.Join(dir, string(kind)), 0o755); err != nil {
		return err
	}
	if err := refuseSymlink(filepath.Join(dir, string(kind))); err != nil {
		return err
	}
	path := publishedPath(dir, kind, h)
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
	if errors.Is(err, fs.ErrExist) {
		old, rerr := readLogFile(dir, filepath.Join(string(kind), filepath.Base(path)), MaxDocBytes)
		if rerr == nil && bytes.Equal(old, data) {
			return nil
		}
		return fmt.Errorf("%s/%s already holds a different file", kind, filepath.Base(path))
	}
	if err != nil {
		return err
	}
	_, werr := f.Write(data)
	if cerr := f.Close(); werr == nil {
		werr = cerr
	}
	if werr != nil {
		os.Remove(path) // created above, so a partial file is this call's own
	}
	return werr
}

// RemoveUnlogged deletes the documents in docs whose entries entries.txt does not list. A
// writer calls it when an append fails after publishing, so the failure leaves no stray files.
// A document whose entry is listed is kept: the log needs it.
func RemoveUnlogged(dir string, docs map[Hash]Kind) error {
	entries, err := ReadEntries(dir)
	if err != nil {
		return err
	}
	logged := make(map[Hash]bool, len(entries))
	for _, e := range entries {
		logged[e] = true
	}
	for h, kind := range docs {
		if logged[h] {
			continue
		}
		if err := refuseSymlink(filepath.Join(dir, string(kind))); err != nil {
			return err
		}
		if err := os.Remove(publishedPath(dir, kind, h)); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
	}
	return nil
}

// ReadPublished returns the document published for entry h and its kind. Exactly one of the
// two folders must hold it.
func ReadPublished(dir string, h Hash) (Kind, []byte, error) {
	var found []Kind
	for _, kind := range []Kind{KindSidecar, KindWithdrawal} {
		path := publishedPath(dir, kind, h)
		if _, err := os.Lstat(path); err == nil {
			if err := refuseSymlink(filepath.Join(dir, string(kind))); err != nil {
				return "", nil, err
			}
			if err := refuseSymlink(path); err != nil {
				return "", nil, err
			}
			found = append(found, kind)
		} else if !errors.Is(err, fs.ErrNotExist) {
			return "", nil, err
		}
	}
	switch len(found) {
	case 0:
		return "", nil, fmt.Errorf("entry %x has no published sidecar or withdrawal", h)
	case 2:
		return "", nil, fmt.Errorf("entry %x is published as both a sidecar and a withdrawal", h)
	}
	data, err := readLogFile(dir, filepath.Join(string(found[0]), filepath.Base(publishedPath(dir, found[0], h))), MaxDocBytes)
	return found[0], data, err
}

// PublishedBytes totals the sizes of the documents published for entries, without reading them.
// A writer uses it to keep the log within MaxPublishedBytes.
func PublishedBytes(dir string, entries []Hash) (int64, error) {
	var total int64
	for _, h := range entries {
		var size int64 = -1
		for _, kind := range []Kind{KindSidecar, KindWithdrawal} {
			fi, err := os.Lstat(publishedPath(dir, kind, h))
			if errors.Is(err, fs.ErrNotExist) {
				continue
			}
			if err != nil {
				return 0, err
			}
			if !fi.Mode().IsRegular() {
				return 0, fmt.Errorf("%s/%x.crib.json is not a regular file", kind, h)
			}
			// Readers refuse an entry published as both, so the writer must not count it once.
			if size >= 0 {
				return 0, fmt.Errorf("entry %x is published as both a sidecar and a withdrawal", h)
			}
			size = fi.Size()
		}
		if size < 0 {
			return 0, fmt.Errorf("entry %x has no published sidecar or withdrawal", h)
		}
		total += size
	}
	return total, nil
}
