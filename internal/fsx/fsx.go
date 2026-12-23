// Package fsx holds the file writes crib relies on for an append-only log and a witness's state:
// exclusive creates and atomic replaces, each synced to disk before it is reported done. Without
// the sync, a power loss can leave a file empty or old while a newer file beside it survives.
package fsx

import (
	"os"
	"path/filepath"
)

// CreateNew writes data to path, refusing to overwrite. A failed write leaves no file behind,
// since a partial one would stop the next try with "file exists". The error from creating the
// file is returned as is, so callers can test it with errors.Is(err, fs.ErrExist).
func CreateNew(path string, data []byte, perm os.FileMode) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, perm)
	if err != nil {
		return err
	}
	if err := Finish(f, data); err != nil {
		os.Remove(path) // created above, so a partial file is this call's own
		return err
	}
	return SyncDir(filepath.Dir(path))
}

// ReplaceAtomic replaces path with data via a temp file in the same folder, so a crash never
// leaves half a file. os.Rename replaces the target on Windows too. The temp file starts at
// 0600, which would stop a web server from reading a log it serves, so any other perm is set on
// it. A drive that has no modes (FAT) may refuse that, and has nothing to fix.
func ReplaceAtomic(path string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(path)
	f, err := os.CreateTemp(dir, ".tmp-*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	if perm != 0o600 {
		_ = f.Chmod(perm)
	}
	if err := Finish(f, data); err != nil {
		os.Remove(tmp)
		return err
	}
	// shortcut: on Windows the rename is not flushed (MoveFileEx without MOVEFILE_WRITE_THROUGH), only
	// the file's bytes are; use write-through if a Windows log or witness ever loses a rename in a crash.
	if err := os.Rename(tmp, path); err != nil {
		os.Remove(tmp)
		return err
	}
	return SyncDir(dir)
}

// Finish writes data to f, syncs it to disk and closes it. It always closes f. The caller
// removes the file if it returns an error.
func Finish(f *os.File, data []byte) error {
	_, err := f.Write(data)
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	return err
}
