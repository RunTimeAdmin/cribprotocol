//go:build unix

package fsx

import (
	"errors"
	"os"
	"syscall"
)

// SyncDir syncs a folder, so a file created or renamed in it is still there after a crash.
// File systems that cannot sync a folder say EINVAL or ENOTSUP; there is nothing more to do
// on those.
func SyncDir(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	err = d.Sync()
	if cerr := d.Close(); err == nil {
		err = cerr
	}
	if errors.Is(err, syscall.EINVAL) || errors.Is(err, syscall.ENOTSUP) {
		return nil
	}
	return err
}
