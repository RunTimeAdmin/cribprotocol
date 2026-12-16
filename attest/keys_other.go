//go:build !windows

package attest

import "os"

// createOwnerOnly creates path, which must not exist, readable and writable by its owner only.
func createOwnerOnly(path string) (*os.File, error) {
	return os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
}

// restrictToOwner does nothing here: the file was created with mode 0600.
func restrictToOwner(string) error { return nil }
