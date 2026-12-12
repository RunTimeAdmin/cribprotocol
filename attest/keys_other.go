//go:build !windows

package attest

// restrictToOwner does nothing here: the file was created with mode 0600.
func restrictToOwner(string) error { return nil }
