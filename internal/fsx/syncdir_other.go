//go:build !unix

package fsx

// SyncDir does nothing here. On Windows a folder handle cannot be flushed (FlushFileBuffers
// needs write access), and NTFS journals its own changes to a folder.
func SyncDir(string) error { return nil }
