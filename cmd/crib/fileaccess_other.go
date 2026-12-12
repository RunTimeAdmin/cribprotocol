//go:build !windows

package main

import "os"

// othersCanRead reports whether users other than the file's owner may read it.
func othersCanRead(path string) (bool, error) {
	fi, err := os.Stat(path)
	if err != nil {
		return false, err
	}
	return fi.Mode().Perm()&0o044 != 0, nil
}
