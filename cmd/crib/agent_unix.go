//go:build !windows

package main

import (
	"errors"
	"io"
	"net"
	"os"
)

// dialAgent connects to the ssh-agent socket named by SSH_AUTH_SOCK.
func dialAgent() (io.ReadWriteCloser, error) {
	sock := os.Getenv("SSH_AUTH_SOCK")
	if sock == "" {
		return nil, errors.New("SSH_AUTH_SOCK is not set")
	}
	return net.Dial("unix", sock)
}
