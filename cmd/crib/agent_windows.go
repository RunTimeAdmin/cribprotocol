//go:build windows

package main

import (
	"io"
	"os"
	"strings"
)

// windowsAgentPipe is where the Windows OpenSSH agent service listens.
const windowsAgentPipe = `\\.\pipe\openssh-ssh-agent`

// dialAgent opens the Windows OpenSSH agent's named pipe, or the pipe SSH_AUTH_SOCK names. A
// SSH_AUTH_SOCK that is not a pipe (Git for Windows' own agent uses a socket file) is ignored.
func dialAgent() (io.ReadWriteCloser, error) {
	pipe := windowsAgentPipe
	if s := os.Getenv("SSH_AUTH_SOCK"); strings.HasPrefix(s, `\\.\pipe\`) {
		pipe = s
	}
	return os.OpenFile(pipe, os.O_RDWR, 0)
}
