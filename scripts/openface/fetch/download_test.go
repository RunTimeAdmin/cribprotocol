package main

import (
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type roundTrip func(*http.Request) (*http.Response, error)

func (f roundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// download hashes the bytes as they arrive, both ways: the sha256 the manifest gives and the
// git blob id Hugging Face gives for a file kept in git.
func TestDownloadHashes(t *testing.T) {
	old := client.Transport
	client.Transport = roundTrip(func(r *http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader("hello\n")), Request: r}, nil
	})
	defer func() { client.Transport = old }()

	dest := filepath.Join(t.TempDir(), "a", "hello.txt")
	n, sha, gitsha, err := download("org/name", "main", "a/hello.txt", dest, 6)
	if err != nil {
		t.Fatal(err)
	}
	// printf 'hello\n' | sha256sum, and | git hash-object --stdin
	if n != 6 || sha != "5891b5b522d5df086d0ff0b110fbd9d21bb4fc7163af34d08286a2e846f6be03" || gitsha != "ce013625030ba8dba906f756967f9e9ca394464a" {
		t.Fatalf("got %d %s %s", n, sha, gitsha)
	}
	if data, err := os.ReadFile(dest); err != nil || string(data) != "hello\n" {
		t.Fatalf("file on disk: %q %v", data, err)
	}
	if _, _, _, err := download("org/name", "main", "a/hello.txt", dest, 5); err == nil {
		t.Fatal("a file longer than the manifest says was accepted")
	}
}
