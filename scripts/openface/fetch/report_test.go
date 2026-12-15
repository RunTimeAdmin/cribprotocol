package main

import (
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"testing"
)

type failing struct{}

func (failing) RoundTrip(*http.Request) (*http.Response, error) { return nil, errors.New("down") }

// A report left by an earlier fetch must not survive a fetch that fails: the signing script
// would take it as proof about files it never covered.
func TestFailedFetchLeavesNoReport(t *testing.T) {
	out := t.TempDir()
	report := filepath.Join(out, "report.txt")
	if err := os.WriteFile(report, []byte("upstream  all 3 files match\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	old := client.Transport
	client.Transport = failing{}
	defer func() { client.Transport = old }()
	if err := run("org/name", out); err == nil {
		t.Fatal("the fetch did not fail")
	}
	if _, err := os.Stat(report); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("the old report is still there: %v", err)
	}
}
