package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/RunTimeAdmin/cribprotocol/attest"
)

// verify says when it did not check withdrawals, and flags one key signing pass and fail over
// the same files (outside code review, R9 and R10). Neither changes the verdict.
func TestVerifyNoticesAndConflict(t *testing.T) {
	w := newWorld(t)
	alice := key(t)
	signed := func(result string) []byte {
		st, err := attest.BuildStatement(attest.SignInput{Key: alice, Manifest: w.m, Dir: w.art, Now: time.Now(),
			Checks: []attest.Check{{Type: "pickle.scanned", Result: result}}})
		if err != nil {
			t.Fatal(err)
		}
		data, err := attest.Seal(st, alice)
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	pass, fail := signed(attest.ResultPass), signed(attest.ResultFail)
	w.publish(pass, fail)

	dir := t.TempDir()
	pol, a, b := filepath.Join(dir, "policy.txt"), filepath.Join(dir, "a.crib.json"), filepath.Join(dir, "b.crib.json")
	text := pubStr(alice) + "\nlog " + testOrigin + " " + pubStr(w.op) + "\n"
	if os.WriteFile(pol, []byte(text), 0o644) != nil || os.WriteFile(a, pass, 0o644) != nil || os.WriteFile(b, fail, 0o644) != nil {
		t.Fatal("writing test files")
	}
	verify := func(extra ...string) (int, string) {
		var out, errOut strings.Builder
		code := run(append([]string{"verify", "--policy", pol, "--dir", w.art}, extra...), &out, &errOut)
		return code, out.String() + errOut.String()
	}
	const notice = "withdrawals: NOT CHECKED (no --log)"

	code, out := verify(a, b)
	if code != 0 || !strings.Contains(out, notice) {
		t.Fatalf("without --log: exit %d\n%s", code, out)
	}
	if strings.Count(out, "CONFLICT  this key also signed pickle.scanned as") != 2 ||
		!strings.Contains(out, "as fail, over the same files, in "+b) || !strings.Contains(out, "as pass, over the same files, in "+a) {
		t.Fatalf("conflict not flagged on both sidecars:\n%s", out)
	}

	// With the log, found by discovery: no withdrawals notice, and the conflict still shows.
	mdata, err := json.Marshal(w.m)
	man := filepath.Join(dir, "m.json")
	if err != nil || os.WriteFile(man, mdata, 0o644) != nil {
		t.Fatal("writing the manifest")
	}
	code, out = verify("--log", w.log, "--manifest", man)
	if code != 0 || strings.Contains(out, notice) || strings.Count(out, "CONFLICT") != 2 {
		t.Fatalf("with --log: exit %d\n%s", code, out)
	}
}
