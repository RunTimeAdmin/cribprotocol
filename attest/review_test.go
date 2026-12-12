package attest

import (
	"crypto/ed25519"
	"strings"
	"testing"
)

// Tests for the phase 2 security review findings (2026-12-12).

func TestSmallOrderAndNonCanonicalKeysRefused(t *testing.T) {
	for _, hexKey := range []string{
		"01" + strings.Repeat("00", 31),        // identity
		"ec" + strings.Repeat("ff", 30) + "7f", // order 2 (y = -1)
		strings.Repeat("00", 32),               // order 4 (y = 0)
		strings.Repeat("00", 31) + "80",        // order 4, other sign
		"ed" + strings.Repeat("ff", 30) + "7f", // y = p: non-canonical spelling of y = 0
		"ee" + strings.Repeat("ff", 30) + "7f", // y = p + 1: non-canonical identity
	} {
		if _, err := ParsePublicKey("ed25519:" + hexKey); err == nil {
			t.Errorf("accepted %s", hexKey)
		}
	}
	if _, err := ParsePublicKey(keyOf(newKey(t))); err != nil {
		t.Fatalf("refused a real key: %v", err)
	}
}

// With the identity as public key, R = identity and S = 0 verifies for any message. This is
// why such keys must never reach a policy.
func TestSmallOrderKeyWouldForgeAnything(t *testing.T) {
	pub := make([]byte, 32)
	pub[0] = 1
	sig := make([]byte, 64)
	sig[0] = 1
	if !ed25519.Verify(pub, []byte("any message"), sig) {
		t.Skip("this Go version rejects small-order keys itself")
	}
}

func TestCaseFoldedDuplicateNames(t *testing.T) {
	fx := newFixture(t)
	st, err := BuildStatement(SignInput{Key: newKey(t), Manifest: fx.manifest, Now: testNow})
	if err != nil {
		t.Fatal(err)
	}
	st.Subject = append(st.Subject, Subject{Name: strings.ToUpper(st.Subject[0].Name), Digest: st.Subject[0].Digest})
	if err := st.Validate(); err == nil {
		t.Error("statement accepted two names that differ only by case")
	}
	sha := strings.Repeat("0", 64)
	m := `{"schema_version":"openface.manifest.v1","repo_id":"o/r","revision":"` + strings.Repeat("a", 40) +
		`","files":[{"path":"Model.bin","sha256":"` + sha + `"},{"path":"model.bin","sha256":"` + sha + `"}]}`
	if _, err := ParseManifest([]byte(m)); err == nil {
		t.Error("manifest accepted two paths that differ only by case")
	}
}

func TestReservedNamesExtended(t *testing.T) {
	for _, n := range []string{"com\u00b9.txt", "LPT\u00b3", "CONIN$", "conout$.log", "CON .txt", "dir/nul.json"} {
		if ValidSubjectName(n) == nil {
			t.Errorf("accepted %q", n)
		}
	}
	for _, n := range []string{"COM10.txt", "console.txt", "com.txt", "lpt.json"} {
		if err := ValidSubjectName(n); err != nil {
			t.Errorf("refused %q: %v", n, err)
		}
	}
}

func TestOnlyCribRecordsHashesRecomputed(t *testing.T) {
	if _, err := ParseCheck("hashes.recomputed=pass"); err == nil {
		t.Error("--check hashes.recomputed accepted from the user")
	}
	fx := newFixture(t)
	_, err := BuildStatement(SignInput{Key: newKey(t), Manifest: fx.manifest, Now: testNow,
		Checks: []Check{{Type: "hashes.recomputed", Result: ResultPass}}})
	if err == nil {
		t.Error("BuildStatement accepted a caller-supplied hashes.recomputed")
	}
}

func TestFailedCheckStopsCounting(t *testing.T) {
	fx := newFixture(t)
	alice := newKey(t)
	side := signFixture(t, fx, alice, Check{Type: "pickle.scanned", Result: ResultFail, Detail: "found os.system"})
	rep, err := Evaluate(policyFor(t, 1, alice), fx.dir, fx.manifest, []Sidecar{{"a", side}})
	if err != nil {
		t.Fatal(err)
	}
	r := rep.Sidecars[0]
	if rep.Met || r.Counted || len(r.FailedChecks) != 1 || r.FailedChecks[0] != "pickle.scanned" {
		t.Fatalf("a reported fail still counted: met=%v counted=%v failed=%v", rep.Met, r.Counted, r.FailedChecks)
	}
}
