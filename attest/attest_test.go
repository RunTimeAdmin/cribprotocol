package attest

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/RunTimeAdmin/cribprotocol/dsse"
)

var testNow = time.Date(2026, 12, 12, 15, 4, 5, 0, time.UTC)

type fixture struct {
	dir      string
	manifest *Manifest
}

// newFixture writes a small artifact folder and a matching OpenFace-style manifest.
func newFixture(t testing.TB) fixture {
	t.Helper()
	dir := t.TempDir()
	files := map[string]string{
		"config.json":         `{"hidden_size": 8}`,
		"model.safetensors":   "weights-bytes",
		"tokenizer/vocab.txt": "a\nb\n",
	}
	m := &Manifest{SchemaVersion: "openface.manifest.v1", RepoID: "org/tiny", Revision: strings.Repeat("a", 40), InfoHashV2: strings.Repeat("b", 64)}
	for name, body := range files {
		p := filepath.Join(dir, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
		sum := sha256.Sum256([]byte(body))
		m.Files = append(m.Files, ManifestFile{Path: name, SHA256: hex.EncodeToString(sum[:])})
	}
	return fixture{dir: dir, manifest: m}
}

func newKey(t testing.TB) ed25519.PrivateKey {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return priv
}

func keyOf(priv ed25519.PrivateKey) string { return FormatPublicKey(priv.Public().(ed25519.PublicKey)) }

func signFixture(t testing.TB, fx fixture, priv ed25519.PrivateKey, checks ...Check) []byte {
	t.Helper()
	st, err := BuildStatement(SignInput{Key: priv, Manifest: fx.manifest, Dir: fx.dir, Checks: checks, Now: testNow})
	if err != nil {
		t.Fatal(err)
	}
	data, err := Seal(st, priv)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func policyFor(t *testing.T, threshold int, keys ...ed25519.PrivateKey) *Policy {
	t.Helper()
	var b strings.Builder
	for i, k := range keys {
		b.WriteString(keyOf(k) + " attester" + string(rune('A'+i)) + "\n")
	}
	b.WriteString("threshold " + string(rune('0'+threshold)) + "\n")
	p, err := ParsePolicy([]byte(b.String()))
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// resign signs an arbitrary statement value, bypassing BuildStatement's validation, so tests
// can check that the verifier refuses malformed content even when the signature is good.
func resign(t *testing.T, priv ed25519.PrivateKey, payload []byte) []byte {
	t.Helper()
	env := mustDSSE(priv, keyOf(priv), dsse.InTotoPayloadType, payload)
	out, _ := json.Marshal(env)
	return out
}

func payloadOf(t *testing.T, sidecar []byte) []byte {
	t.Helper()
	var env dsse.Envelope
	if err := json.Unmarshal(sidecar, &env); err != nil {
		t.Fatal(err)
	}
	p, err := base64.StdEncoding.DecodeString(env.Payload)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func TestGoodPathPasses(t *testing.T) {
	fx := newFixture(t)
	alice := newKey(t)
	rep, err := Evaluate(policyFor(t, 1, alice), fx.dir, fx.manifest, []Sidecar{{"alice", signFixture(t, fx, alice)}})
	if err != nil {
		t.Fatal(err)
	}
	r := rep.Sidecars[0]
	if r.Err != nil || len(r.Problems) > 0 || !rep.Met {
		t.Fatalf("good sidecar not counted: err=%v problems=%v", r.Err, r.Problems)
	}
	if got := r.Statement.Predicate.Checks[0]; got.Type != "hashes.recomputed" || got.Result != ResultPass {
		t.Fatalf("crib did not record hashes.recomputed: %+v", got)
	}
}

func TestFlippedByteFails(t *testing.T) {
	fx := newFixture(t)
	alice := newKey(t)
	side := signFixture(t, fx, alice)
	p := filepath.Join(fx.dir, "model.safetensors")
	b, _ := os.ReadFile(p)
	b[0] ^= 1
	os.WriteFile(p, b, 0o644)
	rep, err := Evaluate(policyFor(t, 1, alice), fx.dir, nil, []Sidecar{{"alice", side}})
	if err != nil {
		t.Fatal(err)
	}
	if rep.Met || len(rep.Sidecars[0].Problems) != 1 || !strings.Contains(rep.Sidecars[0].Problems[0], "model.safetensors") {
		t.Fatalf("tampered file not caught: %+v", rep.Sidecars[0].Problems)
	}
}

func TestExtraFileInFolderFails(t *testing.T) {
	fx := newFixture(t)
	alice := newKey(t)
	side := signFixture(t, fx, alice)
	os.WriteFile(filepath.Join(fx.dir, "modeling_evil.py"), []byte("import os"), 0o644)
	rep, _ := Evaluate(policyFor(t, 1, alice), fx.dir, nil, []Sidecar{{"alice", side}})
	if rep.Met {
		t.Fatal("unattested extra file was accepted")
	}
}

func TestSignRefusesMismatchedFolder(t *testing.T) {
	fx := newFixture(t)
	os.WriteFile(filepath.Join(fx.dir, "config.json"), []byte("changed"), 0o644)
	if _, err := BuildStatement(SignInput{Key: newKey(t), Manifest: fx.manifest, Dir: fx.dir, Now: testNow}); err == nil {
		t.Fatal("signed a folder that does not match its manifest")
	}
}

func TestEditedPayloadFails(t *testing.T) {
	fx := newFixture(t)
	alice := newKey(t)
	side := signFixture(t, fx, alice)
	var env dsse.Envelope
	json.Unmarshal(side, &env)
	payload := payloadOf(t, side)
	edited := strings.Replace(string(payload), `"attested_at":"2026-12-12T15:04:05Z"`, `"attested_at":"2025-01-01T00:00:00Z"`, 1)
	if edited == string(payload) {
		t.Fatal("test did not edit anything")
	}
	env.Payload = base64.StdEncoding.EncodeToString([]byte(edited))
	data, _ := json.Marshal(env)
	if _, err := ParseSidecar(data); err == nil || !strings.Contains(err.Error(), "signature") {
		t.Fatalf("backdated payload accepted: %v", err)
	}
}

func TestWrongKeyFails(t *testing.T) {
	fx := newFixture(t)
	alice, mallory := newKey(t), newKey(t)
	// Mallory signs a statement that claims to be Alice's.
	st, _ := BuildStatement(SignInput{Key: alice, Manifest: fx.manifest, Now: testNow})
	payload, _ := json.Marshal(st)
	env := mustDSSE(mallory, keyOf(alice), dsse.InTotoPayloadType, payload)
	data, _ := json.Marshal(env)
	if _, err := ParseSidecar(data); err == nil {
		t.Fatal("statement claiming Alice's key verified under Mallory's signature")
	}
	if _, err := Seal(st, mallory); err == nil {
		t.Fatal("Seal signed with a key that is not the statement's attester")
	}
}

func TestMismatchedKeyIDFails(t *testing.T) {
	fx := newFixture(t)
	alice, bob := newKey(t), newKey(t)
	st, _ := BuildStatement(SignInput{Key: alice, Manifest: fx.manifest, Now: testNow})
	payload, _ := json.Marshal(st)
	env := mustDSSE(alice, keyOf(bob), dsse.InTotoPayloadType, payload)
	data, _ := json.Marshal(env)
	if _, err := ParseSidecar(data); err == nil {
		t.Fatal("keyid naming a different key was accepted")
	}
}

func TestUntrustedKeyReportedNotCounted(t *testing.T) {
	fx := newFixture(t)
	alice, stranger := newKey(t), newKey(t)
	rep, _ := Evaluate(policyFor(t, 1, alice), fx.dir, fx.manifest, []Sidecar{{"stranger", signFixture(t, fx, stranger)}})
	r := rep.Sidecars[0]
	if r.Err != nil || r.Statement == nil {
		t.Fatalf("valid sidecar from an unknown key should still be shown: %v", r.Err)
	}
	if r.Trusted || r.Counted || rep.Met {
		t.Fatal("unknown key was counted")
	}
}

func TestTraversalSubjectRefused(t *testing.T) {
	for _, name := range []string{"../x", "a/../../x", "/etc/passwd", `..\x`, "C:/x", "a//b", "./a", "CON", "nul.txt", "a.", "a ", "x\u202egnp.exe", "a\x1bb"} {
		if err := ValidSubjectName(name); err == nil {
			t.Errorf("ValidSubjectName(%q) accepted", name)
		}
	}
	for _, name := range []string{"model.safetensors", "tokenizer/vocab.txt", "a b/c-d_e.json", "configs/console.json"} {
		if err := ValidSubjectName(name); err != nil {
			t.Errorf("ValidSubjectName(%q) refused: %v", name, err)
		}
	}
	// A correctly signed sidecar naming ../x is still refused.
	alice := newKey(t)
	payload := []byte(`{"_type":"https://in-toto.io/Statement/v1","subject":[{"name":"../x","digest":{"sha256":"` + strings.Repeat("0", 64) + `"}}],"predicateType":"https://cribprotocol.com/attestation/v0.1","predicate":{"attester":{"key":"` + keyOf(alice) + `"},"attested_at":"2026-12-12T15:04:05Z","checks":[]}}`)
	if _, err := ParseSidecar(resign(t, alice, payload)); err == nil {
		t.Fatal("signed traversal subject accepted")
	}
}

func TestControlCharsStripped(t *testing.T) {
	got := Clean("ok\x1b[31mred\u202eevil\u200b\x07" + string([]byte{0xff}))
	if strings.ContainsAny(got, "\x1b\u202e\u200b\x07") || strings.Contains(got, "\xff") {
		t.Fatalf("Clean left a control or format character: %q", got)
	}
	if !strings.HasPrefix(got, "ok?[31mred?evil") {
		t.Fatalf("Clean changed printable text: %q", got)
	}
}

func TestDuplicateKeysRefused(t *testing.T) {
	alice := newKey(t)
	base := `{"_type":"https://in-toto.io/Statement/v1","subject":[{"name":"a","digest":{"sha256":"` + strings.Repeat("0", 64) + `"}}],"predicateType":"https://cribprotocol.com/attestation/v0.1","predicate":{"attester":{"key":"` + keyOf(alice) + `"},"attested_at":"2026-12-12T15:04:05Z","checks":[],"note":"first"%s}}`
	if _, err := ParseSidecar(resign(t, alice, []byte(strings.Replace(base, "%s", "", 1)))); err != nil {
		t.Fatalf("control case failed: %v", err)
	}
	for _, extra := range []string{`,"note":"second"`, `,"NOTE":"second"`, `,"Note":"second"`, `,"bogus":1`} {
		if _, err := ParseSidecar(resign(t, alice, []byte(strings.Replace(base, "%s", extra, 1)))); err == nil {
			t.Errorf("payload with %s accepted", extra)
		}
	}
	// Envelope level too.
	side := signFixture(t, newFixture(t), alice)
	dup := strings.Replace(string(side), `"payloadType"`, `"payloadType": "text/plain", "payloadType"`, 1)
	if _, err := ParseSidecar([]byte(dup)); err == nil {
		t.Error("envelope with duplicate payloadType accepted")
	}
}

// Review finding 1: Go fills a field from a key spelled with long s or other case variants,
// while a case-sensitive parser ignores it, so a hostile manifest could show crib different hashes.
func TestManifestCaseVariantsRefused(t *testing.T) {
	h := strings.Repeat("a", 64)
	base := `{"schema_version":"openface.manifest.v1","repo_id":"o/r","files":[{"path":"m.bin","sha256":"` + h + `"%s}]%s,"extra_field_crib_ignores":{"Anything":1}}`
	if _, err := ParseManifest([]byte(fmt.Sprintf(base, "", ""))); err != nil {
		t.Fatalf("control case failed: %v", err)
	}
	for _, tc := range [][2]string{
		{`,"ſha256":"` + strings.Repeat("b", 64) + `"`, ""},
		{`,"ſha256":"` + strings.Repeat("b", 64) + `"`, ""},
		{`,"SHA256":"` + strings.Repeat("b", 64) + `"`, ""},
		{"", `,"fileſ":[{"path":"x","sha256":"` + h + `"}]`},
		{"", `,"Files":[]`},
	} {
		if _, err := ParseManifest([]byte(fmt.Sprintf(base, tc[0], tc[1]))); err == nil {
			t.Errorf("manifest with %s%s accepted", tc[0], tc[1])
		}
	}
}

// Review finding 2: a .git folder must not be skipped silently.
func TestGitFolderRefused(t *testing.T) {
	fx := newFixture(t)
	os.MkdirAll(filepath.Join(fx.dir, "sub", ".git"), 0o755)
	os.WriteFile(filepath.Join(fx.dir, "sub", ".git", "config"), []byte("[core]\nfsmonitor = calc.exe\n"), 0o644)
	if _, err := openFolder(fx.dir); err == nil {
		t.Fatal("folder holding .git was accepted")
	}
}

// Review finding 3: no file is exempt from attestation because of its name.
func TestSidecarNamedFileStillChecked(t *testing.T) {
	fx := newFixture(t)
	alice := newKey(t)
	side := signFixture(t, fx, alice)
	os.WriteFile(filepath.Join(fx.dir, "payload.crib.json"), []byte("anything"), 0o644)
	if rep, _ := Evaluate(policyFor(t, 1, alice), fx.dir, nil, []Sidecar{{"alice", side}}); rep.Met {
		t.Fatal("unattested .crib.json file inside the folder was ignored")
	}
}

// Review finding 4: base64 with line breaks is refused, so one sidecar has one spelling.
func TestBase64LineBreaksRefused(t *testing.T) {
	side := signFixture(t, newFixture(t), newKey(t))
	var env dsse.Envelope
	json.Unmarshal(side, &env)
	env.Payload = env.Payload[:8] + "\r\n" + env.Payload[8:]
	data, _ := json.Marshal(env)
	if _, err := ParseSidecar(data); err == nil {
		t.Fatal("payload with CRLF accepted")
	}
}

// Review finding 6: a lone surrogate escape decodes to U+FFFD in Go and something else elsewhere.
func TestReplacementCharNameRefused(t *testing.T) {
	if err := ValidSubjectName("a�b"); err == nil {
		t.Fatal("name with U+FFFD accepted")
	}
}

// The log entry must not change when the envelope JSON is re-spaced, or one claim could be
// logged as many entries.
func TestPayloadHashIgnoresEnvelopeSpacing(t *testing.T) {
	side := signFixture(t, newFixture(t), newKey(t))
	var env dsse.Envelope
	json.Unmarshal(side, &env)
	compact, _ := json.Marshal(env)
	a, err1 := PayloadHash(side)
	b, err2 := PayloadHash(compact)
	if err1 != nil || err2 != nil || a != b {
		t.Fatalf("payload hash changed with spacing: %v %v", err1, err2)
	}
	rep, _ := Evaluate(policyFor(t, 1, newKey(t)), "", newFixture(t).manifest, []Sidecar{{"s", side}})
	if rep.Sidecars[0].PayloadHash != a {
		t.Fatal("Evaluate did not record the payload hash")
	}
}

func TestPolicyLogLines(t *testing.T) {
	a, w, wk := keyOf(newKey(t)), keyOf(newKey(t)), keyOf(newKey(t))
	p, err := ParsePolicy([]byte(a + "\nlog cribprotocol.com/log/test " + w + "\nwitness wit-1 " + wk + "\n"))
	if err != nil || p.LogOrigin != "cribprotocol.com/log/test" || p.LogKey != w || len(p.Witnesses) != 1 {
		t.Fatalf("log lines not parsed: %+v %v", p, err)
	}
	// The keys are parsed once here, so the log reader never parses the strings again.
	if FormatPublicKey(p.LogPub) != w || FormatPublicKey(p.Witnesses[0].Pub) != wk {
		t.Fatalf("parsed keys do not match the policy text: %x %x", p.LogPub, p.Witnesses[0].Pub)
	}
	for _, bad := range []string{
		a + "\nlog o " + w + "\nlog o2 " + w + "\n",
		a + "\nlog o not-a-key\n",
		a + "\nwitness w1 " + w + "\nwitness w1 " + w + "\n",
		a + "\nwitness w1\n",
	} {
		if _, err := ParsePolicy([]byte(bad)); err == nil {
			t.Errorf("policy accepted %q", bad)
		}
	}
}

func TestManifestDigest(t *testing.T) {
	fx := newFixture(t)
	d := strings.Repeat("e", 64)
	st, err := BuildStatement(SignInput{Key: newKey(t), Manifest: fx.manifest, Now: testNow, ManifestDigest: d})
	if err != nil || st.Predicate.Archive.ManifestDigest != d {
		t.Fatalf("digest not recorded: %v", err)
	}
	if _, err := BuildStatement(SignInput{Key: newKey(t), Dir: fx.dir, Now: testNow, ManifestDigest: d}); err == nil {
		t.Error("digest accepted without a manifest")
	}
	if _, err := BuildStatement(SignInput{Key: newKey(t), Manifest: fx.manifest, Now: testNow, ManifestDigest: "ABC"}); err == nil {
		t.Error("malformed digest accepted")
	}
}

func TestThresholdTwo(t *testing.T) {
	fx := newFixture(t)
	alice, bob := newKey(t), newKey(t)
	both := []Sidecar{{"alice", signFixture(t, fx, alice)}, {"bob", signFixture(t, fx, bob)}}

	rep, _ := Evaluate(policyFor(t, 2, alice, bob), fx.dir, fx.manifest, both)
	if !rep.Met || rep.Counted != 2 {
		t.Fatalf("two trusted attesters did not meet threshold 2: counted %d", rep.Counted)
	}
	rep, _ = Evaluate(policyFor(t, 2, alice, bob), fx.dir, fx.manifest, both[:1])
	if rep.Met {
		t.Fatal("one sidecar met threshold 2")
	}
	// The same attester twice is still one attester.
	rep, _ = Evaluate(policyFor(t, 2, alice, bob), fx.dir, fx.manifest, []Sidecar{both[0], both[0]})
	if rep.Met || !rep.Sidecars[1].Duplicate {
		t.Fatal("one key counted twice")
	}
	// Bob dropped from the policy: his sidecar no longer counts.
	if _, err := ParsePolicy([]byte(keyOf(alice) + "\nthreshold 2\n")); err == nil {
		t.Fatal("threshold larger than key count accepted")
	}
	pol, _ := ParsePolicy([]byte(keyOf(alice) + "\n" + keyOf(newKey(t)) + "\nthreshold 2\n"))
	if rep, _ = Evaluate(pol, fx.dir, fx.manifest, both); rep.Met {
		t.Fatal("removed key still counted")
	}
}

func TestRequireCheck(t *testing.T) {
	fx := newFixture(t)
	alice := newKey(t)
	pol, _ := ParsePolicy([]byte(keyOf(alice) + "\nrequire-check license.read\n"))
	plain := signFixture(t, fx, alice)
	read := signFixture(t, fx, alice, Check{Type: "license.read", Result: ResultPass, Detail: "apache-2.0"})
	failed := signFixture(t, fx, alice, Check{Type: "license.read", Result: ResultFail})
	for name, tc := range map[string]struct {
		data []byte
		want bool
	}{"none": {plain, false}, "pass": {read, true}, "fail": {failed, false}} {
		rep, _ := Evaluate(pol, fx.dir, fx.manifest, []Sidecar{{name, tc.data}})
		if rep.Met != tc.want {
			t.Errorf("%s: met=%v, want %v", name, rep.Met, tc.want)
		}
	}
}

func TestManifestCoverage(t *testing.T) {
	fx := newFixture(t)
	alice := newKey(t)
	side := signFixture(t, fx, alice)
	bigger := *fx.manifest
	bigger.Files = append(append([]ManifestFile{}, fx.manifest.Files...), ManifestFile{Path: "extra.bin", SHA256: strings.Repeat("c", 64)})
	rep, _ := Evaluate(policyFor(t, 1, alice), "", &bigger, []Sidecar{{"alice", side}})
	if rep.Met {
		t.Fatal("sidecar that misses a manifest file met the policy")
	}
	other := *fx.manifest
	other.InfoHashV2 = strings.Repeat("d", 64)
	rep, _ = Evaluate(policyFor(t, 1, alice), "", &other, []Sidecar{{"alice", side}})
	if rep.Met {
		t.Fatal("sidecar for a different infohash met the policy")
	}
}

func TestSymlinkRefused(t *testing.T) {
	fx := newFixture(t)
	outside := filepath.Join(t.TempDir(), "secret.txt")
	os.WriteFile(outside, []byte("secret"), 0o644)
	if err := os.Symlink(outside, filepath.Join(fx.dir, "link.txt")); err != nil {
		t.Skipf("cannot create symlinks here: %v", err)
	}
	if _, err := openFolder(fx.dir); err == nil {
		t.Fatal("folder with a symlink accepted")
	}
}

func TestKeyFileRoundTrip(t *testing.T) {
	p := filepath.Join(t.TempDir(), "a.key")
	pub, err := GenerateKeyFile(p, "")
	if err != nil {
		t.Fatal(err)
	}
	priv, err := ReadKeyFile(p, nil)
	if err != nil || keyOf(priv) != pub {
		t.Fatalf("round trip failed: %v", err)
	}
	if _, err := GenerateKeyFile(p, ""); err == nil {
		t.Fatal("overwrote an existing key file")
	}
}

func TestStatementShape(t *testing.T) {
	// The bytes other tools read: check the in-toto field names survive marshalling.
	fx := newFixture(t)
	payload := payloadOf(t, signFixture(t, fx, newKey(t)))
	for _, want := range []string{`"_type":"https://in-toto.io/Statement/v1"`, `"predicateType":"https://cribprotocol.com/attestation/v0.1"`, `"digest":{"sha256":`} {
		if !strings.Contains(string(payload), want) {
			t.Errorf("payload lacks %s", want)
		}
	}
}

// mustDSSE signs with an in-memory key, which cannot fail.
func mustDSSE(priv ed25519.PrivateKey, keyID, payloadType string, payload []byte) dsse.Envelope {
	env, err := dsse.Sign(priv, keyID, payloadType, payload)
	if err != nil {
		panic(err)
	}
	return env
}
