package attest

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

// Policy vectors: sidecars by several attesters over one manifest, and policies with the
// outcome a verifier must reach for each (section 5). Regenerate with
//
//	go test ./attest -run TestPolicyVectors -update-vectors
const policyVectorDir = "../testdata/vectors/policy"

type policySidecar struct {
	name, key string
	checks    []Check
	otherHash bool // sign a manifest whose second file has a different hash
}

type policyCase struct {
	Name     string   `json:"name"`
	Policy   string   `json:"policy"`
	Sidecars []string `json:"sidecars"` // nil: the case only checks whether the policy parses
	// PolicyValid: a v0.1 verifier must accept the policy file.
	PolicyValid bool `json:"policy_valid"`
	// Counted: the names (from keys) of the attesters whose sidecars count; Met: whether the
	// policy is met. Only for valid policies with sidecars.
	Counted []string `json:"counted,omitzero"`
	Met     *bool    `json:"met,omitempty"`
	Tests   string   `json:"tests"`
}

type policyIndex struct {
	About    string            `json:"about"`
	Keys     map[string]string `json:"keys"`
	Manifest string            `json:"manifest"`
	Cases    []policyCase      `json:"cases"`
}

var policyVecNow = time.Date(2026, 12, 11, 12, 0, 0, 0, time.UTC)

func policyManifest(otherHash bool) *Manifest {
	second := strings.Repeat("2", 64)
	if otherHash {
		second = strings.Repeat("3", 64)
	}
	return &Manifest{
		SchemaVersion: "openface.manifest.v1",
		RepoID:        "org/model",
		Revision:      strings.Repeat("a", 40),
		Files: []ManifestFile{
			{Path: "config.json", SHA256: strings.Repeat("1", 64)},
			{Path: "weights/model.safetensors", SHA256: second},
		},
	}
}

func policySidecars() []policySidecar {
	pass := func(t string) Check { return Check{Type: t, Result: ResultPass} }
	return []policySidecar{
		{name: "alice-plain", key: "alice"},
		{name: "alice-licence-pass", key: "alice", checks: []Check{pass("license.read")}},
		{name: "bob-licence-pass", key: "bob", checks: []Check{pass("license.read"), pass("pickle.scanned")}},
		{name: "carol-one-fail", key: "carol", checks: []Check{pass("license.read"), {Type: "pickle.scanned", Result: ResultFail}}},
		{name: "dave-licence-skipped", key: "dave", checks: []Check{{Type: "license.read", Result: ResultSkipped}}},
		{name: "erin-other-files", key: "erin", checks: []Check{pass("license.read")}, otherHash: true},
		{name: "frank-unknown-check", key: "frank", checks: []Check{pass("license.read"), pass("lab.custom")}},
	}
}

var policyKeyNames = []string{"alice", "bob", "carol", "dave", "erin", "frank", "log", "witness1", "witness2"}

func policyKey(name string) string {
	return FormatPublicKey(vecKey("policy " + name).Public().(ed25519.PublicKey))
}

func policyCases() []policyCase {
	k := policyKey
	yes, no := true, false
	ev := func(name, tests, policy string, sidecars, counted []string, met bool) policyCase {
		m := no
		if met {
			m = yes
		}
		if counted == nil {
			counted = []string{}
		}
		return policyCase{Name: name, Tests: tests, Policy: policy, Sidecars: sidecars, PolicyValid: true, Counted: counted, Met: &m}
	}
	parse := func(name, tests, policy string, valid bool) policyCase {
		return policyCase{Name: name, Tests: tests, Policy: policy, PolicyValid: valid}
	}
	logLines := "log cribprotocol.com/log/x " + k("log") + "\nwitness w1 " + k("witness1") + "\nwitness w2 " + k("witness2") + "\n"
	return []policyCase{
		ev("one-key", "a trusted key with no checks meets threshold 1",
			k("alice")+" alice\n", []string{"alice-plain"}, []string{"alice"}, true),
		ev("untrusted-ignored", "a sidecar whose key is not in the policy does not count",
			k("bob")+"\n", []string{"alice-plain"}, nil, false),
		ev("key-counts-once", "two sidecars by one key count once toward the threshold",
			k("alice")+"\n"+k("bob")+"\nthreshold 2\n", []string{"alice-plain", "alice-licence-pass"}, []string{"alice"}, false),
		ev("threshold-two", "two distinct trusted keys meet threshold 2",
			k("alice")+"\n"+k("bob")+"\nthreshold 2\n", []string{"alice-plain", "bob-licence-pass"}, []string{"alice", "bob"}, true),
		ev("require-check", "only sidecars reporting pass for every required check count",
			k("alice")+"\n"+k("bob")+"\nrequire-check license.read\nrequire-check pickle.scanned\n",
			[]string{"alice-plain", "alice-licence-pass", "bob-licence-pass"}, []string{"bob"}, true),
		ev("require-check-one-of-two", "a key counts if any one of its sidecars passes the requirements",
			k("alice")+"\nrequire-check license.read\n", []string{"alice-plain", "alice-licence-pass"}, []string{"alice"}, true),
		ev("skipped-is-not-pass", "skipped does not satisfy a required check",
			k("dave")+"\nrequire-check license.read\n", []string{"dave-licence-skipped"}, nil, false),
		ev("skipped-not-required", "a skipped check that is not required does not stop a sidecar counting",
			k("dave")+"\n", []string{"dave-licence-skipped"}, []string{"dave"}, true),
		ev("fail-never-counts", "a sidecar reporting fail for any check never counts, required or not",
			k("carol")+"\n", []string{"carol-one-fail"}, nil, false),
		ev("files-differ", "a sidecar whose subjects differ from the manifest does not count",
			k("erin")+"\n", []string{"erin-other-files"}, nil, false),
		ev("unknown-check-ignored", "an unknown check type passing is shown but changes nothing",
			k("frank")+"\nrequire-check license.read\n", []string{"frank-unknown-check"}, []string{"frank"}, true),
		ev("comments-and-labels", "comments, blank lines and labels are ignored; labels may have spaces",
			"# trusted attesters\n\n  "+k("alice")+"   Alice Example Lab   # inline\n\t"+k("bob")+"\nthreshold 2 # both\n",
			[]string{"alice-plain", "bob-licence-pass", "carol-one-fail"}, []string{"alice", "bob"}, true),
		ev("log-lines-parse", "log, witness and log-fresh lines do not change counting without a log",
			k("alice")+"\n"+logLines+"log-fresh 2 24h\n", []string{"alice-plain"}, []string{"alice"}, true),

		parse("no-keys", "a policy must list at least one key", "threshold 1\n", false),
		parse("threshold-over-keys", "threshold may not exceed the number of keys", k("alice")+"\nthreshold 2\n", false),
		parse("threshold-zero", "threshold must be 1 or more", k("alice")+"\nthreshold 0\n", false),
		parse("threshold-not-decimal", "threshold must be a whole number", k("alice")+"\nthreshold two\n", false),
		parse("key-twice", "a key may be listed once", k("alice")+" a\n"+k("alice")+" b\n", false),
		parse("key-uppercase", "keys are lowercase hex", strings.ToUpper(k("alice")[:8])+k("alice")[8:]+"\n"+strings.Replace(k("bob"), k("bob")[8:], strings.ToUpper(k("bob")[8:]), 1)+"\n", false),
		parse("key-small-order", "a small-order key is refused (anyone could sign as it)", "ed25519:01"+strings.Repeat("0", 62)+"\n", false),
		parse("key-noncanonical", "a non-canonical point encoding is refused", "ed25519:edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f\n", false),
		parse("unknown-directive", "an unknown line is refused", k("alice")+"\ntrust everyone\n", false),
		parse("require-unknown-check", "require-check takes only a known check type", k("alice")+"\nrequire-check lab.custom\n", false),
		parse("two-log-lines", "at most one log line", k("alice")+"\nlog a "+k("log")+"\nlog b "+k("witness1")+"\n", false),
		parse("witness-name-twice", "a witness name may be listed once", k("alice")+"\n"+logLines+"witness w1 "+k("bob")+"\n", false),
		parse("witness-key-twice", "one key under two witness names is refused", k("alice")+"\n"+logLines+"witness w3 "+k("witness1")+"\n", false),
		parse("witness-name-plus", "a witness name follows the signed-note name rule: no '+'",
			k("alice")+"\n"+logLines+"witness w+3 "+k("bob")+"\n", false),
		parse("witness-name-invisible", "a witness name with a zero-width space is refused, not left to never match",
			k("alice")+"\n"+logLines+"witness w\u200b3 "+k("bob")+"\n", false),
		parse("threshold-twice", "a second threshold line is refused, not left to replace the first",
			k("alice")+"\n"+k("bob")+"\nthreshold 2\nthreshold 1\n", false),
		parse("witness-without-log", "witness lines with no log line are refused, not left unused",
			k("alice")+"\nwitness w1 "+k("witness1")+"\n", false),
		parse("log-origin-control", "a log origin follows the same name rule: no control characters",
			k("alice")+"\nlog cribprotocol.com/log/\x01x "+k("log")+"\n", false),
		parse("witness-is-log-key", "a witness may not have the log's key", k("alice")+"\n"+logLines+"witness w3 "+k("log")+"\n", false),
		parse("log-fresh-too-many", "log-fresh N needs at least N witnesses", k("alice")+"\n"+logLines+"log-fresh 3 24h\n", false),
		parse("log-fresh-no-log", "log-fresh needs a log line", k("alice")+"\nwitness w1 "+k("witness1")+"\nlog-fresh 1 24h\n", false),
		parse("log-fresh-bad-age", "max-age must be a positive duration", k("alice")+"\n"+logLines+"log-fresh 1 0s\n", false),
		parse("log-fresh-compound-age", "max-age may combine units", k("alice")+"\n"+logLines+"log-fresh 1 1h30m\n", true),
		parse("require-log-without-fresh", "require-log needs a log-fresh line", k("alice")+"\n"+logLines+"require-log\n", false),
		parse("require-log-with-fresh", "require-log with log-fresh parses", k("alice")+"\n"+logLines+"log-fresh 1 24h\nrequire-log\n", true),
	}
}

func makePolicySidecar(t *testing.T, s policySidecar) []byte {
	t.Helper()
	priv := vecKey("policy " + s.key)
	checks := s.checks
	if checks == nil {
		checks = []Check{}
	}
	st, err := BuildStatement(SignInput{Key: priv, Manifest: policyManifest(s.otherHash), Checks: checks, Now: policyVecNow})
	if err != nil {
		t.Fatalf("%s: %v", s.name, err)
	}
	data, err := Seal(st, priv)
	if err != nil {
		t.Fatalf("%s: %v", s.name, err)
	}
	return data
}

func TestPolicyVectors(t *testing.T) {
	idx := policyIndex{
		About: "Crib v0.1 policy vectors (section 5). Each case gives a policy file and, for evaluation cases, the sidecar " +
			"files to evaluate against the manifest, with no folder and no log. Keys are derived as Ed25519 seed = " +
			"SHA-256(\"crib test vector key policy \" + name); anyone can derive them, so never trust them.",
		Keys:     map[string]string{},
		Manifest: "manifest.json",
		Cases:    policyCases(),
	}
	for _, n := range policyKeyNames {
		idx.Keys[n] = policyKey(n)
	}
	manifest, _ := json.MarshalIndent(policyManifest(false), "", "  ")
	manifest = append(manifest, '\n')
	files := map[string][]byte{"manifest.json": manifest}
	for _, s := range policySidecars() {
		files[s.name+".crib.json"] = makePolicySidecar(t, s)
	}
	index, _ := json.MarshalIndent(idx, "", "  ")
	index = append(index, '\n')

	if *updateVectors {
		if err := os.RemoveAll(policyVectorDir); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(policyVectorDir, 0o755); err != nil {
			t.Fatal(err)
		}
		for name, data := range files {
			if err := os.WriteFile(filepath.Join(policyVectorDir, name), data, 0o644); err != nil {
				t.Fatal(err)
			}
		}
		if err := os.WriteFile(policyVectorDir+".json", index, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	got, err := os.ReadFile(policyVectorDir + ".json")
	if err != nil {
		t.Fatalf("%v (run with -update-vectors once)", err)
	}
	if !bytes.Equal(got, index) {
		t.Error("policy.json differs from what the generator makes now")
	}
	onDisk, _ := os.ReadDir(policyVectorDir)
	if len(onDisk) != len(files) {
		t.Errorf("%d files in %s, want %d", len(onDisk), policyVectorDir, len(files))
	}
	for name, data := range files {
		if got, err := os.ReadFile(filepath.Join(policyVectorDir, name)); err != nil || !bytes.Equal(got, data) {
			t.Errorf("%s differs from what the generator makes now", name)
		}
	}

	// The expected answers are written by hand above; check this implementation reaches them.
	m, err := ParseManifest(manifest)
	if err != nil {
		t.Fatal(err)
	}
	keyName := map[string]string{}
	for n, key := range idx.Keys {
		keyName[key] = n
	}
	for _, c := range idx.Cases {
		p, err := ParsePolicy([]byte(c.Policy))
		if (err == nil) != c.PolicyValid {
			t.Errorf("%s: policy_valid %v, ParsePolicy says %v", c.Name, c.PolicyValid, err)
			continue
		}
		if c.Sidecars == nil || err != nil {
			continue
		}
		var scs []Sidecar
		for _, f := range c.Sidecars {
			scs = append(scs, Sidecar{Name: f, Data: files[f+".crib.json"]})
		}
		rep, err := Evaluate(p, "", m, scs)
		if err != nil {
			t.Fatalf("%s: %v", c.Name, err)
		}
		var counted []string
		for _, r := range rep.Sidecars {
			if r.Err != nil {
				t.Fatalf("%s: %s: %v", c.Name, r.Name, r.Err)
			}
			if r.Counted {
				counted = append(counted, keyName[r.Statement.Predicate.Attester.Key])
			}
		}
		slices.Sort(counted)
		if counted == nil {
			counted = []string{}
		}
		if !slices.Equal(counted, c.Counted) || rep.Met != *c.Met {
			t.Errorf("%s: counted %v met %v, want %v met %v", c.Name, counted, rep.Met, c.Counted, *c.Met)
		}
	}
}
