package attest

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"flag"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/RunTimeAdmin/cribprotocol/dsse"
)

// Test vectors for implementers: testdata/vectors/sidecars holds the exact bytes of each
// sidecar and index.json says what a verifier must conclude. Regenerate with
//
//	go test ./attest -run TestVectors -update-vectors
//
// Ed25519 signatures are deterministic, so regeneration is byte-identical unless the rules move.
var updateVectors = flag.Bool("update-vectors", false, "rewrite testdata/vectors/sidecars")

const vectorDir = "../testdata/vectors/sidecars"

type vectorEntry struct {
	File string `json:"file"`
	// Valid: a v0.1 verifier must accept the sidecar (signature and every statement rule).
	Valid bool `json:"valid"`
	// SignatureValid: the envelope has exactly one signature, and it verifies over the PAE of
	// the decoded payload with the key named in the payload. Rules about JSON strictness,
	// base64 canonical form and statement content are not part of this answer.
	SignatureValid bool   `json:"signature_valid"`
	Attester       string `json:"attester,omitempty"`
	PayloadSHA256  string `json:"payload_sha256,omitempty"`
	Tests          string `json:"tests"`
}

type vectorIndex struct {
	About   string        `json:"about"`
	Keys    []string      `json:"keys"`
	Vectors []vectorEntry `json:"vectors"`
}

// vecKey derives a published test key. Never use these anywhere real: anyone can derive them.
func vecKey(name string) ed25519.PrivateKey {
	seed := sha256.Sum256([]byte("crib test vector key " + name))
	return ed25519.NewKeyFromSeed(seed[:])
}

func vecStatement(key ed25519.PrivateKey, full bool) []byte {
	st := Statement{
		Type:          StatementType,
		PredicateType: PredicateType,
		Subject: []Subject{
			{Name: "config.json", Digest: map[string]string{"sha256": strings.Repeat("1", 64)}},
		},
		Predicate: Predicate{
			Attester:   Attester{Key: FormatPublicKey(key.Public().(ed25519.PublicKey))},
			AttestedAt: "2026-12-12T15:04:05Z",
			Checks:     []Check{},
		},
	}
	if full {
		st.Subject = append(st.Subject, Subject{Name: "weights/model.safetensors", Digest: map[string]string{"sha256": strings.Repeat("2", 64)}})
		st.Predicate.Attester.NameHint = "alice"
		st.Predicate.Archive = &Archive{Kind: "openface", RepoID: "org/model", Revision: strings.Repeat("a", 40),
			InfoHashV2: strings.Repeat("b", 64), ManifestDigest: strings.Repeat("c", 64)}
		st.Predicate.Checks = []Check{
			{Type: "hashes.recomputed", Result: ResultPass, Tool: "crib 0.1.0", Detail: "2 of 2 files match the manifest"},
			{Type: "license.read", Result: ResultPass, Detail: "apache-2.0"},
		}
		st.Predicate.Note = "test vector"
	}
	b, err := json.Marshal(st)
	if err != nil {
		panic(err)
	}
	return b
}

func vecEnvelope(env dsse.Envelope) string {
	b, err := json.MarshalIndent(env, "", "  ")
	if err != nil {
		panic(err)
	}
	return string(b) + "\n"
}

type vecCase struct {
	name, tests string
	valid, sig  bool
	make        func() string
}

func vectorCases() []vecCase {
	alice, bob := vecKey("alice"), vecKey("bob")
	aliceKey := FormatPublicKey(alice.Public().(ed25519.PublicKey))
	bobKey := FormatPublicKey(bob.Public().(ed25519.PublicKey))
	full := vecStatement(alice, true)

	// signed: sign payload as-is (after edit) with alice's key and alice's keyid.
	signed := func(payload string) string {
		return vecEnvelope(dsse.Sign(alice, aliceKey, dsse.InTotoPayloadType, []byte(payload)))
	}
	// edit: a statement that breaks one rule, correctly signed, so only that rule fails.
	edit := func(old, new string) func() string {
		return func() string {
			s := string(full)
			if !strings.Contains(s, old) {
				panic("vector edit target missing: " + old)
			}
			return signed(strings.Replace(s, old, new, 1))
		}
	}
	good := signed(string(full))
	envEdit := func(old, new string) func() string {
		return func() string {
			if !strings.Contains(good, old) {
				panic("vector envelope edit target missing: " + old)
			}
			return strings.Replace(good, old, new, 1)
		}
	}
	env := dsse.Sign(alice, aliceKey, dsse.InTotoPayloadType, full)

	return []vecCase{
		{"good-minimal", "one subject, no checks", true, true, func() string { return signed(string(vecStatement(alice, false))) }},
		{"good-full", "two subjects, archive with manifest digest, checks, name hint and note", true, true, func() string { return good }},
		{"good-compact", "same claim as good-full with the envelope JSON on one line: same payload_sha256", true, true, func() string {
			b, _ := json.Marshal(env)
			return string(b)
		}},
		{"good-no-keyid", "keyid is optional", true, true, func() string {
			e := env
			e.Signatures = []dsse.Signature{{Sig: env.Signatures[0].Sig}}
			return vecEnvelope(e)
		}},

		// Signature good, statement breaks a rule.
		{"subject-traversal", "subject name with a .. segment", false, true, edit(`"config.json"`, `"../config.json"`)},
		{"subject-absolute", "subject name starting with /", false, true, edit(`"config.json"`, `"/config.json"`)},
		{"subject-backslash", "subject name with a backslash", false, true, edit(`"config.json"`, `"dir\\config.json"`)},
		{"subject-drive", "subject name with a drive letter", false, true, edit(`"config.json"`, `"C:config.json"`)},
		{"subject-reserved", "subject name that is a Windows device", false, true, edit(`"config.json"`, `"con.json"`)},
		{"subject-trailing-dot", "subject segment ending in a dot", false, true, edit(`"config.json"`, `"config.json."`)},
		{"subject-replacement-char", "subject name with U+FFFD", false, true, edit(`"config.json"`, `"config�.json"`)},
		{"subject-bidi", "subject name with U+202E", false, true, edit(`"config.json"`, "\"config\u202e.json\"")},
		{"subject-case-duplicate", "two subjects whose names differ only by case", false, true, edit(`"weights/model.safetensors"`, `"Config.json"`)},
		{"subject-reserved-superscript", "subject name that is a Windows device spelled with a superscript digit", false, true, edit(`"config.json"`, `"com¹.json"`)},
		{"attester-key-small-order", "attester key is the identity point; signature R=identity, S=0 verifies for any message", false, true, func() string {
			id := "ed25519:01" + strings.Repeat("00", 31)
			payload := strings.Replace(string(full), aliceKey, id, 1)
			sig := make([]byte, 64)
			sig[0] = 1
			return vecEnvelope(dsse.Envelope{PayloadType: dsse.InTotoPayloadType,
				Payload:    base64.StdEncoding.EncodeToString([]byte(payload)),
				Signatures: []dsse.Signature{{KeyID: id, Sig: base64.StdEncoding.EncodeToString(sig)}}})
		}},
		{"subject-duplicate", "two subjects with the same name", false, true, edit(`"weights/model.safetensors"`, `"config.json"`)},
		{"subject-none", "empty subject list", false, true, func() string {
			s := string(vecStatement(alice, false))
			i, j := strings.Index(s, `"subject":[`), strings.Index(s, `],"predicateType"`)
			return signed(s[:i] + `"subject":[` + s[j:])
		}},
		{"digest-uppercase", "sha256 in uppercase hex", false, true, edit(strings.Repeat("1", 63)+`"`, strings.Repeat("1", 62)+`A"`)},
		{"digest-short", "sha256 of 63 hex digits", false, true, edit(strings.Repeat("1", 64)+`"`, strings.Repeat("1", 63)+`"`)},
		{"digest-second-algorithm", "a second digest algorithm next to sha256", false, true,
			edit(`{"sha256":"`+strings.Repeat("1", 64)+`"}`, `{"sha256":"`+strings.Repeat("1", 64)+`","sha512":"00"}`)},
		{"attester-key-uppercase", "attester key in uppercase hex (the signature itself is good)", false, true,
			edit(aliceKey, "ed25519:"+strings.ToUpper(strings.TrimPrefix(aliceKey, "ed25519:")))},
		{"attested-at-offset", "attested_at with +00:00 instead of Z", false, true, edit(`"2026-12-12T15:04:05Z"`, `"2026-12-12T15:04:05+00:00"`)},
		{"wrong-statement-type", "_type is not in-toto Statement v1", false, true, edit(StatementType, "https://in-toto.io/Statement/v0.1")},
		{"wrong-predicate-type", "predicateType is not Crib v0.1", false, true, edit(PredicateType, "https://cribprotocol.com/attestation/v0.2")},
		{"check-result-uppercase", "check result PASS instead of pass", false, true, edit(`"result":"pass"`, `"result":"PASS"`)},
		{"check-duplicate-type", "the same check type twice", false, true, edit(`"type":"license.read"`, `"type":"hashes.recomputed"`)},
		{"check-bad-type", "check type with a capital letter", false, true, edit(`"type":"license.read"`, `"type":"License.read"`)},
		{"statement-unknown-key", "a key v0.1 does not define, inside the predicate", false, true, edit(`"note":`, `"extra":1,"note":`)},
		{"statement-duplicate-key", "_type appears twice", false, true, edit(`"_type":`, `"_type":"x","_type":`)},
		{"statement-case-variant-key", "a key that differs from a known key only by case", false, true, edit(`"note":`, `"NOTE":"x","note":`)},
		{"statement-long-s-key", "a key that case-folds to a known key (U+017F)", false, true, edit(`"note":`, `"ſubject":[],"note":`)},
		{"statement-trailing-data", "JSON after the statement", false, true, func() string { return signed(string(full) + ` {}`) }},
		{"statement-invalid-utf8", "invalid UTF-8 in the note", false, true, edit(`"test vector"`, "\"test \xff vector\"")},
		{"statement-too-deep", "nesting deeper than 32", false, true, edit(`"note":"test vector"`, `"note":`+strings.Repeat("[", 40)+strings.Repeat("]", 40))},

		// Envelope problems.
		{"sig-flipped", "one bit of the signature flipped", false, false, func() string {
			sig, _ := base64.StdEncoding.DecodeString(env.Signatures[0].Sig)
			sig[10] ^= 1
			e := env
			e.Signatures = []dsse.Signature{{KeyID: aliceKey, Sig: base64.StdEncoding.EncodeToString(sig)}}
			return vecEnvelope(e)
		}},
		{"payload-swapped", "good-minimal's payload under good-full's signature", false, false, func() string {
			e := env
			e.Payload = base64.StdEncoding.EncodeToString(vecStatement(alice, false))
			return vecEnvelope(e)
		}},
		{"wrong-signer", "statement names alice, bob signed it", false, false, func() string {
			return vecEnvelope(dsse.Sign(bob, aliceKey, dsse.InTotoPayloadType, full))
		}},
		{"keyid-mismatch", "keyid names bob, statement and signature are alice's", false, true, func() string {
			e := env
			e.Signatures = []dsse.Signature{{KeyID: bobKey, Sig: env.Signatures[0].Sig}}
			return vecEnvelope(e)
		}},
		{"two-signatures", "the same signature twice", false, false, func() string {
			e := env
			e.Signatures = []dsse.Signature{env.Signatures[0], env.Signatures[0]}
			return vecEnvelope(e)
		}},
		{"no-signatures", "empty signature list", false, false, func() string {
			e := env
			e.Signatures = []dsse.Signature{}
			return vecEnvelope(e)
		}},
		{"payload-type-json", "payloadType application/json, signed as such", false, true, func() string {
			return vecEnvelope(dsse.Sign(alice, aliceKey, "application/json", full))
		}},
		{"base64-line-break", "a line break inside the payload base64", false, false, func() string {
			p := env.Payload
			return strings.Replace(good, p, p[:40]+`\n`+p[40:], 1)
		}},
		{"base64-noncanonical-sig", "signature base64 with nonzero padding bits (decodes to the same bytes in lenient decoders)", false, true, func() string {
			s := env.Signatures[0].Sig // 64 bytes: ends in one data char carrying 2 bits, then ==
			const alpha = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
			i := len(s) - 3
			bad := s[:i] + string(alpha[strings.IndexByte(alpha, s[i])|1]) + s[i+1:]
			return strings.Replace(good, s, bad, 1)
		}},
		{"base64-url-alphabet", "signature in base64url instead of standard base64", false, false, func() string {
			s := env.Signatures[0].Sig
			sig, _ := base64.StdEncoding.DecodeString(s)
			u := base64.URLEncoding.EncodeToString(sig)
			if u == s {
				panic("vector base64-url-alphabet: this signature is spelled the same in both alphabets")
			}
			return strings.Replace(good, s, u, 1)
		}},
		{"envelope-unknown-key", "a top-level key DSSE does not define", false, true, envEdit(`"payloadType"`, `"extra": 1,
  "payloadType"`)},
		{"envelope-duplicate-payload", "payload key twice, the second one is good-minimal's (lenient parsers read the last)", false, false, func() string {
			return strings.Replace(good, `"signatures"`, `"payload": "`+base64.StdEncoding.EncodeToString(vecStatement(alice, false))+`",
  "signatures"`, 1)
		}},
		{"envelope-trailing-data", "JSON after the envelope", false, true, func() string { return good + "{}\n" }},
	}
}

func TestVectors(t *testing.T) {
	cases := vectorCases()
	if *updateVectors {
		if err := os.RemoveAll(vectorDir); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(vectorDir, 0o755); err != nil {
			t.Fatal(err)
		}
		idx := vectorIndex{
			About: "Crib v0.1 sidecar test vectors. Each file is exact bytes. Test keys are derived as " +
				"Ed25519 seed = SHA-256(\"crib test vector key \" + name); anyone can derive them, so never trust them.",
		}
		for _, n := range []string{"alice", "bob"} {
			idx.Keys = append(idx.Keys, n+" "+FormatPublicKey(vecKey(n).Public().(ed25519.PublicKey)))
		}
		for _, c := range cases {
			data := c.make()
			e := vectorEntry{File: c.name + ".crib.json", Valid: c.valid, SignatureValid: c.sig, Tests: c.tests}
			if c.valid {
				st, err := ParseSidecar([]byte(data))
				if err != nil {
					t.Fatalf("%s: %v", c.name, err)
				}
				h, _ := PayloadHash([]byte(data))
				e.Attester, e.PayloadSHA256 = st.Predicate.Attester.Key, hex.EncodeToString(h[:])
			}
			if err := os.WriteFile(filepath.Join(vectorDir, e.File), []byte(data), 0o644); err != nil {
				t.Fatal(err)
			}
			idx.Vectors = append(idx.Vectors, e)
		}
		b, _ := json.MarshalIndent(idx, "", "  ")
		if err := os.WriteFile(filepath.Join(vectorDir, "..", "sidecars.json"), append(b, '\n'), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	raw, err := os.ReadFile(filepath.Join(vectorDir, "..", "sidecars.json"))
	if err != nil {
		t.Fatalf("%v (run with -update-vectors once)", err)
	}
	var idx vectorIndex
	if err := json.Unmarshal(raw, &idx); err != nil {
		t.Fatal(err)
	}
	files, _ := os.ReadDir(vectorDir)
	if len(files) != len(idx.Vectors) || len(idx.Vectors) != len(cases) {
		t.Fatalf("%d files, %d index entries, %d cases", len(files), len(idx.Vectors), len(cases))
	}
	for i, v := range idx.Vectors {
		data, err := os.ReadFile(filepath.Join(vectorDir, v.File))
		if err != nil {
			t.Fatal(err)
		}
		if want := cases[i].make(); !bytes.Equal(data, []byte(want)) {
			t.Errorf("%s: file differs from what the generator makes now", v.File)
		}
		st, err := ParseSidecar(data)
		if (err == nil) != v.Valid {
			t.Errorf("%s: valid=%v but ParseSidecar error = %v", v.File, v.Valid, err)
			continue
		}
		if v.Valid {
			h, _ := PayloadHash(data)
			if st.Predicate.Attester.Key != v.Attester || hex.EncodeToString(h[:]) != v.PayloadSHA256 {
				t.Errorf("%s: attester or payload hash differs from the index", v.File)
			}
		}
	}
}

const withdrawalDir = "../testdata/vectors/withdrawals"

func withdrawalCases() []vecCase {
	alice, bob := vecKey("alice"), vecKey("bob")
	aliceKey := FormatPublicKey(alice.Public().(ed25519.PublicKey))
	goodFull, _ := PayloadHash([]byte(vectorCases()[1].make()))
	seal := func(w Withdrawal, priv ed25519.PrivateKey, payloadType string) string {
		w.Type = WithdrawalType
		payload, err := json.Marshal(w)
		if err != nil {
			panic(err)
		}
		return vecEnvelope(dsse.Sign(priv, w.Key, payloadType, payload))
	}
	named := Withdrawal{Key: aliceKey, WithdrawnAt: "2026-12-13T09:00:00Z", Sidecars: []string{hex.EncodeToString(goodFull[:])},
		Reason: "the licence check was wrong"}
	return []vecCase{
		{"good-named", "alice withdraws the sidecar vector good-full by its payload_sha256", true, true, func() string {
			return seal(named, alice, WithdrawalPayloadType)
		}},
		{"good-all-by-key", "alice withdraws every sidecar her key signed", true, true, func() string {
			return seal(Withdrawal{Key: aliceKey, WithdrawnAt: "2026-12-13T09:00:00Z", AllByKey: true, Reason: "key lost"}, alice, WithdrawalPayloadType)
		}},
		{"both-named-and-all", "names sidecars and sets all_by_key", false, true, func() string {
			w := named
			w.AllByKey = true
			return seal(w, alice, WithdrawalPayloadType)
		}},
		{"in-toto-payload-type", "a withdrawal under the sidecar payload type", false, true, func() string {
			return seal(named, alice, dsse.InTotoPayloadType)
		}},
		{"wrong-signer", "names alice's key, signed by bob", false, false, func() string {
			return seal(named, bob, WithdrawalPayloadType)
		}},
	}
}

func TestWithdrawalVectors(t *testing.T) {
	cases := withdrawalCases()
	index := filepath.Join(withdrawalDir, "..", "withdrawals.json")
	if *updateVectors {
		os.RemoveAll(withdrawalDir)
		if err := os.MkdirAll(withdrawalDir, 0o755); err != nil {
			t.Fatal(err)
		}
		idx := vectorIndex{About: "Crib v0.1 withdrawal test vectors, keys as in sidecars.json. valid: a verifier must accept it as a withdrawal."}
		for _, c := range cases {
			data := c.make()
			e := vectorEntry{File: c.name + ".crib.json", Valid: c.valid, SignatureValid: c.sig, Tests: c.tests}
			if c.valid {
				w, err := ParseWithdrawal([]byte(data))
				if err != nil {
					t.Fatalf("%s: %v", c.name, err)
				}
				h, _ := PayloadHash([]byte(data))
				e.Attester, e.PayloadSHA256 = w.Key, hex.EncodeToString(h[:])
			}
			if err := os.WriteFile(filepath.Join(withdrawalDir, e.File), []byte(data), 0o644); err != nil {
				t.Fatal(err)
			}
			idx.Vectors = append(idx.Vectors, e)
		}
		b, _ := json.MarshalIndent(idx, "", "  ")
		if err := os.WriteFile(index, append(b, '\n'), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	raw, err := os.ReadFile(index)
	if err != nil {
		t.Fatalf("%v (run with -update-vectors once)", err)
	}
	var idx vectorIndex
	if err := json.Unmarshal(raw, &idx); err != nil || len(idx.Vectors) != len(cases) {
		t.Fatalf("index: %v, %d entries", err, len(idx.Vectors))
	}
	for i, v := range idx.Vectors {
		data, err := os.ReadFile(filepath.Join(withdrawalDir, v.File))
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(data, []byte(cases[i].make())) {
			t.Errorf("%s: file differs from what the generator makes now", v.File)
		}
		if _, err := ParseWithdrawal(data); (err == nil) != v.Valid {
			t.Errorf("%s: valid=%v but ParseWithdrawal error = %v", v.File, v.Valid, err)
		}
		if _, err := ParseSidecar(data); err == nil {
			t.Errorf("%s: parsed as a sidecar", v.File)
		}
	}
}
