package attest

import (
	"encoding/hex"
	"strings"
	"testing"
	"unicode"
	"unicode/utf8"
)

// Run one target at a time, for example:
//   go test ./attest -run '^$' -fuzz FuzzParseSidecar -fuzztime 60s
// Plain `go test` runs only the seeds.

// FuzzParseSidecar mutates a valid sidecar. Whatever the parser accepts must carry the same
// signed payload as the original: no mutation may change what was signed and still verify.
func FuzzParseSidecar(f *testing.F) {
	// Deterministic: fuzz workers are separate processes that each rerun this setup, so a
	// random key would give each worker a different "original".
	good := []byte(vectorCases()[1].make()) // good-full
	want, err := PayloadHash(good)
	if err != nil {
		f.Fatal(err)
	}
	f.Add(good)
	f.Add([]byte(`{"payloadType":"","payload":"","signatures":[]}`))
	f.Add([]byte(`{}`))
	f.Fuzz(func(t *testing.T, data []byte) {
		st, err := ParseSidecar(data)
		if err != nil {
			return
		}
		got, err := PayloadHash(data)
		if err != nil {
			t.Fatalf("accepted sidecar has no payload hash: %v", err)
		}
		if got != want {
			t.Fatalf("a mutated sidecar verified with a different payload")
		}
		if err := st.Validate(); err != nil {
			t.Fatalf("accepted statement fails Validate: %v", err)
		}
	})
}

// FuzzParseManifest: every accepted file entry must be a safe subject with a lowercase
// SHA-256, and no path may appear twice.
func FuzzParseManifest(f *testing.F) {
	f.Add([]byte(`{"schema_version":"openface.manifest.v1","repo_id":"o/r","revision":"` + strings.Repeat("a", 40) +
		`","files":[{"path":"a.bin","sha256":"` + strings.Repeat("0", 64) + `"}]}`))
	f.Add([]byte(`{"files":[{"path":"../x","sha256":""}],"FILES":[]}`))
	f.Fuzz(func(t *testing.T, data []byte) {
		m, err := ParseManifest(data)
		if err != nil {
			return
		}
		seen := map[string]bool{}
		for _, file := range m.Files {
			if err := ValidSubjectName(file.Path); err != nil {
				t.Fatalf("accepted unsafe path %q: %v", file.Path, err)
			}
			if b, err := hex.DecodeString(file.SHA256); err != nil || len(b) != 32 || file.SHA256 != strings.ToLower(file.SHA256) {
				t.Fatalf("accepted bad sha256 %q", file.SHA256)
			}
			if seen[file.Path] {
				t.Fatalf("accepted duplicate path %q", file.Path)
			}
			seen[file.Path] = true
		}
	})
}

// FuzzParsePolicy: an accepted policy has a usable threshold and only canonical keys.
func FuzzParsePolicy(f *testing.F) {
	k := "ed25519:" + strings.Repeat("ab", 32)
	f.Add([]byte(k + " alice\nthreshold 1\nrequire-check hashes.recomputed\n"))
	f.Add([]byte("log o " + k + "\nwitness w " + k + "\n"))
	f.Fuzz(func(t *testing.T, data []byte) {
		p, err := ParsePolicy(data)
		if err != nil {
			return
		}
		if p.Threshold < 1 || p.Threshold > len(p.Keys) {
			t.Fatalf("threshold %d with %d keys", p.Threshold, len(p.Keys))
		}
		for key := range p.Keys {
			if _, err := ParsePublicKey(key); err != nil {
				t.Fatalf("accepted bad key %q", key)
			}
		}
	})
}

// FuzzClean: nothing printable after Clean can move the cursor, change colours or reorder text.
func FuzzClean(f *testing.F) {
	f.Add("hello \x1b[31mRED\u202e\u2028\xff")
	f.Fuzz(func(t *testing.T, s string) {
		out := Clean(s)
		if !utf8.ValidString(out) {
			t.Fatalf("invalid UTF-8 out of Clean(%q)", s)
		}
		for _, r := range out {
			if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) || r == 0x2028 || r == 0x2029 {
				t.Fatalf("Clean(%q) kept %U", s, r)
			}
		}
	})
}

// FuzzValidSubjectName: an accepted name stays inside the folder on Windows and Unix.
func FuzzValidSubjectName(f *testing.F) {
	for _, s := range []string{"a/b.bin", "../x", "C:x", "a\\b", "con.txt", "a:b", "/x", "a//b", "."} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, name string) {
		if ValidSubjectName(name) != nil {
			return
		}
		if strings.ContainsAny(name, "\\:") || strings.HasPrefix(name, "/") || name == "" {
			t.Fatalf("accepted %q", name)
		}
		for _, seg := range strings.Split(name, "/") {
			if seg == "" || seg == "." || seg == ".." {
				t.Fatalf("accepted %q (segment %q)", name, seg)
			}
		}
	})
}

// FuzzParseWithdrawal: as for sidecars, no mutation may verify with a different payload.
func FuzzParseWithdrawal(f *testing.F) {
	good := []byte(withdrawalCases()[0].make())
	want, err := PayloadHash(good)
	if err != nil {
		f.Fatal(err)
	}
	f.Add(good)
	f.Fuzz(func(t *testing.T, data []byte) {
		w, err := ParseWithdrawal(data)
		if err != nil {
			return
		}
		if got, _ := PayloadHash(data); got != want {
			t.Fatalf("a mutated withdrawal verified with a different payload")
		}
		if err := w.Validate(); err != nil {
			t.Fatalf("accepted withdrawal fails Validate: %v", err)
		}
	})
}
