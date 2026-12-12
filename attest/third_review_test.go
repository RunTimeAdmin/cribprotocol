package attest

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Findings from the third review (2026-12-12).

// C1 controls (U+0080 to U+009F) are control characters too; U+0085 is a line break to some
// tools (S-2). Log and witness names already refused them.
func TestSubjectNameRefusesC1Controls(t *testing.T) {
	for _, name := range []string{"a\u0085b", "a\u0080b", "a\u009fb"} {
		if err := ValidSubjectName(name); err == nil {
			t.Errorf("name %q accepted", name)
		}
	}
	if err := ValidSubjectName("a\u00a0b.bin"); err != nil {
		t.Errorf("U+00A0, just past C1, refused: %v", err)
	}
}

// A manifest's repo_id and revision have the same 200-byte limit as a statement's (S-7).
func TestManifestRepoFieldsLimited(t *testing.T) {
	h := strings.Repeat("a", 64)
	base := `{"schema_version":"openface.manifest.v1","repo_id":"%s","revision":"%s","files":[{"path":"m.bin","sha256":"` + h + `"}]}`
	if _, err := ParseManifest([]byte(fmt.Sprintf(base, strings.Repeat("r", 200), strings.Repeat("v", 200)))); err != nil {
		t.Fatalf("200-byte fields refused: %v", err)
	}
	for _, tc := range [][2]string{{strings.Repeat("r", 201), "v"}, {"r", strings.Repeat("v", 201)}, {strings.Repeat("r", 1<<20), "v"}} {
		if _, err := ParseManifest([]byte(fmt.Sprintf(base, tc[0], tc[1]))); err == nil {
			t.Errorf("repo_id of %d bytes, revision of %d accepted", len(tc[0]), len(tc[1]))
		}
	}
}

// An error quoting a key from a file is cut, so one huge key cannot fill the output (S-8).
func TestErrorKeysTruncated(t *testing.T) {
	big := strings.Repeat("k", 100000)
	for _, doc := range []string{
		`{"` + big + `":1}`,                                               // unexpected key
		`{"payload":"","payload":""}`,                                     // duplicate (short, kept whole)
		`{"payloadType":"","` + big + `":1}`,                              // unexpected key after a known one
		`{"payload":"","` + strings.ToUpper(big) + `":1,"` + big + `":1}`, // duplicate after folding
	} {
		err := strictUnmarshal([]byte(doc), new(map[string]any), envelopeKeys)
		if err == nil {
			t.Fatalf("%.40s... accepted", doc)
		}
		if len(err.Error()) > 200 {
			t.Errorf("error is %d bytes: %.80s...", len(err.Error()), err.Error())
		}
	}
}

// A Policy built by hand with no threshold must not report every result as met (S-9).
func TestEvaluateRefusesZeroThreshold(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "m.bin"), []byte("weights"), 0o644); err != nil {
		t.Fatal(err)
	}
	p := &Policy{Keys: map[string]string{}}
	if rep, err := Evaluate(p, dir, nil, nil); err == nil || !strings.Contains(err.Error(), "threshold") {
		met := rep != nil && rep.Met
		t.Fatalf("zero threshold: met=%v, err=%v", met, err)
	}
}

// PayloadHash has the same input cap as ParseSidecar (S-12).
func TestPayloadHashSizeCap(t *testing.T) {
	if _, err := PayloadHash(make([]byte, MaxSidecarBytes+1)); err == nil || !strings.Contains(err.Error(), "larger than") {
		t.Fatalf("envelope over the cap: %v", err)
	}
}
