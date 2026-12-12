// Package attest builds, signs and verifies Crib attestations: in-toto Statements with a
// Crib predicate, wrapped in a DSSE envelope signed with Ed25519.
package attest

import (
	"errors"
	"fmt"
	"strings"
	"time"
)

const (
	Version       = "0.1.0-dev"
	StatementType = "https://in-toto.io/Statement/v1"
	PredicateType = "https://cribprotocol.com/attestation/v0.1"

	ResultPass    = "pass"
	ResultFail    = "fail"
	ResultSkipped = "skipped"
)

// KnownChecks is the v0 check vocabulary. Other types are allowed in a sidecar but are
// shown as unknown and never satisfy a policy's require-check.
var KnownChecks = map[string]string{
	"hashes.recomputed": "recomputed SHA-256 of every subject file from bytes on disk",
	"pack.reproduced":   "re-packed with OpenFace canonical packing and got the same infohash_v2",
	"upstream.matched":  "compared every file hash with the upstream source at the pinned revision",
	"license.read":      "a person read the licence",
	"pickle.scanned":    "ran a named scanner over pickle-format files",
	"code.reviewed":     "a person read the repo's .py files",
	"weights.loaded":    "loaded the weights with a named library and ran a smoke test",
}

// Limits on untrusted input.
const (
	maxSubjects = 100000
	maxChecks   = 64
	maxShort    = 200
	maxDetail   = 2000
	maxNote     = 4000
)

type Subject struct {
	Name   string            `json:"name"`
	Digest map[string]string `json:"digest"`
}

type Statement struct {
	Type          string    `json:"_type"`
	Subject       []Subject `json:"subject"`
	PredicateType string    `json:"predicateType"`
	Predicate     Predicate `json:"predicate"`
}

type Predicate struct {
	Attester   Attester `json:"attester"`
	AttestedAt string   `json:"attested_at"`
	Archive    *Archive `json:"archive,omitempty"`
	Checks     []Check  `json:"checks"`
	Note       string   `json:"note,omitempty"`
}

type Attester struct {
	Key      string `json:"key"`
	NameHint string `json:"name_hint,omitempty"`
}

// Archive is context for finding the artifact. The binding is the subject digests, not this.
type Archive struct {
	Kind           string `json:"kind"`
	RepoID         string `json:"repo_id,omitempty"`
	Revision       string `json:"revision,omitempty"`
	InfoHashV2     string `json:"infohash_v2,omitempty"`
	ManifestDigest string `json:"manifest_digest,omitempty"`
}

type Check struct {
	Type   string `json:"type"`
	Result string `json:"result"`
	Tool   string `json:"tool,omitempty"`
	Detail string `json:"detail,omitempty"`
}

// Validate enforces the v0.1 rules on a statement. It does not check the signature.
func (st *Statement) Validate() error {
	if st.Type != StatementType {
		return fmt.Errorf("_type must be %s", StatementType)
	}
	if st.PredicateType != PredicateType {
		return fmt.Errorf("predicateType must be %s", PredicateType)
	}
	if len(st.Subject) == 0 || len(st.Subject) > maxSubjects {
		return fmt.Errorf("need 1 to %d subjects, got %d", maxSubjects, len(st.Subject))
	}
	seen := make(map[string]bool, len(st.Subject))
	for i, s := range st.Subject {
		if err := ValidSubjectName(s.Name); err != nil {
			return fmt.Errorf("subject %d: %w", i, err)
		}
		// Compared case-folded: Model.bin and model.bin cannot both exist on Windows or macOS.
		folded := foldKey(s.Name)
		if seen[folded] {
			return fmt.Errorf("subject %d: name %q repeats another subject, ignoring case", i, s.Name)
		}
		seen[folded] = true
		if len(s.Digest) != 1 || !isLowerHex(s.Digest["sha256"], 64) {
			return fmt.Errorf("subject %d: digest must be exactly {\"sha256\": <64 lowercase hex>}", i)
		}
	}

	p := st.Predicate
	if _, err := ParsePublicKey(p.Attester.Key); err != nil {
		return fmt.Errorf("attester key: %w", err)
	}
	if len(p.Attester.NameHint) > maxShort {
		return errors.New("name_hint too long")
	}
	if _, err := time.Parse(time.RFC3339, p.AttestedAt); err != nil || !strings.HasSuffix(p.AttestedAt, "Z") {
		return errors.New("attested_at must be RFC 3339 UTC, like 2026-12-12T15:04:05Z")
	}
	if a := p.Archive; a != nil {
		if a.Kind == "" || len(a.Kind) > maxShort || len(a.RepoID) > maxShort || len(a.Revision) > maxShort {
			return errors.New("archive: kind is required and fields are limited to 200 bytes")
		}
		if a.InfoHashV2 != "" && !isLowerHex(a.InfoHashV2, 64) {
			return errors.New("archive: infohash_v2 must be 64 lowercase hex")
		}
		if a.ManifestDigest != "" && !isLowerHex(a.ManifestDigest, 64) {
			return errors.New("archive: manifest_digest must be 64 lowercase hex")
		}
	}
	if len(p.Checks) > maxChecks {
		return fmt.Errorf("at most %d checks", maxChecks)
	}
	types := make(map[string]bool, len(p.Checks))
	for i, c := range p.Checks {
		if !validCheckType(c.Type) {
			return fmt.Errorf("check %d: type must be 1 to 64 of a-z 0-9 . _ -", i)
		}
		if types[c.Type] {
			return fmt.Errorf("check %d: type %s appears twice", i, c.Type)
		}
		types[c.Type] = true
		if c.Result != ResultPass && c.Result != ResultFail && c.Result != ResultSkipped {
			return fmt.Errorf("check %d: result must be pass, fail or skipped", i)
		}
		if len(c.Tool) > maxShort || len(c.Detail) > maxDetail {
			return fmt.Errorf("check %d: tool or detail too long", i)
		}
	}
	if len(p.Note) > maxNote {
		return errors.New("note too long")
	}
	return nil
}

func validCheckType(s string) bool {
	if len(s) == 0 || len(s) > 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '.' || c == '_' || c == '-') {
			return false
		}
	}
	return true
}

func isLowerHex(s string, n int) bool {
	if len(s) != n {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}
