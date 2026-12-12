package attest

import (
	"crypto"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/RunTimeAdmin/cribprotocol/dsse"
	"github.com/RunTimeAdmin/cribprotocol/internal/edsign"
)

// SignInput is what an attester supplies. At least one of Manifest and Dir is required.
//   - Manifest only: subjects come from the manifest; crib has not read the bytes.
//   - Dir only: subjects are every file in Dir.
//   - Both: subjects come from the manifest, crib hashes Dir, refuses on any mismatch, and
//     records hashes.recomputed itself.
type SignInput struct {
	Key      crypto.Signer // in memory, or held elsewhere such as in ssh-agent
	Manifest *Manifest
	Dir      string
	Checks   []Check
	NameHint string
	Note     string
	Now      time.Time
	// ManifestDigest is OpenFace's CanonicalDigest of the manifest, computed with OpenFace's
	// own code (crib does not reimplement it). Optional; needs Manifest.
	ManifestDigest string
}

// BuildStatement assembles and validates the statement an attester is about to sign.
func BuildStatement(in SignInput) (*Statement, error) {
	pub, err := edsign.Public(in.Key)
	if err != nil {
		return nil, err
	}
	if in.ManifestDigest != "" && in.Manifest == nil {
		return nil, errors.New("a manifest digest needs the manifest it belongs to")
	}
	st := &Statement{Type: StatementType, PredicateType: PredicateType}
	p := &st.Predicate
	p.Attester = Attester{Key: FormatPublicKey(pub), NameHint: in.NameHint}
	p.AttestedAt = in.Now.UTC().Truncate(time.Second).Format(time.RFC3339)
	p.Checks = []Check{}

	switch {
	case in.Manifest != nil:
		m := in.Manifest
		for _, f := range m.Files {
			st.Subject = append(st.Subject, Subject{Name: f.Path, Digest: map[string]string{"sha256": f.SHA256}})
		}
		p.Archive = &Archive{Kind: "openface", RepoID: m.RepoID, Revision: m.Revision, InfoHashV2: m.InfoHashV2, ManifestDigest: in.ManifestDigest}
		if in.Dir != "" {
			f, err := openFolder(in.Dir)
			if err != nil {
				return nil, err
			}
			defer f.Close()
			if problems := f.checkSubjects(st.Subject); len(problems) > 0 {
				return nil, fmt.Errorf("files in %s do not match the manifest:\n  %s", in.Dir, strings.Join(problems, "\n  "))
			}
			p.Checks = append(p.Checks, Check{
				Type: "hashes.recomputed", Result: ResultPass, Tool: "crib " + Version,
				Detail: fmt.Sprintf("%d of %d files match the manifest", len(st.Subject), len(st.Subject)),
			})
		}
	case in.Dir != "":
		f, err := openFolder(in.Dir)
		if err != nil {
			return nil, err
		}
		defer f.Close()
		names := f.sortedNames()
		f.prehash(names)
		for _, n := range names {
			h, err := f.hash(n)
			if err != nil {
				return nil, fmt.Errorf("%s: %w", n, err)
			}
			st.Subject = append(st.Subject, Subject{Name: n, Digest: map[string]string{"sha256": h}})
		}
	default:
		return nil, errors.New("need a manifest, a folder, or both")
	}

	for _, c := range in.Checks {
		if c.Type == "hashes.recomputed" {
			return nil, errors.New("hashes.recomputed is recorded by crib itself, only when it hashes the folder against the manifest")
		}
	}
	p.Checks = append(p.Checks, in.Checks...)
	p.Note = in.Note
	if err := st.Validate(); err != nil {
		return nil, err
	}
	return st, nil
}

// Seal signs a statement and returns the sidecar file bytes.
func Seal(st *Statement, signer crypto.Signer) ([]byte, error) {
	pub, err := edsign.Public(signer)
	if err != nil {
		return nil, err
	}
	if FormatPublicKey(pub) != st.Predicate.Attester.Key {
		return nil, errors.New("signing key is not the statement's attester key")
	}
	payload, err := json.Marshal(st)
	if err != nil {
		return nil, err
	}
	env, err := dsse.Sign(signer, st.Predicate.Attester.Key, dsse.InTotoPayloadType, payload)
	if err != nil {
		return nil, err
	}
	out, err := json.MarshalIndent(env, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(out, '\n'), nil
}

// ParseCheck reads a --check flag: type=result or type=result:detail.
func ParseCheck(s string) (Check, error) {
	typ, rest, ok := strings.Cut(s, "=")
	if !ok {
		return Check{}, fmt.Errorf("check %q: want type=result[:detail]", s)
	}
	result, detail, _ := strings.Cut(rest, ":")
	c := Check{Type: typ, Result: result, Detail: detail}
	if typ == "hashes.recomputed" {
		return Check{}, fmt.Errorf("check %q: crib records hashes.recomputed itself when you sign with both --manifest and --dir", s)
	}
	if _, known := KnownChecks[typ]; !known {
		return Check{}, fmt.Errorf("check %q: unknown type; known types are %s", s, knownCheckList())
	}
	return c, nil
}

func knownCheckList() string {
	names := make([]string, 0, len(KnownChecks))
	for k := range KnownChecks {
		names = append(names, k)
	}
	sort.Strings(names)
	return strings.Join(names, ", ")
}
