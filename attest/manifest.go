package attest

import (
	"errors"
	"fmt"
)

// MaxManifestBytes caps an OpenFace manifest read from disk.
const MaxManifestBytes = 64 << 20

// Manifest is the part of an OpenFace manifest (openface.manifest.v1) that Crib reads.
// Other fields are ignored; Crib never re-signs or rewrites the manifest.
type Manifest struct {
	SchemaVersion string         `json:"schema_version"`
	RepoID        string         `json:"repo_id"`
	Revision      string         `json:"revision"`
	InfoHashV2    string         `json:"infohash_v2"`
	Files         []ManifestFile `json:"files"`
}

type ManifestFile struct {
	Path   string `json:"path"`
	SHA256 string `json:"sha256"`
}

// ParseManifest reads an OpenFace manifest and checks every file entry is usable as a subject.
func ParseManifest(data []byte) (*Manifest, error) {
	var m Manifest
	if err := strictUnmarshal(data, &m, manifestKeys); err != nil {
		return nil, fmt.Errorf("manifest: %w", err)
	}
	if m.SchemaVersion != "openface.manifest.v1" {
		return nil, errors.New("manifest: schema_version is not openface.manifest.v1")
	}
	// The same limit as a statement's repo_id and revision; both are printed in reports.
	if len(m.RepoID) > maxShort || len(m.Revision) > maxShort {
		return nil, fmt.Errorf("manifest: repo_id and revision are limited to %d bytes", maxShort)
	}
	if len(m.Files) == 0 || len(m.Files) > maxSubjects {
		return nil, errors.New("manifest: needs 1 to 100000 files")
	}
	if m.InfoHashV2 != "" && !isLowerHex(m.InfoHashV2, 64) {
		return nil, errors.New("manifest: infohash_v2 is not 64 lowercase hex")
	}
	seen := make(map[string]bool, len(m.Files))
	for i, f := range m.Files {
		if err := ValidSubjectName(f.Path); err != nil {
			return nil, fmt.Errorf("manifest file %d: %w", i, err)
		}
		if seen[foldKey(f.Path)] {
			return nil, fmt.Errorf("manifest file %d: path %q repeats another path, ignoring case", i, f.Path)
		}
		seen[foldKey(f.Path)] = true
		if !isLowerHex(f.SHA256, 64) {
			return nil, fmt.Errorf("manifest file %d: sha256 is not 64 lowercase hex", i)
		}
	}
	return &m, nil
}

// coverage reports how a statement's subjects differ from the manifest's file list.
func coverage(st *Statement, m *Manifest) []string {
	var problems []string
	have := make(map[string]string, len(st.Subject))
	for _, s := range st.Subject {
		have[s.Name] = s.Digest["sha256"]
	}
	want := make(map[string]bool, len(m.Files))
	for _, f := range m.Files {
		want[f.Path] = true
		h, ok := have[f.Path]
		switch {
		case !ok:
			problems = append(problems, fmt.Sprintf("%s: in manifest but not attested", f.Path))
		case h != f.SHA256:
			problems = append(problems, fmt.Sprintf("%s: attested sha256 differs from the manifest", f.Path))
		}
	}
	for _, s := range st.Subject {
		if !want[s.Name] {
			problems = append(problems, fmt.Sprintf("%s: attested but not in the manifest", s.Name))
		}
	}
	if a := st.Predicate.Archive; a != nil {
		if a.RepoID != "" && a.RepoID != m.RepoID {
			problems = append(problems, "archive repo_id differs from the manifest")
		}
		if a.Revision != "" && a.Revision != m.Revision {
			problems = append(problems, "archive revision differs from the manifest")
		}
		if a.InfoHashV2 != "" && a.InfoHashV2 != m.InfoHashV2 {
			problems = append(problems, "archive infohash_v2 differs from the manifest")
		}
	}
	return problems
}
