// Command fetch pulls one OpenFace archive and checks it three ways before anyone attests it:
//
//  1. OpenFace's own view: the manifest's canonical digest and its Ed25519 witness
//     signatures, computed with OpenFace's own pkg/manifest code (pinned release).
//  2. The bytes: every file is downloaded from Hugging Face at the pinned revision and must
//     match the manifest's size and SHA-256.
//  3. Upstream: every file must match Hugging Face's own record for that revision (LFS
//     SHA-256, or the git blob SHA-1 for small files), and the file lists must agree.
//
// It is meant to run only inside a throwaway container (see scripts/openface/step5.ps1).
// Output goes to -out: m.json (the manifest as served), art/ (the files),
// manifest-digest.txt, and report.txt.
package main

import (
	"crypto/sha1"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/RunTimeAdmin/cribprotocol/attest"
	ofmanifest "github.com/openface-ai/openface/pkg/manifest"
)

// client follows redirects (Hugging Face sends large files to its CDN), but never to plain HTTP.
var client = &http.Client{Timeout: 30 * time.Minute, CheckRedirect: httpsOnly}

func httpsOnly(req *http.Request, via []*http.Request) error {
	if req.URL.Scheme != "https" {
		return fmt.Errorf("refusing a redirect to %s://%s: not https", req.URL.Scheme, req.URL.Host)
	}
	if len(via) >= 10 { // net/http's own limit, which setting CheckRedirect turns off
		return errors.New("stopped after 10 redirects")
	}
	return nil
}

func main() {
	repo := flag.String("repo", "Qwen/Qwen2.5-0.5B", "Hugging Face repo id in the OpenFace catalog")
	out := flag.String("out", "/work", "output folder")
	flag.Parse()
	if err := run(*repo, *out); err != nil {
		fmt.Fprintln(os.Stderr, "fetch:", attest.Clean(err.Error()))
		os.Exit(1)
	}
}

// validRepo accepts the Hugging Face "org/name" form only, so the id can go into URLs as is.
func validRepo(repo string) bool {
	parts := strings.Split(repo, "/")
	if len(parts) != 2 {
		return false
	}
	for _, p := range parts {
		if p == "" || p == "." || p == ".." || len(p) > 96 {
			return false
		}
		for _, r := range p {
			if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-' || r == '_' || r == '.') {
				return false
			}
		}
	}
	return true
}

func run(repo, out string) error {
	if !validRepo(repo) {
		return fmt.Errorf("repo %q is not org/name", repo)
	}
	// The report says the files in out passed every check. An older one must not outlive the
	// files it was about: if this run stops halfway, there is no report.
	if err := os.Remove(filepath.Join(out, "report.txt")); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	var report strings.Builder
	say := func(format string, a ...any) {
		line := attest.Clean(fmt.Sprintf(format, a...))
		fmt.Println(line)
		report.WriteString(line + "\n")
	}

	// 1. The manifest as OpenFace serves it.
	raw, err := get("https://openface.co/api/v1/repos/model/"+repo, 64<<20)
	if err != nil {
		return err
	}
	var entry struct {
		Manifest json.RawMessage `json:"manifest"`
	}
	if err := json.Unmarshal(raw, &entry); err != nil || len(entry.Manifest) == 0 {
		return fmt.Errorf("catalog entry has no manifest: %v", err)
	}
	cm, err := attest.ParseManifest(entry.Manifest) // crib's strict parse: paths, hashes, case variants
	if err != nil {
		return err
	}
	if cm.RepoID != repo {
		return fmt.Errorf("asked for %s, the catalog returned %s", repo, cm.RepoID)
	}
	if b, err := hex.DecodeString(cm.Revision); err != nil || len(b) != 20 || cm.Revision != strings.ToLower(cm.Revision) {
		return fmt.Errorf("manifest revision %q is not a 40-character git commit id", cm.Revision)
	}
	if err := os.MkdirAll(out, 0o755); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(out, "m.json"), entry.Manifest, 0o644); err != nil {
		return err
	}
	say("archive   %s@%s, %d files, infohash_v2 %s", cm.RepoID, cm.Revision, len(cm.Files), cm.InfoHashV2)

	// OpenFace's own code on the same bytes.
	var om ofmanifest.Manifest
	if err := json.Unmarshal(entry.Manifest, &om); err != nil {
		return err
	}
	digest, err := om.CanonicalDigest()
	if err != nil {
		return err
	}
	dhex := hex.EncodeToString(digest[:])
	if err := os.WriteFile(filepath.Join(out, "manifest-digest.txt"), []byte(dhex+"\n"), 0o644); err != nil {
		return err
	}
	say("openface  canonical digest %s", dhex)
	// A v1 witness signature covers only the digest: witness_id and signed_at sit beside it
	// unsigned, so anyone relaying the manifest can change them. From v0.3.5 an attestation can
	// also carry a v2 signature over both, which VerifyAttestation checks when present, along
	// with refusing small-order and non-canonical keys. Report witnesses by key, and show the
	// name and time as signed only when a v2 signature covers them.
	lines, trustedKey := witnesses(&om, ofmanifest.DefaultTrustedWitnessSet())
	for _, l := range lines {
		say("%s", l)
	}
	if trustedKey != "" {
		say("openface  signed by a default-trusted witness key: %s", trustedKey)
	} else {
		say("openface  NOT signed by either of the client's two default-trusted witness keys")
	}

	// 2. Download every file at the pinned revision and check it against the manifest.
	art := filepath.Join(out, "art")
	sizes := map[string]int64{}
	for _, f := range om.Files {
		sizes[f.Path] = f.SizeBytes
	}
	want := map[string]bool{}
	for _, f := range cm.Files {
		want[f.Path] = true
		size, sha, gitsha, err := download(repo, cm.Revision, f.Path, filepath.Join(art, filepath.FromSlash(f.Path)), sizes[f.Path])
		if err != nil {
			return fmt.Errorf("%s: %w", f.Path, err)
		}
		if sha != f.SHA256 {
			return fmt.Errorf("%s: downloaded sha256 %s, manifest says %s", f.Path, sha, f.SHA256)
		}
		fileBlob[f.Path] = blobInfo{size: size, sha256: sha, gitSHA1: gitsha}
	}
	say("bytes     all %d files downloaded from huggingface.co at %s match the manifest", len(cm.Files), cm.Revision[:12])

	// 3. Hugging Face's own record for that revision.
	apiURL := "https://huggingface.co/api/models/" + repo + "/revision/" + cm.Revision + "?blobs=true"
	hraw, err := get(apiURL, 16<<20)
	if err != nil {
		return err
	}
	var hf struct {
		SHA      string `json:"sha"`
		Siblings []struct {
			Name   string `json:"rfilename"`
			BlobID string `json:"blobId"`
			Size   int64  `json:"size"`
			LFS    *struct {
				SHA256 string `json:"sha256"`
				Size   int64  `json:"size"`
			} `json:"lfs"`
		} `json:"siblings"`
	}
	if err := json.Unmarshal(hraw, &hf); err != nil {
		return fmt.Errorf("huggingface api: %w", err)
	}
	if hf.SHA != cm.Revision {
		return fmt.Errorf("huggingface reports revision %s, manifest pins %s", hf.SHA, cm.Revision)
	}
	var problems []string
	seen := map[string]bool{}
	lfs, small := 0, 0
	for _, s := range hf.Siblings {
		seen[s.Name] = true
		b, ok := fileBlob[s.Name]
		switch {
		case !ok:
			problems = append(problems, s.Name+": on huggingface, not in the manifest")
		case s.LFS != nil:
			lfs++
			if s.LFS.SHA256 != b.sha256 || s.LFS.Size != b.size {
				problems = append(problems, s.Name+": LFS sha256 or size differs from the bytes")
			}
		default:
			small++
			if s.BlobID != b.gitSHA1 {
				problems = append(problems, s.Name+": git blob sha1 differs from the bytes")
			}
		}
	}
	for p := range want {
		if !seen[p] {
			problems = append(problems, p+": in the manifest, not on huggingface at this revision")
		}
	}
	sort.Strings(problems)
	for _, p := range problems {
		say("UPSTREAM  %s", p)
	}
	if len(problems) > 0 {
		writeReport(out, report.String())
		return errors.New("upstream check failed")
	}
	say("upstream  all %d files match huggingface.co at %s (%d by LFS sha256, %d by git blob sha1)", len(cm.Files), cm.Revision[:12], lfs, small)
	return writeReport(out, report.String())
}

// witnesses reports each attestation by key, and returns the first valid one whose key is in
// trusted.
func witnesses(om *ofmanifest.Manifest, trusted map[string]bool) ([]string, string) {
	var lines []string
	trustedKey := ""
	for _, a := range om.Attestations {
		ok := om.VerifyAttestation(a)
		claims := "unsigned claims"
		if ok && strings.TrimSpace(a.SignatureV2Hex) != "" {
			claims = "signed by v2"
		}
		lines = append(lines, fmt.Sprintf("openface  witness key %s signature %s (%s: name %q, signed_at %s)", a.PublicKeyHex, okText(ok), claims, a.WitnessID, a.SignedAt.Format(time.RFC3339)))
		pk, canonical := ofmanifest.ParseCanonicalEd25519PublicKey(a.PublicKeyHex)
		if key := hex.EncodeToString(pk[:]); ok && canonical && trustedKey == "" && trusted[key] {
			trustedKey = key
		}
	}
	return lines, trustedKey
}

type blobInfo struct {
	size    int64
	sha256  string
	gitSHA1 string
}

var fileBlob = map[string]blobInfo{}

func writeReport(out, text string) error {
	return os.WriteFile(filepath.Join(out, "report.txt"), []byte(text), 0o644)
}

func okText(ok bool) string {
	if ok {
		return "valid"
	}
	return "INVALID"
}

// download streams one file to dest and returns its size, SHA-256 and git blob SHA-1. It
// stops at want bytes, the size the manifest gives, so a hostile server cannot fill the disk.
func download(repo, rev, path, dest string, want int64) (int64, string, string, error) {
	if want <= 0 {
		return 0, "", "", errors.New("manifest gives no size for this file")
	}
	segs := strings.Split(path, "/")
	for i, s := range segs {
		segs[i] = url.PathEscape(s)
	}
	u := "https://huggingface.co/" + repo + "/resolve/" + rev + "/" + strings.Join(segs, "/")
	resp, err := client.Get(u)
	if err != nil {
		return 0, "", "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return 0, "", "", fmt.Errorf("GET %s: %s", u, resp.Status)
	}
	if err := os.MkdirAll(filepath.Dir(dest), 0o755); err != nil {
		return 0, "", "", err
	}
	f, err := os.OpenFile(dest, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o644)
	if err != nil {
		return 0, "", "", err
	}
	defer f.Close()
	sh := sha256.New()
	n, err := io.Copy(io.MultiWriter(f, sh), io.LimitReader(resp.Body, want+1))
	if err != nil {
		return 0, "", "", err
	}
	if n != want {
		return 0, "", "", fmt.Errorf("got %d bytes or more, the manifest says %d", n, want)
	}
	// Git hashes a blob as sha1("blob <size>\0" + content); re-read the file for it.
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return 0, "", "", err
	}
	g := sha1.New()
	g.Write([]byte("blob " + strconv.FormatInt(n, 10) + "\x00"))
	rf, err := os.Open(dest)
	if err != nil {
		return 0, "", "", err
	}
	defer rf.Close()
	if _, err := io.Copy(g, rf); err != nil {
		return 0, "", "", err
	}
	return n, hex.EncodeToString(sh.Sum(nil)), hex.EncodeToString(g.Sum(nil)), nil
}

func get(u string, max int64) ([]byte, error) {
	resp, err := client.Get(u)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("GET %s: %s", u, resp.Status)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, max+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > max {
		return nil, fmt.Errorf("GET %s: response larger than %d bytes", u, max)
	}
	return data, nil
}
