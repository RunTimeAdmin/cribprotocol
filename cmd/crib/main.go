// Command crib signs and verifies Crib attestation sidecars.
package main

import (
	"crypto"
	"crypto/ed25519"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/RunTimeAdmin/cribprotocol/attest"
	"github.com/RunTimeAdmin/cribprotocol/internal/fsx"
	"github.com/RunTimeAdmin/cribprotocol/tlog"
)

const usage = `crib %s: signed attestations for content-addressed archives

  crib keygen --out <file> [--encrypt]
  crib key encrypt --in <plain key file> --out <file>
  crib sign   --key <file> --out <file> [--manifest <m.json> [--manifest-digest <64 hex>]] [--dir <folder>]
              [--check type=result[:detail]]... [--name-hint <text>] [--note <text>]
  crib verify --policy <file> --dir <folder> [--manifest <m.json>] [--log <folder> [--state <file>]] [<sidecar>...]
  crib verify --policy <file> --manifest <m.json> --manifest-only [--log <folder>] [<sidecar>...]
  crib withdraw --key <file> --out <file> [--reason <text>] (--all | <sidecar>...)

  crib log init   --dir <log folder> --origin <name> --key <file>
  crib log add    --dir <log folder> --key <file> <sidecar or withdrawal>...
  crib log send   --dir <log folder> --origin <name> --log-key ed25519:<hex> --witnesses <file>
  crib witness cosign --dir <log folder> --origin <name> --log-key ed25519:<hex>
                      --name <witness name> --key <file> --state <file>
                      [--clock-checked <time>] [--resubmit]

With --log and no sidecars named, verify uses the log's sidecars for --manifest's archive.
verify exits 0 when the policy is met, 1 when it is not, 2 on bad input.
An encrypted key's passphrase is asked for on the terminal, or read from the file named by
CRIB_PASSPHRASE_FILE. Every --key also takes ssh-agent:ed25519:<hex>, to sign with that
key in ssh-agent instead of a file.
`

func main() { os.Exit(run(os.Args[1:], os.Stdout, os.Stderr)) }

// Caps on one verify run, for sidecars passed by hand and found in a log alike.
const maxSidecars, maxTotalBytes = 1000, 256 << 20

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprintf(stderr, usage, attest.Version)
		return 2
	}
	var err error
	code := 0
	switch args[0] {
	case "keygen":
		err = keygen(args[1:], stdout)
	case "key":
		err = keyCmd(args[1:], stdout)
	case "sign":
		err = sign(args[1:], stdout)
	case "verify":
		code, err = verify(args[1:], stdout)
	case "log":
		err = logCmd(args[1:], stdout)
	case "witness":
		err = witnessCmd(args[1:], stdout)
	case "withdraw":
		err = withdrawCmd(args[1:], stdout)
	case "version":
		fmt.Fprintln(stdout, attest.Version)
	case "help", "-h", "--help":
		fmt.Fprintf(stdout, usage, attest.Version)
	default:
		fmt.Fprintf(stderr, usage, attest.Version)
		return 2
	}
	if err != nil {
		fmt.Fprintln(stderr, "crib:", attest.Clean(err.Error()))
		return 2
	}
	return code
}

func keygen(args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("keygen", flag.ContinueOnError)
	out := fs.String("out", "", "where to write the private key (refuses to overwrite)")
	encrypt := fs.Bool("encrypt", false, "encrypt the key with a passphrase")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *out == "" || fs.NArg() != 0 {
		return errors.New("keygen needs --out <file> and nothing else")
	}
	pass := ""
	if *encrypt {
		var err error
		if pass, err = readPassphrase("passphrase for the new key: ", true); err != nil {
			return err
		}
	}
	pub, err := attest.GenerateKeyFile(*out, pass)
	if err != nil {
		return err
	}
	fmt.Fprintf(stdout, "private key written to %s (keep it out of any repo)\npublic key: %s\n", *out, pub)
	return nil
}

type multiFlag []string

func (m *multiFlag) String() string     { return strings.Join(*m, ",") }
func (m *multiFlag) Set(v string) error { *m = append(*m, v); return nil }

func sign(args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("sign", flag.ContinueOnError)
	keyPath := fs.String("key", "", "private key file; or ssh-agent:ed25519:<hex> for a key held in ssh-agent")
	out := fs.String("out", "", "sidecar to write (refuses to overwrite)")
	manifestPath := fs.String("manifest", "", "OpenFace manifest (openface.manifest.v1 JSON)")
	dir := fs.String("dir", "", "folder holding the artifact files")
	nameHint := fs.String("name-hint", "", "a name for you; shown to verifiers as unverified")
	note := fs.String("note", "", "free text")
	manifestDigest := fs.String("manifest-digest", "", "OpenFace CanonicalDigest of --manifest (64 hex), from OpenFace's own code")
	var checks multiFlag
	fs.Var(&checks, "check", "type=result[:detail], repeatable")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *keyPath == "" || *out == "" || fs.NArg() != 0 {
		return errors.New("sign needs --key and --out")
	}
	key, err := loadSigner(*keyPath)
	if err != nil {
		return err
	}
	defer closeKey(key)
	in := attest.SignInput{Key: key, Dir: *dir, NameHint: *nameHint, Note: *note, Now: time.Now(), ManifestDigest: *manifestDigest}
	if *manifestPath != "" {
		if in.Manifest, err = readManifest(*manifestPath); err != nil {
			return err
		}
	}
	for _, c := range checks {
		chk, err := attest.ParseCheck(c)
		if err != nil {
			return err
		}
		in.Checks = append(in.Checks, chk)
	}
	st, err := attest.BuildStatement(in)
	if err != nil {
		return err
	}
	data, err := attest.Seal(st, key)
	if err != nil {
		return err
	}
	if err := writeNew(*out, data); err != nil {
		return err
	}
	fmt.Fprintf(stdout, "signed %d files as %s\nwrote %s\n", len(st.Subject), st.Predicate.Attester.Key, *out)
	return nil
}

// writeNew writes data to path, refusing to overwrite. A failed write leaves no partial file,
// which would stop the next try with "file exists".
func writeNew(path string, data []byte) error {
	return fsx.CreateNew(path, data, 0o644)
}

func readManifest(path string) (*attest.Manifest, error) {
	data, err := attest.ReadLimited(path, attest.MaxManifestBytes)
	if err != nil {
		return nil, err
	}
	return attest.ParseManifest(data)
}

func verify(args []string, stdout io.Writer) (int, error) {
	fs := flag.NewFlagSet("verify", flag.ContinueOnError)
	policyPath := fs.String("policy", "", "trust policy file")
	manifestPath := fs.String("manifest", "", "OpenFace manifest to check coverage against")
	dir := fs.String("dir", "", "folder holding the artifact files")
	logDir := fs.String("log", "", "witness log folder; needs a log line in the policy")
	manifestOnly := fs.Bool("manifest-only", false, "check sidecars against --manifest without reading any files")
	statePath := fs.String("state", "", "file recording the last log checkpoint this verifier accepted; refuses a log that does not extend it")
	if err := fs.Parse(args); err != nil {
		return 2, err
	}
	if *policyPath == "" || (fs.NArg() == 0 && *logDir == "") {
		return 2, errors.New("verify needs --policy and at least one sidecar, or --log to find them there")
	}
	// Without --dir nothing reads the bytes on disk, so a swapped file would still pass.
	// That has to be asked for by name.
	if *dir == "" && !(*manifestOnly && *manifestPath != "") {
		return 2, errors.New("verify needs --dir; to check against a manifest without reading files, pass --manifest with --manifest-only")
	}
	if *dir != "" && *manifestOnly {
		return 2, errors.New("--manifest-only and --dir contradict each other")
	}
	if *statePath != "" && *logDir == "" {
		return 2, errors.New("--state needs --log")
	}
	pdata, err := attest.ReadLimited(*policyPath, 1<<20)
	if err != nil {
		return 2, err
	}
	pol, err := attest.ParsePolicy(pdata)
	if err != nil {
		return 2, err
	}
	var m *attest.Manifest
	if *manifestPath != "" {
		if m, err = readManifest(*manifestPath); err != nil {
			return 2, err
		}
	}
	// Discovery picks sidecars by archive, which only the manifest names. Checked before the
	// log is read, so this mistake prints nothing and writes no --state file first.
	if fs.NArg() == 0 && m == nil {
		return 2, errors.New("finding sidecars in the log needs --manifest, to know which archive to look for")
	}
	if fs.NArg() > maxSidecars {
		return 2, fmt.Errorf("at most %d sidecars per run", maxSidecars)
	}
	var sidecars []attest.Sidecar
	total := 0
	for _, p := range fs.Args() {
		data, err := attest.ReadLimited(p, attest.MaxSidecarBytes)
		if err != nil {
			return 2, err
		}
		if total += len(data); total > maxTotalBytes {
			return 2, fmt.Errorf("sidecars total more than %d MiB", maxTotalBytes>>20)
		}
		sidecars = append(sidecars, attest.Sidecar{Name: p, Data: data})
	}
	var logLine func(attest.SidecarReport) string
	var facts *attest.LogFacts
	if pol.FreshCount > 0 && *logDir == "" {
		return 2, errors.New("the policy says log-fresh; pass the log with --log")
	}
	if *logDir != "" {
		// One reading of the clock for the whole run, so every time check agrees.
		now := time.Now()
		view, err := openLogView(*logDir, pol)
		if err != nil {
			return 2, fmt.Errorf("log: %w", err)
		}
		fmt.Fprintf(stdout, "%s\n\n", attest.Clean(describeFreshness(view, now)))
		if pol.FreshCount > 0 {
			if got := view.FreshWitnesses(now, pol.FreshMaxAge); got < pol.FreshCount {
				return 2, fmt.Errorf("log: stale copy: the latest checkpoint has %d cosignature(s) from your witnesses newer than %s, your policy needs %d. Pull the log again, or wait for its witnesses to run",
					got, pol.FreshMaxAge, pol.FreshCount)
			}
		}
		book, err := readLogbook(*logDir, view.Entries)
		if err != nil {
			return 2, fmt.Errorf("log: %w", err)
		}
		if *statePath != "" {
			msg, err := checkLogState(*statePath, pol, view)
			if err != nil {
				return 2, fmt.Errorf("log: %w", err)
			}
			fmt.Fprintf(stdout, "%s\n\n", msg)
		}
		facts = book.facts
		logLine = func(r attest.SidecarReport) string {
			return describeInclusion(view, view.Lookup(r.PayloadHash, now))
		}
		if fs.NArg() == 0 {
			var skipped int
			if sidecars, skipped, err = book.forArchive(*logDir, pol, m); err != nil {
				return 2, err
			}
			fmt.Fprintf(stdout, "found %d sidecar(s) in the log by your policy's keys for %s@%s", len(sidecars), show(m.RepoID), show(m.Revision))
			if skipped > 0 {
				fmt.Fprintf(stdout, " (%d more by other keys not read)", skipped)
			}
			fmt.Fprint(stdout, "\n\n")
		}
	}
	rep, err := attest.EvaluateWithLog(pol, *dir, m, sidecars, facts)
	if err != nil {
		return 2, err
	}
	if *dir == "" {
		fmt.Fprintln(stdout, "files on disk: NOT CHECKED (--manifest-only); this says only that the sidecars match the manifest")
		fmt.Fprintln(stdout)
	}
	if *logDir == "" {
		// SPEC 10: withdrawals live in the log, so without it none were seen.
		fmt.Fprintln(stdout, "withdrawals: NOT CHECKED (no --log); a sidecar its attester took back would still count")
		fmt.Fprintln(stdout)
	}
	printReport(stdout, rep, logLine)
	if rep.Met {
		return 0, nil
	}
	return 1, nil
}

func openLogView(dir string, pol *attest.Policy) (*tlog.View, error) {
	if pol.LogOrigin == "" {
		return nil, errors.New("the policy has no log line (log <origin> ed25519:<hex>)")
	}
	logKey, err := attest.ParsePublicKey(pol.LogKey)
	if err != nil {
		return nil, err
	}
	var ws []tlog.Witness
	for _, w := range pol.Witnesses {
		k, err := attest.ParsePublicKey(w.Key)
		if err != nil {
			return nil, err
		}
		ws = append(ws, tlog.Witness{Name: w.Name, Key: k})
	}
	return tlog.OpenView(dir, pol.LogOrigin, logKey, ws)
}

// checkLogState refuses a log that does not extend the checkpoint this verifier accepted last
// time, then records the latest one. Without it, a log operator could show this verifier a
// different history on each run, and only witnesses would notice.
func checkLogState(path string, pol *attest.Policy, v *tlog.View) (string, error) {
	logKey, err := attest.ParsePublicKey(pol.LogKey)
	if err != nil {
		return "", err
	}
	st, err := tlog.LoadState(path)
	if err != nil {
		return "", err
	}
	if st != nil {
		if err := st.CheckExtends(pol.LogOrigin, logKey, v.Entries); err != nil {
			return "", fmt.Errorf("%w; this is not the log you saw last time (--state %s)", err, path)
		}
	}
	if err := tlog.SaveState(path, pol.LogOrigin, logKey, v.Size, tlog.TreeHash(v.Entries)); err != nil {
		return "", fmt.Errorf("--state: %w", err)
	}
	if st == nil {
		return fmt.Sprintf("log state: first run; recorded checkpoint %d", v.Size), nil
	}
	return fmt.Sprintf("log state: extends the %d entries you saw last time; recorded checkpoint %d", st.Size, v.Size), nil
}

// describeFreshness says how current the log copy is, by its newest trusted cosignature.
func describeFreshness(v *tlog.View, now time.Time) string {
	var by string
	var at time.Time
	for name, t := range v.Latest(now) {
		if t.After(at) || (t.Equal(at) && name < by) {
			by, at = name, t
		}
	}
	if by == "" {
		return fmt.Sprintf("log %s at checkpoint %d; no usable cosignature on it from a witness in your policy", v.Origin, v.Size)
	}
	return fmt.Sprintf("log %s at checkpoint %d; newest cosignature from your witnesses: %s at %s",
		v.Origin, v.Size, by, at.Format(time.RFC3339))
}

func describeInclusion(v *tlog.View, inc tlog.Inclusion) string {
	switch {
	case !inc.Logged:
		return "not in the log"
	case !inc.Witnessed:
		return fmt.Sprintf("entry %d of %s; no cosignature yet from a witness in your policy", inc.Index, v.Origin)
	default:
		return fmt.Sprintf("entry %d of %s; existed no later than %s (cosigned by %s on checkpoint %d)",
			inc.Index, v.Origin, inc.At.Format(time.RFC3339), inc.By, inc.Size)
	}
}

func logCmd(args []string, stdout io.Writer) error {
	if len(args) > 0 && args[0] == "send" {
		return logSend(args[1:], stdout)
	}
	if len(args) == 0 || (args[0] != "init" && args[0] != "add") {
		return errors.New("log needs init, add or send")
	}
	fs := flag.NewFlagSet("log "+args[0], flag.ContinueOnError)
	dir := fs.String("dir", "", "log folder")
	keyPath := fs.String("key", "", "log operator's private key file; or ssh-agent:ed25519:<hex> for a key held in ssh-agent")
	origin := fs.String("origin", "", "log name, e.g. cribprotocol.com/log/test (init only)")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	if *dir == "" || *keyPath == "" {
		return errors.New("log needs --dir and --key")
	}
	key, err := loadSigner(*keyPath)
	if err != nil {
		return err
	}
	defer closeKey(key)
	if args[0] == "init" {
		if *origin == "" || fs.NArg() != 0 {
			return errors.New("log init needs --origin and no sidecars")
		}
		cp, err := tlog.Init(*dir, *origin, key)
		if err != nil {
			return err
		}
		fmt.Fprintf(stdout, "log %s created in %s (size %d)\nlog key: %s\n", cp.Origin, *dir, cp.Size, attest.FormatPublicKey(key.Public().(ed25519.PublicKey)))
		return nil
	}
	if fs.NArg() == 0 {
		return errors.New("log add needs at least one sidecar or withdrawal")
	}
	added, cp, err := logAdd(*dir, key, fs.Args())
	if err != nil {
		return err
	}
	fmt.Fprintf(stdout, "added %d new entries; log %s is at size %d\n", added, cp.Origin, cp.Size)
	return nil
}

// logAdd publishes each document in paths and appends its entry. It checks every document and
// the log's limits before writing any, so a refused add leaves nothing behind.
func logAdd(dir string, key crypto.Signer, paths []string) (int, tlog.Checkpoint, error) {
	// Two adds at once would both sign a checkpoint over the same old entries: a forked log.
	release, err := tlog.LockLog(dir)
	if err != nil {
		return 0, tlog.Checkpoint{}, err
	}
	defer release()
	entries, err := tlog.ReadEntries(dir)
	if err != nil {
		return 0, tlog.Checkpoint{}, err
	}
	logged := make(map[tlog.Hash]bool, len(entries))
	for _, e := range entries {
		logged[e] = true
	}
	total, err := tlog.PublishedBytes(dir, entries)
	if err != nil {
		return 0, tlog.Checkpoint{}, err
	}
	type doc struct {
		path string
		kind tlog.Kind
		hash tlog.Hash
		data []byte
	}
	var docs []doc
	var hashes []tlog.Hash
	for _, p := range paths {
		data, err := attest.ReadLimited(p, attest.MaxSidecarBytes)
		if err != nil {
			return 0, tlog.Checkpoint{}, err
		}
		if len(data) > tlog.MaxDocBytes {
			return 0, tlog.Checkpoint{}, fmt.Errorf("%s is larger than the %d MiB a log accepts", p, tlog.MaxDocBytes>>20)
		}
		// The log takes any validly signed document; trust is each reader's decision.
		kind, _, _, h, err := readDoc(data)
		if err != nil {
			return 0, tlog.Checkpoint{}, fmt.Errorf("%s: %w", p, err)
		}
		if !logged[h] {
			logged[h] = true
			if total += int64(len(data)); total > logBudget {
				return 0, tlog.Checkpoint{}, fmt.Errorf("adding %s would take the log's documents past %d MiB; the log is full, start a new one", p, logBudget>>20)
			}
		}
		docs = append(docs, doc{p, kind, h, data})
		hashes = append(hashes, h)
	}
	if len(logged) > tlog.MaxEntries {
		return 0, tlog.Checkpoint{}, fmt.Errorf("adding these would take the log past %d entries; the log is full, start a new one", tlog.MaxEntries)
	}
	published := make(map[tlog.Hash]tlog.Kind, len(docs))
	for _, d := range docs {
		// Published before it is logged, so a logged entry always has its file.
		if err := tlog.WritePublished(dir, d.kind, d.hash, d.data); err != nil {
			return 0, tlog.Checkpoint{}, errors.Join(fmt.Errorf("%s: %w", d.path, err), tlog.RemoveUnlogged(dir, published))
		}
		published[d.hash] = d.kind
	}
	added, cp, err := tlog.Add(dir, key, hashes)
	if err != nil {
		// Take back the documents whose entries did not make it into entries.txt.
		return 0, cp, errors.Join(err, tlog.RemoveUnlogged(dir, published))
	}
	return added, cp, nil
}

func witnessCmd(args []string, stdout io.Writer) error {
	if len(args) == 0 || args[0] != "cosign" {
		return errors.New("witness needs cosign")
	}
	fs := flag.NewFlagSet("witness cosign", flag.ContinueOnError)
	dir := fs.String("dir", "", "log folder (a fresh pull)")
	origin := fs.String("origin", "", "the log this witness watches")
	logKeyStr := fs.String("log-key", "", "the log operator's public key, ed25519:<hex>")
	name := fs.String("name", "", "this witness's name")
	keyPath := fs.String("key", "", "this witness's private key file; or ssh-agent:ed25519:<hex> for a key held in ssh-agent")
	statePath := fs.String("state", "", "this witness's state file (kept outside the log)")
	clockChecked := fs.String("clock-checked", "", "the time of this witness's last cosignature, from a clock refusal, once you have checked this machine's clock is right")
	resubmit := fs.Bool("resubmit", false, "put back this witness's last cosignature from the state file if the log does not have it")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	if *dir == "" || *origin == "" || *logKeyStr == "" || *name == "" || *keyPath == "" || *statePath == "" || fs.NArg() != 0 {
		return errors.New("witness cosign needs --dir, --origin, --log-key, --name, --key and --state")
	}
	var checked time.Time
	if *clockChecked != "" {
		t, err := time.Parse(time.RFC3339, *clockChecked)
		if err != nil {
			return fmt.Errorf("--clock-checked needs a time such as 2026-12-12T13:59:03Z: %w", err)
		}
		checked = t
	}
	logKey, err := attest.ParsePublicKey(*logKeyStr)
	if err != nil {
		return fmt.Errorf("--log-key %w", err)
	}
	key, err := loadSigner(*keyPath)
	if err != nil {
		return err
	}
	defer closeKey(key)
	now := time.Now()
	cp, refreshed, err := tlog.CosignLatest(tlog.CosignInput{
		Dir: *dir, Origin: *origin, LogKey: logKey, Name: *name, Key: key, StatePath: *statePath, Now: now,
		CheckEntries: checkPublished, ClockChecked: checked, Resubmit: *resubmit,
	})
	if err != nil {
		return err
	}
	at := now.UTC().Format(time.RFC3339)
	if refreshed {
		fmt.Fprintf(stdout, "refreshed %s's cosignature on checkpoint %d of %s at %s (in fresh/; the first one is kept)\n", *name, cp.Size, cp.Origin, at)
	} else {
		fmt.Fprintf(stdout, "cosigned checkpoint %d of %s as %s at %s\n", cp.Size, cp.Origin, *name, at)
	}
	fmt.Fprintf(stdout, "witness key: %s\n", attest.FormatPublicKey(key.Public().(ed25519.PublicKey)))
	return nil
}

// show prints untrusted free text: cleaned, whitespace runs collapsed, and cut short, so a
// note cannot pad itself across the terminal width to fake a line of verify's own output.
func show(s string) string {
	s = strings.Join(strings.Fields(attest.Clean(s)), " ")
	const max = 100
	if r := []rune(s); len(r) > max {
		return string(r[:max]) + fmt.Sprintf("... (%d more characters)", len(r)-max)
	}
	return s
}

func printReport(w io.Writer, rep *attest.Report, logLine func(attest.SidecarReport) string) {
	c := attest.Clean
	for _, r := range rep.Sidecars {
		fmt.Fprintln(w, show(r.Name))
		if r.Err != nil {
			fmt.Fprintf(w, "  INVALID   %s\n\n", show(r.Err.Error()))
			continue
		}
		p := r.Statement.Predicate
		trust := "not in your policy"
		if r.Trusted {
			trust = "trusted"
			if r.Label != "" {
				trust += ": " + c(r.Label)
			}
		}
		fmt.Fprintf(w, "  attester  %s (%s)\n", p.Attester.Key, trust)
		if p.Attester.NameHint != "" {
			fmt.Fprintf(w, "  name hint %s (unverified)\n", show(p.Attester.NameHint))
		}
		fmt.Fprintf(w, "  signed at %s (attester's own clock)\n", p.AttestedAt)
		if a := p.Archive; a != nil {
			fmt.Fprintf(w, "  archive   %s %s@%s\n", show(a.Kind), show(a.RepoID), show(a.Revision))
			if a.ManifestDigest != "" {
				fmt.Fprintf(w, "  manifest  openface digest %s\n", a.ManifestDigest)
			}
		}
		fmt.Fprintf(w, "  subjects  %d files\n", len(r.Statement.Subject))
		if len(p.Checks) == 0 {
			fmt.Fprintln(w, "  checks    none stated")
		}
		for _, ch := range p.Checks {
			extra := show(strings.Join([]string{ch.Tool, ch.Detail}, " "))
			if _, known := attest.KnownChecks[ch.Type]; !known {
				extra += "  (unknown type, never counted)"
			}
			fmt.Fprintf(w, "  check     %-18s %-7s %s\n", c(ch.Type), c(ch.Result), extra)
		}
		if p.Note != "" {
			fmt.Fprintf(w, "  note      %s\n", show(p.Note))
		}
		if logLine != nil {
			fmt.Fprintf(w, "  logged    %s\n", c(logLine(r)))
		}
		for _, pr := range r.Problems {
			fmt.Fprintf(w, "  PROBLEM   %s\n", show(pr))
		}
		if r.Withdrawn != "" {
			fmt.Fprintf(w, "  WITHDRAWN by the attester: %s\n", show(r.Withdrawn))
		}
		if rep.RequireLog && !r.Logged {
			fmt.Fprintln(w, "  NOT LOGGED your policy counts only sidecars in the log")
		}
		for _, fc := range r.FailedChecks {
			fmt.Fprintf(w, "  FAILED    the attester reports %s as fail\n", c(fc))
		}
		for _, mc := range r.MissingChecks {
			fmt.Fprintf(w, "  MISSING   required check %s (pass)\n", mc)
		}
		for _, cf := range r.Conflicts {
			names := make([]string, len(cf.Others))
			for i, n := range cf.Others {
				names[i] = show(n)
			}
			fmt.Fprintf(w, "  CONFLICT  this key also signed %s as %s, over the same files, in %s\n", c(cf.Check), cf.Result, strings.Join(names, ", "))
		}
		switch {
		case r.Counted:
			fmt.Fprintln(w, "  counted   yes")
		case r.Duplicate:
			fmt.Fprintln(w, "  counted   no, this key was already counted")
		default:
			fmt.Fprintln(w, "  counted   no")
		}
		fmt.Fprintln(w)
	}
	verdict := "NOT MET"
	if rep.Met {
		verdict = "MET"
	}
	fmt.Fprintf(w, "policy %s: %d trusted attester(s) counted, %d required\n", verdict, rep.Counted, rep.Threshold)
}

func withdrawCmd(args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("withdraw", flag.ContinueOnError)
	keyPath := fs.String("key", "", "the private key that signed the sidecars; or ssh-agent:ed25519:<hex> for a key held in ssh-agent")
	out := fs.String("out", "", "where to write the withdrawal")
	reason := fs.String("reason", "", "why, shown to verifiers")
	all := fs.Bool("all", false, "withdraw every sidecar this key ever signed (for a lost or retired key)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *keyPath == "" || *out == "" || (*all == (fs.NArg() > 0)) {
		return errors.New("withdraw needs --key, --out, and either --all or the sidecars to withdraw")
	}
	key, err := loadSigner(*keyPath)
	if err != nil {
		return err
	}
	defer closeKey(key)
	w := &attest.Withdrawal{
		Key:         attest.FormatPublicKey(key.Public().(ed25519.PublicKey)),
		WithdrawnAt: time.Now().UTC().Truncate(time.Second).Format(time.RFC3339),
		AllByKey:    *all,
		Reason:      *reason,
	}
	for _, p := range fs.Args() {
		data, err := attest.ReadLimited(p, attest.MaxSidecarBytes)
		if err != nil {
			return err
		}
		st, h, err := attest.ParseSidecarHash(data)
		if err != nil {
			return fmt.Errorf("%s: %w", p, err)
		}
		if st.Predicate.Attester.Key != w.Key {
			return fmt.Errorf("%s: signed by another key; you can only withdraw your own sidecars", p)
		}
		w.Sidecars = append(w.Sidecars, fmt.Sprintf("%x", h))
	}
	data, err := attest.SignWithdrawal(w, key)
	if err != nil {
		return err
	}
	if err := writeNew(*out, data); err != nil {
		return err
	}
	what := fmt.Sprintf("%d sidecar(s)", len(w.Sidecars))
	if *all {
		what = "every sidecar signed by " + w.Key
	}
	fmt.Fprintf(stdout, "wrote %s withdrawing %s; add it to the log with crib log add\n", *out, what)
	return nil
}
