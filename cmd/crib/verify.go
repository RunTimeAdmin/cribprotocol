package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"time"

	"github.com/RunTimeAdmin/cribprotocol/attest"
	"github.com/RunTimeAdmin/cribprotocol/internal/fsx"
	"github.com/RunTimeAdmin/cribprotocol/tlog"
)

// Caps on one verify run, for sidecars passed by hand and found in a log alike.
const maxSidecars, maxTotalBytes = 1000, 256 << 20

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
	pdata, err := fsx.ReadLimited(*policyPath, 1<<20)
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
		data, err := fsx.ReadLimited(p, attest.MaxSidecarBytes)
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
