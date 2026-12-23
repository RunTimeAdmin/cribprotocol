package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/RunTimeAdmin/cribprotocol/attest"
	"github.com/RunTimeAdmin/cribprotocol/internal/fsx"
	"github.com/RunTimeAdmin/cribprotocol/tlog"
)

const maxWitnessFile = 64 << 10

// logSend asks network witnesses to cosign the log's latest checkpoint. It needs no private
// key: the checkpoint is already signed.
func logSend(args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("log send", flag.ContinueOnError)
	dir := fs.String("dir", "", "log folder, as published: a witness that cosigned a checkpoint never goes back")
	origin := fs.String("origin", "", "the log's name")
	logKeyStr := fs.String("log-key", "", "the log's public key, ed25519:<hex>")
	witnesses := fs.String("witnesses", "", "file with one \"<verifier key> <submission URL>\" per line")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *dir == "" || *origin == "" || *logKeyStr == "" || *witnesses == "" || fs.NArg() != 0 {
		return errors.New("log send needs --dir, --origin, --log-key and --witnesses")
	}
	logKey, err := attest.ParsePublicKey(*logKeyStr)
	if err != nil {
		return fmt.Errorf("--log-key %w", err)
	}
	data, err := fsx.ReadLimited(*witnesses, maxWitnessFile)
	if err != nil {
		return err
	}
	ws, err := parseWitnesses(string(data), *logKeyStr)
	if err != nil {
		return fmt.Errorf("%s %w", *witnesses, err)
	}
	cp, results, err := tlog.SubmitLatest(context.Background(), tlog.SubmitInput{
		Dir: *dir, Origin: *origin, LogKey: logKey, Witnesses: ws, CheckEntries: checkPublished,
	})
	if err != nil {
		return err
	}
	fmt.Fprintf(stdout, "checkpoint %d of %s\nlog verifier key: %s\n", cp.Size, cp.Origin, tlog.LogVerifierKey(cp.Origin, logKey))
	failed := 0
	for _, r := range results {
		switch {
		case r.Err != nil:
			failed++
			fmt.Fprintf(stdout, "  FAILED    %s: %s\n", r.Witness.Name, attest.Clean(r.Err.Error()))
			continue
		case r.Refreshed:
			fmt.Fprintf(stdout, "  refreshed %s at %s (in fresh/; the first one is kept)\n", r.Witness.Name, r.At.Format(time.RFC3339))
		default:
			fmt.Fprintf(stdout, "  cosigned  %s at %s\n", r.Witness.Name, r.At.Format(time.RFC3339))
		}
		fmt.Fprintf(stdout, "            policy line: witness %s %s\n", r.Witness.Name, attest.FormatPublicKey(r.Witness.Key))
	}
	if failed > 0 {
		return fmt.Errorf("no cosignature recorded from %d of %d witnesses", failed, len(results))
	}
	return nil
}

// parseWitnesses reads a witnesses file. A name or key listed twice is refused, as in a
// policy, and so is the log's own key.
func parseWitnesses(text, logKey string) ([]tlog.NetworkWitness, error) {
	var out []tlog.NetworkWitness
	seen := map[string]bool{logKey: true}
	for i, line := range strings.Split(text, "\n") {
		f := strings.Fields(line)
		if len(f) == 0 || strings.HasPrefix(f[0], "#") {
			continue
		}
		if len(f) != 2 {
			return nil, fmt.Errorf("line %d: want <verifier key> <submission URL>", i+1)
		}
		w, err := tlog.ParseWitnessKey(f[0])
		if err != nil {
			return nil, fmt.Errorf("line %d: %w", i+1, err)
		}
		key := attest.FormatPublicKey(w.Key)
		if _, err := attest.ParsePublicKey(key); err != nil { // refuses points no policy accepts
			return nil, fmt.Errorf("line %d: key %w", i+1, err)
		}
		if seen[key] || seen[w.Name] {
			return nil, fmt.Errorf("line %d: %s has a name or key already listed, or the log's own key", i+1, w.Name)
		}
		seen[key], seen[w.Name] = true, true
		u, err := tlog.ParseWitnessURL(f[1])
		if err != nil {
			return nil, fmt.Errorf("line %d: %w", i+1, err)
		}
		out = append(out, tlog.NetworkWitness{Witness: w, URL: u})
	}
	if len(out) == 0 {
		return nil, errors.New("lists no witnesses")
	}
	return out, nil
}
