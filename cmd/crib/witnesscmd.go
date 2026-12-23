package main

import (
	"crypto/ed25519"
	"errors"
	"flag"
	"fmt"
	"io"
	"time"

	"github.com/RunTimeAdmin/cribprotocol/attest"
	"github.com/RunTimeAdmin/cribprotocol/tlog"
)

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
