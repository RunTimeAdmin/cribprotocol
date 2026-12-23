package main

import (
	"crypto"
	"crypto/ed25519"
	"errors"
	"flag"
	"fmt"
	"io"

	"github.com/RunTimeAdmin/cribprotocol/attest"
	"github.com/RunTimeAdmin/cribprotocol/internal/fsx"
	"github.com/RunTimeAdmin/cribprotocol/tlog"
)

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
		data, err := fsx.ReadLimited(p, attest.MaxSidecarBytes)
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
