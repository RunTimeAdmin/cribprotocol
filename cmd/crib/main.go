// Command crib signs and verifies Crib attestation sidecars.
package main

import (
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
	data, err := fsx.ReadLimited(path, attest.MaxManifestBytes)
	if err != nil {
		return nil, err
	}
	return attest.ParseManifest(data)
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
		data, err := fsx.ReadLimited(p, attest.MaxSidecarBytes)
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
