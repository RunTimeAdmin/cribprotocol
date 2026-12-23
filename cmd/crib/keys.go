package main

import (
	"crypto/ed25519"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	"golang.org/x/term"

	"github.com/RunTimeAdmin/cribprotocol/attest"
	"github.com/RunTimeAdmin/cribprotocol/internal/fsx"
)

// passphraseEnv names a file holding the passphrase for encrypted keys, for runs with no
// terminal, such as a witness on a schedule. The file must be readable by its owner only.
const passphraseEnv = "CRIB_PASSPHRASE_FILE"

// passphraseFor returns the passphrase source for the key at path.
func passphraseFor(path string) func() (string, error) {
	return func() (string, error) { return readPassphrase("passphrase for "+path+": ", false) }
}

// readPassphrase takes the passphrase from the file named by CRIB_PASSPHRASE_FILE, or else asks
// on the terminal without echoing it. With confirm, the terminal asks twice.
func readPassphrase(prompt string, confirm bool) (string, error) {
	if path := os.Getenv(passphraseEnv); path != "" {
		// Anyone who can read this file can decrypt the key, so refuse it when others can, or
		// when that cannot be checked.
		open, err := othersCanRead(path)
		if err != nil {
			return "", fmt.Errorf("%s: checking who can read %s: %w", passphraseEnv, path, err)
		}
		if open {
			return "", fmt.Errorf("%s (%s) can be read by other users, which defeats the key's encryption; make it readable by its owner only", passphraseEnv, path)
		}
		data, err := fsx.ReadLimited(path, 4096)
		if err != nil {
			return "", fmt.Errorf("%s: %w", passphraseEnv, err)
		}
		p := strings.TrimSuffix(strings.TrimSuffix(string(data), "\n"), "\r")
		if p == "" {
			return "", fmt.Errorf("%s names an empty file", passphraseEnv)
		}
		return p, nil
	}
	fd := int(os.Stdin.Fd())
	if !term.IsTerminal(fd) {
		return "", fmt.Errorf("no terminal to ask for the passphrase; name a passphrase file in %s", passphraseEnv)
	}
	ask := func(prompt string) (string, error) {
		fmt.Fprint(os.Stderr, prompt)
		b, err := term.ReadPassword(fd)
		fmt.Fprintln(os.Stderr)
		return string(b), err
	}
	p, err := ask(prompt)
	if err != nil {
		return "", err
	}
	if p == "" {
		return "", errors.New("empty passphrase")
	}
	if confirm {
		again, err := ask("again: ")
		if err != nil {
			return "", err
		}
		if again != p {
			return "", errors.New("the passphrases do not match")
		}
	}
	return p, nil
}

// keyCmd handles crib key encrypt, which writes an encrypted copy of a plain key file.
func keyCmd(args []string, stdout io.Writer) error {
	if len(args) == 0 || args[0] != "encrypt" {
		return errors.New("key needs encrypt")
	}
	fs := flag.NewFlagSet("key encrypt", flag.ContinueOnError)
	in := fs.String("in", "", "plain key file to encrypt")
	out := fs.String("out", "", "where to write the encrypted key (refuses to overwrite)")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	if *in == "" || *out == "" || fs.NArg() != 0 {
		return errors.New("key encrypt needs --in <file> and --out <file>")
	}
	data, err := fsx.ReadLimited(*in, 4096)
	if err != nil {
		return err
	}
	if attest.IsEncryptedKey(data) {
		return fmt.Errorf("%s is already encrypted", *in)
	}
	key, err := attest.ParseKeyFile(data, nil)
	if err != nil {
		return fmt.Errorf("%s: %w", *in, err)
	}
	pass, err := readPassphrase("passphrase for the encrypted key: ", true)
	if err != nil {
		return err
	}
	enc, err := attest.EncryptKey(data, pass)
	if err != nil {
		return err
	}
	if err := attest.WriteKeyFile(*out, enc); err != nil {
		return err
	}
	pub := attest.FormatPublicKey(key.Public().(ed25519.PublicKey))
	fmt.Fprintf(stdout, "encrypted key written to %s\npublic key: %s\ncheck that it works, then delete %s yourself\n", *out, pub, *in)
	return nil
}
