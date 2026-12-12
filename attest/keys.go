package attest

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"filippo.io/edwards25519"
)

const (
	publicKeyPrefix = "ed25519:"
	keyFileHeader   = "crib-ed25519-private-key-v0"
)

// FormatPublicKey renders a key the one way Crib writes it: ed25519:<64 lowercase hex>.
func FormatPublicKey(pub ed25519.PublicKey) string {
	return publicKeyPrefix + hex.EncodeToString(pub)
}

// ParsePublicKey accepts only the canonical form, so two spellings of one key cannot exist.
func ParsePublicKey(s string) (ed25519.PublicKey, error) {
	rest, ok := strings.CutPrefix(s, publicKeyPrefix)
	if !ok || !isLowerHex(rest, ed25519.PublicKeySize*2) {
		return nil, errors.New("must be ed25519:<64 lowercase hex>")
	}
	b, _ := hex.DecodeString(rest)
	// Refuse encodings that are not a canonical point, and the small-order points: with a
	// small-order key, some fixed signatures verify for every message, so anyone could sign as it.
	p, err := new(edwards25519.Point).SetBytes(b)
	if err != nil || !bytes.Equal(p.Bytes(), b) {
		return nil, errors.New("not a canonical Ed25519 public key")
	}
	if new(edwards25519.Point).MultByCofactor(p).Equal(edwards25519.NewIdentityPoint()) == 1 {
		return nil, errors.New("Ed25519 public key has small order")
	}
	return ed25519.PublicKey(b), nil
}

// GenerateKeyFile writes a new private key to path and returns the public key string.
// It refuses to overwrite an existing file.
// shortcut: mode 0600 does nothing on Windows, where the file relies on the profile folder's ACLs; revisit in the key custody session.
func GenerateKeyFile(path string) (string, error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return "", err
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return "", err
	}
	_, werr := fmt.Fprintf(f, "%s\n%s\n", keyFileHeader, hex.EncodeToString(priv.Seed()))
	cerr := f.Close()
	if werr != nil {
		return "", werr
	}
	if cerr != nil {
		return "", cerr
	}
	return FormatPublicKey(pub), nil
}

// ReadKeyFile loads a private key written by GenerateKeyFile.
func ReadKeyFile(path string) (ed25519.PrivateKey, error) {
	data, err := readLimited(path, 4096)
	if err != nil {
		return nil, err
	}
	fields := strings.Fields(string(data))
	if len(fields) != 2 || fields[0] != keyFileHeader || !isLowerHex(fields[1], ed25519.SeedSize*2) {
		return nil, fmt.Errorf("%s is not a crib key file", path)
	}
	seed, _ := hex.DecodeString(fields[1])
	return ed25519.NewKeyFromSeed(seed), nil
}

// readLimited reads a whole file but refuses one larger than max bytes.
func readLimited(path string, max int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, max+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > max {
		return nil, fmt.Errorf("%s is larger than %d bytes", path, max)
	}
	return data, nil
}

// ReadLimited is readLimited for callers outside the package.
func ReadLimited(path string, max int64) ([]byte, error) { return readLimited(path, max) }
