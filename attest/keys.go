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
	"path/filepath"
	"strings"

	"filippo.io/age"
	"filippo.io/age/armor"
	"filippo.io/edwards25519"

	"github.com/RunTimeAdmin/cribprotocol/internal/fsx"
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

// GenerateKeyFile writes a new private key to path and returns the public key string. With a
// non-empty passphrase the file is encrypted (see EncryptKey). It refuses to overwrite an
// existing file, and the file is readable by its owner only.
func GenerateKeyFile(path, passphrase string) (string, error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return "", err
	}
	data := plainKeyFile(priv)
	if passphrase != "" {
		if data, err = EncryptKey(data, passphrase); err != nil {
			return "", err
		}
	}
	if err := WriteKeyFile(path, data); err != nil {
		return "", err
	}
	return FormatPublicKey(pub), nil
}

func plainKeyFile(priv ed25519.PrivateKey) []byte {
	return fmt.Appendf(nil, "%s\n%s\n", keyFileHeader, hex.EncodeToString(priv.Seed()))
}

// WriteKeyFile creates path, readable and writable by its owner only, and writes data to it. It
// refuses to overwrite an existing file. The file never exists with wider permissions, not even
// empty: a program that opened it in that moment could read the key written to it later.
func WriteKeyFile(path string, data []byte) error {
	f, err := createOwnerOnly(path)
	if err != nil {
		return err
	}
	// Again by name: on Windows a drive without permissions (FAT, exFAT) ignores the ones given
	// when the file was created, and only this step reports it.
	if err := restrictToOwner(path); err != nil {
		f.Close()
		os.Remove(path)
		return fmt.Errorf("restricting %s to its owner: %w", path, err)
	}
	if err := fsx.Finish(f, data); err != nil {
		// Created above, so the partial file is this call's own. Left behind, it would look
		// like a key and stop the next try with "file exists".
		os.Remove(path)
		return err
	}
	return fsx.SyncDir(filepath.Dir(path))
}

// EncryptKey encrypts a key file's contents with a passphrase, as an armored age file (scrypt).
// The age command line tool can decrypt it too: age -d key.age.
func EncryptKey(plain []byte, passphrase string) ([]byte, error) {
	r, err := age.NewScryptRecipient(passphrase)
	if err != nil {
		return nil, err
	}
	var out bytes.Buffer
	aw := armor.NewWriter(&out)
	w, err := age.Encrypt(aw, r)
	if err != nil {
		return nil, err
	}
	if _, err := w.Write(plain); err != nil {
		return nil, err
	}
	if err := w.Close(); err != nil {
		return nil, err
	}
	if err := aw.Close(); err != nil {
		return nil, err
	}
	return out.Bytes(), nil
}

// IsEncryptedKey reports whether key file contents are encrypted.
func IsEncryptedKey(data []byte) bool {
	return bytes.HasPrefix(bytes.TrimLeft(data, " \t\r\n"), []byte(armor.Header))
}

// ParseKeyFile reads key file contents. An encrypted key is decrypted with the passphrase that
// passphrase returns; it is called only for an encrypted key, and may be nil otherwise.
func ParseKeyFile(data []byte, passphrase func() (string, error)) (ed25519.PrivateKey, error) {
	if IsEncryptedKey(data) {
		if passphrase == nil {
			return nil, errors.New("the key is encrypted and no passphrase was given")
		}
		pass, err := passphrase()
		if err != nil {
			return nil, err
		}
		id, err := age.NewScryptIdentity(pass)
		if err != nil {
			return nil, err
		}
		r, err := age.Decrypt(armor.NewReader(bytes.NewReader(data)), id)
		if err != nil {
			return nil, fmt.Errorf("decrypting the key (wrong passphrase?): %w", err)
		}
		if data, err = io.ReadAll(io.LimitReader(r, 4096)); err != nil {
			return nil, fmt.Errorf("decrypting the key: %w", err)
		}
	}
	fields := strings.Fields(string(data))
	if len(fields) != 2 || fields[0] != keyFileHeader || !isLowerHex(fields[1], ed25519.SeedSize*2) {
		return nil, errors.New("not a crib key file")
	}
	seed, _ := hex.DecodeString(fields[1])
	return ed25519.NewKeyFromSeed(seed), nil
}

// ReadKeyFile loads a private key written by GenerateKeyFile, plain or encrypted.
func ReadKeyFile(path string, passphrase func() (string, error)) (ed25519.PrivateKey, error) {
	data, err := readLimited(path, 4096)
	if err != nil {
		return nil, err
	}
	k, err := ParseKeyFile(data, passphrase)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return k, nil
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
