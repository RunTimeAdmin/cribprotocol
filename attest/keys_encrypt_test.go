package attest

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"strings"
	"testing"
)

// Encrypted key files (external security review, L-5). Everything here stays in memory.
func TestEncryptedKey(t *testing.T) {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	plain := plainKeyFile(priv)
	enc, err := EncryptKey(plain, "correct horse")
	if err != nil {
		t.Fatal(err)
	}
	if !IsEncryptedKey(enc) || IsEncryptedKey(plain) {
		t.Fatal("IsEncryptedKey got the plain or the encrypted file wrong")
	}
	if bytes.Contains(enc, plain[len(keyFileHeader)+1:len(plain)-1]) {
		t.Fatal("the seed appears in the encrypted file")
	}
	pass := func(p string) func() (string, error) { return func() (string, error) { return p, nil } }

	got, err := ParseKeyFile(enc, pass("correct horse"))
	if err != nil || !got.Equal(priv) {
		t.Fatalf("round trip: %v", err)
	}
	if _, err := ParseKeyFile(enc, pass("wrong horse")); err == nil || !strings.Contains(err.Error(), "wrong passphrase") {
		t.Fatalf("wrong passphrase: %v", err)
	}
	if _, err := ParseKeyFile(enc, nil); err == nil {
		t.Fatal("encrypted key read with no passphrase")
	}
	// A plain key never asks for a passphrase.
	asked := false
	if got, err := ParseKeyFile(plain, func() (string, error) { asked = true; return "", nil }); err != nil || !got.Equal(priv) || asked {
		t.Fatalf("plain key: asked=%v err=%v", asked, err)
	}
	if _, err := EncryptKey(plain, ""); err == nil {
		t.Fatal("empty passphrase accepted")
	}
}

func TestEncryptedKeyTampered(t *testing.T) {
	enc, err := EncryptKey([]byte(keyFileHeader+"\n"+strings.Repeat("ab", 32)+"\n"), "pw")
	if err != nil {
		t.Fatal(err)
	}
	// Flip one character in the base64 body, after the header and the first stanza line.
	lines := strings.Split(string(enc), "\n")
	body := []byte(lines[len(lines)-3])
	if body[0] == 'A' {
		body[0] = 'B'
	} else {
		body[0] = 'A'
	}
	lines[len(lines)-3] = string(body)
	if _, err := ParseKeyFile([]byte(strings.Join(lines, "\n")), func() (string, error) { return "pw", nil }); err == nil {
		t.Fatal("tampered encrypted key accepted")
	}
}
