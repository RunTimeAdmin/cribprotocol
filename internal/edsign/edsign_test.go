package edsign

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"io"
	"testing"
)

// liar returns a fixed signature, as a broken or hostile external signer might.
type liar struct{ pub ed25519.PublicKey }

func (l liar) Public() crypto.PublicKey { return l.pub }
func (l liar) Sign(io.Reader, []byte, crypto.SignerOpts) ([]byte, error) {
	return make([]byte, ed25519.SignatureSize), nil
}

func TestSign(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	sig, err := Sign(priv, []byte("msg"))
	if err != nil || !ed25519.Verify(pub, []byte("msg"), sig) {
		t.Fatalf("in-memory key: %v", err)
	}
	if _, err := Sign(liar{pub}, []byte("msg")); err == nil {
		t.Fatal("a signature that does not verify was returned")
	}
	ec, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if _, err := Sign(ec, []byte("msg")); err == nil {
		t.Fatal("a non-Ed25519 key signed")
	}
	if _, err := Public(nil); err == nil {
		t.Fatal("nil signer accepted")
	}
}
