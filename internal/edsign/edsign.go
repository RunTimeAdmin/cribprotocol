// Package edsign signs with an Ed25519 key that may live outside the process, such as in
// ssh-agent, behind the standard crypto.Signer interface.
package edsign

import (
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
)

// Public returns s's public key, which must be Ed25519.
func Public(s crypto.Signer) (ed25519.PublicKey, error) {
	if s == nil {
		return nil, errors.New("no signing key")
	}
	pub, ok := s.Public().(ed25519.PublicKey)
	if !ok || len(pub) != ed25519.PublicKeySize {
		return nil, errors.New("signing key is not Ed25519")
	}
	return pub, nil
}

// Sign returns a pure Ed25519 signature over msg. The signature is verified before it is
// returned: a signer outside the process could return anything, and a bad signature must
// never reach a sidecar or a log.
func Sign(s crypto.Signer, msg []byte) ([]byte, error) {
	pub, err := Public(s)
	if err != nil {
		return nil, err
	}
	sig, err := s.Sign(rand.Reader, msg, crypto.Hash(0))
	if err != nil {
		return nil, err
	}
	if len(sig) != ed25519.SignatureSize || !ed25519.Verify(pub, msg, sig) {
		return nil, errors.New("the signer returned a signature that does not verify")
	}
	return sig, nil
}
