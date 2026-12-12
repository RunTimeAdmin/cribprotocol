package main

import (
	"crypto"
	"crypto/ed25519"
	"errors"
	"fmt"
	"io"
	"strings"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"

	"github.com/RunTimeAdmin/cribprotocol/attest"
)

// agentPrefix marks a --key that names a key held in ssh-agent by its public key, instead of a
// key file: --key ssh-agent:ed25519:<64 hex>. The private key never enters crib.
const agentPrefix = "ssh-agent:"

// loadSigner returns the key that --key names: a key file (plain or encrypted), or a key in
// ssh-agent.
func loadSigner(ref string) (crypto.Signer, error) {
	rest, ok := strings.CutPrefix(ref, agentPrefix)
	if !ok {
		return attest.ReadKeyFile(ref, passphraseFor(ref))
	}
	pub, err := attest.ParsePublicKey(rest)
	if err != nil {
		return nil, fmt.Errorf("--key %s<public key>: %w", agentPrefix, err)
	}
	conn, err := dialAgent()
	if err != nil {
		return nil, fmt.Errorf("connecting to ssh-agent: %w", err)
	}
	s, err := agentSigner(conn, pub)
	if err != nil {
		conn.Close()
		return nil, err
	}
	s.(*agentKey).conn = conn
	return s, nil
}

// closeKey closes the ssh-agent connection behind key, if it has one.
func closeKey(key crypto.Signer) {
	if c, ok := key.(io.Closer); ok {
		c.Close()
	}
}

// agentKey signs with one Ed25519 key held in ssh-agent. For ssh-ed25519 the agent signs the
// message itself, with no hashing, so the result is a plain Ed25519 signature.
type agentKey struct {
	client agent.Agent
	key    ssh.PublicKey
	pub    ed25519.PublicKey
	conn   io.Closer // the agent connection; nil in tests that pass their own
}

func (k *agentKey) Close() error {
	if k.conn == nil {
		return nil
	}
	return k.conn.Close()
}

// agentSigner finds the agent key whose public key is pub.
func agentSigner(conn io.ReadWriter, pub ed25519.PublicKey) (crypto.Signer, error) {
	client := agent.NewClient(conn)
	keys, err := client.List()
	if err != nil {
		return nil, fmt.Errorf("listing ssh-agent keys: %w", err)
	}
	for _, k := range keys {
		if k.Type() != ssh.KeyAlgoED25519 {
			continue
		}
		sk, err := ssh.ParsePublicKey(k.Marshal())
		if err != nil {
			continue
		}
		cpk, ok := sk.(ssh.CryptoPublicKey)
		if !ok {
			continue
		}
		if p, ok := cpk.CryptoPublicKey().(ed25519.PublicKey); ok && p.Equal(pub) {
			return &agentKey{client: client, key: sk, pub: pub}, nil
		}
	}
	return nil, fmt.Errorf("ssh-agent holds no key %s", attest.FormatPublicKey(pub))
}

func (k *agentKey) Public() crypto.PublicKey { return k.pub }

func (k *agentKey) Sign(_ io.Reader, msg []byte, opts crypto.SignerOpts) ([]byte, error) {
	if opts.HashFunc() != crypto.Hash(0) {
		return nil, errors.New("ssh-agent keys sign whole messages only (pure Ed25519)")
	}
	sig, err := k.client.Sign(k.key, msg)
	if err != nil {
		return nil, fmt.Errorf("ssh-agent: %w", err)
	}
	if sig.Format != ssh.KeyAlgoED25519 {
		return nil, fmt.Errorf("ssh-agent returned a %s signature, not ssh-ed25519", sig.Format)
	}
	// The caller verifies it before use (internal/edsign).
	return sig.Blob, nil
}
