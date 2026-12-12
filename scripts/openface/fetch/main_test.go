package main

import (
	"crypto/ed25519"
	"encoding/hex"
	"strings"
	"testing"
	"time"

	ofmanifest "github.com/openface-ai/openface/pkg/manifest"
)

func signedManifest(t *testing.T) (*ofmanifest.Manifest, string) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	m := &ofmanifest.Manifest{RepoID: "org/tiny", Revision: strings.Repeat("a", 40), CreatedAt: time.Unix(1_700_000_000, 0)}
	if err := m.Sign("witness-a", priv); err != nil {
		t.Fatal(err)
	}
	return m, hex.EncodeToString(pub)
}

func TestWitnessesV2SignedName(t *testing.T) {
	m, key := signedManifest(t)
	lines, trustedKey := witnesses(m, map[string]bool{key: true})
	if len(lines) != 1 || !strings.Contains(lines[0], "signature valid (signed by v2: name \"witness-a\"") {
		t.Fatalf("lines: %q", lines)
	}
	if trustedKey != key {
		t.Fatalf("trusted key %q, want %q", trustedKey, key)
	}
}

// Without the v2 signature the name and time are only claims.
func TestWitnessesV1OnlyIsUnsigned(t *testing.T) {
	m, _ := signedManifest(t)
	m.Attestations[0].SignatureV2Hex = ""
	lines, _ := witnesses(m, nil)
	if !strings.Contains(lines[0], "signature valid (unsigned claims") {
		t.Fatalf("lines: %q", lines)
	}
}

// A name changed under a v2 signature fails the check.
func TestWitnessesRenamedV2IsInvalid(t *testing.T) {
	m, key := signedManifest(t)
	m.Attestations[0].WitnessID = "someone-else"
	lines, trustedKey := witnesses(m, map[string]bool{key: true})
	if !strings.Contains(lines[0], "signature INVALID") || trustedKey != "" {
		t.Fatalf("lines %q, trusted %q", lines, trustedKey)
	}
}

// The identity key with an identity R and zero S verified for any manifest before v0.3.5
// (GHSA-fcjf-85w2-g7qf); it must not count, even when listed as trusted.
func TestWitnessesRefuseSmallOrderKey(t *testing.T) {
	m, _ := signedManifest(t)
	identity := "01" + strings.Repeat("00", 31)
	m.Attestations = []ofmanifest.Attestation{{
		WitnessID:    "keyless",
		PublicKeyHex: identity,
		SignatureHex: identity + strings.Repeat("00", 32),
		SignedAt:     time.Unix(1_700_000_000, 0),
	}}
	lines, trustedKey := witnesses(m, map[string]bool{identity: true})
	if !strings.Contains(lines[0], "signature INVALID") || trustedKey != "" {
		t.Fatalf("lines %q, trusted %q", lines, trustedKey)
	}
}
