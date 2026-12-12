package tlog

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"testing"
)

// Run one target at a time, for example:
//   go test ./tlog -run '^$' -fuzz FuzzParseNote -fuzztime 60s

// FuzzParseNote: an accepted note serialises back to exactly the bytes it came from, so two
// different files can never be the same note, and a log signature check on it never panics.
func FuzzParseNote(f *testing.F) {
	seed := sha256.Sum256([]byte("crib fuzz note key"))
	priv := ed25519.NewKeyFromSeed(seed[:])
	body := Checkpoint{Origin: "cribprotocol.com/log/fuzz", Size: 3, Root: Hash{1}}.Body()
	n := &Note{Text: body, Sigs: []SigLine{mustSignNote("cribprotocol.com/log/fuzz", priv, body), mustCosign("w", priv, body, 1700000000)}}
	f.Add(n.Bytes())
	f.Add([]byte("x\n\n— a AAAA\n"))
	pub := priv.Public().(ed25519.PublicKey)
	f.Fuzz(func(t *testing.T, data []byte) {
		got, err := ParseNote(data)
		if err != nil {
			return
		}
		if !bytes.Equal(got.Bytes(), data) {
			t.Fatalf("note does not round-trip:\n%q\n%q", data, got.Bytes())
		}
		got.SignedBy("cribprotocol.com/log/fuzz", pub)
		got.CosignedBy("w", pub)
		if cp, err := ParseBody(got.Text); err == nil && cp.Body() != got.Text {
			t.Fatalf("checkpoint body does not round-trip: %q", got.Text)
		}
	})
}
