// Package dsse implements the DSSE v1 signing envelope with Ed25519 keys.
// Spec: https://github.com/secure-systems-lab/dsse/blob/master/protocol.md
package dsse

import (
	"bytes"
	"crypto"
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"strconv"
	"strings"

	"github.com/RunTimeAdmin/cribprotocol/internal/edsign"
)

// InTotoPayloadType is the payload type for an in-toto Statement.
const InTotoPayloadType = "application/vnd.in-toto+json"

type Signature struct {
	KeyID string `json:"keyid,omitempty"`
	Sig   string `json:"sig"`
}

type Envelope struct {
	PayloadType string      `json:"payloadType"`
	Payload     string      `json:"payload"`
	Signatures  []Signature `json:"signatures"`
}

// PAE is DSSE's pre-authentication encoding. Signatures cover these bytes, which ties the
// payload type to the payload so a signature cannot be reused in another context.
func PAE(payloadType string, payload []byte) []byte {
	var b bytes.Buffer
	b.WriteString("DSSEv1 ")
	b.WriteString(strconv.Itoa(len(payloadType)))
	b.WriteByte(' ')
	b.WriteString(payloadType)
	b.WriteByte(' ')
	b.WriteString(strconv.Itoa(len(payload)))
	b.WriteByte(' ')
	b.Write(payload)
	return b.Bytes()
}

// Sign returns an envelope carrying payload and one Ed25519 signature over its PAE. The key may
// be in memory or held elsewhere, such as in ssh-agent.
func Sign(signer crypto.Signer, keyID, payloadType string, payload []byte) (Envelope, error) {
	sig, err := edsign.Sign(signer, PAE(payloadType, payload))
	if err != nil {
		return Envelope{}, err
	}
	return Envelope{
		PayloadType: payloadType,
		Payload:     base64.StdEncoding.EncodeToString(payload),
		Signatures:  []Signature{{KeyID: keyID, Sig: base64.StdEncoding.EncodeToString(sig)}},
	}, nil
}

// decodeB64 accepts only canonical standard base64. Go's decoder skips CR and LF even in
// strict mode, so those are refused first; otherwise one sidecar could be spelled many ways.
func decodeB64(s string) ([]byte, error) {
	if strings.ContainsAny(s, "\r\n") {
		return nil, errors.New("line breaks in base64")
	}
	return base64.StdEncoding.Strict().DecodeString(s)
}

// DecodePayload returns the envelope's payload bytes.
func DecodePayload(env Envelope) ([]byte, error) {
	p, err := decodeB64(env.Payload)
	if err != nil {
		return nil, errors.New("payload is not canonical standard base64")
	}
	return p, nil
}

// Verify checks that env carries exactly one signature and that it is a valid Ed25519
// signature by pub over the PAE of env.PayloadType and payload.
// shortcut: one signer per envelope, upgrade if attesters ever co-sign one sidecar.
func Verify(env Envelope, payload []byte, pub ed25519.PublicKey) error {
	if len(env.Signatures) != 1 {
		return errors.New("envelope must carry exactly one signature")
	}
	sig, err := decodeB64(env.Signatures[0].Sig)
	if err != nil || len(sig) != ed25519.SignatureSize {
		return errors.New("signature is not a base64 Ed25519 signature")
	}
	if len(pub) != ed25519.PublicKeySize {
		return errors.New("bad public key length")
	}
	if !ed25519.Verify(pub, PAE(env.PayloadType, payload), sig) {
		return errors.New("signature does not verify")
	}
	return nil
}
