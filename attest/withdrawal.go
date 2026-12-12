package attest

import (
	"crypto"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/RunTimeAdmin/cribprotocol/dsse"
	"github.com/RunTimeAdmin/cribprotocol/internal/edsign"
)

// A withdrawal is an attester taking back sidecars it signed: some named ones, or every
// sidecar its key ever signed (for a lost key). It is a DSSE envelope like a sidecar, with its
// own payload type, and it takes effect when it is in the witness log a verifier reads.
const (
	WithdrawalPayloadType = "application/vnd.cribprotocol.withdrawal+json"
	WithdrawalType        = "https://cribprotocol.com/withdrawal/v0.1"
	maxWithdrawn          = 1000
)

var withdrawalKeys = keyRule{closed: true, known: keySet("_type", "key", "withdrawn_at", "sidecars", "all_by_key", "reason")}

type Withdrawal struct {
	Type        string   `json:"_type"`
	Key         string   `json:"key"`
	WithdrawnAt string   `json:"withdrawn_at"`
	Sidecars    []string `json:"sidecars,omitempty"` // payload SHA-256 of each withdrawn sidecar
	AllByKey    bool     `json:"all_by_key,omitempty"`
	Reason      string   `json:"reason,omitempty"`
}

func (w *Withdrawal) Validate() error {
	if w.Type != WithdrawalType {
		return fmt.Errorf("_type must be %s", WithdrawalType)
	}
	if _, err := ParsePublicKey(w.Key); err != nil {
		return fmt.Errorf("key: %w", err)
	}
	if _, err := time.Parse(time.RFC3339, w.WithdrawnAt); err != nil || !strings.HasSuffix(w.WithdrawnAt, "Z") {
		return errors.New("withdrawn_at must be RFC 3339 UTC")
	}
	if w.AllByKey == (len(w.Sidecars) > 0) {
		return errors.New("a withdrawal names sidecars or sets all_by_key, exactly one of the two")
	}
	if len(w.Sidecars) > maxWithdrawn {
		return fmt.Errorf("at most %d sidecars per withdrawal", maxWithdrawn)
	}
	seen := map[string]bool{}
	for _, h := range w.Sidecars {
		if !isLowerHex(h, 64) || seen[h] {
			return fmt.Errorf("sidecar %q: want distinct payload SHA-256 values, 64 lowercase hex", h)
		}
		seen[h] = true
	}
	if len(w.Reason) > maxDetail {
		return errors.New("reason too long")
	}
	return nil
}

// SignWithdrawal seals w with priv, which must be w's key.
func SignWithdrawal(w *Withdrawal, signer crypto.Signer) ([]byte, error) {
	pub, err := edsign.Public(signer)
	if err != nil {
		return nil, err
	}
	if FormatPublicKey(pub) != w.Key {
		return nil, errors.New("signing key is not the withdrawal's key")
	}
	w.Type = WithdrawalType
	if err := w.Validate(); err != nil {
		return nil, err
	}
	payload, err := json.Marshal(w)
	if err != nil {
		return nil, err
	}
	env, err := dsse.Sign(signer, w.Key, WithdrawalPayloadType, payload)
	if err != nil {
		return nil, err
	}
	out, err := json.MarshalIndent(env, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(out, '\n'), nil
}

// ParseWithdrawal reads a withdrawal strictly and checks its signature against the key it names.
func ParseWithdrawal(data []byte) (*Withdrawal, error) {
	w, _, err := ParseWithdrawalHash(data)
	return w, err
}

// ParseWithdrawalHash is ParseWithdrawal that also returns the withdrawal's payload hash, its
// entry in a log, from the same parse.
func ParseWithdrawalHash(data []byte) (*Withdrawal, [32]byte, error) {
	env, payload, err := openEnvelope(data, WithdrawalPayloadType)
	if err != nil {
		return nil, [32]byte{}, err
	}
	var w Withdrawal
	if err := strictUnmarshal(payload, &w, withdrawalKeys); err != nil {
		return nil, [32]byte{}, fmt.Errorf("withdrawal: %w", err)
	}
	if err := checkSignature(env, payload, w.Key); err != nil {
		return nil, [32]byte{}, err
	}
	if err := w.Validate(); err != nil {
		return nil, [32]byte{}, err
	}
	return &w, sha256.Sum256(payload), nil
}
