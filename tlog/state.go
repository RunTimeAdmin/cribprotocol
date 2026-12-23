package tlog

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"

	"github.com/RunTimeAdmin/cribprotocol/internal/fsx"
)

// LogState is what a witness or a verifier remembers about one log between runs: the last
// checkpoint it accepted. It lives with them, never in the log folder.
type LogState struct {
	Origin string `json:"origin"`
	LogKey string `json:"log_key"`
	Size   uint64 `json:"size"`
	Root   string `json:"root"`
	// LastCosigned is a witness's newest cosignature time on this log. A witness refuses to
	// cosign with an earlier clock. Verifiers leave it out.
	LastCosigned uint64 `json:"last_cosigned,omitempty"`
	// Cosignature is a witness's own cosignature on checkpoint Size, base64, kept so it can
	// put it back if the log does not have it (crib witness cosign --resubmit).
	Cosignature string `json:"cosignature,omitempty"`
	// ClockResets are the times its operator said its clock was ahead (crib witness cosign
	// --clock-checked).
	ClockResets []ClockReset `json:"clock_resets,omitempty"`
}

func formatLogKey(k ed25519.PublicKey) string { return "ed25519:" + hex.EncodeToString(k) }

// maxStateBytes caps the state file. Each clock reset, which the operator confirms by hand, adds
// about 60 bytes, so this is far more than one will ever hold.
const maxStateBytes = 1 << 20

// LoadState reads a state file. It returns nil, with no error, if there is none yet.
func LoadState(path string) (*LogState, error) {
	data, err := fsx.ReadLimited(path, maxStateBytes)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var st LogState
	if err := json.Unmarshal(data, &st); err != nil {
		return nil, fmt.Errorf("state file: %w", err)
	}
	return &st, nil
}

// CheckExtends refuses unless entries, the whole of a log already checked against its latest
// checkpoint, extend the checkpoint recorded in st: same log, no smaller, and the first st.Size
// entries still giving the recorded root.
func (st *LogState) CheckExtends(origin string, logKey ed25519.PublicKey, entries []Hash) error {
	if st.Origin != origin || st.LogKey != formatLogKey(logKey) {
		return errors.New("state file belongs to a different log or log key")
	}
	if uint64(len(entries)) < st.Size {
		return fmt.Errorf("log shrank from %d to %d entries", st.Size, len(entries))
	}
	old, err := base64.StdEncoding.Strict().DecodeString(st.Root)
	if err != nil || len(old) != 32 {
		return errors.New("state file root is corrupt")
	}
	if TreeHash(entries[:st.Size]) != Hash(old) {
		return fmt.Errorf("the first %d entries no longer match the root seen last time: history was rewritten", st.Size)
	}
	return nil
}

// SaveState records checkpoint (size, root) of the log as the last one accepted.
func SaveState(path, origin string, logKey ed25519.PublicKey, size uint64, root Hash) error {
	return saveState(path, LogState{Origin: origin, LogKey: formatLogKey(logKey), Size: size, Root: base64.StdEncoding.EncodeToString(root[:])})
}

func saveState(path string, st LogState) error {
	data, _ := json.MarshalIndent(st, "", "  ")
	return fsx.ReplaceAtomic(path, append(data, '\n'), 0o600)
}
