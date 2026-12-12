package tlog

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"time"
)

// WitnessState is what a witness remembers about one log between runs: the last checkpoint
// it cosigned. It lives with the witness, never in the log folder.
type WitnessState struct {
	Origin string `json:"origin"`
	LogKey string `json:"log_key"`
	Size   uint64 `json:"size"`
	Root   string `json:"root"`
}

type CosignInput struct {
	Dir       string             // the log folder (a fresh pull of the log's git repo)
	Origin    string             // the log this witness has agreed to watch
	LogKey    ed25519.PublicKey  // the log operator's key, pinned by the witness
	Name      string             // the witness's own key name
	Key       ed25519.PrivateKey // the witness's key
	StatePath string
	Now       time.Time
	// CheckEntries, if set, must accept every entry before the witness cosigns. crib sets it to
	// require each entry's sidecar or withdrawal to be published in the log and valid.
	CheckEntries func(dir string, entries []Hash) error
}

// CosignLatest checks the log's latest checkpoint and cosigns it. It refuses when the
// checkpoint is not signed by the pinned log key, when it does not match the entries, when
// the log got smaller, or when the entries the witness already cosigned have changed.
//
// If the witness already cosigned this checkpoint, its cosignature is replaced by one with the
// current time (refreshed is true). A recent cosignature on the latest checkpoint is how a
// verifier tells a current copy of the log from an old one, so witnesses run on a schedule
// even when the log has not grown.
func CosignLatest(in CosignInput) (cp Checkpoint, refreshed bool, err error) {
	if !ValidName(in.Name) {
		return cp, false, errors.New("witness name must be non-empty with no spaces, '+' or control characters")
	}
	n, cp, err := Latest(in.Dir)
	if err != nil {
		return cp, false, err
	}
	if cp.Origin != in.Origin {
		return cp, false, fmt.Errorf("log origin is %q, this witness watches %q", cp.Origin, in.Origin)
	}
	if !n.SignedBy(in.Origin, in.LogKey) {
		return cp, false, errors.New("latest checkpoint is not signed by the pinned log key")
	}
	entries, err := ReadEntries(in.Dir)
	if err != nil {
		return cp, false, err
	}
	if uint64(len(entries)) != cp.Size || TreeHash(entries) != cp.Root {
		return cp, false, errors.New("entries.txt does not match the latest checkpoint")
	}

	logKey := "ed25519:" + hex.EncodeToString(in.LogKey)
	st, err := loadState(in.StatePath)
	if err != nil {
		return cp, false, err
	}
	if st != nil {
		if st.Origin != in.Origin || st.LogKey != logKey {
			return cp, false, errors.New("state file belongs to a different log or log key")
		}
		if cp.Size < st.Size {
			return cp, false, fmt.Errorf("log shrank from %d to %d entries; refusing to cosign", st.Size, cp.Size)
		}
		old, err := base64.StdEncoding.Strict().DecodeString(st.Root)
		if err != nil || len(old) != 32 {
			return cp, false, errors.New("state file root is corrupt")
		}
		if TreeHash(entries[:st.Size]) != Hash(old) {
			return cp, false, fmt.Errorf("the first %d entries no longer match the root this witness cosigned: history was rewritten; refusing to cosign", st.Size)
		}
	}

	if in.CheckEntries != nil {
		if err := in.CheckEntries(in.Dir, entries); err != nil {
			return cp, false, fmt.Errorf("refusing to cosign: %w", err)
		}
	}

	pub := in.Key.Public().(ed25519.PublicKey)
	now := uint64(in.Now.Unix())
	sig := Cosign(in.Name, in.Key, n.Text, now)
	placed := false
	for i, s := range n.Sigs {
		if s.Name == sig.Name && s.KeyHash == sig.KeyHash {
			// Only the first matching line counts for readers, so that is the one to refresh.
			// A clock that went backwards leaves the newer cosignature alone.
			if old, ok := n.CosignedBy(in.Name, pub); !ok || old < now {
				n.Sigs[i] = sig
			}
			placed, refreshed = true, true
			break
		}
	}
	if !placed {
		n.Sigs = append(n.Sigs, sig)
	}
	if err := writeAtomic(checkpointPath(in.Dir, cp.Size), n.Bytes()); err != nil {
		return cp, false, err
	}
	next := WitnessState{Origin: in.Origin, LogKey: logKey, Size: cp.Size, Root: base64.StdEncoding.EncodeToString(cp.Root[:])}
	data, _ := json.MarshalIndent(next, "", "  ")
	return cp, refreshed, writeAtomic(in.StatePath, append(data, '\n'))
}

func loadState(path string) (*WitnessState, error) {
	data, err := readLimited(path, 4096)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var st WitnessState
	if err := json.Unmarshal(data, &st); err != nil {
		return nil, fmt.Errorf("state file: %w", err)
	}
	return &st, nil
}
