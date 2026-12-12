package tlog

import (
	"crypto"
	"crypto/ed25519"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"time"

	"github.com/RunTimeAdmin/cribprotocol/internal/edsign"
)

// freshDir holds witnesses' refresh cosignatures, apart from the checkpoints, so a refresh
// never replaces a first cosignature.
const freshDir = "fresh"

type CosignInput struct {
	Dir       string            // the log folder (a fresh pull of the log's git repo)
	Origin    string            // the log this witness has agreed to watch
	LogKey    ed25519.PublicKey // the log operator's key, pinned by the witness
	Name      string            // the witness's own key name
	Key       crypto.Signer     // the witness's key, in memory or held elsewhere such as in ssh-agent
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
// The witness's first cosignature on a checkpoint is never replaced: it is the earliest time
// the witness vouched for those entries, which is the bound verifiers report. If the witness
// already cosigned this checkpoint, it writes a cosignature with the current time into
// fresh/<size> instead (refreshed is true). A recent cosignature on the latest checkpoint is
// how a verifier tells a current copy of the log from an old one, so witnesses run on a
// schedule even when the log has not grown.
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

	st, err := LoadState(in.StatePath)
	if err != nil {
		return cp, false, err
	}
	if st != nil {
		if err := st.CheckExtends(in.Origin, in.LogKey, entries); err != nil {
			return cp, false, fmt.Errorf("%w; refusing to cosign", err)
		}
	}

	if in.CheckEntries != nil {
		if err := in.CheckEntries(in.Dir, entries); err != nil {
			return cp, false, fmt.Errorf("refusing to cosign: %w", err)
		}
	}

	pub, err := edsign.Public(in.Key)
	if err != nil {
		return cp, false, err
	}
	now := uint64(in.Now.Unix())
	sig, err := Cosign(in.Name, in.Key, n.Text, now)
	if err != nil {
		return cp, false, err
	}
	if first, ok := n.CosignedBy(in.Name, pub); ok {
		// Already cosigned: keep that first cosignature, and refresh in fresh/<size>.
		refreshed = true
		if err := refresh(in.Dir, cp, n, sig, pub, first, now); err != nil {
			return cp, false, err
		}
	} else {
		// Readers try only the first line matching a name and key hash, so a line there that
		// does not verify (a decoy, or damage) is replaced rather than shadowing this one.
		placed := false
		for i, s := range n.Sigs {
			if s.Name == sig.Name && s.KeyHash == sig.KeyHash {
				n.Sigs[i], placed = sig, true
				break
			}
		}
		if !placed {
			n.Sigs = append(n.Sigs, sig)
		}
		if err := writeAtomic(checkpointPath(in.Dir, cp.Size), n.Bytes()); err != nil {
			return cp, false, err
		}
	}
	return cp, refreshed, SaveState(in.StatePath, in.Origin, in.LogKey, cp.Size, cp.Root)
}

// refresh puts sig, a cosignature of checkpoint n with the current time, into fresh/<size>:
// a copy of the checkpoint's text and the log's own signature, plus each witness's newest
// cosignature. Other witnesses' lines are kept. A clock that went backwards leaves a newer
// cosignature alone.
func refresh(dir string, cp Checkpoint, n *Note, sig SigLine, pub ed25519.PublicKey, first, now uint64) error {
	if err := os.Mkdir(filepath.Join(dir, freshDir), 0o755); err != nil && !errors.Is(err, os.ErrExist) {
		return err
	}
	// A link here could point the write anywhere: refuse it, never write through it.
	for _, p := range []string{filepath.Join(dir, freshDir), freshPath(dir, cp.Size)} {
		if err := refuseSymlink(p); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	f, err := ReadFresh(dir, cp.Size, n.Text)
	if err != nil {
		// A copy that does not parse, or is of other text, is rebuilt rather than blocking
		// the witness; readers would refuse it anyway.
		f = nil
	}
	if f == nil {
		f = &Note{Text: n.Text}
		for _, s := range n.Sigs {
			if s.Name == cp.Origin {
				f.Sigs = append(f.Sigs, s)
			}
		}
	}
	newest := first
	if t, ok := f.CosignedBy(sig.Name, pub); ok && t > newest {
		newest = t
	}
	if now <= newest {
		return nil
	}
	placed := false
	for i, s := range f.Sigs {
		if s.Name == sig.Name && s.KeyHash == sig.KeyHash {
			f.Sigs[i], placed = sig, true
			break
		}
	}
	if !placed {
		f.Sigs = append(f.Sigs, sig)
	}
	return writeAtomic(freshPath(dir, cp.Size), f.Bytes())
}

// ReadFresh reads fresh/<size>, the copy of checkpoint <size> that carries witnesses' refresh
// cosignatures. It returns nil if there is none. Its text must be exactly the checkpoint's
// text, so a cosignature in it is a cosignature of that checkpoint.
func ReadFresh(dir string, size uint64, text string) (*Note, error) {
	if err := refuseSymlink(filepath.Join(dir, freshDir)); errors.Is(err, os.ErrNotExist) {
		return nil, nil
	} else if err != nil {
		return nil, err
	}
	p := freshPath(dir, size)
	if err := refuseSymlink(p); errors.Is(err, os.ErrNotExist) {
		return nil, nil
	} else if err != nil {
		return nil, err
	}
	data, err := readLimited(p, maxNoteBytes)
	if err != nil {
		return nil, err
	}
	f, err := ParseNote(data)
	if err != nil {
		return nil, fmt.Errorf("fresh/%d: %w", size, err)
	}
	if f.Text != text {
		return nil, fmt.Errorf("fresh/%d is not a copy of checkpoint %d", size, size)
	}
	return f, nil
}

func freshPath(dir string, size uint64) string {
	return filepath.Join(dir, freshDir, strconv.FormatUint(size, 10))
}
