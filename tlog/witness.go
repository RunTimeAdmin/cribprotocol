package tlog

import (
	"crypto"
	"crypto/ed25519"
	"encoding/base64"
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
	release, err := lockWitness(in.StatePath)
	if err != nil {
		return cp, false, err
	}
	defer release()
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
	// The checkpoint this witness cosigned last time must still be there, with its cosignature.
	// Readers cannot tell a deleted checkpoint or a stripped line from one never written, so the
	// witness is where removing its evidence becomes loud.
	if st != nil {
		old, _, err := ReadCheckpoint(in.Dir, st.Size)
		if err != nil {
			return cp, false, fmt.Errorf("the checkpoint this witness cosigned last time (size %d) is gone: %w; refusing to cosign", st.Size, err)
		}
		if _, ok := old.CosignedBy(in.Name, pub); !ok {
			return cp, false, fmt.Errorf("this witness's cosignature on checkpoint %d has been removed; refusing to cosign", st.Size)
		}
	}
	now := uint64(in.Now.Unix())
	// A cosignature earlier than one this witness already made would give entries a bound
	// earlier than the truth, so a clock that went backwards stops the witness. The log holds
	// its earlier cosignatures; the state file covers ones an operator has since removed.
	last, err := lastCosigned(in.Dir, in.Name, pub, cp.Size, n.Text)
	if err != nil {
		return cp, false, err
	}
	if st != nil && st.LastCosigned > last {
		last = st.LastCosigned
	}
	if now < last {
		return cp, false, fmt.Errorf("the clock reads %s, before this witness's last cosignature at %s; refusing to cosign until the clock is fixed",
			in.Now.UTC().Format(time.RFC3339), time.Unix(int64(last), 0).UTC().Format(time.RFC3339))
	}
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
	return cp, refreshed, saveState(in.StatePath, LogState{Origin: in.Origin, LogKey: formatLogKey(in.LogKey), Size: cp.Size,
		Root: base64.StdEncoding.EncodeToString(cp.Root[:]), LastCosigned: now})
}

// lockWitness stops two runs of one witness from cosigning at once. Each reads a checkpoint,
// adds its line and rewrites the file, so the later write would drop the earlier one's line,
// and with it the earliest time bound. The lock sits beside the state file, never in the log.
// Different witnesses each work in their own copy of the log, so they need no shared lock.
func lockWitness(statePath string) (release func(), err error) {
	f, err := os.OpenFile(statePath+".lock", os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		return nil, err
	}
	ok, err := tryLock(f)
	if err == nil && !ok {
		err = fmt.Errorf("another run of this witness holds %s.lock; try again when it finishes", statePath)
	}
	if err != nil {
		f.Close()
		return nil, err
	}
	return func() { f.Close() }, nil
}

// lastCosigned is the newest time among name's cosignatures in the log: on every checkpoint,
// and in fresh/ for the latest one.
func lastCosigned(dir, name string, pub ed25519.PublicKey, latest uint64, latestText string) (uint64, error) {
	sizes, err := Sizes(dir)
	if err != nil {
		return 0, err
	}
	cps, err := openCheckpoints(dir)
	if err != nil {
		return 0, err
	}
	defer cps.Close()
	var last uint64
	for _, size := range sizes {
		n, _, err := readCheckpoint(cps, size)
		if err != nil {
			return 0, err
		}
		if t, ok := n.CosignedBy(name, pub); ok && t > last {
			last = t
		}
	}
	if f, err := ReadFresh(dir, latest, latestText); err == nil && f != nil {
		if t, ok := f.CosignedBy(name, pub); ok && t > last {
			last = t
		}
	}
	return last, nil
}

// refresh puts sig, a cosignature of checkpoint n with the current time, into fresh/<size>:
// a copy of the checkpoint's text and the log's own signature, plus each witness's newest
// cosignature. Other witnesses' lines are kept. A clock that has not moved past the newest
// cosignature writes nothing and is an error, so a stuck clock does not look like a refresh.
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
		return fmt.Errorf("the clock has not moved past this witness's last cosignature at %s; nothing refreshed",
			time.Unix(int64(newest), 0).UTC().Format(time.RFC3339))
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
	data, err := readLogFile(dir, filepath.Join(freshDir, filepath.Base(p)), maxNoteBytes)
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
