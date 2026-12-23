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
	"github.com/RunTimeAdmin/cribprotocol/internal/fsx"
	"github.com/RunTimeAdmin/cribprotocol/internal/textrule"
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
	// ClockChecked is the witness operator's word that the clock is right, given as the time of
	// the witness's last cosignature that a clock refusal showed them. It lets one run cosign
	// with a clock before that cosignature (the clock was ahead when it was made) or more than
	// maxClockJump after it. It must name that time exactly, so a copy left in a script cannot
	// wave through a later jump.
	ClockChecked time.Time
	// Resubmit puts back this witness's cosignature on the checkpoint it cosigned last time,
	// kept in the state file, when the log does not have it: for example when the pull request
	// that carried it was closed unmerged. It never replaces a cosignature that verifies.
	Resubmit bool
}

// maxClockJump is how far past its last cosignature a witness's clock may move before the
// witness stops to ask. Witnesses run daily, so two missed runs fit. A clock far ahead would
// otherwise sign a time that, once it arrives, makes an old copy of the log look fresh.
const maxClockJump = 48 * time.Hour

// minWitnessClock is before the first crib log, so a clock earlier than this is wrong: a dead
// clock battery usually reads 1970. It matters most on a witness's first run, when there is no
// earlier cosignature to compare with. A variable so tests can use small times.
var minWitnessClock = time.Date(2025, 1, 1, 0, 0, 0, 0, time.UTC)

// ClockReset records an operator's word that this witness's own cosignatures timed after
// From and no later than To were made while its clock was ahead. The witness leaves them out
// when it works out its last cosignature time. Verifiers need nothing: they skip a cosignature
// more than 5 minutes ahead, and one earlier than the same witness's on a smaller checkpoint,
// so cosigning again with the right clock can only make a bound later, never earlier. It does
// not cancel the ahead cosignatures: once their time arrives, a copy of the log kept from then
// counts as fresh (SPEC 7.2).
type ClockReset struct {
	From uint64 `json:"from"`
	To   uint64 `json:"to"`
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
	if !textrule.ValidName(in.Name) {
		return cp, false, errors.New("witness name must be non-empty with no spaces, '+' or control characters")
	}
	release, err := lockBeside(in.StatePath)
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
			if err := resubmit(in, st, old, pub); err != nil {
				return cp, false, err
			}
			if st.Size == cp.Size {
				n = old
			}
		}
	}
	if in.Now.Before(minWitnessClock) {
		return cp, false, fmt.Errorf("the clock reads %s, before any crib log existed (%s), so it is wrong; refusing to cosign",
			in.Now.UTC().Format(time.RFC3339), minWitnessClock.Format(time.DateOnly))
	}
	now := uint64(in.Now.Unix())
	// A cosignature earlier than one this witness already made would give entries a bound
	// earlier than the truth, so a clock that went backwards stops the witness. The log holds
	// its earlier cosignatures; the state file covers ones an operator has since removed.
	var resets []ClockReset
	if st != nil {
		resets = st.ClockResets
	}
	last, cpBytes, err := lastCosigned(in, pub, entries, cp.Size, n.Text, resets)
	if err != nil {
		return cp, false, fmt.Errorf("%w; refusing to cosign", err)
	}
	if st != nil && st.LastCosigned > last {
		last = st.LastCosigned
	}
	lastAt, nowAt := time.Unix(int64(last), 0).UTC(), in.Now.UTC()
	checked := !in.ClockChecked.IsZero() && in.ClockChecked.Unix() == int64(last)
	if !in.ClockChecked.IsZero() && !checked && (now < last || (last > 0 && nowAt.Sub(lastAt) > maxClockJump)) {
		return cp, false, fmt.Errorf("--clock-checked names %s, but this witness's last cosignature is at %s; refusing to cosign",
			in.ClockChecked.UTC().Format(time.RFC3339), lastAt.Format(time.RFC3339))
	}
	if now < last && !checked {
		return cp, false, fmt.Errorf("the clock reads %s, before this witness's last cosignature at %s; refusing to cosign. "+
			"If this clock is wrong, fix it. If it is right and that cosignature was made while the clock was ahead, rerun with --clock-checked %s",
			nowAt.Format(time.RFC3339), lastAt.Format(time.RFC3339), lastAt.Format(time.RFC3339))
	}
	if last > 0 && nowAt.Sub(lastAt) > maxClockJump && !checked {
		return cp, false, fmt.Errorf("the clock reads %s, more than %d hours after this witness's last cosignature at %s; refusing to cosign. "+
			"If the clock is right (the witness has not run since then), rerun with --clock-checked %s",
			nowAt.Format(time.RFC3339), int(maxClockJump.Hours()), lastAt.Format(time.RFC3339), lastAt.Format(time.RFC3339))
	}
	if now < last {
		resets = append(resets, ClockReset{From: now, To: last})
	}
	sig, err := Cosign(in.Name, in.Key, n.Text, now)
	if err != nil {
		return cp, false, err
	}
	if _, ok := n.CosignedBy(in.Name, pub); ok {
		// Already cosigned: keep that first cosignature, and refresh in fresh/<size>. A clock
		// that has not moved is an error, so a stuck clock does not look like a refresh.
		if now == last {
			return cp, false, fmt.Errorf("the clock has not moved past this witness's last cosignature at %s; nothing refreshed", lastAt.Format(time.RFC3339))
		}
		refreshed = true
		if err := refresh(in.Dir, cp, n, sig); err != nil {
			return cp, false, err
		}
	} else if err := putFirst(in.Dir, cp, n, sig, cpBytes); err != nil {
		return cp, false, err
	}
	return cp, refreshed, saveState(in.StatePath, LogState{Origin: in.Origin, LogKey: formatLogKey(in.LogKey), Size: cp.Size,
		Root: base64.StdEncoding.EncodeToString(cp.Root[:]), LastCosigned: now,
		Cosignature: base64.StdEncoding.EncodeToString(ownLine(n, in.Name, pub).Blob), ClockResets: resets})
}

// putFirst writes sig, a witness's first cosignature of checkpoint n, into checkpoints/<size>.
// cpBytes is what the log's checkpoints total without it.
func putFirst(dir string, cp Checkpoint, n *Note, sig SigLine, cpBytes int) error {
	// Readers refuse a log whose fresh/ file for this checkpoint is damaged, so rebuild it.
	if _, err := ReadFresh(dir, cp.Size, n.Text); err != nil {
		if err := refresh(dir, cp, n, sig); err != nil {
			return err
		}
	}
	before := len(n.Bytes())
	place(n, sig)
	if cpBytes+len(n.Bytes())-before > maxCheckpointBytes {
		return fmt.Errorf("with this cosignature, %w; refusing to cosign", errCheckpointBytes())
	}
	return writeNote(checkpointPath(dir, cp.Size), n)
}

// writeNote replaces path with n, unless readers would refuse the result. Signature lines are
// not signed, so anyone relaying the log can add junk ones, up to the limits ParseNote sets; one
// more line would then make the log unreadable for everyone, this witness included.
func writeNote(path string, n *Note) error {
	data := n.Bytes()
	if _, err := ParseNote(data); err != nil {
		return fmt.Errorf("with this witness's line, %s/%s could not be read (%w); refusing to cosign. Remove the signature lines that belong to no known witness",
			filepath.Base(filepath.Dir(path)), filepath.Base(path), err)
	}
	return fsx.ReplaceAtomic(path, data, 0o644)
}

// place puts sig into n. Readers try only the first line matching a name and key hash, so a
// line there that does not verify (a decoy, or damage) is replaced rather than shadowing sig.
func place(n *Note, sig SigLine) {
	for i, s := range n.Sigs {
		if s.Name == sig.Name && s.KeyHash == sig.KeyHash {
			n.Sigs[i] = sig
			return
		}
	}
	n.Sigs = append(n.Sigs, sig)
}

// ownLine is the first line in n under this witness's name and key hash, the one readers use.
func ownLine(n *Note, name string, pub ed25519.PublicKey) SigLine {
	kh := keyHash(name, algCosignV1, pub)
	for _, s := range n.Sigs {
		if s.Name == name && s.KeyHash == kh {
			return s
		}
	}
	return SigLine{}
}

// resubmit handles a checkpoint the witness cosigned last time that no longer carries its
// cosignature. Without in.Resubmit it refuses and says what it found. With it, it puts back
// the cosignature kept in the state file, if that verifies on the checkpoint, and writes it.
func resubmit(in CosignInput, st *LogState, old *Note, pub ed25519.PublicKey) error {
	what := "has been removed"
	if ownLine(old, in.Name, pub).Name != "" {
		what = "has been replaced by a line under this witness's name and key that does not verify (a decoy, or damage)"
	}
	if !in.Resubmit {
		return fmt.Errorf("this witness's cosignature on checkpoint %d %s; refusing to cosign. "+
			"If the pull request that carried it was closed unmerged, or the line was damaged, rerun with --resubmit to put it back from the state file", st.Size, what)
	}
	blob, err := base64.StdEncoding.Strict().DecodeString(st.Cosignature)
	if err != nil || st.Cosignature == "" {
		return fmt.Errorf("this witness's cosignature on checkpoint %d %s, and the state file holds no copy of it to put back", st.Size, what)
	}
	sig := SigLine{Name: in.Name, KeyHash: keyHash(in.Name, algCosignV1, pub), Blob: blob}
	place(old, sig)
	if _, ok := old.CosignedBy(in.Name, pub); !ok {
		return fmt.Errorf("the cosignature kept in the state file does not verify on checkpoint %d; refusing to cosign", st.Size)
	}
	return writeNote(checkpointPath(in.Dir, st.Size), old)
}

// LockLog takes the lock on the log in dir that log add and SubmitLatest hold, so no two runs
// change one log at once. It refuses at once if another run holds it. The lock file sits beside
// the folder (dir.lock), never in it, so the folder's parent must be writable.
func LockLog(dir string) (release func(), err error) {
	abs, err := filepath.Abs(dir)
	if err != nil {
		return nil, err
	}
	return lockBeside(abs)
}

// lockBeside takes the lock file path.lock without waiting. A witness also takes one beside its
// state file, which stops two runs of that witness from cosigning at once. Each reads a
// checkpoint, adds its line and rewrites the file, so the later write would drop the earlier
// one's line, and with it the earliest time bound. Different witnesses each work in their own
// copy of the log, so they need no shared lock.
func lockBeside(path string) (release func(), err error) {
	f, err := os.OpenFile(path+".lock", os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		return nil, fmt.Errorf("creating the lock file %s.lock (its folder must be writable): %w", path, err)
	}
	ok, err := tryLock(f)
	if err == nil && !ok {
		err = fmt.Errorf("another run holds %s.lock; try again when it finishes", path)
	}
	if err != nil {
		f.Close()
		return nil, err
	}
	return func() { f.Close() }, nil
}

// lastCosigned checks every checkpoint as a reader does, and returns the newest time among this
// witness's cosignatures in the log (on every checkpoint, and in fresh/ for the latest one) and
// the checkpoints' total bytes. Times inside a recorded clock reset are left out. An older
// checkpoint the log key signed over other entries is proof of a forked log, so a witness that
// skipped these checks would cosign right past it.
func lastCosigned(in CosignInput, pub ed25519.PublicKey, entries []Hash, latest uint64, latestText string, resets []ClockReset) (last uint64, cpBytes int, err error) {
	reset := func(t uint64) bool {
		for _, r := range resets {
			if t > r.From && t <= r.To {
				return true
			}
		}
		return false
	}
	count := func(n *Note) {
		if t, ok := n.CosignedBy(in.Name, pub); ok && t > last && !reset(t) {
			last = t
		}
	}
	if cpBytes, err = checkCheckpoints(in.Dir, in.Origin, in.LogKey, entries, func(_ uint64, n *Note) { count(n) }); err != nil {
		return 0, 0, err
	}
	// A damaged fresh/ file is rebuilt, not an error.
	if f, err := ReadFresh(in.Dir, latest, latestText); err == nil && f != nil {
		count(f)
	}
	return last, cpBytes, nil
}

// refresh puts sig, a cosignature of checkpoint n with the current time, into fresh/<size>:
// a copy of the checkpoint's text and the log's own signature, plus each witness's newest
// cosignature. Other witnesses' lines are kept. CosignLatest has already checked the time
// against this witness's earlier ones.
func refresh(dir string, cp Checkpoint, n *Note, sig SigLine) error {
	if err := os.Mkdir(filepath.Join(dir, freshDir), 0o755); err != nil && !errors.Is(err, os.ErrExist) {
		return err
	}
	// A link here could point the write anywhere: refuse it, never write through it.
	if fi, err := os.Lstat(filepath.Join(dir, freshDir)); err != nil {
		return err
	} else if !fi.IsDir() {
		return fmt.Errorf("%s is a link or not a folder; refusing it", freshDir)
	}
	if err := refuseSymlink(freshPath(dir, cp.Size)); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	f, err := ReadFresh(dir, cp.Size, n.Text)
	if err != nil {
		// A copy that does not parse, or is of other text, is rebuilt rather than blocking
		// the witness; readers would refuse it anyway.
		f = nil
	}
	if f != nil {
		place(f, sig)
		if _, err := ParseNote(f.Bytes()); err != nil {
			f = nil // full of junk lines: rebuild, and other witnesses add theirs again next run
		}
	}
	if f == nil {
		f = &Note{Text: n.Text}
		for _, s := range n.Sigs {
			if s.Name == cp.Origin {
				f.Sigs = append(f.Sigs, s)
				break // the line readers check; any more under the log's name are junk
			}
		}
		place(f, sig)
	}
	return writeNote(freshPath(dir, cp.Size), f)
}

// ReadFresh reads fresh/<size>, the copy of checkpoint <size> that carries witnesses' refresh
// cosignatures. It returns nil if there is none. Its text must be exactly the checkpoint's
// text, so a cosignature in it is a cosignature of that checkpoint.
func ReadFresh(dir string, size uint64, text string) (*Note, error) {
	if fi, err := os.Lstat(filepath.Join(dir, freshDir)); errors.Is(err, os.ErrNotExist) {
		return nil, nil
	} else if err != nil {
		return nil, err
	} else if !fi.IsDir() { // checked here, since Windows and Linux report a file in a path differently
		return nil, fmt.Errorf("%s is a link or not a folder; refusing it", freshDir)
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
