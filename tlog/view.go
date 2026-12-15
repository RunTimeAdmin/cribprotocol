package tlog

import (
	"crypto/ed25519"
	"errors"
	"fmt"
	"time"
)

// Witness is a cosigner the consumer trusts.
type Witness struct {
	Name string
	Key  ed25519.PublicKey
}

// Inclusion says where an entry sits in a verified log.
type Inclusion struct {
	Logged    bool      // the entry is covered by a checkpoint signed by the log key
	Index     int       // position in the log, from 0
	Witnessed bool      // some covering checkpoint carries a cosignature from a trusted witness
	By        string    // the witness with the earliest such cosignature
	At        time.Time // that cosignature's time: the entry existed no later than this
	Size      uint64    // the size of the checkpoint that cosignature is on
}

// View is a log folder whose checkpoints have all been checked against the log key and the entries.
type View struct {
	Origin  string
	Size    uint64 // latest checkpoint size
	Entries []Hash // every entry, all covered by checked checkpoints
	// latest holds each trusted witness's cosignature times on the latest checkpoint: in
	// checkpoints/ and in fresh/. Latest picks from them.
	latest map[string][]time.Time
	index  map[Hash]int
	cps    []witnessedCheckpoint
}

// witnessedCheckpoint is a checkpoint's size and its trusted cosignatures.
type witnessedCheckpoint struct {
	size uint64
	sigs []cosignature
}

type cosignature struct {
	by string
	at uint64
}

// OpenView verifies every checkpoint in dir: signed by logKey under origin, and its root equal
// to the tree hash of that many entries. Any failure is an error, not a partial view.
func OpenView(dir, origin string, logKey ed25519.PublicKey, witnesses []Witness) (*View, error) {
	entries, err := ReadEntries(dir)
	if err != nil {
		return nil, err
	}
	v := &View{Origin: origin, index: make(map[Hash]int, len(entries))}
	var latestText string
	if _, err := checkCheckpoints(dir, origin, logKey, entries, func(size uint64, n *Note) {
		wc := witnessedCheckpoint{size: size}
		v.latest = map[string][]time.Time{} // sizes ascend: the last pass is the latest checkpoint
		for _, w := range witnesses {
			t, ok := n.CosignedBy(w.Name, w.Key)
			if !ok {
				continue
			}
			wc.sigs = append(wc.sigs, cosignature{by: w.Name, at: t})
			v.latest[w.Name] = append(v.latest[w.Name], unixTime(t))
		}
		v.cps = append(v.cps, wc)
		v.Size, latestText = size, n.Text
	}); err != nil {
		return nil, err
	}
	// Refresh cosignatures on the latest checkpoint count toward freshness only. The time
	// bound in Lookup comes from first cosignatures, in checkpoints/, which never move.
	fresh, err := ReadFresh(dir, v.Size, latestText)
	if err != nil {
		return nil, err
	}
	if fresh != nil {
		for _, w := range witnesses {
			if t, ok := fresh.CosignedBy(w.Name, w.Key); ok {
				v.latest[w.Name] = append(v.latest[w.Name], unixTime(t))
			}
		}
	}
	v.Entries = entries
	for i, e := range entries {
		if _, dup := v.index[e]; !dup {
			v.index[e] = i
		}
	}
	return v, nil
}

// checkCheckpoints checks every checkpoint in dir against the log key and the entries, and
// calls each with every good one, sizes ascending. Readers and witnesses share it, so a
// witness refuses every checkpoint a reader would. It returns the checkpoints' total bytes.
func checkCheckpoints(dir, origin string, logKey ed25519.PublicKey, entries []Hash, each func(size uint64, n *Note)) (int, error) {
	sizes, err := Sizes(dir)
	if err != nil {
		return 0, err
	}
	if len(sizes) > len(entries)+1 {
		return 0, fmt.Errorf("log has %d checkpoints for %d entries; there can be at most one per size", len(sizes), len(entries))
	}
	cps, err := openCheckpoints(dir)
	if err != nil {
		return 0, err
	}
	defer cps.Close()
	var tree treeBuilder // sizes ascend, so one pass over the entries checks every root
	total := 0
	for _, size := range sizes {
		n, cp, err := readCheckpoint(cps, size)
		if err != nil {
			return 0, err
		}
		if total += len(n.Bytes()); total > maxCheckpointBytes {
			return 0, errCheckpointBytes()
		}
		if cp.Origin != origin {
			return 0, fmt.Errorf("checkpoint %d has origin %q, want %q", size, cp.Origin, origin)
		}
		if !n.SignedBy(origin, logKey) {
			return 0, fmt.Errorf("checkpoint %d is not signed by the expected log key", size)
		}
		if size > uint64(len(entries)) {
			return 0, fmt.Errorf("checkpoint %d is beyond the end of entries.txt", size)
		}
		for tree.size < size {
			tree.add(entries[tree.size])
		}
		if tree.root() != cp.Root {
			return 0, fmt.Errorf("checkpoint %d does not match entries.txt", size)
		}
		each(size, n)
	}
	if tree.size != uint64(len(entries)) {
		return 0, errors.New("entries.txt has entries no checkpoint covers")
	}
	return total, nil
}

func errCheckpointBytes() error {
	return fmt.Errorf("checkpoints total more than %d MiB", maxCheckpointBytes>>20)
}

// Lookup reports whether entry is in the log and the earliest trusted cosignature covering it.
// Cosignatures timed more than maxClockSkew after now are ignored: a witness whose clock is
// that far ahead proves nothing, and a time past the year 292 billion would otherwise wrap
// to a date before 1970 and win as the earliest. So is a cosignature timed earlier than one
// the same witness made on a smaller checkpoint: that witness's clock went backwards, and
// the earlier time would be a bound earlier than the truth.
func (v *View) Lookup(entry Hash, now time.Time) Inclusion {
	i, ok := v.index[entry]
	if !ok {
		return Inclusion{}
	}
	inc := Inclusion{Logged: true, Index: i}
	limit := now.Add(maxClockSkew).Unix()
	var best uint64
	newest := map[string]uint64{} // per witness, its newest counted time so far; sizes ascend
	for _, c := range v.cps {
		for _, s := range c.sigs {
			if limit < 0 || s.at > uint64(limit) {
				continue
			}
			if last, seen := newest[s.by]; seen && s.at < last {
				continue
			}
			newest[s.by] = s.at
			if c.size <= uint64(i) || (inc.Witnessed && s.at >= best) {
				continue
			}
			best = s.at
			inc.Witnessed, inc.By, inc.At, inc.Size = true, s.by, time.Unix(int64(s.at), 0).UTC(), c.size
		}
	}
	return inc
}

// unixTime converts a cosignature time. Times past the year 9999 are held at its end: still
// far in the future, so never fresh, where a plain conversion past 2^63 would wrap to a date
// long past.
func unixTime(t uint64) time.Time {
	const maxTime = 253402300799 // 9999-12-31T23:59:59Z
	return time.Unix(int64(min(t, maxTime)), 0).UTC()
}

// maxClockSkew is how far in the future a witness's cosignature time may be and still count
// as recent. Further than that, the witness's clock is wrong and the time proves nothing.
const maxClockSkew = 5 * time.Minute

// maxCheckpointBytes caps all checkpoints together. One per append, up to maxEntries of them, at
// a few hundred bytes plus a line per witness: an honest log stays far below it.
// A variable so tests can lower it.
var maxCheckpointBytes = 128 << 20

// Latest returns, for each trusted witness that cosigned the latest checkpoint, its newest
// cosignature time no more than maxClockSkew after now. It is how a verifier judges whether its
// copy of the log is current. A time further ahead is left out, not counted against the witness:
// after its clock was ahead and it recovered, the ahead time stays in the log beside the right
// ones, and a relay that wanted it gone could drop its line anyway.
func (v *View) Latest(now time.Time) map[string]time.Time {
	out := map[string]time.Time{}
	for name, times := range v.latest {
		for _, at := range times {
			if !at.After(now.Add(maxClockSkew)) && at.After(out[name]) {
				out[name] = at
			}
		}
	}
	return out
}

// FreshWitnesses counts the trusted witnesses whose cosignature on the latest checkpoint is no
// older than maxAge at now.
func (v *View) FreshWitnesses(now time.Time, maxAge time.Duration) int {
	n := 0
	for _, at := range v.Latest(now) {
		if !at.Before(now.Add(-maxAge)) {
			n++
		}
	}
	return n
}
