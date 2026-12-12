package main

import (
	"encoding/hex"
	"errors"
	"fmt"
	"path/filepath"

	"github.com/RunTimeAdmin/cribprotocol/attest"
	"github.com/RunTimeAdmin/cribprotocol/tlog"
)

// readDoc identifies a sidecar or withdrawal, checks its signature, and returns its payload
// hash, its entry in a log.
func readDoc(data []byte) (tlog.Kind, *attest.Statement, *attest.Withdrawal, tlog.Hash, error) {
	st, h, serr := attest.ParseSidecarHash(data)
	if serr == nil {
		return tlog.KindSidecar, st, nil, h, nil
	}
	w, h, werr := attest.ParseWithdrawalHash(data)
	if werr == nil {
		return tlog.KindWithdrawal, nil, w, h, nil
	}
	return "", nil, nil, tlog.Hash{}, fmt.Errorf("not a valid sidecar (%v) or withdrawal (%v)", serr, werr)
}

// publishedSidecar is what discovery needs to choose a sidecar. The bytes are read again only
// for the chosen ones, so a log full of large sidecars does not all sit in memory.
type publishedSidecar struct {
	hash    tlog.Hash
	key     string
	archive *attest.Archive
}

// logbook is everything published in a log, each document checked against its entry.
type logbook struct {
	facts    *attest.LogFacts
	sidecars []publishedSidecar
}

// readLogbook requires every entry to have its sidecar or withdrawal published in the log,
// validly signed, with a payload hash equal to the entry. One missing or bad document refuses
// the whole log: an operator who logs a hash without publishing it is hiding something.
// shortcut: parses and verifies every document on every run; keep a verified cache keyed by entry if logs reach tens of thousands of entries.
func readLogbook(dir string, entries []tlog.Hash) (*logbook, error) {
	b := &logbook{facts: &attest.LogFacts{
		Logged:            map[[32]byte]bool{},
		WithdrawnSidecars: map[attest.SignedBy]attest.Withdrawal{},
		WithdrawnKeys:     map[string]attest.Withdrawal{},
	}}
	var total int64
	for i, e := range entries {
		kind, data, err := tlog.ReadPublished(dir, e)
		if err != nil {
			return nil, err
		}
		if total += int64(len(data)); total > logBudget {
			return nil, fmt.Errorf("the log's published documents total more than %d MiB", logBudget>>20)
		}
		got, st, w, h, err := readDoc(data)
		if err != nil {
			return nil, fmt.Errorf("entry %d: %w", i, err)
		}
		if got != kind {
			return nil, fmt.Errorf("entry %d: published under %s but is a %s", i, kind, got)
		}
		if h != e {
			return nil, fmt.Errorf("entry %d: published file's payload hash is not the entry", i)
		}
		b.facts.Logged[e] = true
		switch kind {
		case tlog.KindSidecar:
			b.sidecars = append(b.sidecars, publishedSidecar{hash: e, key: st.Predicate.Attester.Key, archive: st.Predicate.Archive})
		case tlog.KindWithdrawal:
			if w.AllByKey {
				b.facts.WithdrawnKeys[w.Key] = *w
			}
			for _, hx := range w.Sidecars {
				var h [32]byte
				raw, _ := hex.DecodeString(hx) // Validate checked: 64 lowercase hex
				copy(h[:], raw)
				if _, ok := b.facts.WithdrawnSidecars[attest.SignedBy{Hash: h, Key: w.Key}]; !ok {
					b.facts.WithdrawnSidecars[attest.SignedBy{Hash: h, Key: w.Key}] = *w
				}
			}
		}
	}
	return b, nil
}

// logBudget is tlog.MaxPublishedBytes, as a variable so tests can lower it.
var logBudget int64 = tlog.MaxPublishedBytes

func checkPublished(dir string, entries []tlog.Hash) error {
	_, err := readLogbook(dir, entries)
	return err
}

// forArchive returns the logged sidecars that name the manifest's archive and are signed by a
// key in the policy. Anyone can log a sidecar naming any archive, so untrusted ones are left out
// rather than read: they could not count, and thousands of them would bury the report. The same
// caps as sidecars passed by hand apply. Evaluate then checks each one in full.
// shortcut: discovery needs a manifest; add matching by subject hashes if folders without manifests need it.
func (b *logbook) forArchive(dir string, p *attest.Policy, m *attest.Manifest) (found []attest.Sidecar, skipped int, err error) {
	if m == nil {
		return nil, 0, errors.New("finding sidecars in the log needs --manifest, to know which archive to look for")
	}
	total := 0
	for _, s := range b.sidecars {
		a := s.archive
		if a == nil || a.RepoID != m.RepoID || a.Revision != m.Revision {
			continue
		}
		if _, trusted := p.Keys[s.key]; !trusted {
			skipped++
			continue
		}
		if len(found) == maxSidecars {
			return nil, 0, fmt.Errorf("more than %d sidecars by your policy's keys for this archive", maxSidecars)
		}
		_, data, err := tlog.ReadPublished(dir, s.hash)
		if err != nil {
			return nil, 0, err
		}
		if total += len(data); total > maxTotalBytes {
			return nil, 0, fmt.Errorf("matching sidecars total more than %d MiB", maxTotalBytes>>20)
		}
		// Relative to the log folder: the full path would be cut short in the report.
		name := filepath.Join(string(tlog.KindSidecar), fmt.Sprintf("%x.crib.json", s.hash))
		found = append(found, attest.Sidecar{Name: name, Data: data})
	}
	return found, skipped, nil
}
