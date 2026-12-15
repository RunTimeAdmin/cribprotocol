package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"flag"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/RunTimeAdmin/cribprotocol/attest"
	"github.com/RunTimeAdmin/cribprotocol/dsse"
	"github.com/RunTimeAdmin/cribprotocol/tlog"
)

// Log-folder vectors (sections 7.1 to 7.3 and 8): whole logs as a reader finds them, each with
// what the reader must conclude. Regenerate with
//
//	go test ./cmd/crib -run TestLogFolderVectors -update-vectors
var updateVectors = flag.Bool("update-vectors", false, "rewrite testdata/vectors/logs")

const (
	logVecDir    = "../../testdata/vectors/logs"
	logVecOrigin = "cribprotocol.com/log/folder-vector"
	// Cosignature times. w3 is not trusted and cosigns first, so a reader that trusts every
	// cosignature reports the wrong time bound.
	tW3cp3 = 1765500000
	tW1cp3 = 1765500100
	tW2cp6 = 1765500200
	tW1cp6 = 1765500300
	tW1ref = 1765510000 // w1's refresh cosignature on checkpoint 6, in fresh/6
	// lvVerifyNow is the reader's clock for every entry's time bound: cosignatures more than 5
	// minutes after it are ignored.
	lvVerifyNow = 1765600000
)

func lvKey(name string) ed25519.PrivateKey {
	seed := sha256.Sum256([]byte("crib test vector key log folder " + name))
	return ed25519.NewKeyFromSeed(seed[:])
}

func lvPub(name string) string {
	return attest.FormatPublicKey(lvKey(name).Public().(ed25519.PublicKey))
}

type lvEntry struct {
	Entry string `json:"entry"`
	Kind  string `json:"kind"`
	// WitnessedAt: the earliest cosignature time, by a trusted witness, on a checkpoint that
	// includes the entry. Absent when there is none.
	WitnessedAt *int64 `json:"witnessed_at,omitempty"`
}

type lvFreshCheck struct {
	Now            int64 `json:"now"`
	MaxAgeSeconds  int64 `json:"max_age_seconds"`
	FreshWitnesses int   `json:"fresh_witnesses"`
}

type lvPolicyCheck struct {
	Policy  string   `json:"policy"`
	Counted []string `json:"counted"`
	Met     bool     `json:"met"`
}

type lvCase struct {
	Dir   string `json:"dir"`
	Tests string `json:"tests"`
	// LogValid: a reader must accept the log: entries, every checkpoint, fresh/ for the latest
	// checkpoint, and every published document.
	LogValid bool `json:"log_valid"`
	// For valid logs: every entry in order, each trusted witness's freshness time on the latest
	// checkpoint (none when every one is more than 5 minutes after the reader's clock), and the published sidecars whose own key withdrew them.
	Entries      []lvEntry         `json:"entries,omitzero"`
	Latest       map[string]int64  `json:"latest,omitzero"`
	Withdrawn    []string          `json:"withdrawn,omitzero"`
	FreshChecks  []lvFreshCheck    `json:"fresh_checks,omitzero"`
	PolicyChecks []lvPolicyCheck   `json:"policy_checks,omitzero"`
	files        map[string][]byte // relative path -> bytes
}

type lvIndex struct {
	About     string            `json:"about"`
	Origin    string            `json:"origin"`
	LogKey    string            `json:"log_key"`
	Witnesses map[string]string `json:"witnesses"` // the trusted ones
	Keys      map[string]string `json:"keys"`
	Manifest  string            `json:"manifest"`
	Unlogged  string            `json:"unlogged"`
	Now       int64             `json:"now"`
	Cases     []lvCase          `json:"cases"`
}

var lvNow = time.Date(2026, 12, 11, 12, 0, 0, 0, time.UTC)

func lvManifest() *attest.Manifest {
	return &attest.Manifest{
		SchemaVersion: "openface.manifest.v1", RepoID: "org/model", Revision: strings.Repeat("a", 40),
		Files: []attest.ManifestFile{{Path: "config.json", SHA256: strings.Repeat("1", 64)}},
	}
}

func lvSidecar(t *testing.T, who, note string) []byte {
	t.Helper()
	priv := lvKey(who)
	st, err := attest.BuildStatement(attest.SignInput{Key: priv, Manifest: lvManifest(), Checks: []attest.Check{}, Note: note, Now: lvNow})
	if err != nil {
		t.Fatal(err)
	}
	data, err := attest.Seal(st, priv)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func lvWithdrawal(t *testing.T, who string, sidecars [][]byte, all bool) []byte {
	t.Helper()
	w := &attest.Withdrawal{Key: lvPub(who), WithdrawnAt: "2026-12-11T13:00:00Z", AllByKey: all}
	for _, s := range sidecars {
		w.Sidecars = append(w.Sidecars, lvHash(t, s))
	}
	data, err := attest.SignWithdrawal(w, lvKey(who))
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func lvHash(t *testing.T, data []byte) string {
	t.Helper()
	h, err := attest.PayloadHash(data)
	if err != nil {
		t.Fatal(err)
	}
	return hex.EncodeToString(h[:])
}

// readTree returns every file under dir by slash-separated relative path.
func readTree(t *testing.T, dir string) map[string][]byte {
	t.Helper()
	out := map[string][]byte{}
	err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		rel, _ := filepath.Rel(dir, p)
		data, err := os.ReadFile(p)
		out[filepath.ToSlash(rel)] = data
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func writeTree(t *testing.T, dir string, files map[string][]byte) {
	t.Helper()
	for rel, data := range files {
		p := filepath.Join(dir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, data, 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

// buildGoodLog makes the log every case starts from:
//
//	0 a1  alice's sidecar          3 c1  carol's sidecar
//	1 b1  bob's sidecar            4 wC  carol withdraws every sidecar of hers
//	2 wA  alice withdraws a1 and b1 (b1 is not hers, so it stays)
//	                               5 c2  carol's sidecar, logged after her withdrawal
//
// Checkpoints 0, 3 and 6. Checkpoint 3 is cosigned by w3 (untrusted) and w1, checkpoint 6 by
// w2 and w1, and fresh/6 holds w1's refresh.
func buildGoodLog(t *testing.T) (map[string][]byte, map[string][]byte) {
	a1, b1, c1, c2 := lvSidecar(t, "alice", ""), lvSidecar(t, "bob", ""), lvSidecar(t, "carol", ""), lvSidecar(t, "carol", "after the withdrawal")
	wA := lvWithdrawal(t, "alice", [][]byte{a1, b1}, false)
	wC := lvWithdrawal(t, "carol", nil, true)
	docs := map[string][]byte{"a1": a1, "b1": b1, "wA": wA, "c1": c1, "wC": wC, "c2": c2}

	dir := filepath.Join(t.TempDir(), "log")
	op := lvKey("log")
	if _, err := tlog.Init(dir, logVecOrigin, op); err != nil {
		t.Fatal(err)
	}
	add := func(names ...string) {
		var hs []tlog.Hash
		for _, n := range names {
			kind := tlog.KindSidecar
			if strings.HasPrefix(n, "w") {
				kind = tlog.KindWithdrawal
			}
			h, _ := attest.PayloadHash(docs[n])
			if err := tlog.WritePublished(dir, kind, h, docs[n]); err != nil {
				t.Fatal(err)
			}
			hs = append(hs, h)
		}
		if _, _, err := tlog.Add(dir, op, hs); err != nil {
			t.Fatal(err)
		}
	}
	state := t.TempDir()
	cosign := func(w string, at int64) {
		if _, _, err := tlog.CosignLatest(tlog.CosignInput{Dir: dir, Origin: logVecOrigin, LogKey: op.Public().(ed25519.PublicKey),
			Name: w, Key: lvKey(w), StatePath: filepath.Join(state, w), Now: time.Unix(at, 0), CheckEntries: checkPublished}); err != nil {
			t.Fatal(err)
		}
	}
	add("a1", "b1", "wA")
	cosign("w3", tW3cp3)
	cosign("w1", tW1cp3)
	add("c1", "wC", "c2")
	cosign("w2", tW2cp6)
	cosign("w1", tW1cp6)
	cosign("w1", tW1ref)
	return readTree(t, dir), docs
}

func lvCases(t *testing.T) ([]lvCase, map[string][]byte) {
	good, docs := buildGoodLog(t)
	h := func(n string) string { return lvHash(t, docs[n]) }
	at := func(v int64) *int64 { return &v }
	entries := []lvEntry{
		{h("a1"), "sidecar", at(tW1cp3)}, {h("b1"), "sidecar", at(tW1cp3)}, {h("wA"), "withdrawal", at(tW1cp3)},
		{h("c1"), "sidecar", at(tW2cp6)}, {h("wC"), "withdrawal", at(tW2cp6)}, {h("c2"), "sidecar", at(tW2cp6)},
	}
	withdrawn := []string{h("a1"), h("c1"), h("c2")}
	slices.Sort(withdrawn)
	k := lvPub
	logLines := "log " + logVecOrigin + " " + k("log") + "\nwitness w1 " + k("w1") + "\nwitness w2 " + k("w2") + "\nlog-fresh 1 24h\n"
	policies := []lvPolicyCheck{
		{Policy: k("alice") + "\n" + k("bob") + "\n" + k("carol") + "\n" + k("dave") + "\n", Counted: []string{"bob", "dave"}, Met: true},
		{Policy: k("alice") + "\n" + k("bob") + "\n" + k("carol") + "\n" + k("dave") + "\n" + logLines + "require-log\n", Counted: []string{"bob"}, Met: true},
		{Policy: k("carol") + "\n", Counted: []string{}, Met: false},
		{Policy: k("alice") + "\n", Counted: []string{}, Met: false},
	}
	valid := func(dir, tests string, files map[string][]byte, latest map[string]int64, fresh []lvFreshCheck, pol []lvPolicyCheck) lvCase {
		return lvCase{Dir: dir, Tests: tests, LogValid: true, Entries: entries, Latest: latest, Withdrawn: withdrawn, FreshChecks: fresh, PolicyChecks: pol, files: files}
	}
	// with returns a copy of the good log with some files replaced (nil deletes).
	with := func(change map[string][]byte) map[string][]byte {
		out := map[string][]byte{}
		for p, d := range good {
			out[p] = d
		}
		for p, d := range change {
			if d == nil {
				delete(out, p)
			} else {
				out[p] = d
			}
		}
		return out
	}
	bad := func(dir, tests string, change map[string][]byte) lvCase {
		return lvCase{Dir: dir, Tests: tests, files: with(change)}
	}
	entriesTxt := string(good["entries.txt"])
	lines := strings.Split(strings.TrimSuffix(entriesTxt, "\n"), "\n")
	side := func(n string) string { return "sidecars/" + h(n) + ".crib.json" }
	wd := func(n string) string { return "withdrawals/" + h(n) + ".crib.json" }
	extra := lvSidecar(t, "bob", "never checkpointed")
	flippedA1 := bytes.Clone(docs["a1"])
	i := bytes.Index(flippedA1, []byte(`"sig": "`)) + len(`"sig": "`)
	if flippedA1[i] == 'A' {
		flippedA1[i] = 'B'
	} else {
		flippedA1[i] = 'A'
	}
	signed := func(size uint64, root tlog.Hash, signer ed25519.PrivateKey) []byte {
		cp := tlog.Checkpoint{Origin: logVecOrigin, Size: size, Root: root}
		sig, err := tlog.SignNote(logVecOrigin, signer, cp.Body())
		if err != nil {
			t.Fatal(err)
		}
		return (&tlog.Note{Text: cp.Body(), Sigs: []tlog.SigLine{sig}}).Bytes()
	}
	// cosignAs keeps the first keep signature lines (all with -1) and adds w's cosignature at
	// time at; cosignedOnly keeps only the log's signature and adds w2's.
	cosignAs := func(w string, cp []byte, at uint64, keep int) []byte {
		n, err := tlog.ParseNote(cp)
		if err != nil {
			t.Fatal(err)
		}
		sig, err := tlog.Cosign(w, lvKey(w), n.Text, at)
		if err != nil {
			t.Fatal(err)
		}
		if keep >= 0 {
			n.Sigs = n.Sigs[:keep]
		}
		n.Sigs = append(n.Sigs, sig)
		return n.Bytes()
	}
	cosignedOnly := func(cp []byte, at uint64) []byte { return cosignAs("w2", cp, at, 1) }
	var all []tlog.Hash
	for _, l := range lines {
		b, _ := hex.DecodeString(l)
		all = append(all, tlog.Hash(b))
	}

	// padded adds junk signature lines up to total. Lines are unsigned, so any relay can.
	padded := func(cp []byte, total int) []byte {
		n, err := tlog.ParseNote(cp)
		if err != nil {
			t.Fatal(err)
		}
		for len(n.Sigs) < total {
			n.Sigs = append(n.Sigs, tlog.SigLine{Name: "junk", Blob: make([]byte, 72)})
		}
		return n.Bytes()
	}
	// impostor names carol as the attester, as her sidecar does, but has a second, top-level
	// "key" naming mallory, who signed it.
	impostor := func() []byte {
		var env dsse.Envelope
		if err := json.Unmarshal(docs["c1"], &env); err != nil {
			t.Fatal(err)
		}
		payload, err := dsse.DecodePayload(env)
		if err != nil {
			t.Fatal(err)
		}
		payload = append([]byte(`{"key":"`+lvPub("mallory")+`",`), payload[1:]...)
		if env, err = dsse.Sign(lvKey("mallory"), lvPub("mallory"), dsse.InTotoPayloadType, payload); err != nil {
			t.Fatal(err)
		}
		data, err := json.MarshalIndent(env, "", "  ")
		if err != nil {
			t.Fatal(err)
		}
		return append(data, '\n')
	}()
	var impostorHash tlog.Hash
	{
		var env dsse.Envelope
		if err := json.Unmarshal(impostor, &env); err != nil {
			t.Fatal(err)
		}
		payload, err := dsse.DecodePayload(env)
		if err != nil {
			t.Fatal(err)
		}
		impostorHash = sha256.Sum256(payload)
	}
	impostorHex := hex.EncodeToString(impostorHash[:])

	cases := []lvCase{
		valid("good", "the full log: withdrawals by own key only, an untrusted witness ignored, fresh/6 counted for freshness only",
			good, map[string]int64{"w1": tW1ref, "w2": tW2cp6},
			[]lvFreshCheck{
				{Now: tW1ref + 60, MaxAgeSeconds: 3600, FreshWitnesses: 1},
				{Now: tW1ref + 60, MaxAgeSeconds: 86400, FreshWitnesses: 2},
				{Now: tW1ref - 600, MaxAgeSeconds: 86400, FreshWitnesses: 2}, // w1's newest time is 10 minutes ahead and left out; its one on checkpoint 6 counts
				{Now: tW1ref - 600, MaxAgeSeconds: 3600, FreshWitnesses: 0},  // and that one is over an hour old
				{Now: tW1ref - 240, MaxAgeSeconds: 86400, FreshWitnesses: 2}, // 4 minutes ahead is within the allowed skew
			}, policies),
		valid("no-fresh", "without fresh/, freshness comes from cosignatures on the latest checkpoint",
			with(map[string][]byte{"fresh/6": nil}), map[string]int64{"w1": tW1cp6, "w2": tW2cp6},
			[]lvFreshCheck{{Now: tW1ref + 60, MaxAgeSeconds: 3600, FreshWitnesses: 0}}, nil),
		{Dir: "future-cosignature", Tests: "cosignatures more than 5 minutes after the reader's clock set no time bound: " +
			"w1's on checkpoint 3 at 2^63, which a 64-bit signed reader would wrap to a date before 1970, and w2's on " +
			"checkpoint 6 an hour ahead",
			LogValid: true, Entries: []lvEntry{{h("a1"), "sidecar", nil}, {h("b1"), "sidecar", nil}, {h("wA"), "withdrawal", nil},
				{h("c1"), "sidecar", nil}, {h("wC"), "withdrawal", nil}, {h("c2"), "sidecar", nil}},
			Latest: map[string]int64{"w1": tW1ref}, Withdrawn: withdrawn,
			FreshChecks: []lvFreshCheck{{Now: lvVerifyNow, MaxAgeSeconds: 7 * 86400, FreshWitnesses: 1}},
			files: with(map[string][]byte{
				"checkpoints/3": cosignAs("w1", good["checkpoints/3"], 1<<63, 2),
				"checkpoints/6": cosignedOnly(good["checkpoints/6"], lvVerifyNow+3600),
			})},
		valid("witness-clock-backwards", "w1's clock went back 47 hours: its cosignature on checkpoint 6 is earlier than its "+
			"cosignature on checkpoint 3, so it sets no bound, and entries 0 to 2 keep w1's time on checkpoint 3",
			with(map[string][]byte{"checkpoints/6": cosignAs("w1", good["checkpoints/6"], tW1cp3-47*3600, 2)}),
			map[string]int64{"w1": tW1ref, "w2": tW2cp6}, nil, nil),
		{Dir: "witness-clock-ahead-recovered", Tests: "w1's clock was a day ahead when it cosigned checkpoint 6 and is right in " +
			"fresh/6: the ahead time sets no bound and does not count for freshness, and the right one does",
			LogValid: true, Entries: entries, Latest: map[string]int64{"w1": tW1ref, "w2": tW2cp6}, Withdrawn: withdrawn,
			FreshChecks: []lvFreshCheck{
				{Now: tW1ref + 60, MaxAgeSeconds: 3600, FreshWitnesses: 1},
				{Now: tW1ref + 7200, MaxAgeSeconds: 3600, FreshWitnesses: 0},
			},
			files: with(map[string][]byte{"checkpoints/6": cosignAs("w1", good["checkpoints/6"], lvVerifyNow+86400, 2)})},
		valid("checkpoint-100-lines", "a checkpoint may carry 100 signature lines, here 97 of them junk",
			with(map[string][]byte{"checkpoints/6": padded(good["checkpoints/6"], 100)}), map[string]int64{"w1": tW1ref, "w2": tW2cp6}, nil, nil),
		valid("old-fresh-ignored", "fresh/ files for older checkpoints are ignored, even unreadable ones",
			with(map[string][]byte{"fresh/3": []byte("not a note\n")}), map[string]int64{"w1": tW1ref, "w2": tW2cp6}, nil, nil),

		bad("entries-repeat", "an entry appears twice", map[string][]byte{"entries.txt": []byte(entriesTxt + lines[0] + "\n")}),
		bad("entries-uppercase", "entries are lowercase hex", map[string][]byte{"entries.txt": []byte(strings.Replace(entriesTxt, lines[0], strings.ToUpper(lines[0]), 1))}),
		bad("entries-no-final-newline", "entries.txt must end with a newline", map[string][]byte{"entries.txt": []byte(strings.TrimSuffix(entriesTxt, "\n"))}),
		bad("entries-uncovered", "an entry no checkpoint covers, though its sidecar is published",
			map[string][]byte{"entries.txt": []byte(entriesTxt + lvHash(t, extra) + "\n"), "sidecars/" + lvHash(t, extra) + ".crib.json": extra}),
		bad("entries-reordered", "two entries swapped, so checkpoint 3's root no longer matches",
			map[string][]byte{"entries.txt": []byte(strings.Join(append([]string{lines[1], lines[0]}, lines[2:]...), "\n") + "\n")}),
		bad("checkpoint-past-entries", "a checkpoint for more entries than entries.txt holds",
			map[string][]byte{"checkpoints/7": signed(7, tlog.TreeHash(append(slices.Clone(all), sha256.Sum256([]byte("x")))), lvKey("log"))}),
		bad("checkpoint-wrong-key", "checkpoint 3 signed by a key other than the log's",
			map[string][]byte{"checkpoints/3": signed(3, tlog.TreeHash(all[:3]), lvKey("mallory"))}),
		bad("checkpoint-name-noncanonical", "checkpoint files are named in canonical decimal",
			map[string][]byte{"checkpoints/3": nil, "checkpoints/03": good["checkpoints/3"]}),
		bad("checkpoint-name-wrong-size", "checkpoints/2 holds the checkpoint for size 3",
			map[string][]byte{"checkpoints/3": nil, "checkpoints/2": good["checkpoints/3"]}),
		bad("checkpoint-stray-file", "nothing but checkpoints may sit in checkpoints/",
			map[string][]byte{"checkpoints/README": []byte("notes\n")}),
		bad("checkpoints-missing", "a log with no checkpoints",
			map[string][]byte{"checkpoints/0": nil, "checkpoints/3": nil, "checkpoints/6": nil}),
		bad("checkpoint-101-lines", "a checkpoint with more than 100 signature lines",
			map[string][]byte{"checkpoints/6": padded(good["checkpoints/6"], 101)}),
		bad("fresh-wrong-text", "fresh/6 is a copy of checkpoint 3, not of checkpoint 6",
			map[string][]byte{"fresh/6": good["checkpoints/3"]}),
		bad("fresh-not-a-note", "fresh/6 exists but is not a signed note",
			map[string][]byte{"fresh/6": []byte("not a note\n")}),
		bad("doc-missing", "an entry with no published document", map[string][]byte{side("b1"): nil}),
		bad("doc-in-both-folders", "an entry published as both a sidecar and a withdrawal", map[string][]byte{wd("a1"): docs["a1"]}),
		bad("doc-wrong-folder", "a withdrawal published under sidecars/", map[string][]byte{wd("wA"): nil, side("wA"): docs["wA"]}),
		bad("doc-hash-mismatch", "a published document whose payload hash is not its entry", map[string][]byte{side("a1"): docs["b1"]}),
		bad("doc-second-key", "entry 6 is a sidecar naming carol as the attester, signed by mallory, whose key is in an extra top-level field: "+
			"a reader that takes the key from there credits mallory's sidecar to carol",
			map[string][]byte{"entries.txt": []byte(entriesTxt + impostorHex + "\n"), "sidecars/" + impostorHex + ".crib.json": impostor,
				"checkpoints/7": signed(7, tlog.TreeHash(append(slices.Clone(all), impostorHash)), lvKey("log"))}),
		bad("doc-bad-signature", "a published sidecar whose signature does not verify", map[string][]byte{side("a1"): flippedA1}),
	}
	shared := map[string][]byte{"unlogged.crib.json": lvSidecar(t, "dave", "")}
	m, _ := json.MarshalIndent(lvManifest(), "", "  ")
	shared["manifest.json"] = append(m, '\n')
	return cases, shared
}

// lvRead is what crib concludes about a log folder.
func lvRead(dir string, witnesses []tlog.Witness) (*tlog.View, *logbook, error) {
	v, err := tlog.OpenView(dir, logVecOrigin, lvKey("log").Public().(ed25519.PublicKey), witnesses)
	if err != nil {
		return nil, nil, err
	}
	b, err := readLogbook(dir, v.Entries)
	return v, b, err
}

func TestLogFolderVectors(t *testing.T) {
	cases, shared := lvCases(t)
	idx := lvIndex{
		About: "Crib v0.1 log-folder vectors (sections 7 and 8). Each case is a log folder as a reader finds it, read with " +
			"the origin, log key and trusted witnesses here (w3 also cosigns but is not trusted). Policy checks evaluate " +
			"the log's published sidecars plus unlogged.crib.json against manifest.json. Every witnessed_at and latest is as seen by a " +
			"reader whose clock reads now. Keys are derived as Ed25519 seed = " +
			"SHA-256(\"crib test vector key log folder \" + name); anyone can derive them, so never trust them.",
		Origin:    logVecOrigin,
		LogKey:    lvPub("log"),
		Witnesses: map[string]string{"w1": lvPub("w1"), "w2": lvPub("w2")},
		Keys:      map[string]string{},
		Manifest:  "manifest.json",
		Unlogged:  "unlogged.crib.json",
		Now:       lvVerifyNow,
		Cases:     cases,
	}
	for _, n := range []string{"alice", "bob", "carol", "dave"} {
		idx.Keys[n] = lvPub(n)
	}
	want := map[string][]byte{}
	for p, d := range shared {
		want[p] = d
	}
	for _, c := range cases {
		for p, d := range c.files {
			want[c.Dir+"/"+p] = d
		}
	}
	index, _ := json.MarshalIndent(idx, "", "  ")
	index = append(index, '\n')
	if *updateVectors {
		if err := os.RemoveAll(logVecDir); err != nil {
			t.Fatal(err)
		}
		writeTree(t, logVecDir, want)
		if err := os.WriteFile(logVecDir+".json", index, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if got, err := os.ReadFile(logVecDir + ".json"); err != nil || !bytes.Equal(got, index) {
		t.Fatalf("logs.json differs from what the generator makes now (%v); run with -update-vectors", err)
	}
	got := readTree(t, logVecDir)
	if len(got) != len(want) {
		t.Errorf("%d files under %s, want %d", len(got), logVecDir, len(want))
	}
	for p, d := range want {
		if !bytes.Equal(got[p], d) {
			t.Errorf("%s differs from what the generator makes now", p)
		}
	}

	// The expected answers are written by hand above; check crib reaches them.
	witnesses := []tlog.Witness{{Name: "w1", Key: lvKey("w1").Public().(ed25519.PublicKey)}, {Name: "w2", Key: lvKey("w2").Public().(ed25519.PublicKey)}}
	manifest, err := attest.ParseManifest(shared["manifest.json"])
	if err != nil {
		t.Fatal(err)
	}
	names := map[string]string{}
	for n, k := range idx.Keys {
		names[k] = n
	}
	for _, c := range cases {
		dir := filepath.Join(logVecDir, c.Dir)
		v, b, err := lvRead(dir, witnesses)
		if (err == nil) != c.LogValid {
			t.Errorf("%s: log_valid %v, crib says %v", c.Dir, c.LogValid, err)
			continue
		}
		if err != nil {
			continue
		}
		for i, e := range c.Entries {
			raw, _ := hex.DecodeString(e.Entry)
			inc := v.Lookup(tlog.Hash(raw), time.Unix(lvVerifyNow, 0))
			if !inc.Logged || inc.Index != i || inc.Witnessed != (e.WitnessedAt != nil) || (inc.Witnessed && inc.At.Unix() != *e.WitnessedAt) {
				t.Errorf("%s: entry %d: crib says %+v", c.Dir, i, inc)
			}
		}
		latest := map[string]int64{}
		for w, at := range v.Latest(time.Unix(lvVerifyNow, 0)) {
			latest[w] = at.Unix()
		}
		if !mapsEqual(latest, c.Latest) {
			t.Errorf("%s: latest %v, want %v", c.Dir, latest, c.Latest)
		}
		var withdrawn []string
		for _, s := range b.sidecars {
			if _, ok := b.facts.WithdrawnKeys[s.key]; ok {
				withdrawn = append(withdrawn, hex.EncodeToString(s.hash[:]))
				continue
			}
			if _, ok := b.facts.WithdrawnSidecars[attest.SignedBy{Hash: s.hash, Key: s.key}]; ok {
				withdrawn = append(withdrawn, hex.EncodeToString(s.hash[:]))
			}
		}
		slices.Sort(withdrawn)
		if !slices.Equal(withdrawn, c.Withdrawn) {
			t.Errorf("%s: withdrawn %v, want %v", c.Dir, withdrawn, c.Withdrawn)
		}
		for _, f := range c.FreshChecks {
			if n := v.FreshWitnesses(time.Unix(f.Now, 0), time.Duration(f.MaxAgeSeconds)*time.Second); n != f.FreshWitnesses {
				t.Errorf("%s: fresh at %d max %ds: %d, want %d", c.Dir, f.Now, f.MaxAgeSeconds, n, f.FreshWitnesses)
			}
		}
		for i, pc := range c.PolicyChecks {
			p, err := attest.ParsePolicy([]byte(pc.Policy))
			if err != nil {
				t.Fatalf("%s policy %d: %v", c.Dir, i, err)
			}
			scs := []attest.Sidecar{{Name: "unlogged", Data: shared["unlogged.crib.json"]}}
			for _, s := range b.sidecars {
				_, data, err := tlog.ReadPublished(dir, s.hash)
				if err != nil {
					t.Fatal(err)
				}
				scs = append(scs, attest.Sidecar{Name: hex.EncodeToString(s.hash[:]), Data: data})
			}
			rep, err := attest.EvaluateWithLog(p, "", manifest, scs, b.facts)
			if err != nil {
				t.Fatalf("%s policy %d: %v", c.Dir, i, err)
			}
			counted := []string{}
			for _, r := range rep.Sidecars {
				if r.Counted {
					counted = append(counted, names[r.Statement.Predicate.Attester.Key])
				}
			}
			slices.Sort(counted)
			if !slices.Equal(counted, pc.Counted) || rep.Met != pc.Met {
				t.Errorf("%s policy %d: counted %v met %v, want %v %v", c.Dir, i, counted, rep.Met, pc.Counted, pc.Met)
			}
		}
	}
}

func mapsEqual(a, b map[string]int64) bool {
	if len(a) != len(b) {
		return false
	}
	for k, v := range a {
		if w, ok := b[k]; !ok || w != v {
			return false
		}
	}
	return true
}
