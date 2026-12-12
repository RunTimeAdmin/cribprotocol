package tlog

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Checkpoint note vectors (section 7.1): signed notes over one fixed list of entries, each with
// what a reader must conclude. Regenerate with
//
//	go test ./tlog -run TestNoteVectors -update-vectors
const noteVectorDir = "../testdata/vectors/notes"

type noteVector struct {
	File string `json:"file"`
	// LogValid: the note parses, its text is a v0.1 checkpoint for the vector origin, it is
	// signed by the log key, and its root is the tree hash of the first size entries.
	LogValid bool `json:"log_valid"`
	// CosignedAt: the time of a valid tlog-cosignature v1 by the witness on the note's text,
	// or absent when there is none (or the note does not parse).
	CosignedAt *uint64 `json:"cosigned_at,omitempty"`
	Tests      string  `json:"tests"`
}

type noteIndex struct {
	About      string       `json:"about"`
	Origin     string       `json:"origin"`
	LogKey     string       `json:"log_key"`
	Witness    string       `json:"witness"`
	WitnessKey string       `json:"witness_key"`
	Entries    []string     `json:"entries"`
	Vectors    []noteVector `json:"vectors"`
}

type noteCase struct {
	name, tests string
	data        []byte
	logValid    bool
	cosigned    bool
}

func noteEntries() []Hash {
	var out []Hash
	for i := range 3 {
		out = append(out, sha256.Sum256([]byte("crib note vector entry "+string(rune('0'+i)))))
	}
	return out
}

// sigLine renders one signature line as signed-note writes it.
func sigLine(s SigLine) string {
	return sigPrefix + s.Name + " " + base64.StdEncoding.EncodeToString(append(s.KeyHash[:], s.Blob...)) + "\n"
}

func noteCases(t *testing.T) []noteCase {
	op, wit := vecKey("log-operator"), vecKey("witness")
	entries := noteEntries()
	body := func(size int) string {
		return Checkpoint{Origin: vecOrigin, Size: uint64(size), Root: TreeHash(entries[:size])}.Body()
	}
	logSig := func(name, text string) string { return sigLine(mustSignNote(name, op, text)) }
	cosig := func(text string) string { return sigLine(mustCosign(vecWitness, wit, text, vecCosignTime)) }
	full := body(3)
	note := func(text string, lines ...string) []byte { return []byte(text + "\n" + strings.Join(lines, "")) }

	flipped := mustSignNote(vecOrigin, op, full)
	flipped.Blob = bytes.Clone(flipped.Blob)
	flipped.Blob[0] ^= 1
	wrongKH := mustSignNote(vecOrigin, op, full)
	wrongKH.KeyHash[0] ^= 1
	timeShift := mustCosign(vecWitness, wit, full, vecCosignTime)
	timeShift.Blob = bytes.Clone(timeShift.Blob)
	timeShift.Blob[7]++ // the blob's time no longer matches the signed time
	extension := full + "extra line\n"
	lead0 := vecOrigin + "\n03\n" + strings.Split(full, "\n")[2] + "\n"
	root := TreeHash(entries)
	b64 := base64.StdEncoding.EncodeToString(root[:])
	// 32 bytes are 43 base64 characters and one '='; the last character's low two bits are
	// padding and must be zero. Setting one spells the same bytes non-canonically.
	const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
	nonCanonRoot := vecOrigin + "\n3\n" + b64[:42] + string(alphabet[strings.IndexByte(alphabet, b64[42])|1]) + "=\n"
	other := "cribprotocol.com/log/other"
	otherBody := Checkpoint{Origin: other, Size: 3, Root: TreeHash(entries)}.Body()
	crlf := strings.ReplaceAll(full, "\n", "\r\n")
	past := Checkpoint{Origin: vecOrigin, Size: 4, Root: TreeHash(append(entries, sha256.Sum256([]byte("x"))))}.Body()
	wrongRoot := Checkpoint{Origin: vecOrigin, Size: 3, Root: TreeHash(entries[:2])}.Body()

	return []noteCase{
		{name: "good", tests: "all three entries, log signature and a witness cosignature", logValid: true, cosigned: true,
			data: note(full, logSig(vecOrigin, full), cosig(full))},
		{name: "good-prefix", tests: "a checkpoint for the first two entries", logValid: true, cosigned: true,
			data: note(body(2), logSig(vecOrigin, body(2)), cosig(body(2)))},
		{name: "good-empty", tests: "size 0, root SHA-256 of the empty string, not cosigned", logValid: true,
			data: note(body(0), logSig(vecOrigin, body(0)))},
		{name: "good-cosignature-first", tests: "signature lines may come in any order", logValid: true, cosigned: true,
			data: note(full, cosig(full), logSig(vecOrigin, full))},
		{name: "good-unknown-signer", tests: "a line from an unknown key is ignored", logValid: true, cosigned: true,
			data: note(full, logSig(vecOrigin, full), cosig(full), sigLine(SigLine{Name: "someone-else", Blob: make([]byte, 64)}))},
		{name: "root-mismatch", tests: "signed and cosigned, but the root is of two entries while the size says three", cosigned: true,
			data: note(wrongRoot, logSig(vecOrigin, wrongRoot), cosig(wrongRoot))},
		{name: "size-past-entries", tests: "a checkpoint for more entries than the log has",
			data: note(past, logSig(vecOrigin, past))},
		{name: "log-signature-flipped", tests: "one bit of the log signature changed; the cosignature is still good", cosigned: true,
			data: note(full, sigLine(flipped), cosig(full))},
		{name: "log-keyhash-wrong", tests: "the key hash does not match the log key, so no line is the log's",
			data: note(full, sigLine(wrongKH))},
		{name: "log-signed-under-other-name", tests: "the log key signed, but under a key name other than the origin",
			data: note(full, logSig("cribprotocol.com/log/elsewhere", full))},
		{name: "origin-other", tests: "a checkpoint for another origin, signed by the log key under that origin",
			data: note(otherBody, logSig(other, otherBody))},
		{name: "extension-line", tests: "v0.1 allows no checkpoint extension lines", cosigned: true,
			data: note(extension, logSig(vecOrigin, extension), cosig(extension))},
		{name: "size-leading-zero", tests: "the size must be canonical decimal",
			data: note(lead0, logSig(vecOrigin, lead0))},
		{name: "root-noncanonical", tests: "the root's base64 has nonzero padding bits",
			data: note(nonCanonRoot, logSig(vecOrigin, nonCanonRoot))},
		{name: "carriage-return", tests: "a note must not contain a carriage return",
			data: []byte(crlf + "\r\n" + strings.ReplaceAll(logSig(vecOrigin, crlf), "\n", "\r\n"))},
		{name: "no-signatures", tests: "text with no signature block",
			data: []byte(full)},
		{name: "hyphen-prefix", tests: "a signature line must start with U+2014, not a hyphen",
			data: note(full, "-"+strings.TrimPrefix(logSig(vecOrigin, full), "—"))},
		{name: "invalid-utf8", tests: "a note must be valid UTF-8",
			data: note(full, logSig(vecOrigin, full), "\xff\n")},
		{name: "cosignature-wrong-algorithm", tests: "the witness signed as a plain signed-note key (0x01), not a cosignature (0x04)", logValid: true,
			data: note(full, logSig(vecOrigin, full), sigLine(mustSignNote(vecWitness, wit, full)))},
		{name: "cosignature-time-changed", tests: "the cosignature's time was changed after signing", logValid: true,
			data: note(full, logSig(vecOrigin, full), sigLine(timeShift))},
	}
}

func TestNoteVectors(t *testing.T) {
	entries := noteEntries()
	op, wit := vecKey("log-operator"), vecKey("witness")
	idx := noteIndex{
		About: "Crib v0.1 checkpoint note vectors (section 7.1). Each file is exact bytes, read against the origin, " +
			"keys and entries here. Keys are derived like the log vector's; never trust them.",
		Origin:     vecOrigin,
		LogKey:     "ed25519:" + hex.EncodeToString(pubOf(op)),
		Witness:    vecWitness,
		WitnessKey: "ed25519:" + hex.EncodeToString(pubOf(wit)),
	}
	for _, e := range entries {
		idx.Entries = append(idx.Entries, hex.EncodeToString(e[:]))
	}
	cases := noteCases(t)
	files := map[string][]byte{}
	for _, c := range cases {
		v := noteVector{File: c.name + ".note", LogValid: c.logValid, Tests: c.tests}
		if c.cosigned {
			ts := uint64(vecCosignTime)
			v.CosignedAt = &ts
		}
		idx.Vectors = append(idx.Vectors, v)
		files[v.File] = c.data
	}
	index, _ := json.MarshalIndent(idx, "", "  ")
	index = append(index, '\n')

	if *updateVectors {
		if err := os.RemoveAll(noteVectorDir); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(noteVectorDir, 0o755); err != nil {
			t.Fatal(err)
		}
		for name, data := range files {
			if err := os.WriteFile(filepath.Join(noteVectorDir, name), data, 0o644); err != nil {
				t.Fatal(err)
			}
		}
		if err := os.WriteFile(noteVectorDir+".json", index, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	got, err := os.ReadFile(noteVectorDir + ".json")
	if err != nil {
		t.Fatalf("%v (run with -update-vectors once)", err)
	}
	if !bytes.Equal(got, index) {
		t.Error("notes.json differs from what the generator makes now")
	}
	onDisk, _ := os.ReadDir(noteVectorDir)
	if len(onDisk) != len(files) {
		t.Errorf("%d files in %s, want %d", len(onDisk), noteVectorDir, len(files))
	}

	// The expected answers are written by hand above; check this implementation reaches them.
	for _, c := range cases {
		if got, err := os.ReadFile(filepath.Join(noteVectorDir, c.name+".note")); err != nil || !bytes.Equal(got, c.data) {
			t.Errorf("%s differs from what the generator makes now", c.name)
		}
		logValid, cosigned := false, false
		if n, err := ParseNote(c.data); err == nil {
			if cp, err := ParseBody(n.Text); err == nil && cp.Origin == vecOrigin && n.SignedBy(vecOrigin, pubOf(op)) &&
				cp.Size <= uint64(len(entries)) && TreeHash(entries[:cp.Size]) == cp.Root {
				logValid = true
			}
			ts, ok := n.CosignedBy(vecWitness, pubOf(wit))
			cosigned = ok && ts == vecCosignTime
		}
		if logValid != c.logValid || cosigned != c.cosigned {
			t.Errorf("%s: log_valid %v cosigned %v, want %v %v", c.name, logValid, cosigned, c.logValid, c.cosigned)
		}
	}
}
