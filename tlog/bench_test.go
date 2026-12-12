package tlog

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

// benchLog writes a log of n entries with a checkpoint at every size, each signed by the log
// key and cosigned by one witness. It writes the files directly, which is much faster than
// n calls to Add.
func benchLog(b *testing.B, n int) (dir string, op, w ed25519.PrivateKey) {
	b.Helper()
	op = ed25519.NewKeyFromSeed(make([]byte, 32))
	seed := make([]byte, 32)
	seed[0] = 1
	w = ed25519.NewKeyFromSeed(seed)
	dir = filepath.Join(b.TempDir(), "log")
	if err := os.MkdirAll(filepath.Join(dir, checkpointsDir), 0o755); err != nil {
		b.Fatal(err)
	}
	var entries strings.Builder
	var tree treeBuilder
	for size := 0; size <= n; size++ {
		if size > 0 {
			e := sha256.Sum256([]byte(strconv.Itoa(size)))
			tree.add(e)
			entries.WriteString(hex.EncodeToString(e[:]) + "\n")
		}
		text := Checkpoint{Origin: origin, Size: uint64(size), Root: tree.root()}.Body()
		note := &Note{Text: text, Sigs: []SigLine{mustSignNote(origin, op, text), mustCosign("witness-b", w, text, uint64(1_700_000_000+size))}}
		if err := os.WriteFile(checkpointPath(dir, uint64(size)), note.Bytes(), 0o644); err != nil {
			b.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(dir, entriesFile), []byte(entries.String()), 0o644); err != nil {
		b.Fatal(err)
	}
	return dir, op, w
}

func BenchmarkOpenView(b *testing.B) {
	for _, n := range []int{100, 2000} {
		b.Run(fmt.Sprint(n), func(b *testing.B) {
			dir, op, w := benchLog(b, n)
			witnesses := []Witness{{Name: "witness-b", Key: pubOf(w)}}
			b.ReportAllocs()
			for b.Loop() {
				if _, err := OpenView(dir, origin, pubOf(op), witnesses); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

// Lookup of the first entry scans every checkpoint, the worst case.
func BenchmarkLookup(b *testing.B) {
	dir, op, w := benchLog(b, 2000)
	v, err := OpenView(dir, origin, pubOf(op), []Witness{{Name: "witness-b", Key: pubOf(w)}})
	if err != nil {
		b.Fatal(err)
	}
	first := sha256.Sum256([]byte("1"))
	b.ReportAllocs()
	for b.Loop() {
		if inc := v.Lookup(first, testNow); !inc.Witnessed {
			b.Fatal("not witnessed")
		}
	}
}

// One witness run on a log of 2,000 checkpoints: each iteration is a refresh one second later.
func BenchmarkWitnessRun(b *testing.B) {
	dir, op, w := benchLog(b, 2000)
	state := filepath.Join(b.TempDir(), "state.json")
	at := int64(1_800_000_000)
	b.ReportAllocs()
	for b.Loop() {
		at++
		if _, _, err := CosignLatest(CosignInput{Dir: dir, Origin: origin, LogKey: pubOf(op), Name: "witness-b", Key: w, StatePath: state, Now: time.Unix(at, 0)}); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkTreeHash(b *testing.B) {
	entries := make([]Hash, MaxEntries)
	for i := range entries {
		entries[i] = sha256.Sum256([]byte(strconv.Itoa(i)))
	}
	b.ReportAllocs()
	for b.Loop() {
		TreeHash(entries)
	}
}

func BenchmarkReadEntries(b *testing.B) {
	dir := b.TempDir()
	var s strings.Builder
	for i := 0; i < MaxEntries; i++ {
		e := sha256.Sum256([]byte(strconv.Itoa(i)))
		s.WriteString(hex.EncodeToString(e[:]) + "\n")
	}
	if err := os.WriteFile(filepath.Join(dir, entriesFile), []byte(s.String()), 0o644); err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	for b.Loop() {
		if _, err := ReadEntries(dir); err != nil {
			b.Fatal(err)
		}
	}
}
