package tlog

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	tdnote "github.com/transparency-dev/formats/note"
	"golang.org/x/mod/sumdb/note"
)

const origin = "cribprotocol.com/log/test"

func newKey(t *testing.T) ed25519.PrivateKey {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return priv
}

func pubOf(k ed25519.PrivateKey) ed25519.PublicKey { return k.Public().(ed25519.PublicKey) }

func entry(s string) Hash { return sha256.Sum256([]byte(s)) }

// vkey renders a key in the signed-note verifier-key format other implementations read.
func vkey(name string, alg byte, pub ed25519.PublicKey) string {
	kh := keyHash(name, alg, pub)
	return fmt.Sprintf("%s+%08x+%s", name, binary.BigEndian.Uint32(kh[:]), base64.StdEncoding.EncodeToString(append([]byte{alg}, pub...)))
}

func mustHex(t *testing.T, s string) Hash {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil || len(b) != 32 {
		t.Fatalf("bad hex %s", s)
	}
	return Hash(b)
}

// Test vectors from the Certificate Transparency reference implementation (RFC 6962 hashing).
func TestRFC6962Vectors(t *testing.T) {
	if got := treeHashData(nil); got != mustHex(t, "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855") {
		t.Fatalf("empty tree hash wrong: %x", got)
	}
	leaves := [][]byte{
		{}, {0x00}, {0x10}, {0x20, 0x21}, {0x30, 0x31}, {0x40, 0x41, 0x42, 0x43},
		{0x50, 0x51, 0x52, 0x53, 0x54, 0x55, 0x56, 0x57},
		{0x60, 0x61, 0x62, 0x63, 0x64, 0x65, 0x66, 0x67, 0x68, 0x69, 0x6a, 0x6b, 0x6c, 0x6d, 0x6e, 0x6f},
	}
	roots := []string{
		"6e340b9cffb37a989ca544e6bb780a2c78901d3fb33738768511a30617afa01d",
		"fac54203e7cc696cf0dfcb42c92a1d9dbaf70ad9e621f4bd8d98662f00e3c125",
		"aeb6bcfe274b70a14fb067a5e5578264db0fa9b51af5e0ba159158f329e06e77",
		"d37ee418976dd95753c1c73862b9398fa2a2cf9b4ff0fdfe8b30cd95209614b7",
		"4e3bbb1f7b478dcfe71fb631631519a3bca12c9aefca1612bfce4c13a86264d4",
		"76e67dadbcdf1e10e1b74ddc608abd2f98dfb16fbce75277b5232a127f2087ef",
		"ddb89be403809e325750d3d263cd78929c2942b7942a34b77e122c9594a74c8c",
		"5dc9da79a70659a9ad559cb701ded9a2ab9d823aad2f4960cfe370eff4604328",
	}
	for i, want := range roots {
		if got := treeHashData(leaves[:i+1]); got != mustHex(t, want) {
			t.Errorf("size %d: got %x, want %s", i+1, got, want)
		}
	}
}

type testLog struct {
	dir     string
	op      ed25519.PrivateKey
	witness ed25519.PrivateKey
	state   string
}

func newLog(t *testing.T, entries ...string) *testLog {
	t.Helper()
	l := &testLog{dir: filepath.Join(t.TempDir(), "log"), op: newKey(t), witness: newKey(t), state: filepath.Join(t.TempDir(), "witness-state.json")}
	if _, err := Init(l.dir, origin, l.op); err != nil {
		t.Fatal(err)
	}
	l.add(t, entries...)
	return l
}

func (l *testLog) add(t *testing.T, entries ...string) {
	t.Helper()
	if len(entries) == 0 {
		return
	}
	var hs []Hash
	for _, e := range entries {
		hs = append(hs, entry(e))
	}
	if _, _, err := Add(l.dir, l.op, hs); err != nil {
		t.Fatal(err)
	}
}

func (l *testLog) cosign(at int64) (bool, error) {
	_, already, err := CosignLatest(CosignInput{Dir: l.dir, Origin: origin, LogKey: pubOf(l.op), Name: "witness-b", Key: l.witness, StatePath: l.state, Now: time.Unix(at, 0)})
	return already, err
}

// The checkpoint and cosignature must read correctly in independent implementations:
// Go's sumdb signed-note package for the log signature, transparency-dev for cosignature/v1.
func TestFormatsInterop(t *testing.T) {
	l := newLog(t, "a", "b", "c")
	if _, err := l.cosign(1765000000); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(checkpointPath(l.dir, 3))
	if err != nil {
		t.Fatal(err)
	}
	logV, err := note.NewVerifier(vkey(origin, algEd25519, pubOf(l.op)))
	if err != nil {
		t.Fatal(err)
	}
	witV, err := tdnote.NewVerifierForCosignatureV1(vkey("witness-b", algEd25519, pubOf(l.witness)))
	if err != nil {
		t.Fatal(err)
	}
	n, err := note.Open(data, note.VerifierList(logV, witV))
	if err != nil {
		t.Fatalf("reference implementations rejected the checkpoint: %v", err)
	}
	if len(n.Sigs) != 2 {
		t.Fatalf("reference implementations verified %d signatures, want 2", len(n.Sigs))
	}
	for _, s := range n.Sigs {
		if s.Name == "witness-b" {
			ts, err := tdnote.CoSigV1Timestamp(s)
			if err != nil || ts.Unix() != 1765000000 {
				t.Fatalf("cosignature timestamp read back as %v (%v)", ts, err)
			}
		}
	}
	entries, _ := ReadEntries(l.dir)
	cp, _ := ParseBody(n.Text)
	if cp.Size != 3 || cp.Root != TreeHash(entries) {
		t.Fatal("checkpoint body does not describe the entries")
	}
}

func TestWitnessAcceptsGrowth(t *testing.T) {
	l := newLog(t, "a", "b")
	if already, err := l.cosign(1000); err != nil || already {
		t.Fatalf("first cosign: already=%v err=%v", already, err)
	}
	l.add(t, "c", "d")
	if already, err := l.cosign(2000); err != nil || already {
		t.Fatalf("cosign after growth: already=%v err=%v", already, err)
	}
	if already, err := l.cosign(3000); err != nil || !already {
		t.Fatalf("repeat cosign: already=%v err=%v", already, err)
	}
}

func TestWitnessRefusesRewrittenHistory(t *testing.T) {
	l := newLog(t, "a", "b")
	if _, err := l.cosign(1000); err != nil {
		t.Fatal(err)
	}
	// The operator swaps entry 0, appends one more, and signs a fresh, internally consistent checkpoint.
	rewritten := []Hash{entry("EVIL"), entry("b"), entry("c")}
	var b strings.Builder
	for _, e := range rewritten {
		b.WriteString(hex.EncodeToString(e[:]) + "\n")
	}
	os.WriteFile(filepath.Join(l.dir, entriesFile), []byte(b.String()), 0o644)
	n, err := signCheckpoint(Checkpoint{Origin: origin, Size: 3, Root: TreeHash(rewritten)}, l.op)
	if err != nil {
		t.Fatal(err)
	}
	if err := writeNewCheckpoint(l.dir, 3, n); err != nil {
		t.Fatal(err)
	}
	_, err = l.cosign(2000)
	if err == nil || !strings.Contains(err.Error(), "rewritten") {
		t.Fatalf("rewritten history was cosigned: %v", err)
	}
}

func TestWitnessRefusesRollback(t *testing.T) {
	l := newLog(t, "a", "b", "c")
	if _, err := l.cosign(1000); err != nil {
		t.Fatal(err)
	}
	// Same operator key and origin, but a log with fewer entries.
	short := &testLog{dir: filepath.Join(t.TempDir(), "log"), op: l.op}
	Init(short.dir, origin, short.op)
	short.add(t, "a", "b")
	_, _, err := CosignLatest(CosignInput{Dir: short.dir, Origin: origin, LogKey: pubOf(l.op), Name: "witness-b", Key: l.witness, StatePath: l.state, Now: time.Unix(2000, 0)})
	if err == nil || !strings.Contains(err.Error(), "shrank") {
		t.Fatalf("rollback was cosigned: %v", err)
	}
}

func TestWitnessRefusesBadLogs(t *testing.T) {
	l := newLog(t, "a")
	other := newKey(t)
	if _, _, err := CosignLatest(CosignInput{Dir: l.dir, Origin: origin, LogKey: pubOf(other), Name: "w", Key: l.witness, StatePath: l.state, Now: time.Now()}); err == nil {
		t.Error("cosigned a checkpoint not signed by the pinned log key")
	}
	if _, _, err := CosignLatest(CosignInput{Dir: l.dir, Origin: "someone.else/log", LogKey: pubOf(l.op), Name: "w", Key: l.witness, StatePath: l.state, Now: time.Now()}); err == nil {
		t.Error("cosigned a log with a different origin")
	}
	f, _ := os.OpenFile(filepath.Join(l.dir, entriesFile), os.O_APPEND|os.O_WRONLY, 0)
	f.WriteString(hex.EncodeToString(make([]byte, 32)) + "\n")
	f.Close()
	if _, err := l.cosign(1000); err == nil {
		t.Error("cosigned a checkpoint that does not match entries.txt")
	}
	if _, _, err := Add(l.dir, l.op, []Hash{entry("z")}); err == nil {
		t.Error("operator appended to an inconsistent log")
	}
}

func TestViewEarliestWitness(t *testing.T) {
	l := newLog(t, "a", "b")
	l.cosign(1000)
	l.add(t, "c")
	l.cosign(2000)
	l.add(t, "d") // not cosigned yet

	trusted := []Witness{{Name: "witness-b", Key: pubOf(l.witness)}}
	v, err := OpenView(l.dir, origin, pubOf(l.op), trusted)
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		e         string
		logged    bool
		witnessed bool
		at        int64
		size      uint64
	}{
		{"a", true, true, 1000, 2},
		{"b", true, true, 1000, 2},
		{"c", true, true, 2000, 3},
		{"d", true, false, 0, 0},
		{"never-added", false, false, 0, 0},
	}
	for _, c := range cases {
		inc := v.Lookup(entry(c.e), testNow)
		if inc.Logged != c.logged || inc.Witnessed != c.witnessed || (c.witnessed && (inc.At.Unix() != c.at || inc.Size != c.size)) {
			t.Errorf("%s: got %+v", c.e, inc)
		}
	}
	// A witness the consumer has not listed proves nothing.
	v, _ = OpenView(l.dir, origin, pubOf(l.op), []Witness{{Name: "witness-b", Key: pubOf(newKey(t))}})
	if v.Lookup(entry("a"), testNow).Witnessed {
		t.Error("cosignature counted under a key the consumer does not trust")
	}
}

func TestViewRejectsTampering(t *testing.T) {
	l := newLog(t, "a", "b")
	if _, err := OpenView(l.dir, origin, pubOf(newKey(t)), nil); err == nil {
		t.Error("view opened under the wrong log key")
	}
	os.WriteFile(filepath.Join(l.dir, entriesFile), []byte(hexLine(entry("x"))+hexLine(entry("b"))), 0o644)
	if _, err := OpenView(l.dir, origin, pubOf(l.op), nil); err == nil {
		t.Error("view opened over edited entries")
	}
}

func TestParseStrict(t *testing.T) {
	body := Checkpoint{Origin: origin, Size: 2, Root: entry("r")}.Body()
	if _, err := ParseBody(body); err != nil {
		t.Fatalf("control case: %v", err)
	}
	for _, bad := range []string{
		strings.Replace(body, "\n2\n", "\n02\n", 1),
		strings.Replace(body, "\n2\n", "\n-1\n", 1),
		body + "extra\n",
		strings.TrimSuffix(body, "\n"),
		strings.Replace(body, origin, "has space", 1),
	} {
		if _, err := ParseBody(bad); err == nil {
			t.Errorf("ParseBody accepted %q", bad)
		}
	}
	good := string((&Note{Text: body, Sigs: []SigLine{mustSignNote(origin, newKey(t), body)}}).Bytes())
	if _, err := ParseNote([]byte(good)); err != nil {
		t.Fatalf("control note: %v", err)
	}
	for _, bad := range []string{
		body, // no signature block
		strings.Replace(good, sigPrefix, "- ", 1),                   // wrong prefix
		strings.TrimSuffix(good, "\n"),                              // unterminated signature line
		strings.Replace(good, sigPrefix+origin, sigPrefix+"a+b", 1), // '+' in name
	} {
		if _, err := ParseNote([]byte(bad)); err == nil {
			t.Errorf("ParseNote accepted %q", bad)
		}
	}
}

func TestInitRefusesExistingLog(t *testing.T) {
	l := newLog(t)
	if _, err := Init(l.dir, origin, l.op); err == nil {
		t.Fatal("Init overwrote an existing log")
	}
}

func hexLine(h Hash) string { return hex.EncodeToString(h[:]) + "\n" }

// mustSignNote and mustCosign sign with an in-memory key, which cannot fail.
func mustSignNote(name string, priv ed25519.PrivateKey, text string) SigLine {
	s, err := SignNote(name, priv, text)
	if err != nil {
		panic(err)
	}
	return s
}

func mustCosign(name string, priv ed25519.PrivateKey, text string, t uint64) SigLine {
	s, err := Cosign(name, priv, text, t)
	if err != nil {
		panic(err)
	}
	return s
}

// testNow is the verifier's clock in tests: after every cosignature time they use.
var testNow = time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC)
