package attest

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

// benchManifest lists n files; the sidecar signs against it without a folder.
func benchManifest(n int) *Manifest {
	m := &Manifest{SchemaVersion: "openface.manifest.v1", RepoID: "org/bench", Revision: "0123456789abcdef0123456789abcdef01234567", InfoHashV2: "ab" + hex.EncodeToString(make([]byte, 31))}
	for i := 0; i < n; i++ {
		name := fmt.Sprintf("shards/model-%06d.safetensors", i)
		sum := sha256.Sum256([]byte(name))
		m.Files = append(m.Files, ManifestFile{Path: name, SHA256: hex.EncodeToString(sum[:])})
	}
	return m
}

func benchSidecar(b *testing.B, priv ed25519.PrivateKey, m *Manifest) []byte {
	b.Helper()
	st, err := BuildStatement(SignInput{Key: priv, Manifest: m, Now: testNow})
	if err != nil {
		b.Fatal(err)
	}
	data, err := Seal(st, priv)
	if err != nil {
		b.Fatal(err)
	}
	return data
}

func BenchmarkParseSidecar(b *testing.B) {
	priv := newKey(b)
	for _, n := range []int{3, 1000, 50000} {
		data := benchSidecar(b, priv, benchManifest(n))
		b.Run(fmt.Sprint(n), func(b *testing.B) {
			b.SetBytes(int64(len(data)))
			b.ReportAllocs()
			for b.Loop() {
				if _, err := ParseSidecar(data); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

// 100 sidecars of 1,000 subjects each, checked against the manifest (no folder).
func BenchmarkEvaluate(b *testing.B) {
	m := benchManifest(1000)
	var sidecars []Sidecar
	var policy string
	for i := 0; i < 100; i++ {
		priv := newKey(b)
		sidecars = append(sidecars, Sidecar{Name: fmt.Sprint(i), Data: benchSidecar(b, priv, m)})
		if i < 3 {
			policy += keyOf(priv) + fmt.Sprintf(" attester%d\n", i)
		}
	}
	p, err := ParsePolicy([]byte(policy + "threshold 2\n"))
	if err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	for b.Loop() {
		rep, err := Evaluate(p, "", m, sidecars)
		if err != nil {
			b.Fatal(err)
		}
		if !rep.Met {
			b.Fatal("evaluation did not pass")
		}
	}
}

// Signing a folder of four 32 MiB files: open, list and hash every file.
func BenchmarkHashFolder(b *testing.B) {
	dir := b.TempDir()
	const size = 32 << 20
	buf := make([]byte, size)
	for i := 0; i < 4; i++ {
		rand.Read(buf)
		if err := os.WriteFile(filepath.Join(dir, fmt.Sprintf("model-%d.safetensors", i)), buf, 0o644); err != nil {
			b.Fatal(err)
		}
	}
	priv := newKey(b)
	b.SetBytes(4 * size)
	for b.Loop() {
		if _, err := BuildStatement(SignInput{Key: priv, Dir: dir, Now: testNow}); err != nil {
			b.Fatal(err)
		}
	}
}
