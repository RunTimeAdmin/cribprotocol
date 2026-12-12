package tlog

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"flag"
	"os"
	"testing"

	tdnote "github.com/transparency-dev/formats/note"
	"golang.org/x/mod/sumdb/note"
)

// A witness-log vector: a log holding the payload hashes of the good sidecar vectors, its
// checkpoint signed by the log key and cosigned by one witness. Regenerate with
//
//	go test ./tlog -run TestLogVector -update-vectors
var updateVectors = flag.Bool("update-vectors", false, "rewrite testdata/vectors/log*")

const (
	vecOrigin     = "cribprotocol.com/log/test-vector"
	vecWitness    = "witness-test-vector"
	vecCosignTime = 1765551845 // 2025-12-12T15:04:05Z
	vecIndex      = "../testdata/vectors/sidecars.json"
	vecLogJSON    = "../testdata/vectors/log.json"
	vecCheckpoint = "../testdata/vectors/log-checkpoint"
)

type logVector struct {
	About              string   `json:"about"`
	Origin             string   `json:"origin"`
	Entries            []string `json:"entries"`
	Size               uint64   `json:"size"`
	RootBase64         string   `json:"root_base64"`
	LogKey             string   `json:"log_key"`
	LogVerifierKey     string   `json:"log_verifier_key"`
	Witness            string   `json:"witness"`
	WitnessKey         string   `json:"witness_key"`
	WitnessVerifierKey string   `json:"witness_verifier_key"`
	CosignedAt         uint64   `json:"cosigned_at"`
	CheckpointFile     string   `json:"checkpoint_file"`
}

func vecKey(name string) ed25519.PrivateKey {
	seed := sha256.Sum256([]byte("crib test vector key " + name))
	return ed25519.NewKeyFromSeed(seed[:])
}

func buildLogVector(t *testing.T) (logVector, []byte) {
	raw, err := os.ReadFile(vecIndex)
	if err != nil {
		t.Fatalf("%v (generate the sidecar vectors first)", err)
	}
	var idx struct {
		Vectors []struct {
			Valid         bool   `json:"valid"`
			PayloadSHA256 string `json:"payload_sha256"`
		} `json:"vectors"`
	}
	if err := json.Unmarshal(raw, &idx); err != nil {
		t.Fatal(err)
	}
	var entries []Hash
	seen := map[string]bool{}
	v := logVector{
		About: "A Crib witness log holding the payload_sha256 of each distinct valid sidecar vector, in index order. " +
			"Keys are derived like the sidecar vectors (names log-operator and witness); never trust them.",
		Origin:         vecOrigin,
		Witness:        vecWitness,
		CosignedAt:     vecCosignTime,
		CheckpointFile: "log-checkpoint",
	}
	for _, s := range idx.Vectors {
		if !s.Valid || seen[s.PayloadSHA256] {
			continue
		}
		seen[s.PayloadSHA256] = true
		b, err := hex.DecodeString(s.PayloadSHA256)
		if err != nil || len(b) != 32 {
			t.Fatalf("bad payload hash %q in the sidecar index", s.PayloadSHA256)
		}
		var h Hash
		copy(h[:], b)
		entries = append(entries, h)
		v.Entries = append(v.Entries, s.PayloadSHA256)
	}
	op, wit := vecKey("log-operator"), vecKey("witness")
	cp := Checkpoint{Origin: vecOrigin, Size: uint64(len(entries)), Root: TreeHash(entries)}
	body := cp.Body()
	n := &Note{Text: body, Sigs: []SigLine{mustSignNote(vecOrigin, op, body), mustCosign(vecWitness, wit, body, vecCosignTime)}}
	v.Size, v.RootBase64 = cp.Size, base64.StdEncoding.EncodeToString(cp.Root[:])
	v.LogKey, v.WitnessKey = "ed25519:"+hex.EncodeToString(pubOf(op)), "ed25519:"+hex.EncodeToString(pubOf(wit))
	v.LogVerifierKey = vkey(vecOrigin, algEd25519, pubOf(op))
	v.WitnessVerifierKey = vkey(vecWitness, algEd25519, pubOf(wit))
	return v, n.Bytes()
}

func TestLogVector(t *testing.T) {
	v, checkpoint := buildLogVector(t)
	if *updateVectors {
		b, _ := json.MarshalIndent(v, "", "  ")
		if err := os.WriteFile(vecLogJSON, append(b, '\n'), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(vecCheckpoint, checkpoint, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	gotJSON, err := os.ReadFile(vecLogJSON)
	if err != nil {
		t.Fatal(err)
	}
	wantJSON, _ := json.MarshalIndent(v, "", "  ")
	if !bytes.Equal(gotJSON, append(wantJSON, '\n')) {
		t.Error("log.json differs from what the generator makes now")
	}
	got, err := os.ReadFile(vecCheckpoint)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, checkpoint) {
		t.Fatal("log-checkpoint differs from what the generator makes now")
	}
	// The published file must open with the reference implementations, not just with ours.
	logV, err := note.NewVerifier(v.LogVerifierKey)
	if err != nil {
		t.Fatal(err)
	}
	witV, err := tdnote.NewVerifierForCosignatureV1(v.WitnessVerifierKey)
	if err != nil {
		t.Fatal(err)
	}
	n, err := note.Open(got, note.VerifierList(logV, witV))
	if err != nil || len(n.Sigs) != 2 {
		t.Fatalf("reference implementations: %v (%d signatures)", err, len(n.Sigs))
	}
	if len(v.Entries) < 2 {
		t.Fatalf("only %d entries; expected at least two distinct good sidecars", len(v.Entries))
	}
}
