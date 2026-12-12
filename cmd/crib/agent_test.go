package main

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh/agent"

	"github.com/RunTimeAdmin/cribprotocol/attest"
	"github.com/RunTimeAdmin/cribprotocol/tlog"
)

// testAgent holds an ECDSA key and the given Ed25519 keys in an in-memory ssh-agent keyring.
// Each call of the returned dial opens a new connection to it, as each loadSigner does: an
// agent client owns its connection's read side, so two clients must not share one.
func testAgent(t *testing.T, keys ...ed25519.PrivateKey) (func() net.Conn, agent.Agent) {
	t.Helper()
	ring := agent.NewKeyring()
	ec, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if err := ring.Add(agent.AddedKey{PrivateKey: ec}); err != nil {
		t.Fatal(err)
	}
	for _, k := range keys {
		if err := ring.Add(agent.AddedKey{PrivateKey: k}); err != nil {
			t.Fatal(err)
		}
	}
	dial := func() net.Conn {
		client, server := net.Pipe()
		go agent.ServeAgent(ring, server)
		t.Cleanup(func() { client.Close(); server.Close() })
		return client
	}
	return dial, ring
}

func TestAgentSignerSignsSidecarsLogsAndCosignatures(t *testing.T) {
	w := newWorld(t)
	alice, wit := key(t), key(t)
	dial, _ := testAgent(t, key(t), alice, wit)

	s, err := agentSigner(dial(), alice.Public().(ed25519.PublicKey))
	if err != nil {
		t.Fatal(err)
	}
	st, err := attest.BuildStatement(attest.SignInput{Key: s, Manifest: w.m, Dir: w.art, Now: time.Now()})
	if err != nil {
		t.Fatal(err)
	}
	data, err := attest.Seal(st, s)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := attest.ParseSidecar(data)
	if err != nil || parsed.Predicate.Attester.Key != pubStr(alice) {
		t.Fatalf("sidecar signed through the agent: %v", err)
	}

	// A key the agent does not hold is refused by name.
	if _, err := agentSigner(dial(), w.op.Public().(ed25519.PublicKey)); err == nil || !strings.Contains(err.Error(), "holds no key") {
		t.Fatalf("missing key: %v", err)
	}

	// The log and a witness, both through an agent.
	dial2, _ := testAgent(t, w.op)
	op, err := agentSigner(dial2(), w.op.Public().(ed25519.PublicKey))
	if err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(t.TempDir(), "log")
	if _, err := tlog.Init(dir, testOrigin, op); err != nil {
		t.Fatal(err)
	}
	if err := tlog.WritePublished(dir, tlog.KindSidecar, mustHash(t, data), data); err != nil {
		t.Fatal(err)
	}
	if _, _, err := tlog.Add(dir, op, []tlog.Hash{mustHash(t, data)}); err != nil {
		t.Fatal(err)
	}
	ws, err := agentSigner(dial(), wit.Public().(ed25519.PublicKey))
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := tlog.CosignLatest(tlog.CosignInput{Dir: dir, Origin: testOrigin, LogKey: w.op.Public().(ed25519.PublicKey),
		Name: "wit", Key: ws, StatePath: filepath.Join(t.TempDir(), "state.json"), Now: time.Now(), CheckEntries: checkPublished}); err != nil {
		t.Fatal(err)
	}
	v, err := tlog.OpenView(dir, testOrigin, w.op.Public().(ed25519.PublicKey), []tlog.Witness{{Name: "wit", Key: wit.Public().(ed25519.PublicKey)}})
	if err != nil || !v.Lookup(mustHash(t, data), testNow).Witnessed {
		t.Fatalf("log written through the agent does not verify: %v", err)
	}
}

// When the agent refuses to sign (locked, or the user declined a confirmation), log add must
// leave the log exactly as it was: the checkpoint is signed before entries.txt changes.
func TestAgentRefusalLeavesLogUnchanged(t *testing.T) {
	w := newWorld(t)
	dial, ring := testAgent(t, w.op)
	op, err := agentSigner(dial(), w.op.Public().(ed25519.PublicKey))
	if err != nil {
		t.Fatal(err)
	}
	s := w.sign(key(t), "")
	h := mustHash(t, s)
	if err := tlog.WritePublished(w.log, tlog.KindSidecar, h, s); err != nil {
		t.Fatal(err)
	}
	before, _ := os.ReadFile(filepath.Join(w.log, "entries.txt"))
	if err := ring.Lock([]byte("lock")); err != nil {
		t.Fatal(err)
	}
	if _, _, err := tlog.Add(w.log, op, []tlog.Hash{h}); err == nil {
		t.Fatal("a locked agent signed")
	}
	after, _ := os.ReadFile(filepath.Join(w.log, "entries.txt"))
	if string(before) != string(after) {
		t.Fatal("a failed signature changed entries.txt")
	}
	if _, err := tlog.OpenView(w.log, testOrigin, w.op.Public().(ed25519.PublicKey), nil); err != nil {
		t.Fatalf("log unreadable after a failed add: %v", err)
	}
}

func TestLoadSignerAgentRef(t *testing.T) {
	if _, err := loadSigner(agentPrefix + "ed25519:00"); err == nil || !strings.Contains(err.Error(), agentPrefix) {
		t.Fatalf("bad agent key reference: %v", err)
	}
}

func mustHash(t *testing.T, data []byte) tlog.Hash {
	t.Helper()
	h, err := attest.PayloadHash(data)
	if err != nil {
		t.Fatal(err)
	}
	return h
}
