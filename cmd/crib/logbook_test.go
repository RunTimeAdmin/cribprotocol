package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/RunTimeAdmin/cribprotocol/attest"
	"github.com/RunTimeAdmin/cribprotocol/tlog"
)

const testOrigin = "cribprotocol.com/log/unit"

type world struct {
	t        *testing.T
	art, log string
	m        *attest.Manifest
	op       ed25519.PrivateKey
}

func key(t *testing.T) ed25519.PrivateKey {
	_, k, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func pubStr(k ed25519.PrivateKey) string {
	return attest.FormatPublicKey(k.Public().(ed25519.PublicKey))
}

func newWorld(t *testing.T) *world {
	w := &world{t: t, art: t.TempDir(), log: filepath.Join(t.TempDir(), "log"), op: key(t)}
	w.m = &attest.Manifest{SchemaVersion: "openface.manifest.v1", RepoID: "org/model", Revision: strings.Repeat("a", 40)}
	for _, name := range []string{"config.json", "model.bin"} {
		data := []byte("contents of " + name)
		if err := os.WriteFile(filepath.Join(w.art, name), data, 0o644); err != nil {
			t.Fatal(err)
		}
		sum := sha256.Sum256(data)
		w.m.Files = append(w.m.Files, attest.ManifestFile{Path: name, SHA256: hex.EncodeToString(sum[:])})
	}
	if _, err := tlog.Init(w.log, testOrigin, w.op); err != nil {
		t.Fatal(err)
	}
	return w
}

func (w *world) sign(k ed25519.PrivateKey, note string) []byte {
	st, err := attest.BuildStatement(attest.SignInput{Key: k, Manifest: w.m, Dir: w.art, Note: note, Now: time.Now()})
	if err != nil {
		w.t.Fatal(err)
	}
	data, err := attest.Seal(st, k)
	if err != nil {
		w.t.Fatal(err)
	}
	return data
}

// publish does what crib log add does: write the document, then append its entry.
func (w *world) publish(docs ...[]byte) {
	var hashes []tlog.Hash
	for _, d := range docs {
		kind, _, _, _, err := readDoc(d)
		if err != nil {
			w.t.Fatal(err)
		}
		h, _ := attest.PayloadHash(d)
		if err := tlog.WritePublished(w.log, kind, h, d); err != nil {
			w.t.Fatal(err)
		}
		hashes = append(hashes, h)
	}
	if _, _, err := tlog.Add(w.log, w.op, hashes); err != nil {
		w.t.Fatal(err)
	}
}

func (w *world) book() (*logbook, error) {
	entries, err := tlog.ReadEntries(w.log)
	if err != nil {
		w.t.Fatal(err)
	}
	return readLogbook(w.log, entries)
}

func (w *world) evaluate(pol *attest.Policy, sidecars []attest.Sidecar) *attest.Report {
	b, err := w.book()
	if err != nil {
		w.t.Fatal(err)
	}
	rep, err := attest.EvaluateWithLog(pol, w.art, w.m, sidecars, b.facts)
	if err != nil {
		w.t.Fatal(err)
	}
	return rep
}

func policy(t *testing.T, threshold int, extra string, keys ...ed25519.PrivateKey) *attest.Policy {
	var b strings.Builder
	for _, k := range keys {
		b.WriteString(pubStr(k) + "\n")
	}
	b.WriteString("threshold " + string(rune('0'+threshold)) + "\n" + extra)
	p, err := attest.ParsePolicy([]byte(b.String()))
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func withdraw(t *testing.T, k ed25519.PrivateKey, all bool, sidecars ...[]byte) []byte {
	wd := &attest.Withdrawal{Key: pubStr(k), WithdrawnAt: "2026-12-12T10:00:00Z", AllByKey: all, Reason: "scanner missed a pickle"}
	for _, s := range sidecars {
		h, _ := attest.PayloadHash(s)
		wd.Sidecars = append(wd.Sidecars, hex.EncodeToString(h[:]))
	}
	data, err := attest.SignWithdrawal(wd, k)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func TestDiscoveryFindsSidecarsForTheArchive(t *testing.T) {
	w := newWorld(t)
	alice, bob := key(t), key(t)
	w.publish(w.sign(alice, ""), w.sign(bob, ""), w.sign(key(t), "a stranger"))
	b, err := w.book()
	if err != nil {
		t.Fatal(err)
	}
	pol := policy(t, 2, "", alice, bob)
	found, skipped, err := b.forArchive(w.log, pol, w.m)
	if err != nil || len(found) != 2 || skipped != 1 {
		t.Fatalf("found %d sidecars, skipped %d (%v); want 2 and 1", len(found), skipped, err)
	}
	other := *w.m
	other.Revision = strings.Repeat("b", 40)
	if found, skipped, _ := b.forArchive(w.log, pol, &other); len(found)+skipped != 0 {
		t.Fatalf("found %d sidecars for another revision", len(found)+skipped)
	}
	if rep := w.evaluate(pol, found); !rep.Met {
		t.Fatal("discovered sidecars did not meet the policy")
	}
}

func TestEveryEntryMustBePublished(t *testing.T) {
	w := newWorld(t)
	s := w.sign(key(t), "")
	h, _ := attest.PayloadHash(s)
	if _, _, err := tlog.Add(w.log, w.op, []tlog.Hash{h}); err != nil { // logged, not published
		t.Fatal(err)
	}
	if _, err := w.book(); err == nil {
		t.Fatal("log with an unpublished entry was accepted")
	}
	_, _, err := tlog.CosignLatest(tlog.CosignInput{Dir: w.log, Origin: testOrigin, LogKey: w.op.Public().(ed25519.PublicKey),
		Name: "wit", Key: key(t), StatePath: filepath.Join(t.TempDir(), "state.json"), Now: time.Now(), CheckEntries: checkPublished})
	if err == nil || !strings.Contains(err.Error(), "no published") {
		t.Fatalf("witness cosigned a log with an unpublished entry: %v", err)
	}
	// Publishing it afterwards fixes the log.
	if err := tlog.WritePublished(w.log, tlog.KindSidecar, h, s); err != nil {
		t.Fatal(err)
	}
	if _, err := w.book(); err != nil {
		t.Fatal(err)
	}
}

func TestPublishedFileMustMatchItsEntry(t *testing.T) {
	w := newWorld(t)
	a, b := w.sign(key(t), "a"), w.sign(key(t), "b")
	ha, _ := attest.PayloadHash(a)
	if err := tlog.WritePublished(w.log, tlog.KindSidecar, ha, b); err != nil { // b's bytes under a's entry
		t.Fatal(err)
	}
	if _, _, err := tlog.Add(w.log, w.op, []tlog.Hash{ha}); err != nil {
		t.Fatal(err)
	}
	if _, err := w.book(); err == nil {
		t.Fatal("a file under the wrong entry was accepted")
	}
	if err := tlog.WritePublished(w.log, tlog.KindSidecar, ha, a); err == nil {
		t.Fatal("WritePublished replaced an existing, different file")
	}
}

func TestWithdrawalStopsCounting(t *testing.T) {
	w := newWorld(t)
	alice, bob := key(t), key(t)
	sa, sb := w.sign(alice, ""), w.sign(bob, "")
	// Bob cannot withdraw Alice's sidecar; Alice can.
	w.publish(sa, sb, withdraw(t, bob, false, sb))
	pol := policy(t, 1, "", alice, bob)
	rep := w.evaluate(pol, []attest.Sidecar{{Name: "a", Data: sa}, {Name: "b", Data: sb}})
	if !rep.Sidecars[0].Counted || rep.Sidecars[1].Counted || rep.Sidecars[1].Withdrawn == "" {
		t.Fatalf("bob's own withdrawal: %+v", rep.Sidecars)
	}
	if _, err := attest.SignWithdrawal(&attest.Withdrawal{Key: pubStr(bob), WithdrawnAt: "2026-12-12T10:00:00Z",
		Sidecars: []string{strings.Repeat("0", 64)}}, alice); err == nil {
		t.Fatal("signed a withdrawal under someone else's key")
	}
	// A withdrawal by bob that names alice's sidecar has no effect on it.
	w.publish(withdraw(t, bob, false, sa))
	if rep := w.evaluate(pol, []attest.Sidecar{{Name: "a", Data: sa}}); !rep.Sidecars[0].Counted {
		t.Fatal("bob withdrew alice's sidecar")
	}
}

func TestWithdrawAllByKey(t *testing.T) {
	w := newWorld(t)
	alice := key(t)
	s1, s2 := w.sign(alice, "one"), w.sign(alice, "two")
	w.publish(s1, s2, withdraw(t, alice, true))
	rep := w.evaluate(policy(t, 1, "", alice), []attest.Sidecar{{Name: "1", Data: s1}, {Name: "2", Data: s2}})
	if rep.Met || rep.Sidecars[0].Withdrawn == "" || rep.Sidecars[1].Withdrawn == "" {
		t.Fatalf("key-wide withdrawal missed a sidecar: %+v", rep.Sidecars)
	}
}

func TestRequireLog(t *testing.T) {
	w := newWorld(t)
	alice := key(t)
	logged, unlogged := w.sign(alice, "logged"), w.sign(alice, "not logged")
	w.publish(logged)
	pol := policy(t, 1, "log "+testOrigin+" "+pubStr(w.op)+"\nwitness wit "+pubStr(key(t))+"\nlog-fresh 1 1h\nrequire-log\n", alice)
	rep := w.evaluate(pol, []attest.Sidecar{{Name: "u", Data: unlogged}})
	if rep.Met || rep.Sidecars[0].Logged {
		t.Fatal("an unlogged sidecar counted under require-log")
	}
	if rep := w.evaluate(pol, []attest.Sidecar{{Name: "l", Data: logged}}); !rep.Met {
		t.Fatal("a logged sidecar did not count under require-log")
	}
	if _, err := attest.EvaluateWithLog(pol, w.art, w.m, []attest.Sidecar{{Name: "l", Data: logged}}, nil); err == nil {
		t.Fatal("require-log evaluated without a log")
	}
}

func TestRepeatedEntryRefused(t *testing.T) {
	w := newWorld(t)
	s := w.sign(key(t), "")
	w.publish(s)
	path := filepath.Join(w.log, "entries.txt")
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, append(data, data...), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := tlog.ReadEntries(w.log); err == nil || !strings.Contains(err.Error(), "repeats") {
		t.Fatalf("a repeated entry was accepted: %v", err)
	}
}

func TestWithdrawalLookupIgnoresOtherKeys(t *testing.T) {
	w := newWorld(t)
	alice, bob := key(t), key(t)
	sa := w.sign(alice, "")
	// Bob's withdrawal naming alice's sidecar comes first; alice's own must still apply.
	w.publish(sa, withdraw(t, bob, false, sa), withdraw(t, alice, false, sa))
	if rep := w.evaluate(policy(t, 1, "", alice), []attest.Sidecar{{Name: "a", Data: sa}}); rep.Sidecars[0].Withdrawn == "" {
		t.Fatal("alice's withdrawal was missed behind bob's")
	}
}

// TestStaleLogRefused runs crib verify on a log whose only cosignature is two hours old, then
// again after the witness refreshes it.
func TestStaleLogRefused(t *testing.T) {
	w := newWorld(t)
	alice, wit := key(t), key(t)
	s := w.sign(alice, "")
	w.publish(s)
	state := filepath.Join(t.TempDir(), "state.json")
	cosign := func(at time.Time) bool {
		_, refreshed, err := tlog.CosignLatest(tlog.CosignInput{Dir: w.log, Origin: testOrigin, LogKey: w.op.Public().(ed25519.PublicKey),
			Name: "wit", Key: wit, StatePath: state, Now: at, CheckEntries: checkPublished})
		if err != nil {
			t.Fatal(err)
		}
		return refreshed
	}
	first := time.Now().Add(-2 * time.Hour)
	if cosign(first) {
		t.Fatal("first cosignature reported as a refresh")
	}
	dir := t.TempDir()
	sidecar, pol := filepath.Join(dir, "a.crib.json"), filepath.Join(dir, "policy.txt")
	text := pubStr(alice) + "\nlog " + testOrigin + " " + pubStr(w.op) + "\nwitness wit " + pubStr(wit) + "\nlog-fresh 1 1h\nrequire-log\n"
	if os.WriteFile(sidecar, s, 0o644) != nil || os.WriteFile(pol, []byte(text), 0o644) != nil {
		t.Fatal("writing test files")
	}
	verify := func() (int, string) {
		var out, errOut strings.Builder
		code := run([]string{"verify", "--policy", pol, "--dir", w.art, "--log", w.log, sidecar}, &out, &errOut)
		return code, out.String() + errOut.String()
	}
	if code, out := verify(); code != 2 || !strings.Contains(out, "stale copy") {
		t.Fatalf("two-hour-old log accepted under log-fresh 1 1h: exit %d\n%s", code, out)
	}
	if !cosign(time.Now()) {
		t.Fatal("second cosignature on the same checkpoint was not a refresh")
	}
	code, out := verify()
	if code != 0 || !strings.Contains(out, "newest cosignature from your witnesses: wit") {
		t.Fatalf("refreshed log refused: exit %d\n%s", code, out)
	}
	// The refresh proves the copy is current, but the time bound stays the first cosignature.
	if bound := "existed no later than " + first.UTC().Format(time.RFC3339); !strings.Contains(out, bound) {
		t.Fatalf("time bound moved with the refresh; want %q in\n%s", bound, out)
	}
	// Without --log the policy cannot be checked at all.
	var noLogOut, noLogErr strings.Builder
	if code := run([]string{"verify", "--policy", pol, "--dir", w.art, sidecar}, &noLogOut, &noLogErr); code != 2 {
		t.Fatalf("log-fresh policy verified without --log: exit %d", code)
	}
}

// testNow is the verifier's clock in tests: after every cosignature time they use.
var testNow = time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC)

// A key-wide withdrawal signed in advance, dated before the sidecars it covers, still covers
// them: withdrawn_at is informational, so an attester can sign one when making a key and keep
// it offline for the day the key is lost (SPEC 8).
func TestWithdrawAllSignedInAdvance(t *testing.T) {
	w := newWorld(t)
	alice := key(t)
	wd := &attest.Withdrawal{Key: pubStr(alice), WithdrawnAt: "2020-01-01T00:00:00Z", AllByKey: true, Reason: "key lost"}
	early, err := attest.SignWithdrawal(wd, alice)
	if err != nil {
		t.Fatal(err)
	}
	later := w.sign(alice, "signed after the withdrawal was made")
	w.publish(later, early)
	rep := w.evaluate(policy(t, 1, "", alice), []attest.Sidecar{{Name: "later", Data: later}})
	if rep.Met || rep.Sidecars[0].Withdrawn == "" {
		t.Fatalf("a withdrawal signed in advance missed a later sidecar: %+v", rep.Sidecars)
	}
}
