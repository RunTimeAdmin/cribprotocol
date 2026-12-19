package tlog

import (
	"context"
	"crypto/ed25519"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/mod/sumdb/note"
	sumdb "golang.org/x/mod/sumdb/tlog"
)

// Every proof up to 70 entries, checked by Go's checksum database code, and refused by it once
// anything is changed.
func TestConsistencyProof(t *testing.T) {
	var entries []Hash
	var roots []sumdb.Hash
	for i := 0; i <= 70; i++ {
		roots = append(roots, sumdb.Hash(TreeHash(entries)))
		entries = append(entries, entry(strconv.Itoa(i)))
	}
	for n := 1; n <= 70; n++ {
		for m := 1; m <= n; m++ {
			proof := sumdb.TreeProof{}
			for _, h := range consistencyProof(entries[:n], uint64(m)) {
				proof = append(proof, sumdb.Hash(h))
			}
			if err := sumdb.CheckTree(proof, int64(n), roots[n], int64(m), roots[m]); err != nil {
				t.Fatalf("%d to %d: %v", m, n, err)
			}
			if err := sumdb.CheckTree(proof, int64(n), roots[n], int64(m), roots[m-1]); err == nil {
				t.Fatalf("%d to %d: proof accepted for another old root", m, n)
			}
		}
		if p := consistencyProof(entries[:n], 0); p != nil {
			t.Fatalf("0 to %d: %d hashes, want none", n, len(p))
		}
	}
}

// fakeWitness is a tlog-witness server for one log, checking requests with other people's code.
type fakeWitness struct {
	t     *testing.T
	log   note.Verifier
	key   ed25519.PrivateKey
	name  string
	mu    sync.Mutex
	size  int64
	root  sumdb.Hash
	asked int
	skew  time.Duration
	extra string // more lines in the reply
	// reply, if set, answers instead
	reply http.HandlerFunc
	srv   *httptest.Server
}

func newFakeWitness(t *testing.T, l *testLog, name string) *fakeWitness {
	t.Helper()
	v, err := note.NewVerifier(LogVerifierKey(origin, pubOf(l.op)))
	if err != nil {
		t.Fatal(err)
	}
	w := &fakeWitness{t: t, log: v, key: newKey(t), name: name}
	w.srv = httptest.NewServer(w)
	t.Cleanup(w.srv.Close)
	return w
}

func (w *fakeWitness) ServeHTTP(rw http.ResponseWriter, r *http.Request) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.asked++
	if w.reply != nil {
		w.reply(rw, r)
		return
	}
	body, _ := io.ReadAll(r.Body)
	head, msg, _ := strings.Cut(string(body), "\n\n")
	lines := strings.Split(head, "\n")
	old, err := strconv.ParseInt(strings.TrimPrefix(lines[0], "old "), 10, 64)
	if r.Method != "POST" || r.URL.Path != "/w/add-checkpoint" || err != nil {
		w.t.Errorf("bad request: %s %s %q", r.Method, r.URL, lines[0])
	}
	n, err := note.Open([]byte(msg), note.VerifierList(w.log))
	if err != nil {
		rw.WriteHeader(http.StatusForbidden)
		return
	}
	if len(n.UnverifiedSigs) > 0 {
		w.t.Errorf("sent %d signatures besides the log's own", len(n.UnverifiedSigs))
	}
	tree, err := sumdb.ParseTree([]byte("go.sum database tree\n" + strings.TrimPrefix(n.Text, origin+"\n")))
	if err != nil {
		w.t.Errorf("checkpoint: %v", err)
	}
	if old != w.size {
		rw.WriteHeader(http.StatusConflict)
		fmt.Fprintf(rw, "%d\n", w.size)
		return
	}
	var proof sumdb.TreeProof
	for _, l := range lines[1:] {
		h, err := sumdb.ParseHash(l)
		if err != nil {
			w.t.Errorf("proof line: %v", err)
		}
		proof = append(proof, h)
	}
	if old == 0 && len(proof) > 0 || old > 0 && sumdb.CheckTree(proof, tree.N, tree.Hash, old, w.root) != nil {
		rw.WriteHeader(http.StatusUnprocessableEntity)
		return
	}
	w.size, w.root = tree.N, tree.Hash
	sig, err := Cosign(w.name, w.key, n.Text, uint64(time.Now().Add(w.skew).Unix()))
	if err != nil {
		w.t.Error(err)
	}
	fmt.Fprint(rw, w.extra+strings.SplitN(string((&Note{Text: "x\n", Sigs: []SigLine{sig}}).Bytes()), "\n\n", 2)[1])
}

func (w *fakeWitness) as() NetworkWitness {
	return NetworkWitness{Witness: Witness{Name: w.name, Key: pubOf(w.key)}, URL: w.srv.URL + "/w"}
}

func submit(t *testing.T, l *testLog, ws ...NetworkWitness) []SubmitResult {
	t.Helper()
	_, res, err := SubmitLatest(context.Background(), SubmitInput{Dir: l.dir, Origin: origin, LogKey: pubOf(l.op), Witnesses: ws})
	if err != nil {
		t.Fatal(err)
	}
	if len(res) != len(ws) {
		t.Fatalf("%d results for %d witnesses", len(res), len(ws))
	}
	return res
}

func files(t *testing.T, dir string) map[string]string {
	t.Helper()
	out := map[string]string{}
	if err := filepath.WalkDir(dir, func(p string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		b, err := os.ReadFile(p)
		out[p] = string(b)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	return out
}

func TestSubmitLatest(t *testing.T) {
	l := newLog(t, "a", "b", "c")
	one, two := newFakeWitness(t, l, "example.com/one"), newFakeWitness(t, l, "example.com/two")
	// A second line from another kind of key, as witnesses with an ML-DSA key send.
	two.extra = string((&Note{Text: "\n", Sigs: []SigLine{{Name: two.name, KeyHash: [4]byte{1}, Blob: make([]byte, 2428)}}}).Bytes()[2:])
	// Another witness's line already in the checkpoint stays, and is not sent along.
	if _, err := l.cosign(time.Now().Unix() - 60); err != nil {
		t.Fatal(err)
	}
	trusted := []Witness{one.as().Witness, two.as().Witness, {Name: "witness-b", Key: pubOf(l.witness)}}

	for _, r := range submit(t, l, one.as(), two.as()) {
		if r.Err != nil || r.Refreshed {
			t.Fatalf("first run: %+v", r)
		}
	}
	first, _, err := ReadCheckpoint(l.dir, 3)
	if err != nil {
		t.Fatal(err)
	}
	if len(first.Sigs) != 4 { // the log, witness-b, one, two: the unknown key's line is dropped
		t.Fatalf("checkpoint has %d lines, want 4", len(first.Sigs))
	}
	// The log has not grown: the first cosignature stays, the new one goes to fresh/.
	for _, r := range submit(t, l, one.as(), two.as()) {
		if r.Err != nil || !r.Refreshed {
			t.Fatalf("second run: %+v", r)
		}
	}
	if again, _, _ := ReadCheckpoint(l.dir, 3); string(again.Bytes()) != string(first.Bytes()) {
		t.Fatal("a refresh changed the checkpoint")
	}
	// It grew, by a size each witness has a proof for.
	l.add(t, "d", "e", "f", "g")
	for _, r := range submit(t, l, one.as(), two.as()) {
		if r.Err != nil || r.Refreshed {
			t.Fatalf("after growing: %+v", r)
		}
	}
	if one.asked != 3 || two.asked != 3 {
		t.Fatalf("%d and %d requests for 3 runs: the log's own record of the last size was not used", one.asked, two.asked)
	}
	v, err := OpenView(l.dir, origin, pubOf(l.op), trusted)
	if err != nil {
		t.Fatal(err)
	}
	if n := v.FreshWitnesses(time.Now(), time.Minute); n != 2 {
		t.Fatalf("%d fresh witnesses, want 2", n)
	}
}

// A witness that remembers another size than the log shows says so once, and gets a proof from there.
func TestSubmitAfterConflict(t *testing.T) {
	l := newLog(t, "a", "b", "c")
	w := newFakeWitness(t, l, "example.com/one")
	_, cp, err := Latest(l.dir)
	if err != nil {
		t.Fatal(err)
	}
	// It cosigned size 3 and the log never took the cosignature.
	w.size, w.root = 3, sumdb.Hash(cp.Root)
	l.add(t, "d", "e")
	if r := submit(t, l, w.as())[0]; r.Err != nil || w.asked != 2 {
		t.Fatalf("%v after %d requests, want success after 2", r.Err, w.asked)
	}
	// It lost its memory and starts again from 0.
	w.size, w.asked = 0, 0
	if r := submit(t, l, w.as())[0]; r.Err != nil || w.asked != 2 {
		t.Fatalf("%v after %d requests, want success after 2", r.Err, w.asked)
	}
}

// Whatever a witness answers, a refused answer leaves the log as it was, and the next witness
// still gets its turn.
func TestSubmitRefusals(t *testing.T) {
	l := newLog(t, "a", "b", "c")
	answer := func(status int, body string) func(*fakeWitness) {
		return func(w *fakeWitness) {
			w.reply = func(rw http.ResponseWriter, _ *http.Request) {
				rw.WriteHeader(status)
				fmt.Fprint(rw, body)
			}
		}
	}
	for name, c := range map[string]struct {
		set  func(*fakeWitness)
		want string
	}{
		"unknown log":           {answer(404, "unknown log"), "does not know this log"},
		"witness is ahead":      {func(w *fakeWitness) { w.size = 9 }, "past this copy's 3"},
		"other history":         {func(w *fakeWitness) { w.size, w.root = 2, sumdb.Hash(entry("x")) }, "cosigned at size 2 is not the start"},
		"other tree, same size": {func(w *fakeWitness) { w.size, w.root = 3, sumdb.Hash(entry("x")) }, "cosigned at size 3 is not the start"},
		"endless conflict": {func(w *fakeWitness) {
			w.reply = func(rw http.ResponseWriter, _ *http.Request) {
				rw.WriteHeader(409)
				fmt.Fprintf(rw, "%d\n", w.asked)
			}
		}, "keeps answering 409"},
		"conflict without size": {answer(409, "3"), "without the size"},
		"conflict, odd size":    {answer(409, "03\n"), "without the size"},
		"control characters":    {answer(500, "\x1b[2Joops"), `answered 500: "\x1b[2Joops"`},
		"empty reply":           {answer(200, ""), "not a list of signature lines"},
		"not signature lines":   {answer(200, "<html>\n"), "not a list of signature lines"},
		"oversized reply":       {answer(200, strings.Repeat("x", maxWitnessReply+1)), "larger than"},
		"redirect": {func(w *fakeWitness) {
			w.reply = func(rw http.ResponseWriter, r *http.Request) {
				http.Redirect(rw, r, "/elsewhere", http.StatusTemporaryRedirect)
			}
		}, "answered 307"},
		"clock ahead":  {func(w *fakeWitness) { w.skew = 10 * time.Minute }, "one of the two is wrong"},
		"clock behind": {func(w *fakeWitness) { w.skew = -10 * time.Minute }, "one of the two is wrong"},
	} {
		t.Run(name, func(t *testing.T) {
			w, good := newFakeWitness(t, l, "example.com/one"), newFakeWitness(t, l, "example.com/good-"+strings.Fields(name)[0])
			c.set(w)
			before := files(t, l.dir)
			r := submit(t, l, w.as())[0]
			if r.Err == nil || !strings.Contains(r.Err.Error(), c.want) {
				t.Fatalf("got %v, want %q", r.Err, c.want)
			}
			if w.asked > 2 {
				t.Fatalf("%d requests", w.asked)
			}
			if fmt.Sprint(files(t, l.dir)) != fmt.Sprint(before) {
				t.Fatal("a refused answer changed the log")
			}
			if r := submit(t, l, w.as(), good.as()); r[0].Err == nil || r[1].Err != nil {
				t.Fatalf("the next witness: %v, %v", r[0].Err, r[1].Err)
			}
		})
	}

	// A cosignature by another key, under the right name.
	w := newFakeWitness(t, l, "example.com/one")
	nw := w.as()
	nw.Key = pubOf(newKey(t))
	if r := submit(t, l, nw)[0]; r.Err == nil || !strings.Contains(r.Err.Error(), "no cosignature that verifies") {
		t.Fatalf("wrong key: %v", r.Err)
	}
	// A cosignature earlier than the same witness's last one.
	if r := submit(t, l, w.as())[0]; r.Err != nil {
		t.Fatal(r.Err)
	}
	w.skew = -time.Minute
	if r := submit(t, l, w.as())[0]; r.Err == nil || !strings.Contains(r.Err.Error(), "before its own earlier one") {
		t.Fatalf("clock went back: %v", r.Err)
	}
}

// A log readers would refuse is never sent.
func TestSubmitBrokenLog(t *testing.T) {
	l := newLog(t, "a", "b")
	w := newFakeWitness(t, l, "example.com/one")
	in := SubmitInput{Dir: l.dir, Origin: origin, LogKey: pubOf(l.op), Witnesses: []NetworkWitness{w.as()}}
	for name, change := range map[string]func(*SubmitInput){
		"wrong log key": func(in *SubmitInput) { in.LogKey = pubOf(newKey(t)) },
		"wrong origin":  func(in *SubmitInput) { in.Origin = "example.com/other" },
		"unpublished": func(in *SubmitInput) {
			in.CheckEntries = func(string, []Hash) error { return fmt.Errorf("missing document") }
		},
	} {
		bad := in
		change(&bad)
		if _, _, err := SubmitLatest(context.Background(), bad); err == nil {
			t.Errorf("%s: sent", name)
		}
	}
	if err := os.WriteFile(filepath.Join(l.dir, entriesFile), []byte(strings.Repeat("0", 64)+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, _, err := SubmitLatest(context.Background(), in); err == nil {
		t.Error("changed entries: sent")
	}
	if w.asked != 0 {
		t.Fatalf("%d requests for a broken log", w.asked)
	}
}

func TestParseWitnessKey(t *testing.T) {
	// As published on witness.gdbsecurity.com/about, 2026-12-15.
	const real = "witness.gdbsecurity.com+a1398f73+BAbIijGonVIk3ikDac+KKlSm1ELHOzcddhjjB6zB4BNf"
	w, err := ParseWitnessKey(real)
	if err != nil || w.Name != "witness.gdbsecurity.com" {
		t.Fatalf("%+v, %v", w, err)
	}
	if got := vkey(w.Name, algCosignV1, w.Key); got != real {
		t.Fatalf("round trip: %s", got)
	}
	k := pubOf(newKey(t))
	for name, s := range map[string]string{
		"empty":         "",
		"no name":       real[strings.Index(real, "+"):],
		"log key":       vkey("a", algEd25519, k),
		"wrong id":      strings.Replace(real, "a1398f73", "a1398f74", 1),
		"upper-case id": strings.Replace(real, "a1398f73", "A1398F73", 1),
		"cut short":     real[:len(real)-4],
		"line break":    real[:len(real)-8] + "\n" + real[len(real)-8:],
		"CR":            real[:len(real)-8] + "\r" + real[len(real)-8:],
		"ed25519:<hex>": formatLogKey(k),
	} {
		if _, err := ParseWitnessKey(s); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if got := LogVerifierKey("a", k); got != vkey("a", algEd25519, k) {
		t.Errorf("log key %s", got)
	}
}

func TestParseWitnessURL(t *testing.T) {
	for s, want := range map[string]string{
		"https://w.example/a/":  "https://w.example/a",
		"https://w.example":     "https://w.example",
		"http://127.0.0.1:7380": "http://127.0.0.1:7380",
		"http://localhost:1/":   "http://localhost:1",
		"http://[::1]:1":        "http://[::1]:1",
	} {
		if got, err := ParseWitnessURL(s); err != nil || got != want {
			t.Errorf("%s: %q, %v", s, got, err)
		}
	}
	for _, s := range []string{"", "w.example", "http://w.example", "http://localhost.w.example", "ftp://w.example", "https://", "https:///a",
		"https://u:p@w.example", "https://w.example?a=b", "https://w.example?", "https://w.example#a", "https://w.example#", "https://w.example/add-checkpoint"} {
		if got, err := ParseWitnessURL(s); err == nil {
			t.Errorf("%q accepted as %q", s, got)
		}
	}
}

// handLine returns w's cosignature of the checkpoint at size, timed at.
func handLine(t *testing.T, l *testLog, w *fakeWitness, size uint64, at time.Time) (*Note, Checkpoint, SigLine) {
	t.Helper()
	n, cp, err := ReadCheckpoint(l.dir, size)
	if err != nil {
		t.Fatal(err)
	}
	s, err := Cosign(w.name, w.key, n.Text, uint64(at.Unix()))
	if err != nil {
		t.Fatal(err)
	}
	return n, cp, s
}

// A bad line in front of a witness's real cosignature must not get that one buried.
func TestSubmitKeepsShadowedCosignature(t *testing.T) {
	l := newLog(t, "a")
	w := newFakeWitness(t, l, "example.com/one")
	n, _, real := handLine(t, l, w, 1, time.Now().Add(-time.Hour))
	decoy := real
	decoy.Blob = make([]byte, len(real.Blob))
	n.Sigs = append(n.Sigs, decoy, real)
	if err := writeNote(checkpointPath(l.dir, 1), n); err != nil {
		t.Fatal(err)
	}
	before := files(t, l.dir)
	if r := submit(t, l, w.as())[0]; r.Err == nil || !strings.Contains(r.Err.Error(), "does not verify (a decoy") {
		t.Fatalf("got %v", r.Err)
	}
	if fmt.Sprint(files(t, l.dir)) != fmt.Sprint(before) {
		t.Fatal("the log changed")
	}
}

// The witness's newest time may be in fresh/ of a smaller checkpoint.
func TestSubmitSeesOlderFresh(t *testing.T) {
	l := newLog(t, "a")
	w := newFakeWitness(t, l, "example.com/one")
	n, cp, s := handLine(t, l, w, 1, time.Now())
	if err := refresh(l.dir, cp, n, s); err != nil {
		t.Fatal(err)
	}
	l.add(t, "b")
	w.skew = -2 * time.Minute
	if r := submit(t, l, w.as())[0]; r.Err == nil || !strings.Contains(r.Err.Error(), "before its own earlier one") {
		t.Fatalf("got %v", r.Err)
	}
}

// A line the witness made while its clock was ahead must not shut it out until that time comes.
func TestSubmitAfterWitnessClockWasAhead(t *testing.T) {
	l := newLog(t, "a")
	w := newFakeWitness(t, l, "example.com/one")
	n, cp, s := handLine(t, l, w, 1, time.Now().Add(365*24*time.Hour))
	if err := putFirst(l.dir, cp, n, s, 0); err != nil {
		t.Fatal(err)
	}
	if r := submit(t, l, w.as())[0]; r.Err != nil || !r.Refreshed {
		t.Fatalf("%+v", r)
	}
	v, err := OpenView(l.dir, origin, pubOf(l.op), []Witness{w.as().Witness})
	if err != nil {
		t.Fatal(err)
	}
	if v.FreshWitnesses(time.Now(), time.Minute) != 1 {
		t.Fatal("not fresh after the clock was put right")
	}
}

// Runs that overlap on one folder: one waits its turn by failing, and no reported line is lost.
func TestSubmitOneAtATime(t *testing.T) {
	l := newLog(t, "a")
	one, two := newFakeWitness(t, l, "example.com/one"), newFakeWitness(t, l, "example.com/two")
	inside := make(chan struct{})
	release := make(chan struct{})
	one.reply = func(rw http.ResponseWriter, _ *http.Request) {
		close(inside)
		<-release
		rw.WriteHeader(http.StatusServiceUnavailable)
	}
	done := make(chan []SubmitResult)
	go func() {
		_, res, _ := SubmitLatest(context.Background(), SubmitInput{Dir: l.dir, Origin: origin, LogKey: pubOf(l.op), Witnesses: []NetworkWitness{one.as()}})
		done <- res
	}()
	<-inside
	in := SubmitInput{Dir: l.dir, Origin: origin, LogKey: pubOf(l.op), Witnesses: []NetworkWitness{two.as()}}
	if _, _, err := SubmitLatest(context.Background(), in); err == nil || !strings.Contains(err.Error(), "another run holds") {
		t.Errorf("overlapping run: %v", err)
	}
	close(release)
	<-done
	if r := submit(t, l, two.as())[0]; r.Err != nil {
		t.Fatal(r.Err)
	}
}
