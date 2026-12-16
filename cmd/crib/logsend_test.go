package main

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/RunTimeAdmin/cribprotocol/tlog"
)

// witnessLine is a witnesses-file line for k at url. The key ID comes from a cosignature, so
// this test and ParseWitnessKey do not share the code that computes it.
func witnessLine(t *testing.T, name string, k ed25519.PrivateKey, url string) string {
	t.Helper()
	s, err := tlog.Cosign(name, k, "x\n", 1)
	if err != nil {
		t.Fatal(err)
	}
	pub := k.Public().(ed25519.PublicKey)
	return name + "+" + hex.EncodeToString(s.KeyHash[:]) + "+" + base64.StdEncoding.EncodeToString(append([]byte{4}, pub...)) + " " + url + "\n"
}

// From crib log send to a policy that counts the witness: what it writes is what verify reads.
func TestLogSend(t *testing.T) {
	w := newWorld(t)
	att, wk := key(t), key(t)
	w.publish(w.sign(att, "one"))
	srv := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/down/") {
			http.Error(rw, "\x1b[31mdown", http.StatusServiceUnavailable)
			return
		}
		body, _ := io.ReadAll(r.Body)
		_, msg, _ := strings.Cut(string(body), "\n\n")
		n, err := tlog.ParseNote([]byte(msg))
		if err != nil {
			t.Error(err)
			return
		}
		s, err := tlog.Cosign("example.com/w", wk, n.Text, uint64(time.Now().Unix()))
		if err != nil {
			t.Error(err)
		}
		_, sigs, _ := strings.Cut(string((&tlog.Note{Text: "x\n", Sigs: []tlog.SigLine{s}}).Bytes()), "\n\n")
		fmt.Fprint(rw, sigs)
	}))
	defer srv.Close()

	list := filepath.Join(t.TempDir(), "witnesses.txt")
	send := func(lines string) (int, string, string) {
		t.Helper()
		if err := os.WriteFile(list, []byte(lines), 0o644); err != nil {
			t.Fatal(err)
		}
		var out, errOut bytes.Buffer
		code := run([]string{"log", "send", "--dir", w.log, "--origin", testOrigin, "--log-key", pubStr(w.op), "--witnesses", list}, &out, &errOut)
		return code, out.String(), errOut.String()
	}

	good := witnessLine(t, "example.com/w", wk, srv.URL)
	policyLine := "witness example.com/w " + pubStr(wk)
	if code, out, errOut := send("# our witnesses\n\n" + good); code != 0 || !strings.Contains(out, "cosigned  example.com/w") || !strings.Contains(out, policyLine) {
		t.Fatalf("exit %d\n%s%s", code, out, errOut)
	}
	// One witness down: the other is still refreshed, and the run says it was not complete.
	code, out, errOut := send(witnessLine(t, "example.com/down", key(t), srv.URL+"/down") + good)
	if code != 2 || !strings.Contains(out, "refreshed example.com/w") || !strings.Contains(out, "answered 503") ||
		!strings.Contains(errOut, "recorded from 1 of 2 witnesses") || strings.Contains(out, "\x1b") {
		t.Fatalf("exit %d\n%q%q", code, out, errOut)
	}

	dir := t.TempDir()
	pol, man := filepath.Join(dir, "policy.txt"), filepath.Join(dir, "m.json")
	text := pubStr(att) + "\nthreshold 1\nrequire-log\nlog-fresh 1 1h\nlog " + testOrigin + " " + pubStr(w.op) + "\n" + policyLine + "\n"
	if err := os.WriteFile(pol, []byte(text), 0o644); err != nil {
		t.Fatal(err)
	}
	m, err := json.Marshal(w.m)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(man, m, 0o644); err != nil {
		t.Fatal(err)
	}
	var vout, verr bytes.Buffer
	if code := run([]string{"verify", "--policy", pol, "--dir", w.art, "--manifest", man, "--log", w.log}, &vout, &verr); code != 0 || !strings.Contains(vout.String(), "cosigned by example.com/w") {
		t.Fatalf("verify: exit %d\n%s%s", code, vout.String(), verr.String())
	}

	for name, lines := range map[string]string{
		"lists no witnesses":            "# none\n",
		"want <verifier key>":           "witness " + good,
		"must start with https":         witnessLine(t, "w", key(t), "http://example.com"),
		"name or key already listed":    good + good,
		"or the log's own key":          witnessLine(t, "w", w.op, srv.URL),
		"line 1: a verifier key looks":  pubStr(wk) + " " + srv.URL,
		"line 2: not an Ed25519 cosign": good + tlog.LogVerifierKey("w", key(t).Public().(ed25519.PublicKey)) + " " + srv.URL,
	} {
		if code, _, errOut := send(lines); code != 2 || !strings.Contains(errOut, name) {
			t.Errorf("%s: exit %d, %s", name, code, errOut)
		}
	}
	// A document missing from the log: nothing is sent.
	docs, err := filepath.Glob(filepath.Join(w.log, "sidecars", "*"))
	if err != nil || len(docs) != 1 {
		t.Fatal(docs, err)
	}
	if err := os.Remove(docs[0]); err != nil {
		t.Fatal(err)
	}
	if code, out, _ := send(good); code != 2 || out != "" {
		t.Fatalf("sent a log with a document missing: exit %d\n%s", code, out)
	}
}
