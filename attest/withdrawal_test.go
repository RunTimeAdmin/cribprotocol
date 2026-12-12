package attest

import (
	"strings"
	"testing"
	"time"
)

func TestWithdrawalRules(t *testing.T) {
	k := newKey(t)
	h := strings.Repeat("a", 64)
	base := func() *Withdrawal {
		return &Withdrawal{Key: keyOf(k), WithdrawnAt: "2026-12-12T10:00:00Z", Sidecars: []string{h}}
	}
	data, err := SignWithdrawal(base(), k)
	if err != nil {
		t.Fatal(err)
	}
	if w, err := ParseWithdrawal(data); err != nil || w.Sidecars[0] != h {
		t.Fatalf("round trip: %v", err)
	}
	if _, err := ParseSidecar(data); err == nil {
		t.Error("a withdrawal parsed as a sidecar")
	}
	if _, err := ParseWithdrawal(signFixture(t, newFixture(t), k)); err == nil {
		t.Error("a sidecar parsed as a withdrawal")
	}
	for name, edit := range map[string]func(*Withdrawal){
		"both":        func(w *Withdrawal) { w.AllByKey = true },
		"neither":     func(w *Withdrawal) { w.Sidecars = nil },
		"bad hex":     func(w *Withdrawal) { w.Sidecars = []string{strings.Repeat("A", 64)} },
		"duplicate":   func(w *Withdrawal) { w.Sidecars = []string{h, h} },
		"offset":      func(w *Withdrawal) { w.WithdrawnAt = "2026-12-12T10:00:00+00:00" },
		"long reason": func(w *Withdrawal) { w.Reason = strings.Repeat("x", 2001) },
	} {
		w := base()
		edit(w)
		if _, err := SignWithdrawal(w, k); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestPolicyRequireLogNeedsLog(t *testing.T) {
	k := keyOf(newKey(t))
	if _, err := ParsePolicy([]byte(k + "\nrequire-log\n")); err == nil {
		t.Error("require-log without a log line accepted")
	}
	if _, err := ParsePolicy([]byte(k + "\nlog o " + k + "\nrequire-log\n")); err == nil {
		t.Error("require-log without log-fresh accepted")
	}
	p, err := ParsePolicy([]byte(k + "\nlog o " + k + "\nwitness w " + k + "\nlog-fresh 1 24h\nrequire-log\n"))
	if err != nil || !p.RequireLog || p.FreshCount != 1 || p.FreshMaxAge != 24*time.Hour {
		t.Fatalf("require-log with log-fresh not parsed: %v", err)
	}
}

func TestPolicyLogFresh(t *testing.T) {
	k := keyOf(newKey(t))
	base := k + "\nlog o " + k + "\nwitness w1 " + k + "\nwitness w2 " + k + "\n"
	for name, line := range map[string]string{
		"more than the witnesses": "log-fresh 3 1h",
		"zero":                    "log-fresh 0 1h",
		"no unit":                 "log-fresh 1 24",
		"negative age":            "log-fresh 1 -1h",
		"missing age":             "log-fresh 1",
	} {
		if _, err := ParsePolicy([]byte(base + line + "\n")); err == nil {
			t.Errorf("%s: %q accepted", name, line)
		}
	}
	if _, err := ParsePolicy([]byte(base + "log-fresh 1 1h\nlog-fresh 2 1h\n")); err == nil {
		t.Error("two log-fresh lines accepted")
	}
	if _, err := ParsePolicy([]byte(k + "\nlog-fresh 1 1h\n")); err == nil {
		t.Error("log-fresh without a log line accepted")
	}
	if p, err := ParsePolicy([]byte(base + "log-fresh 2 90m\n")); err != nil || p.FreshCount != 2 || p.FreshMaxAge != 90*time.Minute {
		t.Fatalf("log-fresh 2 90m: %v", err)
	}
}
