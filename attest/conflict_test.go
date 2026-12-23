package attest

import "testing"

// One key signing a check as pass in one sidecar and fail in another, over the same files, is
// flagged on both. The flag changes nothing that counts (SPEC 10: visible, not prevented).
func TestConflictFlagged(t *testing.T) {
	fx := newFixture(t)
	alice, bob := newKey(t), newKey(t)
	pass := signFixture(t, fx, alice, Check{Type: "pickle.scanned", Result: ResultPass})
	fail := signFixture(t, fx, alice, Check{Type: "pickle.scanned", Result: ResultFail})
	bobFail := signFixture(t, fx, bob, Check{Type: "pickle.scanned", Result: ResultFail})
	pol := policyFor(t, 1, alice, bob)

	rep, err := Evaluate(pol, fx.dir, fx.manifest, []Sidecar{{Name: "pass", Data: pass}, {Name: "fail", Data: fail}, {Name: "bob", Data: bobFail}})
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]Conflict{
		"pass": {Check: "pickle.scanned", Result: ResultFail, Others: []string{"fail"}},
		"fail": {Check: "pickle.scanned", Result: ResultPass, Others: []string{"pass"}},
	}
	for _, r := range rep.Sidecars {
		w, ok := want[r.Name]
		if !ok {
			if len(r.Conflicts) != 0 {
				t.Errorf("%s: another key's result flagged: %+v", r.Name, r.Conflicts)
			}
			continue
		}
		if len(r.Conflicts) != 1 || r.Conflicts[0].Check != w.Check || r.Conflicts[0].Result != w.Result ||
			len(r.Conflicts[0].Others) != 1 || r.Conflicts[0].Others[0] != w.Others[0] {
			t.Errorf("%s: conflicts %+v, want %+v", r.Name, r.Conflicts, w)
		}
	}
	// Exactly what counted before: alice's pass sidecar, nothing of bob's.
	if !rep.Met || rep.Counted != 1 || !rep.Sidecars[0].Counted {
		t.Errorf("counting changed: met %v, counted %d", rep.Met, rep.Counted)
	}
}

func TestConflictNotFlagged(t *testing.T) {
	fx, other := newFixture(t), newFixture(t)
	other.manifest.Files[0].SHA256 = "00" + other.manifest.Files[0].SHA256[2:] // other files, as far as subjects go
	alice := newKey(t)
	pol := policyFor(t, 1, alice)
	pass := signFixture(t, fx, alice, Check{Type: "pickle.scanned", Result: ResultPass})
	fail := signFixture(t, fx, alice, Check{Type: "pickle.scanned", Result: ResultFail})
	skipped := signFixture(t, fx, alice, Check{Type: "pickle.scanned", Result: ResultSkipped})
	elsewhere, err := BuildStatement(SignInput{Key: alice, Manifest: other.manifest, Checks: []Check{{Type: "pickle.scanned", Result: ResultFail}}, Now: testNow})
	if err != nil {
		t.Fatal(err)
	}
	elsewhereData, err := Seal(elsewhere, alice)
	if err != nil {
		t.Fatal(err)
	}
	_, failHash, err := ParseSidecarHash(fail)
	if err != nil {
		t.Fatal(err)
	}
	withdrawn := &LogFacts{
		Logged:            map[[32]byte]bool{},
		WithdrawnSidecars: map[SignedBy]Withdrawal{{Hash: failHash, Key: keyOf(alice)}: {Reason: "wrong scanner"}},
		WithdrawnKeys:     map[string]Withdrawal{},
	}

	for name, c := range map[string]struct {
		m        *Manifest
		sidecars []Sidecar
		facts    *LogFacts
	}{
		"skipped is not the opposite of pass": {fx.manifest, []Sidecar{{Name: "a", Data: pass}, {Name: "b", Data: skipped}}, nil},
		"different files":                     {nil, []Sidecar{{Name: "a", Data: pass}, {Name: "b", Data: elsewhereData}}, nil},
		"the fail one was withdrawn":          {fx.manifest, []Sidecar{{Name: "a", Data: pass}, {Name: "b", Data: fail}}, withdrawn},
	} {
		dir := fx.dir
		if c.m == nil {
			dir = "" // checked against the manifest only, so the sidecar over other files still parses
			c.m = fx.manifest
		}
		rep, err := EvaluateWithLog(pol, dir, c.m, c.sidecars, c.facts)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		for _, r := range rep.Sidecars {
			if len(r.Conflicts) != 0 {
				t.Errorf("%s: %s flagged: %+v", name, r.Name, r.Conflicts)
			}
		}
	}
}
