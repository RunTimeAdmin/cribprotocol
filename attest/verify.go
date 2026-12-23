package attest

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"sort"
	"strings"

	"github.com/RunTimeAdmin/cribprotocol/dsse"
)

// MaxSidecarBytes caps one sidecar file.
const MaxSidecarBytes = 16 << 20

// ParseSidecar decodes a sidecar, checks its signature against the key named inside the signed
// statement, and validates the statement. It says nothing about trust: any key can sign.
func ParseSidecar(data []byte) (*Statement, error) {
	st, _, err := ParseSidecarHash(data)
	return st, err
}

// ParseSidecarHash is ParseSidecar that also returns the sidecar's PayloadHash, from the same
// parse, so a caller that needs both reads the envelope once.
func ParseSidecarHash(data []byte) (*Statement, [32]byte, error) {
	env, payload, err := openEnvelope(data, dsse.InTotoPayloadType)
	if err != nil {
		return nil, [32]byte{}, err
	}
	var st Statement
	if err := strictUnmarshal(payload, &st, statementKeys); err != nil {
		return nil, [32]byte{}, fmt.Errorf("statement: %w", err)
	}
	if err := checkSignature(env, payload, st.Predicate.Attester.Key); err != nil {
		return nil, [32]byte{}, err
	}
	if err := st.Validate(); err != nil {
		return nil, [32]byte{}, err
	}
	return &st, sha256.Sum256(payload), nil
}

// openEnvelope reads a DSSE envelope strictly and returns it with its decoded payload. The
// payload type keeps sidecars and withdrawals apart: neither can be read as the other.
func openEnvelope(data []byte, payloadType string) (dsse.Envelope, []byte, error) {
	var env dsse.Envelope
	if len(data) > MaxSidecarBytes {
		return env, nil, errors.New("file too large")
	}
	if err := strictUnmarshal(data, &env, envelopeKeys); err != nil {
		return env, nil, fmt.Errorf("envelope: %w", err)
	}
	if env.PayloadType != payloadType {
		return env, nil, fmt.Errorf("payloadType must be %s", payloadType)
	}
	payload, err := dsse.DecodePayload(env)
	return env, payload, err
}

// checkSignature verifies env with the key named inside the signed payload. The envelope's
// keyid is unsigned, so it is only allowed to agree, never to choose.
func checkSignature(env dsse.Envelope, payload []byte, key string) error {
	pub, err := ParsePublicKey(key)
	if err != nil {
		return fmt.Errorf("attester key: %w", err)
	}
	if len(env.Signatures) == 1 && env.Signatures[0].KeyID != "" && env.Signatures[0].KeyID != key {
		return errors.New("envelope keyid does not match the attester key in the signed statement")
	}
	return dsse.Verify(env, payload, pub)
}

// PayloadHash is the SHA-256 of a sidecar's decoded DSSE payload: the signed bytes, which stay
// the same however the envelope JSON is spaced. It is the sidecar's entry in a witness log.
// It does not check the signature; call ParseSidecar for that.
func PayloadHash(data []byte) ([32]byte, error) {
	if len(data) > MaxSidecarBytes {
		return [32]byte{}, fmt.Errorf("envelope is larger than %d MiB", MaxSidecarBytes>>20)
	}
	var env dsse.Envelope
	if err := strictUnmarshal(data, &env, envelopeKeys); err != nil {
		return [32]byte{}, fmt.Errorf("envelope: %w", err)
	}
	payload, err := dsse.DecodePayload(env)
	if err != nil {
		return [32]byte{}, err
	}
	return sha256.Sum256(payload), nil
}

type Sidecar struct {
	Name string
	Data []byte
}

type SidecarReport struct {
	Name          string
	PayloadHash   [32]byte   // set when Err is nil
	Statement     *Statement // nil when Err is set
	Err           error
	Problems      []string // files or manifest entries that do not line up
	Trusted       bool
	Label         string
	MissingChecks []string
	FailedChecks  []string // checks the attester itself reported as fail
	Counted       bool
	Duplicate     bool       // trusted key already counted from another sidecar
	Logged        bool       // in the log the verifier read (only set when it read one)
	Withdrawn     string     // non-empty when the attester withdrew it: the reason, or a fallback
	Conflicts     []Conflict // checks this key reported the other way in another sidecar here
}

// Conflict says a key signed one check as pass in one sidecar and as fail in another over the
// same files: hedging, which SPEC 10 makes visible rather than preventing. It is reported only
// and changes nothing that counts.
type Conflict struct {
	Check  string
	Result string   // what the other sidecars say
	Others []string // the other sidecars' names
}

// LogFacts is what a verified witness log says about sidecars: which payloads it holds and
// which its attesters withdrew. Only withdrawals signed by the sidecar's own key count.
type LogFacts struct {
	Logged            map[[32]byte]bool
	WithdrawnSidecars map[SignedBy]Withdrawal // by withdrawn payload hash and withdrawing key
	WithdrawnKeys     map[string]Withdrawal   // all_by_key withdrawals, by key
}

// SignedBy names a sidecar by payload hash together with the key that may withdraw it. Keying
// on both means withdrawals under other keys cannot slow the lookup down.
type SignedBy struct {
	Hash [32]byte
	Key  string
}

func (lf *LogFacts) withdrawal(hash [32]byte, key string) (string, bool) {
	if w, ok := lf.WithdrawnKeys[key]; ok {
		return reasonOr(w.Reason, "the attester withdrew every sidecar signed by this key"), true
	}
	if w, ok := lf.WithdrawnSidecars[SignedBy{hash, key}]; ok {
		return reasonOr(w.Reason, "withdrawn by the attester"), true
	}
	return "", false
}

func reasonOr(reason, fallback string) string {
	if reason == "" {
		return fallback
	}
	return reason
}

type Report struct {
	RequireLog bool
	Sidecars   []SidecarReport
	Counted    int
	Threshold  int
	Met        bool
}

// Evaluate checks every sidecar against the folder and/or manifest and counts distinct trusted
// attesters that pass. At least one of dir and m is required: without one, nothing binds the
// signatures to an artifact.
func Evaluate(p *Policy, dir string, m *Manifest, sidecars []Sidecar) (*Report, error) {
	return EvaluateWithLog(p, dir, m, sidecars, nil)
}

// EvaluateWithLog is Evaluate plus what a verified witness log says. With facts, withdrawn
// sidecars do not count; with require-log in the policy, sidecars not in the log do not count.
func EvaluateWithLog(p *Policy, dir string, m *Manifest, sidecars []Sidecar, facts *LogFacts) (*Report, error) {
	// ParsePolicy never makes a zero threshold, but a Policy built by hand would: with 0,
	// every result, even no sidecars at all, would be reported as met.
	if p.Threshold < 1 {
		return nil, errors.New("the policy threshold must be 1 or more")
	}
	if p.RequireLog && facts == nil {
		return nil, errors.New("the policy says require-log; pass the log with --log")
	}
	if dir == "" && m == nil {
		return nil, errors.New("need a folder, a manifest, or both to verify against")
	}
	var f *folder
	if dir != "" {
		var err error
		if f, err = openFolder(dir); err != nil {
			return nil, err
		}
		defer f.Close()
	}
	rep := &Report{Threshold: p.Threshold, RequireLog: p.RequireLog}
	counted := map[string]bool{}
	for _, sc := range sidecars {
		r := SidecarReport{Name: sc.Name}
		st, hash, err := ParseSidecarHash(sc.Data)
		if err != nil {
			r.Err = err
			rep.Sidecars = append(rep.Sidecars, r)
			continue
		}
		r.Statement = st
		r.PayloadHash = hash
		key := st.Predicate.Attester.Key
		r.Label, r.Trusted = p.Keys[key]
		if f != nil {
			r.Problems = append(r.Problems, f.checkSubjects(st.Subject)...)
		}
		if m != nil {
			r.Problems = append(r.Problems, coverage(st, m)...)
		}
		r.MissingChecks = missingChecks(st, p.RequireChecks)
		// An attester reporting a failure is not vouching for the files, whatever the policy requires.
		for _, c := range st.Predicate.Checks {
			if c.Result == ResultFail {
				r.FailedChecks = append(r.FailedChecks, c.Type)
			}
		}
		inLog := true
		if facts != nil {
			r.Logged = facts.Logged[r.PayloadHash]
			r.Withdrawn, _ = facts.withdrawal(r.PayloadHash, key)
			inLog = r.Logged || !p.RequireLog
		}
		if r.Trusted && len(r.Problems) == 0 && len(r.MissingChecks) == 0 && len(r.FailedChecks) == 0 && r.Withdrawn == "" && inLog {
			if counted[key] {
				r.Duplicate = true
			} else {
				counted[key] = true
				r.Counted = true
			}
		}
		rep.Sidecars = append(rep.Sidecars, r)
	}
	rep.Counted = len(counted)
	rep.Met = rep.Counted >= p.Threshold
	flagConflicts(rep.Sidecars)
	return rep, nil
}

// flagConflicts marks sidecars by one key, over the same files, that disagree on a check: one
// says pass where another says fail. Only the sidecars in this run are compared, and a
// withdrawn sidecar is left out, since withdrawing is how an attester corrects itself.
func flagConflicts(rs []SidecarReport) {
	type claim struct{ key, subjects string }
	groups := map[claim][]int{}
	for i := range rs {
		r := &rs[i]
		if r.Err != nil || r.Withdrawn != "" {
			continue
		}
		c := claim{r.Statement.Predicate.Attester.Key, subjectsKey(r.Statement.Subject)}
		groups[c] = append(groups[c], i)
	}
	for _, idx := range groups {
		if len(idx) < 2 {
			continue
		}
		for _, i := range idx {
			for _, ch := range rs[i].Statement.Predicate.Checks {
				other := opposite(ch.Result)
				if other == "" {
					continue
				}
				var names []string
				for _, j := range idx {
					if j != i && reports(rs[j].Statement, ch.Type, other) {
						names = append(names, rs[j].Name)
					}
				}
				if len(names) > 0 {
					rs[i].Conflicts = append(rs[i].Conflicts, Conflict{Check: ch.Type, Result: other, Others: names})
				}
			}
		}
	}
}

func opposite(result string) string {
	switch result {
	case ResultPass:
		return ResultFail
	case ResultFail:
		return ResultPass
	}
	return ""
}

func reports(st *Statement, check, result string) bool {
	for _, c := range st.Predicate.Checks {
		if c.Type == check && c.Result == result {
			return true
		}
	}
	return false
}

// subjectsKey names a set of subjects by their names and digests, in a fixed order.
func subjectsKey(subjects []Subject) string {
	parts := make([]string, 0, len(subjects))
	for _, s := range subjects {
		algs := make([]string, 0, len(s.Digest))
		for alg, v := range s.Digest {
			algs = append(algs, alg+"="+v)
		}
		sort.Strings(algs)
		parts = append(parts, s.Name+"\x00"+strings.Join(algs, ","))
	}
	sort.Strings(parts)
	return strings.Join(parts, "\n")
}

func missingChecks(st *Statement, required []string) []string {
	var missing []string
	for _, req := range required {
		ok := false
		for _, c := range st.Predicate.Checks {
			if c.Type == req && c.Result == ResultPass {
				ok = true
				break
			}
		}
		if !ok {
			missing = append(missing, req)
		}
	}
	return missing
}
