package attest

import (
	"bufio"
	"bytes"
	"crypto/ed25519"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/RunTimeAdmin/cribprotocol/internal/textrule"
)

// Policy is the consumer's own choice of whose attestations count.
//
// File format, one directive per line, # starts a comment:
//
//	ed25519:<64 hex> [label]     a key to count
//	threshold <n>                how many distinct trusted attesters must pass (default 1)
//	require-check <type>         a check every counted attester must report as pass
//	log <origin> ed25519:<hex>   the witness log to read with verify --log, and its operator key
//	witness <name> ed25519:<hex> a witness whose cosignatures you accept as a time bound
//	log-fresh <n> <max-age>      the log's latest checkpoint must carry cosignatures from n of
//	                             your witnesses, each no older than max-age (e.g. 24h)
//	require-log                  count only sidecars in the log the verifier reads (needs log-fresh)
type Policy struct {
	Keys          map[string]string // key -> label
	Threshold     int
	RequireChecks []string
	LogOrigin     string
	LogKey        string
	LogPub        ed25519.PublicKey // LogKey, parsed once by ParsePolicy
	Witnesses     []NamedKey
	RequireLog    bool
	FreshCount    int           // log-fresh n; 0 means no freshness rule
	FreshMaxAge   time.Duration // log-fresh max-age
}

type NamedKey struct {
	Name string
	Key  string
	Pub  ed25519.PublicKey // Key, parsed once by ParsePolicy
}

func ParsePolicy(data []byte) (*Policy, error) {
	p := &Policy{Keys: map[string]string{}, Threshold: 1}
	sc := bufio.NewScanner(bytes.NewReader(data))
	line, thresholdLine := 0, 0
	witnessNames, witnessKeys := map[string]bool{}, map[string]string{} // key -> witness name
	for sc.Scan() {
		line++
		text := strings.TrimSpace(sc.Text())
		if i := strings.IndexByte(text, '#'); i >= 0 {
			text = strings.TrimSpace(text[:i])
		}
		if text == "" {
			continue
		}
		fields := strings.Fields(text)
		switch {
		case fields[0] == "log":
			if len(fields) != 3 || p.LogOrigin != "" {
				return nil, fmt.Errorf("policy line %d: one line of: log <origin> ed25519:<hex>", line)
			}
			if !textrule.ValidName(fields[1]) {
				return nil, fmt.Errorf("policy line %d: log origin %q is not a valid name (no '+', control or invisible characters)", line, fields[1])
			}
			pub, err := ParsePublicKey(fields[2])
			if err != nil {
				return nil, fmt.Errorf("policy line %d: log key %w", line, err)
			}
			p.LogOrigin, p.LogKey, p.LogPub = fields[1], fields[2], pub
		case fields[0] == "witness":
			if len(fields) != 3 {
				return nil, fmt.Errorf("policy line %d: witness <name> ed25519:<hex>", line)
			}
			// A name no cosignature can carry would be a witness that silently never matches.
			if !textrule.ValidName(fields[1]) {
				return nil, fmt.Errorf("policy line %d: witness name %q is not a valid name (no '+', control or invisible characters)", line, fields[1])
			}
			pub, err := ParsePublicKey(fields[2])
			if err != nil {
				return nil, fmt.Errorf("policy line %d: witness key %w", line, err)
			}
			if witnessNames[fields[1]] {
				return nil, fmt.Errorf("policy line %d: witness %s listed twice", line, fields[1])
			}
			// A cosignature does not sign the witness's name, so one witness's line can be
			// copied under a second name by anyone. One key listed twice would then count
			// as two witnesses.
			if other, ok := witnessKeys[fields[2]]; ok {
				return nil, fmt.Errorf("policy line %d: witness %s has the same key as witness %s; one key is one witness", line, fields[1], other)
			}
			witnessNames[fields[1]], witnessKeys[fields[2]] = true, fields[1]
			p.Witnesses = append(p.Witnesses, NamedKey{Name: fields[1], Key: fields[2], Pub: pub})
		case fields[0] == "threshold":
			if len(fields) != 2 {
				return nil, fmt.Errorf("policy line %d: threshold <n>", line)
			}
			// A second line would silently replace the first, so joining two policy files
			// could lower a threshold without anyone noticing.
			if thresholdLine != 0 {
				return nil, fmt.Errorf("policy line %d: a second threshold line (the first is line %d)", line, thresholdLine)
			}
			thresholdLine = line
			n, err := strconv.Atoi(fields[1])
			if err != nil || n < 1 {
				return nil, fmt.Errorf("policy line %d: threshold must be a whole number of 1 or more", line)
			}
			p.Threshold = n
		case fields[0] == "log-fresh":
			if len(fields) != 3 || p.FreshCount != 0 {
				return nil, fmt.Errorf("policy line %d: one line of: log-fresh <n> <max-age>", line)
			}
			n, err := strconv.Atoi(fields[1])
			if err != nil || n < 1 {
				return nil, fmt.Errorf("policy line %d: log-fresh needs a witness count of 1 or more", line)
			}
			age, err := time.ParseDuration(fields[2])
			if err != nil || age <= 0 {
				return nil, fmt.Errorf("policy line %d: log-fresh max-age must be a duration such as 24h or 90m", line)
			}
			p.FreshCount, p.FreshMaxAge = n, age
		case fields[0] == "require-log":
			if len(fields) != 1 {
				return nil, fmt.Errorf("policy line %d: require-log takes no arguments", line)
			}
			p.RequireLog = true
		case fields[0] == "require-check":
			if len(fields) != 2 {
				return nil, fmt.Errorf("policy line %d: require-check <type>", line)
			}
			if _, ok := KnownChecks[fields[1]]; !ok {
				return nil, fmt.Errorf("policy line %d: unknown check type %q", line, fields[1])
			}
			p.RequireChecks = append(p.RequireChecks, fields[1])
		case strings.HasPrefix(fields[0], publicKeyPrefix):
			if _, err := ParsePublicKey(fields[0]); err != nil {
				return nil, fmt.Errorf("policy line %d: key %w", line, err)
			}
			if _, dup := p.Keys[fields[0]]; dup {
				return nil, fmt.Errorf("policy line %d: key listed twice", line)
			}
			p.Keys[fields[0]] = strings.Join(fields[1:], " ")
		default:
			return nil, fmt.Errorf("policy line %d: expected a key, threshold, require-check, require-log, log, log-fresh or witness", line)
		}
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	if len(p.Keys) == 0 {
		return nil, fmt.Errorf("policy lists no keys")
	}
	if len(p.Witnesses) > 0 && p.LogOrigin == "" {
		return nil, fmt.Errorf("witness lines need a log line; without one they are never used")
	}
	for _, w := range p.Witnesses {
		if w.Key == p.LogKey {
			return nil, fmt.Errorf("witness %s has the log's own key; a witness must be someone other than the log operator", w.Name)
		}
	}
	// Witness keys are distinct (checked above), so counting witnesses counts keys.
	if p.FreshCount > 0 && (p.LogOrigin == "" || p.FreshCount > len(p.Witnesses)) {
		return nil, fmt.Errorf("log-fresh %d needs a log line and at least %d witnesses", p.FreshCount, p.FreshCount)
	}
	// Without freshness, an old copy of the log hides newer withdrawals, which is what
	// require-log is for.
	if p.RequireLog && p.FreshCount == 0 {
		return nil, fmt.Errorf("require-log needs a log-fresh line, so an old copy of the log cannot hide withdrawals")
	}
	if p.Threshold > len(p.Keys) {
		return nil, fmt.Errorf("policy threshold %d is more than the %d keys it lists", p.Threshold, len(p.Keys))
	}
	return p, nil
}
