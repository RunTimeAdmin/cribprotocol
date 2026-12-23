package tlog

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/RunTimeAdmin/cribprotocol/internal/textrule"
)

// This file sends checkpoints to network witnesses: services that speak C2SP tlog-witness.
// Unlike crib's own witnesses they never read the log. They are shown a signed checkpoint and
// a proof that it extends the last one they cosigned, and answer with a cosignature.

const (
	// maxWitnessReply is far above a real reply: one line of about 130 bytes per Ed25519 key
	// and 3,300 per ML-DSA key.
	maxWitnessReply = 64 << 10
	witnessTimeout  = 30 * time.Second
)

// NetworkWitness is a witness reached over HTTP. URL is its submission prefix, without
// the /add-checkpoint that requests go to.
type NetworkWitness struct {
	Witness
	URL string
}

// SubmitInput says which log's latest checkpoint to send, and to whom.
type SubmitInput struct {
	Dir       string // the log folder, as published
	Origin    string
	LogKey    ed25519.PublicKey
	Witnesses []NetworkWitness
	// CheckEntries, if set, must accept every entry before anything is sent. A witness that
	// cosigned a checkpoint never goes back, so a checkpoint readers would refuse must not go.
	CheckEntries func(dir string, entries []Hash) error
}

// SubmitResult is what one witness answered.
type SubmitResult struct {
	Witness   NetworkWitness
	At        time.Time // the cosignature's time
	Refreshed bool      // it went to fresh/, since the checkpoint already had this witness's first one
	Err       error
}

// SubmitLatest sends the log's latest checkpoint to each witness and writes the cosignatures
// that verify into the log, as CosignLatest does: a witness's first one on a checkpoint into
// checkpoints/<size>, later ones into fresh/<size>. It signs nothing. One witness failing does
// not stop the others; err is for a log that must not be sent at all.
func SubmitLatest(ctx context.Context, in SubmitInput) (cp Checkpoint, results []SubmitResult, err error) {
	// Two runs on one folder would each rewrite a checkpoint and drop the other's line.
	release, err := LockLog(in.Dir)
	if err != nil {
		return cp, nil, err
	}
	defer release()
	entries, err := ReadEntries(in.Dir)
	if err != nil {
		return cp, nil, err
	}
	// Every checkpoint is checked as a reader would. The last size each witness cosigned in
	// this log is what it should remember, and no later cosignature may be timed before its
	// newest. A time still ahead is left out, as readers do: anyone can add a line a witness
	// made while its clock was wrong, and it would shut the witness out until that time came.
	known := make([]uint64, len(in.Witnesses))
	last := make([]uint64, len(in.Witnesses))
	limit := uint64(time.Now().Add(maxClockSkew).Unix())
	if _, err = checkCheckpoints(in.Dir, in.Origin, in.LogKey, entries, func(size uint64, n *Note) {
		fresh, _ := ReadFresh(in.Dir, size, n.Text) // a damaged one is rebuilt, not an error
		for i, w := range in.Witnesses {
			t, ok := n.CosignedBy(w.Name, w.Key)
			if ok {
				known[i] = size
			}
			if ok && t <= limit {
				last[i] = max(last[i], t)
			}
			if fresh == nil {
				continue
			}
			if t, ok := fresh.CosignedBy(w.Name, w.Key); ok && t <= limit {
				last[i] = max(last[i], t)
			}
		}
	}); err != nil {
		return cp, nil, err
	}
	if in.CheckEntries != nil {
		if err := in.CheckEntries(in.Dir, entries); err != nil {
			return cp, nil, err
		}
	}
	n, cp, err := Latest(in.Dir)
	if err != nil {
		return cp, nil, err
	}
	if cp.Size != uint64(len(entries)) || cp.Root != TreeHash(entries) || !n.SignedBy(in.Origin, in.LogKey) {
		return cp, nil, errors.New("the log changed while it was being read")
	}
	// Only the log's own signature goes along: a witness needs no other, and may refuse a large request.
	send := &Note{Text: n.Text}
	for _, s := range n.Sigs {
		if s.Name == in.Origin && s.KeyHash == keyHash(in.Origin, algEd25519, in.LogKey) {
			send.Sigs = append(send.Sigs, s)
			break
		}
	}
	client := &http.Client{
		Timeout: witnessTimeout,
		// A witness has one address, the one its operator published. Never follow it elsewhere.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	for i, w := range in.Witnesses {
		r := SubmitResult{Witness: w}
		sig, t, err := requestCosignature(ctx, client, w, send, cp, entries, known[i])
		if err == nil {
			r.At = unixTime(t)
			r.Refreshed, err = recordCosignature(in, w, cp, entries, sig, t, last[i])
		}
		r.Err = err
		results = append(results, r)
	}
	return cp, results, nil
}

// requestCosignature asks w to cosign cp, which send carries, and returns its line once that
// verifies. old is the size this log says w last cosigned. If w remembers another one it says
// so, and gets one more request with a proof from there.
func requestCosignature(ctx context.Context, c *http.Client, w NetworkWitness, send *Note, cp Checkpoint, entries []Hash, old uint64) (SigLine, uint64, error) {
	for try := 0; ; try++ {
		status, reply, err := postCheckpoint(ctx, c, w.URL, send, old, consistencyProof(entries, old))
		if err != nil {
			return SigLine{}, 0, err
		}
		switch status {
		case http.StatusOK:
			return readReply(w.Witness, send.Text, reply)
		case http.StatusConflict:
			size, err := parseSize(reply)
			if err != nil {
				return SigLine{}, 0, errors.New("the witness answered 409 Conflict without the size it last cosigned")
			}
			if size > cp.Size {
				return SigLine{}, 0, fmt.Errorf("the witness already cosigned this log at size %d, past this copy's %d: "+
					"this copy is out of date, or entries were removed from the log", size, cp.Size)
			}
			if try > 0 || size == old {
				return SigLine{}, 0, fmt.Errorf("the witness keeps answering 409 Conflict, now naming size %d; run this again", size)
			}
			old = size
		case http.StatusNotFound:
			return SigLine{}, 0, errors.New("the witness does not know this log (404). Its operator has to add the log's verifier key first")
		case http.StatusUnprocessableEntity:
			return SigLine{}, 0, fmt.Errorf("the witness refused the proof (422): the log it cosigned at size %d is not the start of this one, "+
				"so it was shown another version. Find out why before adding anything", old)
		default:
			return SigLine{}, 0, fmt.Errorf("the witness answered %d: %.200q", status, reply)
		}
	}
}

func postCheckpoint(ctx context.Context, c *http.Client, prefix string, send *Note, old uint64, proof []Hash) (int, []byte, error) {
	var b bytes.Buffer
	fmt.Fprintf(&b, "old %d\n", old)
	for _, h := range proof {
		b.WriteString(base64.StdEncoding.EncodeToString(h[:]) + "\n")
	}
	b.WriteByte('\n')
	b.Write(send.Bytes())
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, prefix+"/add-checkpoint", &b)
	if err != nil {
		return 0, nil, err
	}
	res, err := c.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer res.Body.Close()
	reply, err := io.ReadAll(io.LimitReader(res.Body, maxWitnessReply+1))
	if err != nil {
		return 0, nil, err
	}
	if len(reply) > maxWitnessReply {
		return 0, nil, fmt.Errorf("the witness's reply is larger than %d KiB", maxWitnessReply>>10)
	}
	return res.StatusCode, reply, nil
}

// readReply finds w's cosignature of text in a witness's reply. A witness may answer with lines
// from several keys; every line but the one that verifies with w's key is dropped.
func readReply(w Witness, text string, reply []byte) (SigLine, uint64, error) {
	n, err := ParseNote(append([]byte(text+"\n"), reply...))
	if err != nil {
		return SigLine{}, 0, fmt.Errorf("the witness's reply is not a list of signature lines: %w", err)
	}
	t, ok := n.CosignedBy(w.Name, w.Key)
	if !ok {
		return SigLine{}, 0, fmt.Errorf("the witness's reply has no cosignature that verifies with the key given for %s", w.Name)
	}
	return ownLine(n, w.Name, w.Key), t, nil
}

// recordCosignature writes sig, w's verified cosignature of cp at time t, into the log.
// last is the newest time among w's cosignatures already there.
func recordCosignature(in SubmitInput, w NetworkWitness, cp Checkpoint, entries []Hash, sig SigLine, t, last uint64) (refreshed bool, err error) {
	// A first cosignature stays for good and readers report its time, so one that is plainly
	// wrong must not go in. This is the operator's clock against the witness's.
	now, at := time.Now().UTC(), unixTime(t)
	if d := at.Sub(now); d > maxClockSkew || d < -maxClockSkew {
		return false, fmt.Errorf("the witness's cosignature is timed %s and the clock here reads %s; not recorded, since one of the two is wrong",
			at.Format(time.RFC3339), now.Format(time.RFC3339))
	}
	// Read again: the witnesses before this one have added their lines.
	cpBytes, err := checkCheckpoints(in.Dir, in.Origin, in.LogKey, entries, func(uint64, *Note) {})
	if err != nil {
		return false, err
	}
	n, again, err := ReadCheckpoint(in.Dir, cp.Size)
	if err != nil {
		return false, err
	}
	if again != cp {
		return false, errors.New("the log changed while the witness was answering; not recorded")
	}
	if t < last {
		return false, fmt.Errorf("the witness's cosignature is timed %s, before its own earlier one at %s; not recorded",
			at.Format(time.RFC3339), unixTime(last).Format(time.RFC3339))
	}
	if _, ok := n.CosignedBy(w.Name, w.Key); ok {
		return true, refresh(in.Dir, cp, n, sig)
	}
	// A line of w's that does not verify may hide the real one below it, whose earlier time
	// writing here would bury for good.
	if ownLine(n, w.Name, w.Key).Name != "" {
		return false, fmt.Errorf("checkpoints/%d has a line under this witness's name and key that does not verify (a decoy, or damage); not recorded. Restore that file first", cp.Size)
	}
	return false, putFirst(in.Dir, cp, n, sig, cpBytes)
}

// parseSize reads a 409 reply: a tree size in canonical decimal and a newline.
func parseSize(reply []byte) (uint64, error) {
	s, ok := strings.CutSuffix(string(reply), "\n")
	size, err := strconv.ParseUint(s, 10, 64)
	if !ok || err != nil || strconv.FormatUint(size, 10) != s {
		return 0, errors.New("not a tree size")
	}
	return size, nil
}

// ParseWitnessKey reads a witness's C2SP verifier key, <name>+<key id>+<key>, as witnesses
// publish it. Only Ed25519 cosignature keys are accepted, the one kind crib verifies. It checks
// the form, not the point: a caller that trusts the key also refuses non-canonical and
// small-order points, as crib log send does with attest.ParsePublicKey.
func ParseWitnessKey(s string) (Witness, error) {
	f := strings.SplitN(s, "+", 3) // base64 may hold a '+', a name and a key ID never
	if len(f) != 3 || !textrule.ValidName(f[0]) {
		return Witness{}, errors.New("a verifier key looks like <name>+<8 hex>+<base64>")
	}
	raw, err := base64.StdEncoding.Strict().DecodeString(f[2])
	// The decoder skips CR and LF even in strict mode, so compare with the canonical spelling.
	if err != nil || len(raw) < 1 || base64.StdEncoding.EncodeToString(raw) != f[2] {
		return Witness{}, errors.New("the verifier key's last part is not base64")
	}
	if raw[0] != algCosignV1 || len(raw) != 1+ed25519.PublicKeySize {
		return Witness{}, errors.New("not an Ed25519 cosignature key (type 0x04), the only kind crib verifies")
	}
	w := Witness{Name: f[0], Key: ed25519.PublicKey(raw[1:])}
	if id := keyHash(w.Name, algCosignV1, w.Key); hex.EncodeToString(id[:]) != f[1] {
		return Witness{}, errors.New("the verifier key's id does not match its name and key; copy it again")
	}
	return w, nil
}

// LogVerifierKey writes the log's key as a C2SP verifier key, the form witnesses ask for.
func LogVerifierKey(origin string, pub ed25519.PublicKey) string {
	id := keyHash(origin, algEd25519, pub)
	return fmt.Sprintf("%s+%x+%s", origin, id, base64.StdEncoding.EncodeToString(append([]byte{algEd25519}, pub...)))
}

// ParseWitnessURL checks a witness's submission prefix: https, or http to this machine for
// tests, and nothing a path could not follow.
func ParseWitnessURL(s string) (string, error) {
	u, err := url.Parse(s)
	if err != nil {
		return "", err
	}
	ip := net.ParseIP(u.Hostname())
	local := u.Hostname() == "localhost" || (ip != nil && ip.IsLoopback())
	if u.Host == "" || (u.Scheme != "https" && (u.Scheme != "http" || !local)) {
		return "", errors.New("a witness URL must start with https://")
	}
	if u.User != nil || strings.ContainsAny(s, "?#") {
		return "", errors.New("a witness URL must have no user name, query or fragment")
	}
	p := strings.TrimRight(s, "/")
	if strings.HasSuffix(p, "/add-checkpoint") {
		return "", errors.New("give the witness's submission prefix, without /add-checkpoint")
	}
	return p, nil
}
