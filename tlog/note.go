package tlog

import (
	"bytes"
	"crypto"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/RunTimeAdmin/cribprotocol/internal/edsign"
)

// sigPrefix starts every signature line of a C2SP signed note. The spec fixes it as an em
// dash (U+2014) and a space. These are protocol bytes, written as an escape on purpose.
const sigPrefix = "— "

const (
	algEd25519  = 0x01 // signed-note Ed25519: the log's checkpoint signature
	algCosignV1 = 0x04 // tlog-cosignature v1: a witness's timestamped cosignature

	maxNoteBytes = 64 << 10
	maxSigLines  = 100
)

// Checkpoint is the body of a C2SP tlog-checkpoint: origin, tree size, root hash.
type Checkpoint struct {
	Origin string
	Size   uint64
	Root   Hash
}

// Body renders the checkpoint as note text.
func (c Checkpoint) Body() string {
	return fmt.Sprintf("%s\n%d\n%s\n", c.Origin, c.Size, base64.StdEncoding.EncodeToString(c.Root[:]))
}

// ParseBody accepts exactly the three lines Body writes and nothing else.
// shortcut: C2SP allows extension lines after the root; refuse them until Crib needs one.
func ParseBody(text string) (Checkpoint, error) {
	var c Checkpoint
	if !strings.HasSuffix(text, "\n") {
		return c, errors.New("checkpoint text must end with a newline")
	}
	lines := strings.Split(strings.TrimSuffix(text, "\n"), "\n")
	if len(lines) != 3 {
		return c, fmt.Errorf("checkpoint must have 3 lines, has %d", len(lines))
	}
	if !ValidName(lines[0]) {
		return c, errors.New("checkpoint origin is not a valid name")
	}
	c.Origin = lines[0]
	size, err := strconv.ParseUint(lines[1], 10, 64)
	if err != nil || strconv.FormatUint(size, 10) != lines[1] {
		return c, errors.New("checkpoint size is not a canonical decimal number")
	}
	c.Size = size
	root, err := base64.StdEncoding.Strict().DecodeString(lines[2])
	if err != nil || len(root) != 32 || base64.StdEncoding.EncodeToString(root) != lines[2] {
		return c, errors.New("checkpoint root is not 32 bytes of canonical base64")
	}
	copy(c.Root[:], root)
	return c, nil
}

// ValidName is the signed-note rule for key names, also applied to log origins so they fit
// on one policy line: non-empty, at most 256 bytes, no spaces, no '+', no control characters.
func ValidName(s string) bool {
	if s == "" || len(s) > 256 || !utf8.ValidString(s) {
		return false
	}
	for _, r := range s {
		if r == '+' || unicode.IsSpace(r) || unicode.IsControl(r) || unicode.Is(unicode.Cf, r) || r == utf8.RuneError {
			return false
		}
	}
	return true
}

// SigLine is one signature line of a note. Blob is everything after the 4-byte key hash.
type SigLine struct {
	Name    string
	KeyHash [4]byte
	Blob    []byte
}

// Note is a C2SP signed note: text, a blank line, then signature lines.
type Note struct {
	Text string
	Sigs []SigLine
}

func ParseNote(data []byte) (*Note, error) {
	if len(data) > maxNoteBytes {
		return nil, errors.New("note too large")
	}
	if !utf8.Valid(data) {
		return nil, errors.New("note is not valid UTF-8")
	}
	if bytes.IndexByte(data, '\r') >= 0 {
		return nil, errors.New("note has a carriage return")
	}
	s := string(data)
	i := strings.Index(s, "\n\n")
	if i < 0 {
		return nil, errors.New("note has no signature block")
	}
	n := &Note{Text: s[:i+1]}
	rest := s[i+2:]
	if rest == "" || !strings.HasSuffix(rest, "\n") {
		return nil, errors.New("note signature block is empty or does not end with a newline")
	}
	for _, line := range strings.Split(strings.TrimSuffix(rest, "\n"), "\n") {
		body, ok := strings.CutPrefix(line, sigPrefix)
		if !ok {
			return nil, errors.New("note signature line does not start with the signed-note prefix")
		}
		name, b64, ok := strings.Cut(body, " ")
		if !ok || !ValidName(name) {
			return nil, errors.New("note signature line has a bad key name")
		}
		raw, err := base64.StdEncoding.Strict().DecodeString(b64)
		if err != nil || len(raw) < 5 {
			return nil, errors.New("note signature is not base64 of a key hash and a signature")
		}
		sl := SigLine{Name: name, Blob: raw[4:]}
		copy(sl.KeyHash[:], raw[:4])
		n.Sigs = append(n.Sigs, sl)
		if len(n.Sigs) > maxSigLines {
			return nil, errors.New("note has too many signatures")
		}
	}
	return n, nil
}

func (n *Note) Bytes() []byte {
	var b strings.Builder
	b.WriteString(n.Text)
	b.WriteByte('\n')
	for _, s := range n.Sigs {
		b.WriteString(sigPrefix)
		b.WriteString(s.Name)
		b.WriteByte(' ')
		b.WriteString(base64.StdEncoding.EncodeToString(append(s.KeyHash[:], s.Blob...)))
		b.WriteByte('\n')
	}
	return []byte(b.String())
}

func keyHash(name string, alg byte, pub ed25519.PublicKey) [4]byte {
	h := sha256.New()
	h.Write([]byte(name))
	h.Write([]byte{'\n', alg})
	h.Write(pub)
	var out [4]byte
	copy(out[:], h.Sum(nil))
	return out
}

// SignNote returns the log's signature line over text.
func SignNote(name string, signer crypto.Signer, text string) (SigLine, error) {
	pub, err := edsign.Public(signer)
	if err != nil {
		return SigLine{}, err
	}
	sig, err := edsign.Sign(signer, []byte(text))
	if err != nil {
		return SigLine{}, err
	}
	return SigLine{Name: name, KeyHash: keyHash(name, algEd25519, pub), Blob: sig}, nil
}

// SignedBy reports whether the note carries a valid signed-note Ed25519 signature by pub under name.
func (n *Note) SignedBy(name string, pub ed25519.PublicKey) bool {
	// Only the first line naming this key is tried. Signature lines are not signed, so anyone
	// relaying the note could otherwise add a hundred decoys to verify.
	kh := keyHash(name, algEd25519, pub)
	for _, s := range n.Sigs {
		if s.Name == name && s.KeyHash == kh {
			return len(s.Blob) == ed25519.SignatureSize && ed25519.Verify(pub, []byte(n.Text), s.Blob)
		}
	}
	return false
}

func cosignMessage(t uint64, text string) []byte {
	return []byte("cosignature/v1\ntime " + strconv.FormatUint(t, 10) + "\n" + text)
}

// Cosign returns a witness's tlog-cosignature v1 line over the checkpoint text at time t
// (Unix seconds).
func Cosign(name string, signer crypto.Signer, text string, t uint64) (SigLine, error) {
	pub, err := edsign.Public(signer)
	if err != nil {
		return SigLine{}, err
	}
	sig, err := edsign.Sign(signer, cosignMessage(t, text))
	if err != nil {
		return SigLine{}, err
	}
	blob := binary.BigEndian.AppendUint64(nil, t)
	return SigLine{Name: name, KeyHash: keyHash(name, algCosignV1, pub), Blob: append(blob, sig...)}, nil
}

// CosignedBy returns the time of a valid cosignature by pub under name, if there is one.
func (n *Note) CosignedBy(name string, pub ed25519.PublicKey) (uint64, bool) {
	kh := keyHash(name, algCosignV1, pub)
	for _, s := range n.Sigs {
		if s.Name != name || s.KeyHash != kh {
			continue
		}
		// First matching line only, as in SignedBy.
		if len(s.Blob) != 8+ed25519.SignatureSize {
			return 0, false
		}
		t := binary.BigEndian.Uint64(s.Blob)
		return t, ed25519.Verify(pub, cosignMessage(t, n.Text), s.Blob[8:])
	}
	return 0, false
}
