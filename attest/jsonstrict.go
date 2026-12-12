package attest

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"unicode/utf8"
)

// Exact key names allowed anywhere in an envelope or a statement. Go's decoder matches field
// names case-insensitively and lets a repeated key win silently; another parser may pick the
// first copy or reject the key. Refusing duplicates and unknown spellings up front means every
// parser reads the same claims from the same signed bytes.
var (
	envelopeKeys  = keyRule{closed: true, known: keySet("payloadType", "payload", "signatures", "keyid", "sig")}
	statementKeys = keyRule{closed: true, known: keySet("_type", "subject", "name", "digest", "sha256", "predicateType", "predicate",
		"attester", "key", "name_hint", "attested_at", "archive", "kind", "repo_id", "revision",
		"infohash_v2", "manifest_digest", "checks", "type", "result", "tool", "detail", "note")}
	// OpenFace manifests carry many fields crib ignores; only case variants of the ones it reads are refused.
	manifestKeys = keyRule{known: keySet("schema_version", "repo_id", "revision", "infohash_v2", "files", "path", "sha256")}
)

const maxJSONDepth = 32

func keySet(keys ...string) map[string]bool {
	m := make(map[string]bool, len(keys))
	for _, k := range keys {
		m[k] = true
	}
	return m
}

// keyRule says which object keys strictUnmarshal accepts.
type keyRule struct {
	known  map[string]bool
	closed bool // true: only known keys. false: unknown keys pass unless they fold to a known one.
}

// strictUnmarshal decodes data into v after refusing invalid UTF-8, duplicate keys (including
// ones that differ only by Unicode case folding), keys the rule refuses, deep nesting and
// trailing data.
//
// Go's decoder matches field names with Unicode case folding, so "ſha256" (long s) or
// "Sha256" would fill the sha256 field. With an open rule those spellings are refused too, so
// crib never reads a field that a case-sensitive parser would ignore.
func strictUnmarshal(data []byte, v any, rule keyRule) error {
	if !utf8.Valid(data) {
		return errors.New("not valid UTF-8")
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	if err := scanValue(dec, rule, 0); err != nil {
		return err
	}
	if _, err := dec.Token(); err != io.EOF {
		return errors.New("trailing data after the JSON value")
	}
	dec = json.NewDecoder(bytes.NewReader(data))
	if rule.closed {
		dec.DisallowUnknownFields()
	}
	return dec.Decode(v)
}

func (r keyRule) check(k string) error {
	if r.known[k] {
		return nil
	}
	if r.closed {
		return fmt.Errorf("unexpected key %s", quoteKey(k))
	}
	for known := range r.known {
		if strings.EqualFold(known, k) {
			return fmt.Errorf("key %s is a case variant of %q", quoteKey(k), known)
		}
	}
	return nil
}

// quoteKey quotes a key for an error message, cut to 64 bytes: keys come from untrusted files
// and one key could otherwise fill the whole input cap.
func quoteKey(k string) string {
	const max = 64
	if len(k) > max {
		return fmt.Sprintf("%q... (%d bytes)", strings.ToValidUTF8(k[:max], ""), len(k))
	}
	return fmt.Sprintf("%q", k)
}

// foldKey maps keys that Go's decoder would treat as the same field to one string.
// Upper then lower catches long s (U+017F) and Kelvin sign (U+212A), which ToLower alone misses.
func foldKey(k string) string { return strings.ToLower(strings.ToUpper(k)) }

func scanValue(dec *json.Decoder, rule keyRule, depth int) error {
	if depth > maxJSONDepth {
		return errors.New("JSON nested too deeply")
	}
	tok, err := dec.Token()
	if err != nil {
		return err
	}
	delim, ok := tok.(json.Delim)
	if !ok {
		return nil
	}
	switch delim {
	case '{':
		seen := make(map[string]bool)
		for dec.More() {
			kt, err := dec.Token()
			if err != nil {
				return err
			}
			k := kt.(string)
			if err := rule.check(k); err != nil {
				return err
			}
			fold := foldKey(k)
			if seen[fold] {
				return fmt.Errorf("duplicate key %s", quoteKey(k))
			}
			seen[fold] = true
			if err := scanValue(dec, rule, depth+1); err != nil {
				return err
			}
		}
	case '[':
		for dec.More() {
			if err := scanValue(dec, rule, depth+1); err != nil {
				return err
			}
		}
	}
	_, err = dec.Token() // closing delimiter
	return err
}
