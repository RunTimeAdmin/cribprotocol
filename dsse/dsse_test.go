package dsse

import (
	"crypto/ed25519"
	"crypto/rand"
	"testing"
)

// Vector from the DSSE protocol spec.
func TestPAESpecVector(t *testing.T) {
	got := string(PAE("http://example.com/HelloWorld", []byte("hello world")))
	want := "DSSEv1 29 http://example.com/HelloWorld 11 hello world"
	if got != want {
		t.Fatalf("PAE = %q, want %q", got, want)
	}
}

func TestSignVerify(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	other, _, _ := ed25519.GenerateKey(rand.Reader)
	env, err := Sign(priv, "k", InTotoPayloadType, []byte(`{"a":1}`))
	if err != nil {
		t.Fatal(err)
	}
	payload, err := DecodePayload(env)
	if err != nil {
		t.Fatal(err)
	}
	if err := Verify(env, payload, pub); err != nil {
		t.Fatalf("good signature rejected: %v", err)
	}
	if err := Verify(env, payload, other); err == nil {
		t.Fatal("signature accepted under the wrong key")
	}
	if err := Verify(env, []byte(`{"a":2}`), pub); err == nil {
		t.Fatal("signature accepted over a different payload")
	}
	env2 := env
	env2.PayloadType = "text/plain"
	if err := Verify(env2, payload, pub); err == nil {
		t.Fatal("signature accepted under a different payload type")
	}
	env3 := env
	env3.Signatures = append(env3.Signatures, env.Signatures[0])
	if err := Verify(env3, payload, pub); err == nil {
		t.Fatal("two-signature envelope accepted")
	}
}
