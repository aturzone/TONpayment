package secure

import (
	"strings"
	"testing"
)

func TestSealOpenRoundTrip(t *testing.T) {
	key := Key("master-secret", "webhook")
	enc, err := Seal(key, "whsec_abc123")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(enc, "v1:") || strings.Contains(enc, "abc123") {
		t.Fatalf("ciphertext is not sealed: %q", enc)
	}
	got, err := Open(key, enc)
	if err != nil || got != "whsec_abc123" {
		t.Fatalf("Open = %q, %v", got, err)
	}
}

func TestOpenLegacyPlaintext(t *testing.T) {
	got, err := Open(Key("m", "webhook"), "plain-legacy-secret")
	if err != nil || got != "plain-legacy-secret" {
		t.Fatalf("legacy plaintext must pass through: %q %v", got, err)
	}
}

func TestOpenRejectsWrongKeyAndTamper(t *testing.T) {
	enc, _ := Seal(Key("m1", "webhook"), "secret")
	if _, err := Open(Key("m2", "webhook"), enc); err == nil {
		t.Fatal("a different master key must not decrypt")
	}
	tampered := enc[:len(enc)-2] + "AA"
	if _, err := Open(Key("m1", "webhook"), tampered); err == nil {
		t.Fatal("tampered ciphertext must not decrypt")
	}
}
