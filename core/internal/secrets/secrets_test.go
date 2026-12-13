package secrets

import (
	"crypto/rand"
	"encoding/base64"
	"strings"
	"testing"
)

func key(t *testing.T) string {
	t.Helper()
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return base64.StdEncoding.EncodeToString(b)
}

func TestRoundTrip(t *testing.T) {
	if err := Init(key(t)); err != nil {
		t.Fatal(err)
	}
	for _, in := range []string{
		"-----BEGIN PRIVATE KEY-----\nMIIEv…\n-----END PRIVATE KEY-----\n",
		"JBSWY3DPEHPK3PXP", "", "a", strings.Repeat("x", 100000),
	} {
		sealed, err := Seal(in)
		if err != nil {
			t.Fatalf("Seal: %v", err)
		}
		if in != "" && sealed == in {
			t.Error("Seal returned the plaintext")
		}
		if in != "" && !IsSealed(sealed) {
			t.Error("sealed value is not marked")
		}
		got, err := Open(sealed)
		if err != nil {
			t.Fatalf("Open: %v", err)
		}
		if got != in {
			t.Errorf("round trip changed the value")
		}
	}
}

// The property the whole upgrade path rests on.
func TestPlaintextPassesThrough(t *testing.T) {
	if err := Init(key(t)); err != nil {
		t.Fatal(err)
	}
	const legacy = "-----BEGIN PRIVATE KEY-----\nolder row\n-----END PRIVATE KEY-----\n"
	got, err := Open(legacy)
	if err != nil || got != legacy {
		t.Fatalf("a row written before encryption must read back unchanged: %q %v", got, err)
	}
}

func TestSealIsNotDeterministic(t *testing.T) {
	if err := Init(key(t)); err != nil {
		t.Fatal(err)
	}
	a, _ := Seal("same")
	b, _ := Seal("same")
	if a == b {
		t.Error("two seals of one value are identical; the nonce is not random")
	}
}

func TestWrongKeyFailsLoudly(t *testing.T) {
	if err := Init(key(t)); err != nil {
		t.Fatal(err)
	}
	sealed, _ := Seal("a private key")
	if err := Init(key(t)); err != nil { // a different key
		t.Fatal(err)
	}
	if _, err := Open(sealed); err == nil {
		t.Fatal("the wrong key must be an error, never an empty value silently")
	}
}

func TestEncryptedValueWithNoKeyIsAnError(t *testing.T) {
	if err := Init(key(t)); err != nil {
		t.Fatal(err)
	}
	sealed, _ := Seal("a private key")
	if err := Init(""); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(sealed); err != ErrNoKey {
		t.Fatalf("want ErrNoKey, got %v", err)
	}
	// And with encryption off, writing still works — in plaintext.
	if v, _ := Seal("x"); v != "x" {
		t.Error("with no key, Seal must not pretend to encrypt")
	}
}

func TestSealingTwiceIsANoOp(t *testing.T) {
	if err := Init(key(t)); err != nil {
		t.Fatal(err)
	}
	once, _ := Seal("v")
	twice, _ := Seal(once)
	if once != twice {
		t.Error("a value was encrypted twice")
	}
}

func TestBadKeys(t *testing.T) {
	for _, k := range []string{"not base64!!", base64.StdEncoding.EncodeToString([]byte("short"))} {
		if err := Init(k); err == nil {
			t.Errorf("Init(%q) should have failed", k)
		}
	}
}
