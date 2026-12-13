package auth

import "testing"

func TestHashAndVerify(t *testing.T) {
	h, err := HashPassword("correct horse battery staple")
	if err != nil {
		t.Fatal(err)
	}
	if !VerifyPassword(h, "correct horse battery staple") {
		t.Fatal("correct password rejected")
	}
	if VerifyPassword(h, "correct horse battery stapl") {
		t.Fatal("wrong password accepted")
	}
}

func TestShortPasswordRejected(t *testing.T) {
	if _, err := HashPassword("short"); err == nil {
		t.Fatal("a 5-character password was accepted")
	}
}

// A malformed stored hash must never authenticate. This is the failure that
// turns a corrupted row into a bypass.
func TestMalformedHashNeverVerifies(t *testing.T) {
	for _, bad := range []string{
		"", "notahash", "$argon2id$v=19$m=65536,t=3,p=4$short",
		"$argon2id$v=19$m=65536,t=3,p=4$!!!$!!!",
		"$bcrypt$v=19$m=65536,t=3,p=4$c2FsdA$a2V5",
		"$argon2id$v=19$bogus$c2FsdA$a2V5",
	} {
		if VerifyPassword(bad, "anything") {
			t.Fatalf("malformed hash %q authenticated", bad)
		}
	}
}

func TestSaltsDiffer(t *testing.T) {
	a, _ := HashPassword("correct horse battery staple")
	b, _ := HashPassword("correct horse battery staple")
	if a == b {
		t.Fatal("same password produced the same hash; salt is not random")
	}
}

func TestTokensAreUniqueAndHashStably(t *testing.T) {
	t1, h1, err := NewToken()
	if err != nil {
		t.Fatal(err)
	}
	t2, _, _ := NewToken()
	if t1 == t2 {
		t.Fatal("two session tokens collided")
	}
	if string(HashToken(t1)) != string(h1) {
		t.Fatal("HashToken is not stable")
	}
	if string(HashToken(t1)) == string(HashToken(t2)) {
		t.Fatal("different tokens hashed the same")
	}
}
