package auth

import (
	"encoding/base64"
	"strings"
	"testing"
)

func TestPasswordRoundTrip(t *testing.T) {
	hash, err := HashPassword("correct horse battery staple")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(hash, "$argon2id$v=19$m=65536,t=3,p=2$") {
		t.Fatalf("unexpected PHC prefix: %q", hash)
	}
	if !VerifyPassword(hash, "correct horse battery staple") {
		t.Fatal("valid password rejected")
	}
	if VerifyPassword(hash, "wrong password") {
		t.Fatal("invalid password accepted")
	}
	if _, err := HashPassword("short"); err == nil {
		t.Fatal("short password accepted")
	}
	oversized := strings.Repeat("a", MaxPasswordBytes+1)
	if _, err := HashPassword(oversized); err == nil {
		t.Fatal("oversized password accepted")
	}
	if VerifyPassword(hash, oversized) {
		t.Fatal("oversized password verified")
	}
}

func TestHashPasswordUsesFreshSalt(t *testing.T) {
	first, err := HashPassword("same-password-value")
	if err != nil {
		t.Fatal(err)
	}
	second, err := HashPassword("same-password-value")
	if err != nil {
		t.Fatal(err)
	}
	if first == second {
		t.Fatal("two hashes reused the same salt")
	}
	if !VerifyPassword(first, "same-password-value") || !VerifyPassword(second, "same-password-value") {
		t.Fatal("freshly salted hash failed verification")
	}
}

func TestVerifyPasswordRejectsMalformedHashes(t *testing.T) {
	valid, err := HashPassword("correct horse battery staple")
	if err != nil {
		t.Fatal(err)
	}
	fields := strings.Split(valid, "$")
	// Flip a byte in the base64 digest portion while keeping valid base64.
	digestBytes, err := base64.RawStdEncoding.DecodeString(fields[5])
	if err != nil {
		t.Fatal(err)
	}
	digestBytes[0] ^= 0xff
	tampered := strings.Join([]string{"", "argon2id", fields[2], fields[3], fields[4], base64.RawStdEncoding.EncodeToString(digestBytes)}, "$")

	for name, encoded := range map[string]string{
		"empty":            "",
		"not phc":          "plain-text-password",
		"wrong algorithm":  strings.Replace(valid, "$argon2id$", "$argon2i$", 1),
		"wrong version":    strings.Replace(valid, "$v=19$", "$v=18$", 1),
		"missing fields":   "$argon2id$v=19$m=65536,t=3,p=2$c2FsdA",
		"duplicate params": strings.Replace(valid, "m=65536,t=3,p=2", "m=65536,m=65536,p=2", 1),
		"memory too small": strings.Replace(valid, "m=65536", "m=1024", 1),
		"memory too large": strings.Replace(valid, "m=65536", "m=2097152", 1),
		"time too high":    strings.Replace(valid, "t=3", "t=99", 1),
		"threads zero":     strings.Replace(valid, "p=2", "p=0", 1),
		"bad salt":         strings.Replace(valid, fields[4], "***", 1),
		"bad digest":       strings.Replace(valid, fields[5], "***", 1),
		"tampered digest":  tampered,
		"appended garbage": valid + "x",
		"extra field":      valid + "$extra",
	} {
		t.Run(name, func(t *testing.T) {
			if VerifyPassword(encoded, "correct horse battery staple") {
				t.Fatalf("malformed hash was accepted: %q", encoded)
			}
		})
	}
}

func TestVerifyDummyPasswordParsesPHCAndFails(t *testing.T) {
	if VerifyDummyPassword("correct horse battery staple") {
		t.Fatal("dummy password verification unexpectedly returned true")
	}
	if VerifyDummyPassword(strings.Repeat("x", MaxPasswordBytes+1)) {
		t.Fatal("dummy password verification accepted oversized input")
	}
	if !strings.HasPrefix(dummyArgon2Hash, "$argon2id$v=19$m=65536,t=3,p=2$") {
		t.Fatalf("unexpected dummy hash format: %q", dummyArgon2Hash)
	}
	if _, ok := parsePasswordHash(dummyArgon2Hash); !ok {
		t.Fatal("dummy hash does not match the PHC parser")
	}
}

func TestTokensAreUniqueAndHashed(t *testing.T) {
	a, hashA, err := NewToken(APIPrefix)
	if err != nil {
		t.Fatal(err)
	}
	b, hashB, _ := NewToken(APIPrefix)
	if a == b || hashA == hashB {
		t.Fatal("tokens are not unique")
	}
	if !strings.HasPrefix(a, APIPrefix) {
		t.Fatalf("token %q lacks prefix %q", a, APIPrefix)
	}
	if hashA != HashToken(a) || len(hashA) != 64 {
		t.Fatal("token hash mismatch")
	}
	if TokenPrefix(a) != a[:12] {
		t.Fatalf("TokenPrefix(%q) = %q, want first 12 chars", a, TokenPrefix(a))
	}
	if TokenPrefix("short") != "short" {
		t.Fatal("short token prefix was truncated")
	}
}
