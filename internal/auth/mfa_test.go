package auth

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"testing"
	"time"
)

func TestTOTPRecoveryAndPasskeyAssertion(t *testing.T) {
	sec, err := GenerateTOTPSecret()
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1798880000, 0).UTC()
	code, err := ComputeTOTP(sec, now)
	if err != nil {
		t.Fatal(err)
	}
	if !VerifyTOTP(sec, code, now) {
		t.Fatal("expected current TOTP accepted")
	}
	if !VerifyTOTP(sec, code, now.Add(25*time.Second)) {
		t.Fatal("expected adjacent window TOTP accepted")
	}
	if VerifyTOTP(sec, "000000", now) && code != "000000" {
		t.Fatal("expected invalid TOTP rejected")
	}
	plain, hashes, err := GenerateRecoveryCodes(4)
	if err != nil || len(plain) != 4 || len(hashes) != 4 {
		t.Fatalf("unexpected recovery codes: %v", err)
	}

	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ch, err := NewPasskeyChallenge("parcelot.local")
	if err != nil {
		t.Fatal(err)
	}
	cdJSON, _ := json.Marshal(map[string]string{
		"type":      "webauthn.get",
		"challenge": ch.Challenge,
		"origin":    "https://parcelot.local",
	})
	authData := make([]byte, 37)
	cdHash := sha256.Sum256(cdJSON)
	sig := ed25519.Sign(priv, append(append([]byte{}, authData...), cdHash[:]...))
	if err := VerifyEd25519PasskeyAssertion(ch.Challenge, "https://parcelot.local", cdJSON, authData, sig, pub); err != nil {
		t.Fatalf("expected valid passkey assertion: %v", err)
	}
	if err := VerifyEd25519PasskeyAssertion("wrong", "https://parcelot.local", cdJSON, authData, sig, pub); err == nil {
		t.Fatal("expected wrong challenge rejected")
	}
}
