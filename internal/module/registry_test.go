package module

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"testing"
	"time"
)

func TestRegistryIndexSignVerifyAndPolicy(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	payload := []byte("sample-module-archive")
	sum := sha256.Sum256(payload)
	idx := RegistryIndex{
		GeneratedAt: time.Now().UTC(),
		Entries: []RegistryEntry{
			{
				ID:            "example-sarif",
				Version:       "1.0.0",
				Kind:          "module",
				License:       "MIT",
				Compatibility: ">=2.4.0",
				SHA256:        hex.EncodeToString(sum[:]),
				Description:   "Reference SARIF module",
			},
		},
	}
	signed, err := SignRegistryIndex(idx, priv)
	if err != nil {
		t.Fatalf("SignRegistryIndex: %v", err)
	}
	if err := VerifyRegistryIndex(signed, pub); err != nil {
		t.Fatalf("VerifyRegistryIndex: %v", err)
	}
	if err := VerifyEntryDigest(payload, signed.Entries[0].SHA256); err != nil {
		t.Fatalf("VerifyEntryDigest: %v", err)
	}

	// Tampered entry must fail signature verification.
	tampered := signed
	tampered.Entries = append([]RegistryEntry{}, signed.Entries...)
	tampered.Entries[0].Version = "9.9.9"
	if err := VerifyRegistryIndex(tampered, pub); err == nil {
		t.Fatal("expected tampered index to fail verification")
	}

	// Proprietary/unlisted license must be rejected.
	badLic := idx
	badLic.Entries = []RegistryEntry{{ID: "prop", Version: "1.0.0", Kind: "rule-pack", License: "Proprietary"}}
	if _, err := SignRegistryIndex(badLic, priv); err == nil {
		t.Fatal("expected proprietary license rejected")
	}
}
