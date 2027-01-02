package auth

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"strings"
)

// PasskeyChallenge holds a server-generated WebAuthn registration/assertion challenge.
type PasskeyChallenge struct {
	Challenge string `json:"challenge"`
	RPID      string `json:"rp_id"`
}

// NewPasskeyChallenge creates a 32-byte base64url challenge bound to rpID.
func NewPasskeyChallenge(rpID string) (PasskeyChallenge, error) {
	b := make([]byte, 32)
	if _, err := io.ReadFull(rand.Reader, b); err != nil {
		return PasskeyChallenge{}, err
	}
	return PasskeyChallenge{Challenge: base64.RawURLEncoding.EncodeToString(b), RPID: rpID}, nil
}

// VerifyEd25519PasskeyAssertion verifies a WebAuthn clientDataJSON challenge binding
// and Ed25519 signature over authenticatorData || sha256(clientDataJSON).
func VerifyEd25519PasskeyAssertion(expectedChallenge, expectedOrigin string, clientDataJSON, authenticatorData, signature []byte, pub ed25519.PublicKey) error {
	var cd struct {
		Type      string `json:"type"`
		Challenge string `json:"challenge"`
		Origin    string `json:"origin"`
	}
	if err := json.Unmarshal(clientDataJSON, &cd); err != nil {
		return fmt.Errorf("invalid clientDataJSON: %w", err)
	}
	if cd.Challenge != expectedChallenge {
		return fmt.Errorf("passkey challenge mismatch")
	}
	if expectedOrigin != "" && !strings.EqualFold(cd.Origin, expectedOrigin) {
		return fmt.Errorf("passkey origin mismatch")
	}
	if len(pub) != ed25519.PublicKeySize || len(authenticatorData) < 37 {
		return fmt.Errorf("invalid passkey key or authenticatorData")
	}
	cdHash := sha256.Sum256(clientDataJSON)
	signed := append(append([]byte{}, authenticatorData...), cdHash[:]...)
	if !ed25519.Verify(pub, signed, signature) {
		return fmt.Errorf("passkey signature verification failed")
	}
	return nil
}
