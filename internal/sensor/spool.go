package sensor

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
)

// SpoolEnvelope stores AES-256-GCM encrypted sensor alerts for offline buffering
// with an optional Ed25519 signature for air-gap import verification.
type SpoolEnvelope struct {
	Schema     string `json:"schema"`
	Nonce      string `json:"nonce"`
	Ciphertext string `json:"ciphertext"`
	Signature  string `json:"signature,omitempty"`
}

func deriveKey(secret []byte) []byte {
	sum := sha256.Sum256(secret)
	return sum[:]
}

// SealAlerts encrypts sensor alerts with AES-256-GCM and optionally signs the envelope.
func SealAlerts(alerts []Alert, secret []byte, signer ed25519.PrivateKey) (SpoolEnvelope, error) {
	if len(secret) < 16 {
		return SpoolEnvelope{}, fmt.Errorf("spool secret must be at least 16 bytes")
	}
	plain, err := json.Marshal(alerts)
	if err != nil {
		return SpoolEnvelope{}, err
	}
	block, err := aes.NewCipher(deriveKey(secret))
	if err != nil {
		return SpoolEnvelope{}, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return SpoolEnvelope{}, err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return SpoolEnvelope{}, err
	}
	ct := gcm.Seal(nil, nonce, plain, nil)
	env := SpoolEnvelope{
		Schema:     "parcelot.sensor.spool.v1",
		Nonce:      base64.StdEncoding.EncodeToString(nonce),
		Ciphertext: base64.StdEncoding.EncodeToString(ct),
	}
	if len(signer) == ed25519.PrivateKeySize {
		sig := ed25519.Sign(signer, append(append([]byte{}, nonce...), ct...))
		env.Signature = base64.StdEncoding.EncodeToString(sig)
	}
	return env, nil
}

// OpenAlerts verifies the optional Ed25519 signature and decrypts the buffered alerts.
func OpenAlerts(env SpoolEnvelope, secret []byte, pub ed25519.PublicKey) ([]Alert, error) {
	if env.Schema != "parcelot.sensor.spool.v1" {
		return nil, fmt.Errorf("unsupported spool schema %q", env.Schema)
	}
	nonce, err := base64.StdEncoding.DecodeString(env.Nonce)
	if err != nil {
		return nil, err
	}
	ct, err := base64.StdEncoding.DecodeString(env.Ciphertext)
	if err != nil {
		return nil, err
	}
	if len(pub) == ed25519.PublicKeySize {
		sig, err := base64.StdEncoding.DecodeString(env.Signature)
		if err != nil || !ed25519.Verify(pub, append(append([]byte{}, nonce...), ct...), sig) {
			return nil, fmt.Errorf("sensor spool signature verification failed")
		}
	}
	block, err := aes.NewCipher(deriveKey(secret))
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	plain, err := gcm.Open(nil, nonce, ct, nil)
	if err != nil {
		return nil, fmt.Errorf("decrypt sensor spool: %w", err)
	}
	var out []Alert
	if err := json.Unmarshal(plain, &out); err != nil {
		return nil, err
	}
	return out, nil
}
