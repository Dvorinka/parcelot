// Package pqc provides post-quantum cryptographic readiness primitives using
// Go's standard library crypto/mlkem (NIST FIPS 203 ML-KEM-768) paired with
// AES-256-GCM and Ed25519 signatures, plus CycloneDX 1.6 CBOM scanning,
// Mosca HNDL scenario planning, and prioritized migration roadmaps.
package pqc

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ed25519"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"time"
)

const EnvelopeSchema = "parcelot.pqc.envelope.v1"

var (
	ErrInvalidEnvelope  = errors.New("invalid pqc envelope")
	ErrSignatureInvalid = errors.New("pqc envelope signature invalid")
	ErrDecryptFailed    = errors.New("pqc envelope decryption failed")
)

// RecipientKeyPair holds an ML-KEM-768 decapsulation/encapsulation key pair.
type RecipientKeyPair struct {
	Decap *mlkem.DecapsulationKey768
	Encap *mlkem.EncapsulationKey768
}

// GenerateRecipientKeyPair generates a fresh ML-KEM-768 key pair.
func GenerateRecipientKeyPair() (RecipientKeyPair, error) {
	dk, err := mlkem.GenerateKey768()
	if err != nil {
		return RecipientKeyPair{}, err
	}
	return RecipientKeyPair{Decap: dk, Encap: dk.EncapsulationKey()}, nil
}

// Envelope is a signed hybrid ML-KEM-768 + AES-256-GCM sealed payload.
type Envelope struct {
	Schema     string    `json:"schema"`
	Algorithm  string    `json:"algorithm"`
	CreatedAt  time.Time `json:"created_at"`
	KEMCT      string    `json:"kem_ciphertext_b64"`
	Nonce      string    `json:"nonce_b64"`
	Ciphertext string    `json:"ciphertext_b64"`
	SignerPub  string    `json:"signer_ed25519_pub_b64"`
	Signature  string    `json:"signature_b64"`
}

func canonicalEnvelopeBytes(env Envelope) []byte {
	sum := sha256.New()
	_, _ = io.WriteString(sum, env.Schema+"\n")
	_, _ = io.WriteString(sum, env.Algorithm+"\n")
	_, _ = io.WriteString(sum, env.CreatedAt.UTC().Format(time.RFC3339Nano)+"\n")
	_, _ = io.WriteString(sum, env.KEMCT+"\n")
	_, _ = io.WriteString(sum, env.Nonce+"\n")
	_, _ = io.WriteString(sum, env.Ciphertext+"\n")
	_, _ = io.WriteString(sum, env.SignerPub+"\n")
	return sum.Sum(nil)
}

// Seal encrypts plaintext with ML-KEM-768 + AES-256-GCM and signs the envelope with Ed25519.
func Seal(plaintext []byte, recipient *mlkem.EncapsulationKey768, signerPriv ed25519.PrivateKey, now time.Time) (Envelope, error) {
	if recipient == nil {
		return Envelope{}, fmt.Errorf("%w: missing recipient encapsulation key", ErrInvalidEnvelope)
	}
	if len(signerPriv) != ed25519.PrivateKeySize {
		return Envelope{}, fmt.Errorf("%w: invalid Ed25519 signing key", ErrInvalidEnvelope)
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	sharedKey, kemCT := recipient.Encapsulate()
	block, err := aes.NewCipher(sharedKey)
	if err != nil {
		return Envelope{}, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return Envelope{}, err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return Envelope{}, err
	}
	aad := []byte(EnvelopeSchema)
	ct := gcm.Seal(nil, nonce, plaintext, aad)
	pub := signerPriv.Public().(ed25519.PublicKey)

	env := Envelope{
		Schema:     EnvelopeSchema,
		Algorithm:  "ML-KEM-768+AES-256-GCM+Ed25519",
		CreatedAt:  now.UTC(),
		KEMCT:      base64.StdEncoding.EncodeToString(kemCT),
		Nonce:      base64.StdEncoding.EncodeToString(nonce),
		Ciphertext: base64.StdEncoding.EncodeToString(ct),
		SignerPub:  base64.StdEncoding.EncodeToString(pub),
	}
	sig := ed25519.Sign(signerPriv, canonicalEnvelopeBytes(env))
	env.Signature = base64.StdEncoding.EncodeToString(sig)
	return env, nil
}

// Open verifies the Ed25519 signature against trustedSigner, decapsulates with
// ML-KEM-768, and decrypts the AES-256-GCM payload.
func Open(env Envelope, recipient *mlkem.DecapsulationKey768, trustedSigner ed25519.PublicKey) ([]byte, error) {
	if env.Schema != EnvelopeSchema || recipient == nil {
		return nil, ErrInvalidEnvelope
	}
	if len(trustedSigner) != ed25519.PublicKeySize {
		return nil, ErrSignatureInvalid
	}
	pubRaw, err := base64.StdEncoding.DecodeString(env.SignerPub)
	if err != nil || len(pubRaw) != ed25519.PublicKeySize || !trustedSigner.Equal(ed25519.PublicKey(pubRaw)) {
		return nil, ErrSignatureInvalid
	}
	sigRaw, err := base64.StdEncoding.DecodeString(env.Signature)
	if err != nil || !ed25519.Verify(trustedSigner, canonicalEnvelopeBytes(env), sigRaw) {
		return nil, ErrSignatureInvalid
	}
	kemCT, err := base64.StdEncoding.DecodeString(env.KEMCT)
	if err != nil {
		return nil, ErrInvalidEnvelope
	}
	nonce, err := base64.StdEncoding.DecodeString(env.Nonce)
	if err != nil {
		return nil, ErrInvalidEnvelope
	}
	ct, err := base64.StdEncoding.DecodeString(env.Ciphertext)
	if err != nil {
		return nil, ErrInvalidEnvelope
	}
	sharedKey, err := recipient.Decapsulate(kemCT)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrDecryptFailed, err)
	}
	block, err := aes.NewCipher(sharedKey)
	if err != nil {
		return nil, ErrDecryptFailed
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, ErrDecryptFailed
	}
	if len(nonce) != gcm.NonceSize() {
		return nil, ErrInvalidEnvelope
	}
	plain, err := gcm.Open(nil, nonce, ct, []byte(EnvelopeSchema))
	if err != nil {
		return nil, ErrDecryptFailed
	}
	return plain, nil
}

// MarshalJSONBytes encodes an Envelope deterministically for storage or transport.
func (e Envelope) MarshalJSONBytes() ([]byte, error) {
	return json.Marshal(e)
}
