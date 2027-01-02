package airgap

import (
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"strings"
)

// SignPayload signs arbitrary canonical bytes with a PEM-encoded Ed25519
// private key and returns the key id plus a base64 signature.
func SignPayload(privateKeyPEM string, payload []byte) (keyID, signature string, err error) {
	priv, err := parsePrivateKey(privateKeyPEM)
	if err != nil {
		return "", "", err
	}
	pub, ok := priv.Public().(ed25519.PublicKey)
	if !ok {
		return "", "", errors.New("private key is not Ed25519")
	}
	keyID = KeyIDForPublicKey(pub)
	signature = base64.StdEncoding.EncodeToString(ed25519.Sign(priv, payload))
	return keyID, signature, nil
}

// VerifyPayload verifies a base64 Ed25519 signature over payload with a
// PEM-encoded public key. It returns the signing key id derived from the
// public key.
func VerifyPayload(publicKeyPEM string, payload []byte, signature string) (string, error) {
	pub, err := parsePublicKey(publicKeyPEM)
	if err != nil {
		return "", err
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(signature))
	if err != nil {
		return "", errors.New("signature is not valid base64")
	}
	if len(raw) != ed25519.SignatureSize {
		return "", errors.New("signature has invalid length")
	}
	if !ed25519.Verify(pub, payload, raw) {
		return "", errors.New("signature verification failed")
	}
	return KeyIDForPublicKey(pub), nil
}

// PublicKeyID returns the key id (SHA-256 of the raw public key) for a
// PEM-encoded Ed25519 public key.
func PublicKeyID(publicKeyPEM string) (string, error) {
	pub, err := parsePublicKey(publicKeyPEM)
	if err != nil {
		return "", err
	}
	return KeyIDForPublicKey(pub), nil
}
