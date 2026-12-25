// Package secrets seals Parcelot credentials at rest with AES-256-GCM.
package secrets

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"errors"
	"fmt"
)

const keyBytes = 32

// Cipher is an authenticated encryption primitive with a random nonce per seal.
type Cipher struct {
	aead cipher.AEAD
}

// New builds an AES-256-GCM cipher from a 32-byte key.
func New(key []byte) (*Cipher, error) {
	if len(key) != keyBytes {
		return nil, fmt.Errorf("secret key must be %d bytes, got %d", keyBytes, len(key))
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("initialize AES cipher: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("initialize GCM mode: %w", err)
	}
	return &Cipher{aead: gcm}, nil
}

// Encrypt seals plaintext under a fresh random nonce and returns the combined
// ciphertext/tag bytes plus the nonce required for Decrypt.
func (c *Cipher) Encrypt(plaintext string) (ciphertext, nonce []byte, err error) {
	if c == nil || c.aead == nil {
		return nil, nil, errors.New("encrypt secret: cipher is not configured")
	}
	nonce = make([]byte, c.aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, nil, fmt.Errorf("generate secret nonce: %w", err)
	}
	return c.aead.Seal(nil, nonce, []byte(plaintext), nil), nonce, nil
}

// Decrypt authenticates and opens ciphertext using nonce.
func (c *Cipher) Decrypt(ciphertext, nonce []byte) (string, error) {
	if c == nil || c.aead == nil {
		return "", errors.New("decrypt secret: cipher is not configured")
	}
	if len(nonce) != c.aead.NonceSize() {
		return "", fmt.Errorf("decrypt secret: invalid nonce size %d", len(nonce))
	}
	if len(ciphertext) < c.aead.Overhead() {
		return "", errors.New("decrypt secret: ciphertext is shorter than the authentication tag")
	}
	plaintext, err := c.aead.Open(nil, nonce, ciphertext, nil)
	if err != nil {
		return "", fmt.Errorf("decrypt secret: %w", err)
	}
	return string(plaintext), nil
}
