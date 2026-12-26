package secrets

import (
	"bytes"
	"testing"
)

const testKey = "01234567890123456789012345678901"

func TestCipherRoundTrip(t *testing.T) {
	c, err := New([]byte(testKey))
	if err != nil {
		t.Fatal(err)
	}
	ct, nonce, err := c.Encrypt("private-key")
	if err != nil {
		t.Fatal(err)
	}
	got, err := c.Decrypt(ct, nonce)
	if err != nil {
		t.Fatal(err)
	}
	if got != "private-key" {
		t.Fatal("round trip mismatch")
	}
	if _, err := c.Decrypt(ct, []byte("bad")); err == nil {
		t.Fatal("bad nonce accepted")
	}
}

func TestCipherRejectsInvalidKeys(t *testing.T) {
	for name, key := range map[string][]byte{
		"nil":   nil,
		"short": make([]byte, 31),
		"long":  make([]byte, 33),
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := New(key); err == nil {
				t.Fatalf("New accepted %d-byte key", len(key))
			}
		})
	}
}

func TestCipherUsesFreshNonceAndAuthenticatesCiphertext(t *testing.T) {
	c, err := New([]byte(testKey))
	if err != nil {
		t.Fatal(err)
	}
	first, nonceA, err := c.Encrypt("same-secret")
	if err != nil {
		t.Fatal(err)
	}
	second, nonceB, err := c.Encrypt("same-secret")
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(nonceA, nonceB) {
		t.Fatal("encrypt reused a nonce")
	}
	if bytes.Equal(first, second) {
		t.Fatal("equal plaintexts produced identical ciphertexts")
	}

	tampered := append([]byte(nil), first...)
	tampered[len(tampered)-1] ^= 0x01
	if _, err := c.Decrypt(tampered, nonceA); err == nil {
		t.Fatal("tampered ciphertext was accepted")
	}
	if _, err := c.Decrypt(first, nonceB); err == nil {
		t.Fatal("ciphertext accepted under the wrong nonce")
	}
	if _, err := c.Decrypt([]byte("short"), nonceA); err == nil {
		t.Fatal("truncated ciphertext was accepted")
	}

	other, err := New([]byte("12345678901234567890123456789012"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := other.Decrypt(first, nonceA); err == nil {
		t.Fatal("ciphertext decrypted under a different key")
	}
}

func TestCipherEncryptsEmptyPlaintext(t *testing.T) {
	c, err := New([]byte(testKey))
	if err != nil {
		t.Fatal(err)
	}
	ct, nonce, err := c.Encrypt("")
	if err != nil {
		t.Fatal(err)
	}
	got, err := c.Decrypt(ct, nonce)
	if err != nil || got != "" {
		t.Fatalf("empty round trip = (%q, %v), want empty string", got, err)
	}
}

func TestCipherNilReceiverFailsClosed(t *testing.T) {
	var c *Cipher
	if _, _, err := c.Encrypt("value"); err == nil {
		t.Fatal("nil cipher encrypted")
	}
	if _, err := c.Decrypt([]byte("value"), make([]byte, 12)); err == nil {
		t.Fatal("nil cipher decrypted")
	}
}
