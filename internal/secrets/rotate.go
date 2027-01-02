package secrets

import "fmt"

// RotateCipher decrypts a sealed value with oldCipher and re-encrypts it under newCipher (P30-08).
func RotateCipher(oldCipher, newCipher *Cipher, ciphertext, nonce []byte) (newCiphertext, newNonce []byte, err error) {
	if oldCipher == nil || newCipher == nil {
		return nil, nil, fmt.Errorf("rotate secret: both old and new ciphers are required")
	}
	plain, err := oldCipher.Decrypt(ciphertext, nonce)
	if err != nil {
		return nil, nil, fmt.Errorf("rotate secret decrypt: %w", err)
	}
	return newCipher.Encrypt(plain)
}
