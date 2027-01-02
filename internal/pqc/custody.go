package pqc

import (
	"context"
	"errors"

	"github.com/dvorinka/parcelot/internal/secrets"
)

// CustodyHealth reports runtime status of a key custody backend.
type CustodyHealth struct {
	ID            string `json:"id"`
	Mode          string `json:"mode"`
	Healthy       bool   `json:"healthy"`
	HardwareBound bool   `json:"hardware_bound"`
	Detail        string `json:"detail"`
}

// KeyCustodyProvider abstracts sealing/opening key material behind local
// AES-256-GCM encryption or an external HSM/PKCS#11/KMS adapter.
type KeyCustodyProvider interface {
	ID() string
	Mode() string
	Seal(ctx context.Context, plaintext string) (ciphertext, nonce []byte, err error)
	Open(ctx context.Context, ciphertext, nonce []byte) (string, error)
	Health(ctx context.Context) CustodyHealth
}

// LocalSealedCustody wraps Parcelot's local AES-256-GCM secrets.Cipher.
type LocalSealedCustody struct {
	cipher *secrets.Cipher
}

// NewLocalSealedCustody constructs a local software-sealed custody provider.
func NewLocalSealedCustody(cipher *secrets.Cipher) *LocalSealedCustody {
	return &LocalSealedCustody{cipher: cipher}
}

func (l *LocalSealedCustody) ID() string   { return "local-sealed" }
func (l *LocalSealedCustody) Mode() string { return "software_aes_256_gcm" }

func (l *LocalSealedCustody) Seal(_ context.Context, plaintext string) ([]byte, []byte, error) {
	if l == nil || l.cipher == nil {
		return nil, nil, errors.New("local secret cipher is not configured")
	}
	return l.cipher.Encrypt(plaintext)
}

func (l *LocalSealedCustody) Open(_ context.Context, ciphertext, nonce []byte) (string, error) {
	if l == nil || l.cipher == nil {
		return "", errors.New("local secret cipher is not configured")
	}
	return l.cipher.Decrypt(ciphertext, nonce)
}

func (l *LocalSealedCustody) Health(_ context.Context) CustodyHealth {
	ok := l != nil && l.cipher != nil
	detail := "AES-256-GCM local cipher ready (software custody; attach external HSM/PKCS#11 adapter for hardware-bound keys)"
	if !ok {
		detail = "PARCELOT_SECRET_KEY cipher unavailable"
	}
	return CustodyHealth{
		ID:            l.ID(),
		Mode:          l.Mode(),
		Healthy:       ok,
		HardwareBound: false,
		Detail:        detail,
	}
}
