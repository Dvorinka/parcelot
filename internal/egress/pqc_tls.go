package egress

import (
	"crypto/tls"
	"fmt"
	"strings"
	"sync/atomic"
)

const (
	CryptoPolicyClassical       = "classical"
	CryptoPolicyHybridPreferred = "hybrid_preferred"
	CryptoPolicyHybridRequired  = "hybrid_required"
)

var activeCryptoPolicy atomic.Value

func init() {
	activeCryptoPolicy.Store(CryptoPolicyHybridPreferred)
}

// ParseCryptoPolicy validates and normalizes PARCELOT_CRYPTO_POLICY.
func ParseCryptoPolicy(raw string) (string, error) {
	v := strings.ToLower(strings.TrimSpace(raw))
	if v == "" {
		return CryptoPolicyHybridPreferred, nil
	}
	switch v {
	case CryptoPolicyClassical, CryptoPolicyHybridPreferred, CryptoPolicyHybridRequired:
		return v, nil
	default:
		return "", fmt.Errorf("crypto policy %q must be classical, hybrid_preferred, or hybrid_required", raw)
	}
}

// SetCryptoPolicy sets the process-wide outbound TLS crypto policy.
func SetCryptoPolicy(policy string) error {
	p, err := ParseCryptoPolicy(policy)
	if err != nil {
		return err
	}
	activeCryptoPolicy.Store(p)
	return nil
}

// CryptoPolicy returns the currently active outbound TLS crypto policy.
func CryptoPolicy() string {
	if v, ok := activeCryptoPolicy.Load().(string); ok && v != "" {
		return v
	}
	return CryptoPolicyHybridPreferred
}

// TLSConfigForPolicy returns a cloned *tls.Config configured for policy.
// hybrid_preferred advertises X25519MLKEM768 first with classical fallback;
// hybrid_required mandates TLS 1.3 and X25519MLKEM768 only.
func TLSConfigForPolicy(policy string, base *tls.Config) *tls.Config {
	p, err := ParseCryptoPolicy(policy)
	if err != nil {
		p = CryptoPolicyHybridPreferred
	}
	var cfg *tls.Config
	if base != nil {
		cfg = base.Clone()
	} else {
		cfg = &tls.Config{}
	}
	if cfg.MinVersion < tls.VersionTLS12 {
		cfg.MinVersion = tls.VersionTLS12
	}
	switch p {
	case CryptoPolicyClassical:
		cfg.CurvePreferences = []tls.CurveID{tls.X25519, tls.CurveP256, tls.CurveP384}
	case CryptoPolicyHybridRequired:
		cfg.MinVersion = tls.VersionTLS13
		cfg.CurvePreferences = []tls.CurveID{tls.X25519MLKEM768}
	default:
		cfg.CurvePreferences = []tls.CurveID{tls.X25519MLKEM768, tls.X25519, tls.CurveP256}
	}
	return cfg
}
