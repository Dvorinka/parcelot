package pqc

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"time"
)

const HybridSignatureSchema = "parcelot.hybridsig.v1"

var (
	ErrHybridDowngrade = errors.New("hybrid signature downgrade rejected")
	ErrHybridInvalid   = errors.New("hybrid signature verification failed")
)

// PQCSigner binds a secondary post-quantum signature algorithm (for example
// NIST FIPS 204 ML-DSA-65 via an external provider or HSM). Go's standard
// library ships FIPS 203 crypto/mlkem, while FIPS 204 ML-DSA is injected
// through this interface until stdlib support lands.
type PQCSigner interface {
	Algorithm() string
	PublicKeyBytes() []byte
	Sign(message []byte) ([]byte, error)
}

// PQCVerifier verifies the secondary post-quantum signature in a HybridSignature.
type PQCVerifier interface {
	Algorithm() string
	Verify(publicKey, message, signature []byte) bool
}

// HybridSignature carries both a classical Ed25519 signature and an optional
// secondary post-quantum signature bound over the exact same domain-separated digest.
type HybridSignature struct {
	Schema       string    `json:"schema"`
	SignedAt     time.Time `json:"signed_at"`
	MessageSHA   string    `json:"message_sha256_b64"`
	ClassicalAlg string    `json:"classical_alg"`
	ClassicalPub string    `json:"classical_pub_b64"`
	ClassicalSig string    `json:"classical_sig_b64"`
	PQCAlg       string    `json:"pqc_alg,omitempty"`
	PQCPub       string    `json:"pqc_pub_b64,omitempty"`
	PQCSig       string    `json:"pqc_sig_b64,omitempty"`
}

func hybridSigningInput(payload []byte, signedAt time.Time, pqcAlg string) []byte {
	h := sha256.New()
	_, _ = io.WriteString(h, HybridSignatureSchema+"\n")
	_, _ = io.WriteString(h, signedAt.UTC().Format(time.RFC3339Nano)+"\n")
	_, _ = io.WriteString(h, pqcAlg+"\n")
	_, _ = h.Write(payload)
	return h.Sum(nil)
}

// SignHybrid signs payload with Ed25519 and, when pqcSigner is non-nil, binds a
// secondary post-quantum signature over the identical domain-separated digest.
func SignHybrid(payload []byte, classicalPriv ed25519.PrivateKey, pqcSigner PQCSigner, now time.Time) (HybridSignature, error) {
	if len(classicalPriv) != ed25519.PrivateKeySize {
		return HybridSignature{}, fmt.Errorf("%w: invalid Ed25519 private key", ErrHybridInvalid)
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	now = now.UTC()
	pqcAlg := ""
	if pqcSigner != nil {
		pqcAlg = pqcSigner.Algorithm()
		if pqcAlg == "" {
			return HybridSignature{}, fmt.Errorf("%w: empty PQC signer algorithm", ErrHybridInvalid)
		}
	}
	digest := hybridSigningInput(payload, now, pqcAlg)
	msgHash := sha256.Sum256(payload)
	pub := classicalPriv.Public().(ed25519.PublicKey)

	hs := HybridSignature{
		Schema:       HybridSignatureSchema,
		SignedAt:     now,
		MessageSHA:   base64.StdEncoding.EncodeToString(msgHash[:]),
		ClassicalAlg: "Ed25519",
		ClassicalPub: base64.StdEncoding.EncodeToString(pub),
		ClassicalSig: base64.StdEncoding.EncodeToString(ed25519.Sign(classicalPriv, digest)),
	}
	if pqcSigner != nil {
		pqcSig, err := pqcSigner.Sign(digest)
		if err != nil {
			return HybridSignature{}, fmt.Errorf("pqc sign: %w", err)
		}
		hs.PQCAlg = pqcAlg
		hs.PQCPub = base64.StdEncoding.EncodeToString(pqcSigner.PublicKeyBytes())
		hs.PQCSig = base64.StdEncoding.EncodeToString(pqcSig)
	}
	return hs, nil
}

// VerifyHybrid verifies payload against hs. When requireHybrid is true, any
// classical-only signature is rejected with ErrHybridDowngrade.
func VerifyHybrid(payload []byte, hs HybridSignature, classicalPub ed25519.PublicKey, pqcVerifier PQCVerifier, requireHybrid bool) error {
	if hs.Schema != HybridSignatureSchema {
		return fmt.Errorf("%w: unexpected schema %q", ErrHybridInvalid, hs.Schema)
	}
	if hs.ClassicalAlg != "Ed25519" {
		return fmt.Errorf("%w: unsupported classical algorithm %q", ErrHybridInvalid, hs.ClassicalAlg)
	}
	if requireHybrid && (hs.PQCAlg == "" || hs.PQCSig == "" || hs.PQCPub == "") {
		return fmt.Errorf("%w: missing post-quantum signature component", ErrHybridDowngrade)
	}
	if len(classicalPub) != ed25519.PublicKeySize {
		return fmt.Errorf("%w: invalid Ed25519 public key", ErrHybridInvalid)
	}
	msgHash := sha256.Sum256(payload)
	if hs.MessageSHA != base64.StdEncoding.EncodeToString(msgHash[:]) {
		return fmt.Errorf("%w: payload digest mismatch", ErrHybridInvalid)
	}
	rawSig, err := base64.StdEncoding.DecodeString(hs.ClassicalSig)
	if err != nil {
		return fmt.Errorf("%w: bad classical signature encoding", ErrHybridInvalid)
	}
	digest := hybridSigningInput(payload, hs.SignedAt, hs.PQCAlg)
	if !ed25519.Verify(classicalPub, digest, rawSig) {
		return fmt.Errorf("%w: classical Ed25519 verification failed", ErrHybridInvalid)
	}
	if hs.PQCAlg != "" || requireHybrid {
		if pqcVerifier == nil {
			return fmt.Errorf("%w: no PQC verifier configured for %q", ErrHybridDowngrade, hs.PQCAlg)
		}
		if pqcVerifier.Algorithm() != hs.PQCAlg {
			return fmt.Errorf("%w: verifier algorithm %q does not match %q", ErrHybridDowngrade, pqcVerifier.Algorithm(), hs.PQCAlg)
		}
		pubBytes, err := base64.StdEncoding.DecodeString(hs.PQCPub)
		if err != nil {
			return fmt.Errorf("%w: bad PQC public key encoding", ErrHybridInvalid)
		}
		sigBytes, err := base64.StdEncoding.DecodeString(hs.PQCSig)
		if err != nil {
			return fmt.Errorf("%w: bad PQC signature encoding", ErrHybridInvalid)
		}
		if !pqcVerifier.Verify(pubBytes, digest, sigBytes) {
			return fmt.Errorf("%w: PQC verification failed", ErrHybridInvalid)
		}
	}
	return nil
}
