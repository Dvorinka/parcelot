// Package attestation verifies Sigstore bundles, DSSE in-toto statements
// (SLSA provenance and CycloneDX/SPDX SBOM attestations), and Cosign simple
// signatures using the Go standard library only. It performs zero network
// calls so verification works unchanged in air-gapped deployments.
package attestation

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"
)

const (
	StatusVerified   = "verified"
	StatusUnverified = "unverified"
	StatusInvalid    = "invalid"
	StatusUnsigned   = "unsigned"

	KindCosignSignature = "cosign_signature"
	KindSLSAProvenance  = "slsa_provenance"
	KindSBOMAttestation = "sbom_attestation"

	MaxPayloadBytes = 8 << 20
)

// VerifyInput carries an artifact digest and optional attestation material.
// At least one of BundleJSON, DSSEEnvelopeJSON, or CosignSignature+CosignPayload
// is needed to verify; omitting all yields StatusUnsigned.
type VerifyInput struct {
	SubjectRef       string
	SubjectDigest    string // sha256:<64 hex>
	BundleJSON       []byte
	DSSEEnvelopeJSON []byte
	CosignSignature  string // base64
	CosignPayload    []byte
	PublicKeyPEM     string
	CertificatePEM   string
	TrustedRootPEM   string
	Now              time.Time
}

// VerificationResult is the deterministic outcome stored on artifact_attestations.
type VerificationResult struct {
	Status         string         `json:"status"` // verified | unverified | invalid | unsigned
	Kind           string         `json:"kind"`   // cosign_signature | slsa_provenance | sbom_attestation
	PredicateType  string         `json:"predicate_type,omitempty"`
	SubjectDigest  string         `json:"subject_digest"`
	BuilderID      string         `json:"builder_id,omitempty"`
	SignerIdentity string         `json:"signer_identity,omitempty"`
	KeyFingerprint string         `json:"key_fingerprint,omitempty"`
	BundleSHA256   string         `json:"bundle_sha256,omitempty"`
	Evidence       map[string]any `json:"evidence,omitempty"`
	Errors         []string       `json:"errors,omitempty"`
}

type sigstoreBundle struct {
	MediaType            string `json:"mediaType"`
	VerificationMaterial struct {
		X509CertificateChain *struct {
			Certificates []struct {
				RawBytes string `json:"rawBytes"`
			} `json:"certificates"`
		} `json:"x509CertificateChain"`
		Certificate *struct {
			RawBytes string `json:"rawBytes"`
		} `json:"certificate"`
	} `json:"verificationMaterial"`
	DSSEEnvelope     *dsseEnvelope `json:"dsseEnvelope"`
	MessageSignature *struct {
		MessageDigest *struct {
			Algorithm string `json:"algorithm"`
			Digest    string `json:"digest"`
		} `json:"messageDigest"`
		Signature string `json:"signature"`
	} `json:"messageSignature"`
}

type dsseEnvelope struct {
	PayloadType string `json:"payloadType"`
	Payload     string `json:"payload"`
	Signatures  []struct {
		KeyID string `json:"keyid"`
		Sig   string `json:"sig"`
	} `json:"signatures"`
}

type inTotoStatement struct {
	Type    string `json:"_type"`
	Subject []struct {
		Name   string            `json:"name"`
		Digest map[string]string `json:"digest"`
	} `json:"subject"`
	PredicateType string         `json:"predicateType"`
	Predicate     map[string]any `json:"predicate"`
}

type cosignSimpleSigning struct {
	Critical struct {
		Image struct {
			DockerManifestDigest string `json:"docker-manifest-digest"`
		} `json:"image"`
		Type string `json:"type"`
	} `json:"critical"`
}

// Verify checks attestation material offline and fails closed on tampering,
// subject digest mismatch, expired/untrusted certificates, or invalid keys.
func Verify(in VerifyInput) VerificationResult {
	digest := strings.ToLower(strings.TrimSpace(in.SubjectDigest))
	now := in.Now
	if now.IsZero() {
		now = time.Now().UTC()
	}
	res := VerificationResult{
		Status:        StatusUnsigned,
		Kind:          KindCosignSignature,
		SubjectDigest: digest,
		Evidence:      map[string]any{},
	}
	if !isValidSHA256Digest(digest) {
		res.Status = StatusInvalid
		res.Errors = append(res.Errors, "subject_digest must match sha256:<64 hex>")
		return res
	}
	wantHex := strings.TrimPrefix(digest, "sha256:")

	if len(in.BundleJSON) > MaxPayloadBytes || len(in.DSSEEnvelopeJSON) > MaxPayloadBytes || len(in.CosignPayload) > MaxPayloadBytes {
		res.Status = StatusInvalid
		res.Errors = append(res.Errors, "attestation material exceeds maximum size")
		return res
	}

	var env *dsseEnvelope
	var certChain []*x509.Certificate
	var rawCosignSig []byte
	var rawCosignPayload []byte
	hasMaterial := false

	switch {
	case len(strings.TrimSpace(string(in.BundleJSON))) > 0:
		hasMaterial = true
		res.BundleSHA256 = sha256Hex(in.BundleJSON)
		var b sigstoreBundle
		if err := json.Unmarshal(in.BundleJSON, &b); err != nil {
			return failResult(res, "decode sigstore bundle: "+err.Error())
		}
		if b.MediaType != "" {
			res.Evidence["bundle_media_type"] = b.MediaType
		}
		if b.VerificationMaterial.Certificate != nil && strings.TrimSpace(b.VerificationMaterial.Certificate.RawBytes) != "" {
			c, err := parseBase64Cert(b.VerificationMaterial.Certificate.RawBytes)
			if err != nil {
				return failResult(res, "invalid bundle certificate: "+err.Error())
			}
			certChain = append(certChain, c)
		}
		if b.VerificationMaterial.X509CertificateChain != nil {
			for _, entry := range b.VerificationMaterial.X509CertificateChain.Certificates {
				if strings.TrimSpace(entry.RawBytes) == "" {
					continue
				}
				c, err := parseBase64Cert(entry.RawBytes)
				if err != nil {
					return failResult(res, "invalid bundle certificate chain entry: "+err.Error())
				}
				certChain = append(certChain, c)
			}
		}
		if b.DSSEEnvelope != nil {
			env = b.DSSEEnvelope
		} else if b.MessageSignature != nil {
			sig, err := base64.StdEncoding.DecodeString(strings.TrimSpace(b.MessageSignature.Signature))
			if err != nil || len(sig) == 0 {
				return failResult(res, "invalid bundle messageSignature encoding")
			}
			rawCosignSig = sig
			rawCosignPayload = in.CosignPayload
			if len(rawCosignPayload) == 0 && b.MessageSignature.MessageDigest != nil && b.MessageSignature.MessageDigest.Digest != "" {
				return failResult(res, "bundle messageSignature requires cosign_payload bytes to verify digest and signature")
			}
		} else {
			return failResult(res, "sigstore bundle contains neither dsseEnvelope nor messageSignature")
		}

	case len(strings.TrimSpace(string(in.DSSEEnvelopeJSON))) > 0:
		hasMaterial = true
		res.BundleSHA256 = sha256Hex(in.DSSEEnvelopeJSON)
		var parsed dsseEnvelope
		if err := json.Unmarshal(in.DSSEEnvelopeJSON, &parsed); err != nil {
			return failResult(res, "decode dsse envelope: "+err.Error())
		}
		env = &parsed

	case strings.TrimSpace(in.CosignSignature) != "" || len(in.CosignPayload) > 0:
		hasMaterial = true
		sig, err := base64.StdEncoding.DecodeString(strings.TrimSpace(in.CosignSignature))
		if err != nil || len(sig) == 0 {
			return failResult(res, "invalid base64 cosign_signature")
		}
		if len(in.CosignPayload) == 0 {
			return failResult(res, "cosign_payload is required with cosign_signature")
		}
		rawCosignSig = sig
		rawCosignPayload = in.CosignPayload
		res.BundleSHA256 = sha256Hex(append(append([]byte{}, in.CosignPayload...), sig...))
	}

	if !hasMaterial {
		return res
	}

	if strings.TrimSpace(in.CertificatePEM) != "" {
		parsedCerts, err := parsePEMCerts(in.CertificatePEM)
		if err != nil {
			return failResult(res, "invalid certificate_pem: "+err.Error())
		}
		certChain = append(parsedCerts, certChain...)
	}

	// Resolve signing key and trust decision.
	var pubKey crypto.PublicKey
	trustAnchored := false
	if strings.TrimSpace(in.PublicKeyPEM) != "" {
		k, err := parsePublicKeyPEM(in.PublicKeyPEM)
		if err != nil {
			return failResult(res, "invalid public_key_pem: "+err.Error())
		}
		pubKey = k
		trustAnchored = true
		if len(certChain) > 0 {
			res.SignerIdentity = extractSignerIdentity(certChain[0])
		}
	} else if len(certChain) > 0 {
		leaf := certChain[0]
		pubKey = leaf.PublicKey
		res.SignerIdentity = extractSignerIdentity(leaf)
		if strings.TrimSpace(in.TrustedRootPEM) != "" {
			if err := verifyCertChain(certChain, in.TrustedRootPEM, now); err != nil {
				return failResult(res, "certificate chain verification failed: "+err.Error())
			}
			trustAnchored = true
			res.Evidence["trust_anchor"] = "x509_root"
		}
	} else {
		res.Status = StatusUnverified
		res.Errors = append(res.Errors, "no public_key_pem or certificate supplied to verify signature")
		return res
	}

	fp, err := keyFingerprint(pubKey)
	if err == nil {
		res.KeyFingerprint = fp
	}

	if env != nil {
		payloadBytes, err := base64.StdEncoding.DecodeString(strings.TrimSpace(env.Payload))
		if err != nil {
			return failResult(res, "decode dsse payload: "+err.Error())
		}
		if len(payloadBytes) > MaxPayloadBytes {
			return failResult(res, "dsse payload exceeds maximum size")
		}
		if len(env.Signatures) == 0 {
			return failResult(res, "dsse envelope has no signatures")
		}
		pae := dssePAE(env.PayloadType, payloadBytes)
		matchedSig := false
		for _, s := range env.Signatures {
			sigBytes, err := base64.StdEncoding.DecodeString(strings.TrimSpace(s.Sig))
			if err != nil {
				continue
			}
			if verifySignature(pubKey, pae, sigBytes) == nil {
				matchedSig = true
				break
			}
		}
		if !matchedSig {
			return failResult(res, "dsse signature verification failed")
		}
		res.Evidence["payload_type"] = env.PayloadType
		if err := inspectInToto(payloadBytes, wantHex, &res); err != nil {
			return failResult(res, err.Error())
		}
	} else {
		if err := verifySignature(pubKey, rawCosignPayload, rawCosignSig); err != nil {
			return failResult(res, "cosign signature verification failed: "+err.Error())
		}
		var cs cosignSimpleSigning
		if err := json.Unmarshal(rawCosignPayload, &cs); err != nil {
			return failResult(res, "decode cosign payload: "+err.Error())
		}
		payloadDigest := strings.ToLower(strings.TrimSpace(cs.Critical.Image.DockerManifestDigest))
		if payloadDigest != digest {
			return failResult(res, fmt.Sprintf("cosign payload digest %q does not match subject %q", payloadDigest, digest))
		}
		res.Kind = KindCosignSignature
		res.PredicateType = cs.Critical.Type
		res.Evidence["docker_manifest_digest"] = payloadDigest
	}

	if trustAnchored {
		res.Status = StatusVerified
		if strings.TrimSpace(in.PublicKeyPEM) != "" {
			res.Evidence["trust_anchor"] = "pinned_public_key"
		}
	} else {
		res.Status = StatusUnverified
		res.Errors = append(res.Errors, "signature matched embedded certificate, but no trusted_root_pem was provided")
	}
	if in.SubjectRef != "" {
		res.Evidence["subject_ref"] = in.SubjectRef
	}
	return res
}

func failResult(res VerificationResult, msg string) VerificationResult {
	res.Status = StatusInvalid
	res.Errors = append(res.Errors, msg)
	return res
}

func inspectInToto(payload []byte, wantHex string, res *VerificationResult) error {
	var stmt inTotoStatement
	if err := json.Unmarshal(payload, &stmt); err != nil {
		return fmt.Errorf("decode in-toto statement: %w", err)
	}
	if !strings.HasPrefix(stmt.Type, "https://in-toto.io/Statement/") {
		return fmt.Errorf("unsupported statement _type %q", stmt.Type)
	}
	subjectMatched := false
	for _, sub := range stmt.Subject {
		got := strings.ToLower(strings.TrimSpace(sub.Digest["sha256"]))
		if got == wantHex {
			subjectMatched = true
			break
		}
	}
	if !subjectMatched {
		return errors.New("in-toto statement subjects do not match subject_digest")
	}
	res.PredicateType = stmt.PredicateType
	switch {
	case strings.HasPrefix(stmt.PredicateType, "https://slsa.dev/provenance/"):
		res.Kind = KindSLSAProvenance
		if builder, ok := stmt.Predicate["builder"].(map[string]any); ok {
			if id, _ := builder["id"].(string); id != "" {
				res.BuilderID = id
			}
		}
		if rd, ok := stmt.Predicate["runDetails"].(map[string]any); ok {
			if builder, ok := rd["builder"].(map[string]any); ok {
				if id, _ := builder["id"].(string); id != "" {
					res.BuilderID = id
				}
			}
		}
		if bt, _ := stmt.Predicate["buildType"].(string); bt != "" {
			res.Evidence["build_type"] = bt
		}
		if bd, ok := stmt.Predicate["buildDefinition"].(map[string]any); ok {
			if bt, _ := bd["buildType"].(string); bt != "" {
				res.Evidence["build_type"] = bt
			}
		}
	case strings.HasPrefix(stmt.PredicateType, "https://cyclonedx.org/bom"):
		res.Kind = KindSBOMAttestation
		res.Evidence["sbom_format"] = "cyclonedx"
		if comps, ok := stmt.Predicate["components"].([]any); ok {
			res.Evidence["component_count"] = len(comps)
		}
	case strings.HasPrefix(stmt.PredicateType, "https://spdx.dev/Document"):
		res.Kind = KindSBOMAttestation
		res.Evidence["sbom_format"] = "spdx"
		if pkgs, ok := stmt.Predicate["packages"].([]any); ok {
			res.Evidence["component_count"] = len(pkgs)
		}
	default:
		res.Kind = KindSLSAProvenance
	}
	return nil
}

// dssePAE implements the DSSE v1 Pre-Authentication Encoding specification.
func dssePAE(payloadType string, payload []byte) []byte {
	header := "DSSEv1 " + strconv.Itoa(len(payloadType)) + " " + payloadType + " " + strconv.Itoa(len(payload)) + " "
	out := make([]byte, 0, len(header)+len(payload))
	out = append(out, header...)
	out = append(out, payload...)
	return out
}

func verifySignature(pub crypto.PublicKey, msg, sig []byte) error {
	switch k := pub.(type) {
	case *ecdsa.PublicKey:
		sum := sha256.Sum256(msg)
		if !ecdsa.VerifyASN1(k, sum[:], sig) {
			return errors.New("ecdsa signature mismatch")
		}
		return nil
	case ed25519.PublicKey:
		if len(sig) != ed25519.SignatureSize || !ed25519.Verify(k, msg, sig) {
			return errors.New("ed25519 signature mismatch")
		}
		return nil
	case *rsa.PublicKey:
		sum := sha256.Sum256(msg)
		if err := rsa.VerifyPKCS1v15(k, crypto.SHA256, sum[:], sig); err == nil {
			return nil
		}
		if err := rsa.VerifyPSS(k, crypto.SHA256, sum[:], sig, nil); err == nil {
			return nil
		}
		return errors.New("rsa signature mismatch")
	default:
		return fmt.Errorf("unsupported public key type %T", pub)
	}
}

func parsePublicKeyPEM(raw string) (crypto.PublicKey, error) {
	block, _ := pem.Decode([]byte(strings.TrimSpace(raw)))
	if block == nil {
		return nil, errors.New("missing PEM block")
	}
	if cert, err := x509.ParseCertificate(block.Bytes); err == nil {
		return cert.PublicKey, nil
	}
	return x509.ParsePKIXPublicKey(block.Bytes)
}

func parsePEMCerts(raw string) ([]*x509.Certificate, error) {
	rest := []byte(strings.TrimSpace(raw))
	var certs []*x509.Certificate
	for len(rest) > 0 {
		block, remaining := pem.Decode(rest)
		if block == nil {
			break
		}
		rest = remaining
		if block.Type != "CERTIFICATE" {
			continue
		}
		c, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, err
		}
		certs = append(certs, c)
	}
	if len(certs) == 0 {
		return nil, errors.New("no CERTIFICATE PEM blocks found")
	}
	return certs, nil
}

func parseBase64Cert(b64 string) (*x509.Certificate, error) {
	der, err := base64.StdEncoding.DecodeString(strings.TrimSpace(b64))
	if err != nil {
		return nil, err
	}
	return x509.ParseCertificate(der)
}

func verifyCertChain(chain []*x509.Certificate, trustedRootPEM string, now time.Time) error {
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM([]byte(trustedRootPEM)) {
		return errors.New("trusted_root_pem contains no valid CA certificates")
	}
	intermediates := x509.NewCertPool()
	for _, c := range chain[1:] {
		intermediates.AddCert(c)
	}
	_, err := chain[0].Verify(x509.VerifyOptions{
		Roots:         roots,
		Intermediates: intermediates,
		CurrentTime:   now,
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageAny},
	})
	return err
}

func extractSignerIdentity(cert *x509.Certificate) string {
	if len(cert.URIs) > 0 {
		return cert.URIs[0].String()
	}
	if len(cert.EmailAddresses) > 0 {
		return cert.EmailAddresses[0]
	}
	return cert.Subject.CommonName
}

func keyFingerprint(pub crypto.PublicKey) (string, error) {
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return "", err
	}
	return sha256Hex(der), nil
}

func sha256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func isValidSHA256Digest(d string) bool {
	if !strings.HasPrefix(d, "sha256:") || len(d) != 71 {
		return false
	}
	_, err := hex.DecodeString(d[7:])
	return err == nil
}
