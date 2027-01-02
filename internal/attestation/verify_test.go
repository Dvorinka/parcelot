package attestation

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net/url"
	"strings"
	"testing"
	"time"
)

func testECDSAPair(t *testing.T) (*ecdsa.PrivateKey, string) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKIXPublicKey(&priv.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	return priv, string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
}

func testEd25519Pair(t *testing.T) (ed25519.PrivateKey, string) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	return priv, string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
}

func testCertChain(t *testing.T, identity string) (*ecdsa.PrivateKey, string, string) {
	t.Helper()
	now := time.Now().UTC()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Test Sigstore Root"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}
	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	u, _ := url.Parse(identity)
	leafTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: "builder"},
		URIs:         []*url.URL{u},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning},
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, caCert, &leafKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	caPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}))
	leafPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leafDER}))
	return leafKey, leafPEM, caPEM
}

func signDSSEECDSA(t *testing.T, priv *ecdsa.PrivateKey, payloadType string, payload []byte) []byte {
	t.Helper()
	sum := sha256.Sum256(dssePAE(payloadType, payload))
	sig, err := ecdsa.SignASN1(rand.Reader, priv, sum[:])
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(map[string]any{
		"payloadType": payloadType,
		"payload":     base64.StdEncoding.EncodeToString(payload),
		"signatures":  []map[string]string{{"sig": base64.StdEncoding.EncodeToString(sig)}},
	})
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestVerifyUnsignedAndCosignSignature(t *testing.T) {
	digest := "sha256:" + strings.Repeat("a", 64)
	if got := Verify(VerifyInput{SubjectDigest: digest}); got.Status != StatusUnsigned {
		t.Fatalf("unsigned status = %q, want %q", got.Status, StatusUnsigned)
	}

	priv, pubPEM := testECDSAPair(t)
	payload, _ := json.Marshal(map[string]any{
		"critical": map[string]any{
			"type":  "cosign container image signature",
			"image": map[string]any{"docker-manifest-digest": digest},
		},
	})
	sum := sha256.Sum256(payload)
	sig, err := ecdsa.SignASN1(rand.Reader, priv, sum[:])
	if err != nil {
		t.Fatal(err)
	}
	got := Verify(VerifyInput{
		SubjectRef:      "ghcr.io/example/app:1.0.0",
		SubjectDigest:   digest,
		CosignSignature: base64.StdEncoding.EncodeToString(sig),
		CosignPayload:   payload,
		PublicKeyPEM:    pubPEM,
	})
	if got.Status != StatusVerified || got.Kind != KindCosignSignature || got.KeyFingerprint == "" {
		t.Fatalf("cosign verify failed: %+v", got)
	}

	// Wrong digest fails closed.
	wrong := Verify(VerifyInput{
		SubjectDigest:   "sha256:" + strings.Repeat("b", 64),
		CosignSignature: base64.StdEncoding.EncodeToString(sig),
		CosignPayload:   payload,
		PublicKeyPEM:    pubPEM,
	})
	if wrong.Status != StatusInvalid {
		t.Fatalf("wrong digest status = %q, want invalid", wrong.Status)
	}

	// Tampered payload fails closed.
	tampered := append([]byte{}, payload...)
	tampered[0] = ' '
	bad := Verify(VerifyInput{
		SubjectDigest:   digest,
		CosignSignature: base64.StdEncoding.EncodeToString(sig),
		CosignPayload:   tampered,
		PublicKeyPEM:    pubPEM,
	})
	if bad.Status != StatusInvalid {
		t.Fatalf("tampered payload status = %q, want invalid", bad.Status)
	}
}

func TestVerifySigstoreBundleSLSAAndCertChain(t *testing.T) {
	hexDigest := strings.Repeat("c", 64)
	digest := "sha256:" + hexDigest
	identity := "https://github.com/example/repo/.github/workflows/release.yml@refs/tags/v1.0.0"
	leafKey, leafPEM, caPEM := testCertChain(t, identity)
	_, _, untrustedCAPEM := testCertChain(t, identity)

	stmt, _ := json.Marshal(map[string]any{
		"_type":         "https://in-toto.io/Statement/v1",
		"subject":       []map[string]any{{"name": "app", "digest": map[string]string{"sha256": hexDigest}}},
		"predicateType": "https://slsa.dev/provenance/v1",
		"predicate": map[string]any{
			"buildDefinition": map[string]any{"buildType": "https://actions.github.io/buildtypes/workflow/v1"},
			"runDetails":      map[string]any{"builder": map[string]any{"id": "https://github.com/actions/runner"}},
		},
	})
	envRaw := signDSSEECDSA(t, leafKey, "application/vnd.in-toto+json", stmt)
	var envMap map[string]any
	_ = json.Unmarshal(envRaw, &envMap)
	block, _ := pem.Decode([]byte(leafPEM))
	bundle, _ := json.Marshal(map[string]any{
		"mediaType": "application/vnd.dev.sigstore.bundle.v0.3+json",
		"verificationMaterial": map[string]any{
			"certificate": map[string]any{"rawBytes": base64.StdEncoding.EncodeToString(block.Bytes)},
		},
		"dsseEnvelope": envMap,
	})

	ok := Verify(VerifyInput{
		SubjectDigest:  digest,
		BundleJSON:     bundle,
		TrustedRootPEM: caPEM,
	})
	if ok.Status != StatusVerified || ok.Kind != KindSLSAProvenance {
		t.Fatalf("expected verified SLSA provenance, got %+v", ok)
	}
	if ok.SignerIdentity != identity || ok.BuilderID != "https://github.com/actions/runner" {
		t.Fatalf("unexpected identity/builder: %+v", ok)
	}

	// Without trusted root, embedded cert is unverified (never silently trusted).
	unpinned := Verify(VerifyInput{SubjectDigest: digest, BundleJSON: bundle})
	if unpinned.Status != StatusUnverified {
		t.Fatalf("unpinned cert status = %q, want unverified", unpinned.Status)
	}

	// Untrusted CA fails closed.
	untrusted := Verify(VerifyInput{SubjectDigest: digest, BundleJSON: bundle, TrustedRootPEM: untrustedCAPEM})
	if untrusted.Status != StatusInvalid {
		t.Fatalf("untrusted CA status = %q, want invalid", untrusted.Status)
	}
}

func TestVerifyEd25519SBOMAttestation(t *testing.T) {
	hexDigest := strings.Repeat("d", 64)
	digest := "sha256:" + hexDigest
	priv, pubPEM := testEd25519Pair(t)
	stmt, _ := json.Marshal(map[string]any{
		"_type":         "https://in-toto.io/Statement/v0.1",
		"subject":       []map[string]any{{"name": "app", "digest": map[string]string{"sha256": hexDigest}}},
		"predicateType": "https://cyclonedx.org/bom",
		"predicate":     map[string]any{"components": []map[string]any{{"name": "a"}, {"name": "b"}}},
	})
	pt := "application/vnd.in-toto+json"
	sig := ed25519.Sign(priv, dssePAE(pt, stmt))
	envRaw, _ := json.Marshal(map[string]any{
		"payloadType": pt,
		"payload":     base64.StdEncoding.EncodeToString(stmt),
		"signatures":  []map[string]string{{"sig": base64.StdEncoding.EncodeToString(sig)}},
	})
	got := Verify(VerifyInput{SubjectDigest: digest, DSSEEnvelopeJSON: envRaw, PublicKeyPEM: pubPEM})
	if got.Status != StatusVerified || got.Kind != KindSBOMAttestation {
		t.Fatalf("ed25519 sbom attestation failed: %+v", got)
	}
	if got.Evidence["component_count"] != 2 {
		t.Fatalf("component_count = %v, want 2", got.Evidence["component_count"])
	}
}
