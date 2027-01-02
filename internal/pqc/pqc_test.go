package pqc

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"strings"
	"testing"
	"time"
)

func TestEnvelopeRoundTripTamperAndWrongKey(t *testing.T) {
	kp, err := GenerateRecipientKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	otherKP, err := GenerateRecipientKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	otherPub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	msg := []byte("parcelot post-quantum sealed payload")
	env, err := Seal(msg, kp.Encap, priv, time.Date(2027, 1, 2, 0, 0, 0, 0, time.UTC))
	if err != nil {
		t.Fatalf("Seal: %v", err)
	}
	got, err := Open(env, kp.Decap, pub)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	if !bytes.Equal(got, msg) {
		t.Fatalf("plaintext mismatch: %q != %q", got, msg)
	}

	// Wrong signer must fail signature verification.
	if _, err := Open(env, kp.Decap, otherPub); !errors.Is(err, ErrSignatureInvalid) {
		t.Fatalf("expected ErrSignatureInvalid, got %v", err)
	}

	// Tampering ciphertext must fail signature verification.
	bad := env
	bad.Ciphertext = "AAAA" + bad.Ciphertext[4:]
	if _, err := Open(bad, kp.Decap, pub); !errors.Is(err, ErrSignatureInvalid) {
		t.Fatalf("expected tampered envelope to fail signature, got %v", err)
	}

	// Wrong recipient key must fail decryption (ML-KEM implicit rejection -> GCM auth fail).
	if _, err := Open(env, otherKP.Decap, pub); !errors.Is(err, ErrDecryptFailed) {
		t.Fatalf("expected ErrDecryptFailed for wrong ML-KEM key, got %v", err)
	}
}

func TestCBOMScanCycloneDXHNDLAndPlanner(t *testing.T) {
	eckey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "pqc.example.org"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &eckey.PublicKey, eckey)
	if err != nil {
		t.Fatal(err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})

	doc := ScanFiles("demo-repo", map[string][]byte{
		"certs/server.pem": certPEM,
		"crypto.go":        []byte("import \"crypto/md5\"\nimport \"crypto/mlkem\"\nconst cipher = \"AES-128-GCM\"\nconst safe = \"AES-256-GCM\"\n"),
	}, time.Date(2027, 1, 2, 0, 0, 0, 0, time.UTC))

	if doc.Summary.WeakClassical != 1 || doc.Summary.QuantumVulnerableShor != 1 || doc.Summary.GroverReduced != 1 || doc.Summary.QuantumSafe != 2 {
		t.Fatalf("unexpected CBOM summary: %+v assets=%+v", doc.Summary, doc.Assets)
	}

	cdx := ToCycloneDX16(doc)
	if cdx.BOMFormat != "CycloneDX" || cdx.SpecVersion != "1.6" || len(cdx.Components) != len(doc.Assets) {
		t.Fatalf("unexpected CycloneDX 1.6 BOM: %+v", cdx)
	}

	hndl := EvaluateHNDL(HNDLInput{DataShelfLifeYears: 7, MigrationYears: 5, CRQCHorizonYears: 10})
	if !hndl.Primary.AtRisk || hndl.Primary.Urgency != "immediate" || !strings.Contains(hndl.Disclaimer, "unknown") {
		t.Fatalf("unexpected HNDL result: %+v", hndl)
	}

	plan := BuildMigrationPlan(doc)
	if len(plan.Steps) != len(doc.Assets) || plan.Steps[0].Priority != 1 || !strings.Contains(plan.Disclaimer, "not legal advice") {
		t.Fatalf("unexpected migration plan: %+v", plan)
	}
}
