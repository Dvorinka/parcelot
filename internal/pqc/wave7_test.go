package pqc

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/dvorinka/parcelot/internal/egress"
	"github.com/dvorinka/parcelot/internal/secrets"
)

type mockPQCSigner struct {
	priv ed25519.PrivateKey
	pub  ed25519.PublicKey
}

func (m mockPQCSigner) Algorithm() string      { return "MOCK-ML-DSA-65" }
func (m mockPQCSigner) PublicKeyBytes() []byte { return m.pub }
func (m mockPQCSigner) Sign(msg []byte) ([]byte, error) {
	return ed25519.Sign(m.priv, msg), nil
}
func (m mockPQCSigner) Verify(pub, msg, sig []byte) bool {
	if len(pub) != ed25519.PublicKeySize {
		return false
	}
	return ed25519.Verify(ed25519.PublicKey(pub), msg, sig)
}

func TestHybridSignVerifyAndDowngradeRejection(t *testing.T) {
	cPub, cPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pPub, pPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	mock := mockPQCSigner{priv: pPriv, pub: pPub}
	payload := []byte("parcelot-bundle-payload")

	hs, err := SignHybrid(payload, cPriv, mock, time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifyHybrid(payload, hs, cPub, mock, true); err != nil {
		t.Fatalf("expected valid hybrid sig, got %v", err)
	}
	if err := VerifyHybrid([]byte("tampered"), hs, cPub, mock, true); err == nil {
		t.Fatal("expected tampered payload rejected")
	}

	classicalOnly, err := SignHybrid(payload, cPriv, nil, time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifyHybrid(payload, classicalOnly, cPub, mock, true); err == nil {
		t.Fatal("expected ErrHybridDowngrade when requireHybrid=true")
	}
	if err := VerifyHybrid(payload, classicalOnly, cPub, nil, false); err != nil {
		t.Fatalf("expected classical-only accepted when requireHybrid=false, got %v", err)
	}
}

type mockHSMCustody struct {
	local *LocalSealedCustody
}

func (m mockHSMCustody) ID() string   { return "mock-pkcs11" }
func (m mockHSMCustody) Mode() string { return "pkcs11_mock" }
func (m mockHSMCustody) Seal(ctx context.Context, p string) ([]byte, []byte, error) {
	return m.local.Seal(ctx, p)
}
func (m mockHSMCustody) Open(ctx context.Context, c, n []byte) (string, error) {
	return m.local.Open(ctx, c, n)
}
func (m mockHSMCustody) Health(_ context.Context) CustodyHealth {
	return CustodyHealth{ID: m.ID(), Mode: m.Mode(), Healthy: true, HardwareBound: true, Detail: "mock slot online"}
}

func TestKeyCustodyLocalAndMockHSM(t *testing.T) {
	c, err := secrets.New([]byte("01234567890123456789012345678901"))
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range []KeyCustodyProvider{NewLocalSealedCustody(c), mockHSMCustody{local: NewLocalSealedCustody(c)}} {
		ct, nonce, err := p.Seal(context.Background(), "top-secret-key")
		if err != nil {
			t.Fatalf("%s seal: %v", p.ID(), err)
		}
		got, err := p.Open(context.Background(), ct, nonce)
		if err != nil || got != "top-secret-key" {
			t.Fatalf("%s open = %q, %v", p.ID(), got, err)
		}
		if !p.Health(context.Background()).Healthy {
			t.Fatalf("%s reported unhealthy", p.ID())
		}
	}
}

func makeLoopbackCert(t *testing.T) tls.Certificate {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "127.0.0.1"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatal(err)
	}
	kder, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := tls.X509KeyPair(
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kder}),
	)
	if err != nil {
		t.Fatal(err)
	}
	return cert
}

func TestProbeTLSHybridVsClassical(t *testing.T) {
	cert := makeLoopbackCert(t)
	startServer := func(curves []tls.CurveID) (int, func()) {
		ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
			Certificates:     []tls.Certificate{cert},
			MinVersion:       tls.VersionTLS13,
			CurvePreferences: curves,
		})
		if err != nil {
			t.Fatal(err)
		}
		go func() {
			for {
				conn, err := ln.Accept()
				if err != nil {
					return
				}
				_ = conn.(*tls.Conn).Handshake()
				_ = conn.Close()
			}
		}()
		_, portStr, _ := net.SplitHostPort(ln.Addr().String())
		port, _ := strconv.Atoi(portStr)
		return port, func() { _ = ln.Close() }
	}

	hybPort, closeHyb := startServer([]tls.CurveID{tls.X25519MLKEM768, tls.X25519})
	defer closeHyb()
	hybCfg := egress.TLSConfigForPolicy(egress.CryptoPolicyHybridPreferred, &tls.Config{InsecureSkipVerify: true, ServerName: "127.0.0.1"})
	hybRes := probeTLSWithConfig(context.Background(), "127.0.0.1", hybPort, hybCfg)
	if hybRes.Error != "" || !hybRes.HybridPQC || hybRes.CurveName != "X25519MLKEM768" {
		t.Fatalf("expected hybrid X25519MLKEM768, got %+v", hybRes)
	}

	clsPort, closeCls := startServer([]tls.CurveID{tls.X25519})
	defer closeCls()
	clsCfg := egress.TLSConfigForPolicy(egress.CryptoPolicyClassical, &tls.Config{InsecureSkipVerify: true, ServerName: "127.0.0.1"})
	clsRes := probeTLSWithConfig(context.Background(), "127.0.0.1", clsPort, clsCfg)
	if clsRes.Error != "" || clsRes.HybridPQC {
		t.Fatalf("expected classical non-hybrid, got %+v", clsRes)
	}
}

func TestStructuredParsersComplianceAndWatch(t *testing.T) {
	files := map[string][]byte{
		"id_rsa.pub":      []byte("ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQDummyKeyDataForTestOnly user@host\n"),
		"sample.jwt":      []byte("eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0.eyJzdWIiOiIxMjM0NTY3ODkwIn0.\n"),
		"nginx-mtls.conf": []byte("ssl_protocols TLSv1.3;\nssl_ecdh_curve X25519MLKEM768;\n"),
		"release.yml":     []byte("run: cosign verify --rekor-url=https://rekor.example.invalid img\n"),
	}
	doc := ScanFiles("repo", files, time.Now().UTC())
	if doc.Summary.TotalAssets < 4 {
		t.Fatalf("expected >=4 assets from structured parsers, got %+v", doc)
	}
	sc := EvaluateComplianceProfiles(doc)
	if len(sc.Profiles) != 5 || !strings.Contains(sc.Disclaimer, "not legal") {
		t.Fatalf("unexpected scorecard: %+v", sc)
	}
	merged := MergeStandardsWatch([]StandardWatchItem{{StandardID: "ORG-CUSTOM", Title: "Internal PQC Mandate", EffectiveYear: 2028}})
	if len(merged) < 7 {
		t.Fatalf("expected merged watch list >=7, got %d", len(merged))
	}
}
