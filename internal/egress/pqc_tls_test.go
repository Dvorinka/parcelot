package egress

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net"
	"testing"
	"time"
)

func selfSignedCert(t *testing.T) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "127.0.0.1"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

func TestTLSConfigForPolicyAndHandshake(t *testing.T) {
	if _, err := ParseCryptoPolicy("invalid"); err == nil {
		t.Fatal("expected invalid crypto policy error")
	}
	pref := TLSConfigForPolicy(CryptoPolicyHybridPreferred, nil)
	if len(pref.CurvePreferences) == 0 || pref.CurvePreferences[0] != tls.X25519MLKEM768 {
		t.Fatalf("hybrid_preferred curves = %v", pref.CurvePreferences)
	}
	req := TLSConfigForPolicy(CryptoPolicyHybridRequired, nil)
	if req.MinVersion != tls.VersionTLS13 || len(req.CurvePreferences) != 1 || req.CurvePreferences[0] != tls.X25519MLKEM768 {
		t.Fatalf("hybrid_required config = min:%x curves:%v", req.MinVersion, req.CurvePreferences)
	}

	cert := selfSignedCert(t)
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		Certificates:     []tls.Certificate{cert},
		MinVersion:       tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{tls.X25519MLKEM768},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer func() { _ = conn.Close() }()
		_ = conn.(*tls.Conn).Handshake()
	}()

	clientCfg := TLSConfigForPolicy(CryptoPolicyHybridRequired, &tls.Config{InsecureSkipVerify: true})
	conn, err := tls.Dial("tcp", ln.Addr().String(), clientCfg)
	if err != nil {
		t.Fatalf("hybrid_required handshake failed: %v", err)
	}
	defer func() { _ = conn.Close() }()
	state := conn.ConnectionState()
	if state.Version != tls.VersionTLS13 || state.CurveID != tls.X25519MLKEM768 {
		t.Fatalf("unexpected negotiated TLS state: version=0x%x curve=%v", state.Version, state.CurveID)
	}
}
