package pqc

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/tls"
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"

	"github.com/dvorinka/parcelot/internal/egress"
)

// TLSProbeResult captures the negotiated TLS version, cipher, key-exchange
// curve, hybrid PQC status, and leaf certificate algorithm for one endpoint.
type TLSProbeResult struct {
	Host          string     `json:"host"`
	Port          int        `json:"port"`
	TLSVersion    string     `json:"tls_version"`
	CipherSuite   string     `json:"cipher_suite"`
	CurveID       uint16     `json:"curve_id"`
	CurveName     string     `json:"curve_name"`
	HybridPQC     bool       `json:"hybrid_pqc"`
	CertAlgorithm string     `json:"cert_algorithm"`
	CertBits      int        `json:"cert_bits"`
	CertNotAfter  *time.Time `json:"cert_not_after,omitempty"`
	Error         string     `json:"error,omitempty"`
	ProbedAt      time.Time  `json:"probed_at"`
}

// ProbeTLS connects to host:port using the active Parcelot crypto policy and
// reports whether a hybrid post-quantum key exchange (X25519MLKEM768) was
// negotiated. Always honors PARCELOT_OFFLINE_MODE and egress host checks.
func ProbeTLS(ctx context.Context, host string, port int) (TLSProbeResult, error) {
	host = strings.TrimSpace(host)
	if host == "" {
		return TLSProbeResult{}, fmt.Errorf("host is required")
	}
	if port <= 0 || port > 65535 {
		port = 443
	}
	if err := egress.CheckHost(ctx, host); err != nil {
		return TLSProbeResult{Host: host, Port: port, Error: err.Error(), ProbedAt: time.Now().UTC()}, err
	}
	cfg := egress.TLSConfigForPolicy(egress.CryptoPolicy(), &tls.Config{
		ServerName: host,
		MinVersion: tls.VersionTLS12,
	})
	return probeTLSWithConfig(ctx, host, port, cfg), nil
}

func probeTLSWithConfig(ctx context.Context, host string, port int, cfg *tls.Config) TLSProbeResult {
	res := TLSProbeResult{
		Host:     host,
		Port:     port,
		ProbedAt: time.Now().UTC(),
	}
	dialer := &net.Dialer{Timeout: 8 * time.Second}
	addr := net.JoinHostPort(host, strconv.Itoa(port))
	rawConn, err := dialer.DialContext(ctx, "tcp", addr)
	if err != nil {
		res.Error = err.Error()
		return res
	}
	defer func() { _ = rawConn.Close() }()

	if dl, ok := ctx.Deadline(); ok {
		_ = rawConn.SetDeadline(dl)
	} else {
		_ = rawConn.SetDeadline(time.Now().Add(8 * time.Second))
	}

	tlsConn := tls.Client(rawConn, cfg)
	if err := tlsConn.HandshakeContext(ctx); err != nil {
		res.Error = err.Error()
		return res
	}
	defer func() { _ = tlsConn.Close() }()

	st := tlsConn.ConnectionState()
	res.TLSVersion = tlsVersionName(st.Version)
	res.CipherSuite = tls.CipherSuiteName(st.CipherSuite)
	res.CurveID = uint16(st.CurveID)
	res.CurveName = curveName(st.CurveID)
	res.HybridPQC = st.CurveID == tls.X25519MLKEM768

	if len(st.PeerCertificates) > 0 {
		leaf := st.PeerCertificates[0]
		notAfter := leaf.NotAfter.UTC()
		res.CertNotAfter = &notAfter
		switch k := leaf.PublicKey.(type) {
		case *rsa.PublicKey:
			res.CertAlgorithm = "RSA"
			res.CertBits = k.N.BitLen()
		case *ecdsa.PublicKey:
			res.CertAlgorithm = "ECDSA"
			res.CertBits = k.Curve.Params().BitSize
		case ed25519.PublicKey:
			res.CertAlgorithm = "Ed25519"
			res.CertBits = 256
		default:
			res.CertAlgorithm = leaf.PublicKeyAlgorithm.String()
		}
	}
	return res
}

func tlsVersionName(v uint16) string {
	switch v {
	case tls.VersionTLS13:
		return "TLSv1.3"
	case tls.VersionTLS12:
		return "TLSv1.2"
	case tls.VersionTLS11:
		return "TLSv1.1"
	case tls.VersionTLS10:
		return "TLSv1.0"
	default:
		return fmt.Sprintf("0x%04x", v)
	}
}

func curveName(c tls.CurveID) string {
	if c == tls.X25519MLKEM768 {
		return "X25519MLKEM768"
	}
	if s := c.String(); s != "" {
		return s
	}
	return fmt.Sprintf("0x%04x", uint16(c))
}
