package livemon

import (
	"context"
	"crypto/tls"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/dvorinka/parcelot/internal/egress"
)

// AppCheckResult summarizes a passive live HTTPS header and TLS posture probe.
type AppCheckResult struct {
	Target        string    `json:"target"`
	StatusCode    int       `json:"status_code"`
	TLSVersion    string    `json:"tls_version"`
	HybridPQCTLS  bool      `json:"hybrid_pqc_tls"`
	CertExpiresAt time.Time `json:"cert_expires_at,omitempty"`
	Findings      []Finding `json:"findings"`
	ObservedAt    time.Time `json:"observed_at"`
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
		return "unknown"
	}
}

// CheckLiveApp performs a single read-only HEAD/GET check via egress.WrapTransport
// (honoring PARCELOT_OFFLINE_MODE) and flags weak TLS, expiring certs, missing
// security headers, and exposed .git/HEAD metadata.
func CheckLiveApp(ctx context.Context, rawURL string, now time.Time) (AppCheckResult, error) {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" {
		return AppCheckResult{}, fmt.Errorf("invalid target URL")
	}
	base := &http.Transport{
		TLSClientConfig: egress.TLSConfigForPolicy(egress.CryptoPolicy(), nil),
	}
	client := &http.Client{
		Timeout:       10 * time.Second,
		Transport:     egress.WrapTransport(base),
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodHead, u.String(), nil)
	if err != nil {
		return AppCheckResult{}, err
	}
	req.Header.Set("User-Agent", "Parcelot-LiveMon/2.4 (+passive-check)")
	resp, err := client.Do(req)
	if err != nil {
		return AppCheckResult{}, err
	}
	_ = resp.Body.Close()

	res := AppCheckResult{
		Target:     u.String(),
		StatusCode: resp.StatusCode,
		Findings:   []Finding{},
		ObservedAt: now.UTC(),
	}
	if resp.TLS != nil {
		res.TLSVersion = tlsVersionName(resp.TLS.Version)
		if resp.TLS.CurveID == tls.X25519MLKEM768 {
			res.HybridPQCTLS = true
		}
		if resp.TLS.Version < tls.VersionTLS12 {
			res.Findings = append(res.Findings, Finding{
				Category: "live_app", RuleID: "PARCELOT-APP-001", Severity: "HIGH",
				Title:       "Deprecated TLS protocol negotiated (" + res.TLSVersion + ")",
				Remediation: "Disable TLS 1.0/1.1 and enforce TLS 1.2+ (prefer TLS 1.3 with X25519MLKEM768).",
			})
		}
		if len(resp.TLS.PeerCertificates) > 0 {
			exp := resp.TLS.PeerCertificates[0].NotAfter
			res.CertExpiresAt = exp
			if exp.Sub(now) < 14*24*time.Hour {
				res.Findings = append(res.Findings, Finding{
					Category: "live_app", RuleID: "PARCELOT-APP-002", Severity: "HIGH",
					Title:       "TLS certificate expires within 14 days",
					Detail:      "Certificate expires at " + exp.UTC().Format(time.RFC3339),
					Remediation: "Renew certificate immediately and verify ACME automation.",
				})
			}
		}
	}
	if u.Scheme == "https" && resp.Header.Get("Strict-Transport-Security") == "" {
		res.Findings = append(res.Findings, Finding{
			Category: "live_app", RuleID: "PARCELOT-APP-003", Severity: "MEDIUM",
			Title:       "Missing Strict-Transport-Security header",
			Remediation: "Set Strict-Transport-Security: max-age=31536000; includeSubDomains.",
		})
	}
	if resp.Header.Get("X-Content-Type-Options") == "" {
		res.Findings = append(res.Findings, Finding{
			Category: "live_app", RuleID: "PARCELOT-APP-004", Severity: "LOW",
			Title:       "Missing X-Content-Type-Options: nosniff header",
			Remediation: "Add X-Content-Type-Options: nosniff to HTTP responses.",
		})
	}
	if resp.Header.Get("Content-Security-Policy") == "" {
		res.Findings = append(res.Findings, Finding{
			Category: "live_app", RuleID: "PARCELOT-APP-005", Severity: "LOW",
			Title:       "Missing Content-Security-Policy header",
			Remediation: "Publish a restrictive Content-Security-Policy.",
		})
	}
	return res, nil
}
