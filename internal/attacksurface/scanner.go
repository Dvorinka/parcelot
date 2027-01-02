// Package attacksurface implements opt-in, scope-verified, rate-limited,
// read-only exposure checks inspired by CERT Polska Artemis. It performs no
// brute-force or exploit activity, enforces a global kill switch and per-target
// lock, and fails closed on unverified or expired targets.
package attacksurface

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/dvorinka/parcelot/internal/egress"
)

const (
	DefaultUserAgent = "Parcelot-AttackSurface/2.4.0"
	MaxBodyBytes     = 64 << 10
)

var (
	ErrDisabled         = errors.New("attack-surface scanning is disabled for this organization")
	ErrKillSwitchActive = errors.New("attack-surface global kill switch is active")
	ErrScopeUnverified  = errors.New("target scope is not verified")
	ErrScopeExpired     = errors.New("target scope verification has expired")
	ErrOutOfScope       = errors.New("target does not match verified scope")
	ErrTargetLocked     = errors.New("a scan is already running for this target")
	ErrRateLimited      = errors.New("target scan rate limit exceeded")
)

// AllModules lists the 7 safe default attack-surface modules.
func AllModules() []string {
	return []string{
		"dns_email_posture",
		"tls_config",
		"exposed_vcs",
		"directory_index",
		"security_headers",
		"dangling_dns",
		"cms_exposure",
	}
}

// Settings captures org-level opt-in and kill-switch state.
type Settings struct {
	Enabled    bool   `json:"enabled"`
	KillSwitch bool   `json:"kill_switch"`
	UserAgent  string `json:"user_agent"`
}

// Scope describes one verified target authorization window.
type Scope struct {
	ID         string    `json:"id"`
	Target     string    `json:"target"`
	TargetType string    `json:"target_type"` // domain | url
	Verified   bool      `json:"verified"`
	ExpiresAt  time.Time `json:"expires_at"`
	RateRPM    int       `json:"rate_limit_rpm"`
}

// Finding is one attack-surface observation.
type Finding struct {
	Category    string         `json:"category"`
	Module      string         `json:"module"`
	RuleID      string         `json:"rule_id"`
	Severity    string         `json:"severity"`
	Title       string         `json:"title"`
	Detail      string         `json:"detail"`
	Remediation string         `json:"remediation,omitempty"`
	Evidence    map[string]any `json:"evidence,omitempty"`
}

// Result is the outcome of one scoped attack-surface run.
type Result struct {
	Target         string    `json:"target"`
	Modules        []string  `json:"modules"`
	Findings       []Finding `json:"findings"`
	ReportMarkdown string    `json:"report_markdown"`
	StartedAt      time.Time `json:"started_at"`
	FinishedAt     time.Time `json:"finished_at"`
}

// Resolver abstracts DNS lookups for deterministic offline tests.
type Resolver interface {
	LookupTXT(ctx context.Context, name string) ([]string, error)
	LookupCNAME(ctx context.Context, host string) (string, error)
}

type netResolver struct{}

func (netResolver) LookupTXT(ctx context.Context, name string) ([]string, error) {
	return net.DefaultResolver.LookupTXT(ctx, name)
}

func (netResolver) LookupCNAME(ctx context.Context, host string) (string, error) {
	return net.DefaultResolver.LookupCNAME(ctx, host)
}

type offlineResolver struct{}

func (offlineResolver) LookupTXT(context.Context, string) ([]string, error) {
	return nil, egress.ErrOfflineBlocked
}

func (offlineResolver) LookupCNAME(context.Context, string) (string, error) {
	return "", egress.ErrOfflineBlocked
}

// TargetLocker enforces mutual exclusion per target and bounded RPM windows.
type TargetLocker struct {
	mu      sync.Mutex
	inUse   map[string]bool
	history map[string][]time.Time
}

// NewTargetLocker creates a locker tracking per-target locks and rate windows.
func NewTargetLocker() *TargetLocker {
	return &TargetLocker{
		inUse:   map[string]bool{},
		history: map[string][]time.Time{},
	}
}

// Acquire locks target if idle and within rpm, returning a release func.
func (l *TargetLocker) Acquire(target string, rpm int, now time.Time) (func(), error) {
	key := normalizeTargetKey(target)
	if rpm <= 0 {
		rpm = 30
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.inUse[key] {
		return nil, ErrTargetLocked
	}
	cutoff := now.Add(-time.Minute)
	kept := l.history[key][:0]
	for _, ts := range l.history[key] {
		if ts.After(cutoff) {
			kept = append(kept, ts)
		}
	}
	if len(kept) >= rpm {
		l.history[key] = kept
		return nil, ErrRateLimited
	}
	l.history[key] = append(kept, now)
	l.inUse[key] = true
	return func() {
		l.mu.Lock()
		delete(l.inUse, key)
		l.mu.Unlock()
	}, nil
}

func normalizeTargetKey(target string) string {
	t := strings.ToLower(strings.TrimSpace(target))
	if u, err := url.Parse(t); err == nil && u.Host != "" {
		return strings.TrimSuffix(u.Scheme+"://"+u.Host+u.Path, "/")
	}
	return strings.TrimSuffix(t, ".")
}

// targetHost extracts the hostname from a domain or URL target.
func targetHost(target string) string {
	t := strings.TrimSpace(target)
	if u, err := url.Parse(t); err == nil && u.Hostname() != "" {
		return strings.ToLower(u.Hostname())
	}
	return strings.ToLower(strings.TrimSuffix(t, "."))
}

// VerifyScope enforces opt-in, kill switch, verification, expiry, and exact scope match.
func VerifyScope(target string, scope Scope, settings Settings, now time.Time) error {
	if !settings.Enabled {
		return ErrDisabled
	}
	if settings.KillSwitch {
		return ErrKillSwitchActive
	}
	if !scope.Verified {
		return ErrScopeUnverified
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	if !scope.ExpiresAt.After(now) {
		return ErrScopeExpired
	}
	wantNorm := normalizeTargetKey(scope.Target)
	gotNorm := normalizeTargetKey(target)
	if wantNorm == "" || gotNorm == "" {
		return ErrOutOfScope
	}
	if strings.EqualFold(strings.TrimSpace(scope.TargetType), "url") {
		if gotNorm != wantNorm && !strings.HasPrefix(gotNorm, wantNorm+"/") {
			return ErrOutOfScope
		}
		return nil
	}
	if gotNorm != wantNorm && targetHost(target) != targetHost(scope.Target) {
		return ErrOutOfScope
	}
	return nil
}

// RunOptions configures injectable HTTP/DNS clients for RunChecks.
type RunOptions struct {
	Client    *http.Client
	Resolver  Resolver
	UserAgent string
	Now       time.Time
}

// RunChecks executes the requested safe passive/HEAD/GET checks against target.
func RunChecks(ctx context.Context, target string, modules []string, opts RunOptions) Result {
	now := opts.Now
	if now.IsZero() {
		now = time.Now().UTC()
	}
	ua := strings.TrimSpace(opts.UserAgent)
	if ua == "" {
		ua = DefaultUserAgent
	}
	client := opts.Client
	if client == nil {
		client = &http.Client{Timeout: 5 * time.Second}
	}
	baseURL := strings.TrimRight(strings.TrimSpace(target), "/")
	if !strings.HasPrefix(strings.ToLower(baseURL), "http://") && !strings.HasPrefix(strings.ToLower(baseURL), "https://") {
		baseURL = "https://" + baseURL
	}
	host := targetHost(baseURL)

	res := opts.Resolver
	if res == nil {
		if egress.Offline() && !egress.IsLocalHost(host) {
			res = offlineResolver{}
		} else {
			res = netResolver{}
		}
	}
	if len(modules) == 0 {
		modules = AllModules()
	}
	sort.Strings(modules)

	result := Result{
		Target:    target,
		Modules:   modules,
		Findings:  []Finding{},
		StartedAt: now,
	}

	httpGet := func(rawURL string) (*http.Response, []byte, error) {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
		if err != nil {
			return nil, nil, err
		}
		req.Header.Set("User-Agent", ua)
		resp, err := client.Do(req)
		if err != nil {
			return nil, nil, err
		}
		body, _ := io.ReadAll(io.LimitReader(resp.Body, MaxBodyBytes))
		_ = resp.Body.Close()
		return resp, body, nil
	}

	for _, mod := range modules {
		switch mod {
		case "dns_email_posture":
			txts, err := res.LookupTXT(ctx, host)
			if err == nil {
				hasSPF := false
				for _, t := range txts {
					if strings.HasPrefix(strings.ToLower(strings.TrimSpace(t)), "v=spf1") {
						hasSPF = true
						break
					}
				}
				if !hasSPF {
					result.Findings = append(result.Findings, Finding{
						Category: "attack_surface", Module: mod, RuleID: "AS-EMAIL-SPF-MISSING", Severity: "MEDIUM",
						Title: "Missing SPF TXT record", Detail: "No v=spf1 record observed for " + host,
						Remediation: "Publish an explicit SPF TXT record authorizing only legitimate mail senders.",
					})
				}
			}
			dmarc, err := res.LookupTXT(ctx, "_dmarc."+host)
			if err == nil {
				hasDMARC := false
				for _, t := range dmarc {
					if strings.HasPrefix(strings.ToLower(strings.TrimSpace(t)), "v=dmarc1") {
						hasDMARC = true
						break
					}
				}
				if !hasDMARC {
					result.Findings = append(result.Findings, Finding{
						Category: "attack_surface", Module: mod, RuleID: "AS-EMAIL-DMARC-MISSING", Severity: "MEDIUM",
						Title: "Missing DMARC TXT record", Detail: "No v=DMARC1 record observed for _dmarc." + host,
						Remediation: "Publish a DMARC policy starting with p=none for monitoring, then move to quarantine/reject.",
					})
				}
			}

		case "dangling_dns":
			cname, err := res.LookupCNAME(ctx, host)
			if err == nil && cname != "" && cname != host+"." {
				if _, derr := res.LookupTXT(ctx, cname); derr != nil && strings.Contains(strings.ToLower(derr.Error()), "no such host") {
					result.Findings = append(result.Findings, Finding{
						Category: "attack_surface", Module: mod, RuleID: "AS-DNS-DANGLING-CNAME", Severity: "HIGH",
						Title: "Potentially dangling CNAME target", Detail: fmt.Sprintf("%s points to unresolved target %s", host, cname),
						Remediation: "Remove stale DNS records or reclaim the target service.",
					})
				}
			}

		case "exposed_vcs":
			resp, body, err := httpGet(baseURL + "/.git/HEAD")
			if err == nil && resp.StatusCode == http.StatusOK && strings.HasPrefix(strings.TrimSpace(string(body)), "ref:") {
				result.Findings = append(result.Findings, Finding{
					Category: "attack_surface", Module: mod, RuleID: "AS-VCS-GIT-EXPOSED", Severity: "CRITICAL",
					Title: "Exposed .git/HEAD metadata", Detail: "GET /.git/HEAD returned a Git symbolic reference.",
					Remediation: "Block access to dotfiles and VCS directories at the web server or reverse proxy.",
					Evidence:    map[string]any{"status": resp.StatusCode, "path": "/.git/HEAD"},
				})
			}

		case "directory_index":
			resp, body, err := httpGet(baseURL + "/")
			if err == nil && resp.StatusCode == http.StatusOK {
				lower := strings.ToLower(string(body))
				if strings.Contains(lower, "<title>index of /") || strings.Contains(lower, "<h1>index of /") {
					result.Findings = append(result.Findings, Finding{
						Category: "attack_surface", Module: mod, RuleID: "AS-HTTP-DIR-INDEX", Severity: "MEDIUM",
						Title: "Directory listing enabled", Detail: "Root response contains an auto-generated directory index.",
						Remediation: "Disable autoindex/directory listing on public web roots.",
						Evidence:    map[string]any{"status": resp.StatusCode},
					})
				}
			}

		case "security_headers":
			resp, _, err := httpGet(baseURL + "/")
			if err == nil && resp.StatusCode < 500 {
				var missing []string
				for _, hdr := range []string{"Strict-Transport-Security", "Content-Security-Policy", "X-Content-Type-Options"} {
					if strings.TrimSpace(resp.Header.Get(hdr)) == "" {
						missing = append(missing, hdr)
					}
				}
				if len(missing) > 0 {
					result.Findings = append(result.Findings, Finding{
						Category: "attack_surface", Module: mod, RuleID: "AS-HTTP-HEADERS-MISSING", Severity: "LOW",
						Title: "Missing security response headers", Detail: "Absent headers: " + strings.Join(missing, ", "),
						Remediation: "Configure HSTS, Content-Security-Policy, and X-Content-Type-Options: nosniff.",
						Evidence:    map[string]any{"missing_headers": missing},
					})
				}
			}

		case "tls_config":
			if strings.HasPrefix(strings.ToLower(baseURL), "https://") {
				resp, _, err := httpGet(baseURL + "/")
				if err == nil && resp.TLS != nil {
					if resp.TLS.Version < tls.VersionTLS12 {
						result.Findings = append(result.Findings, Finding{
							Category: "attack_surface", Module: mod, RuleID: "AS-TLS-LEGACY", Severity: "HIGH",
							Title: "Legacy TLS protocol negotiated", Detail: fmt.Sprintf("Negotiated TLS version 0x%x below TLS 1.2", resp.TLS.Version),
							Remediation: "Disable TLS 1.0 and TLS 1.1; require TLS 1.2+.",
						})
					}
					if len(resp.TLS.PeerCertificates) > 0 {
						leaf := resp.TLS.PeerCertificates[0]
						if leaf.NotAfter.Before(now.Add(14 * 24 * time.Hour)) {
							result.Findings = append(result.Findings, Finding{
								Category: "attack_surface", Module: mod, RuleID: "AS-TLS-EXPIRING", Severity: "MEDIUM",
								Title: "TLS certificate expires soon", Detail: "Certificate expires at " + leaf.NotAfter.UTC().Format(time.RFC3339),
								Remediation: "Renew the TLS certificate and automate rotation.",
							})
						}
					}
				}
			}

		case "cms_exposure":
			resp, _, err := httpGet(baseURL + "/")
			if err == nil {
				gen := strings.TrimSpace(resp.Header.Get("X-Generator"))
				pow := strings.TrimSpace(resp.Header.Get("X-Powered-By"))
				if gen != "" || pow != "" {
					result.Findings = append(result.Findings, Finding{
						Category: "attack_surface", Module: mod, RuleID: "AS-CMS-VERSION-HEADER", Severity: "LOW",
						Title: "Exposed platform/version response header", Detail: fmt.Sprintf("Headers advertised X-Generator=%q X-Powered-By=%q", gen, pow),
						Remediation: "Suppress framework and CMS version headers in production responses.",
					})
				}
			}
		}
	}

	result.FinishedAt = time.Now().UTC()
	result.ReportMarkdown = RenderMarkdownReport(result)
	return result
}

// RenderMarkdownReport produces a human-readable Markdown summary for one scan.
func RenderMarkdownReport(r Result) string {
	var b strings.Builder
	fmt.Fprintf(&b, "# Attack-surface report: %s\n\n", r.Target)
	fmt.Fprintf(&b, "- Modules: `%s`\n", strings.Join(r.Modules, "`, `"))
	fmt.Fprintf(&b, "- Findings: %d\n\n", len(r.Findings))
	if len(r.Findings) == 0 {
		b.WriteString("No exposure findings were observed for the executed modules.\n")
		return b.String()
	}
	b.WriteString("| Rule | Severity | Module | Title |\n| --- | --- | --- | --- |\n")
	for _, f := range r.Findings {
		fmt.Fprintf(&b, "| `%s` | %s | `%s` | %s |\n", f.RuleID, f.Severity, f.Module, strings.ReplaceAll(f.Title, "|", "\\|"))
	}
	return b.String()
}
