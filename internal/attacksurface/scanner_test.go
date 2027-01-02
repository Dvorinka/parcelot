package attacksurface

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/dvorinka/parcelot/internal/egress"
)

type stubResolver struct {
	txt   map[string][]string
	cname map[string]string
}

func (s stubResolver) LookupTXT(_ context.Context, name string) ([]string, error) {
	if v, ok := s.txt[name]; ok {
		return v, nil
	}
	return nil, errors.New("no such host")
}

func (s stubResolver) LookupCNAME(_ context.Context, host string) (string, error) {
	return s.cname[host], nil
}

func TestVerifyScopeLockingAndRateLimit(t *testing.T) {
	now := time.Date(2027, 1, 1, 12, 0, 0, 0, time.UTC)
	scope := Scope{ID: "s1", Target: "https://app.example.org", TargetType: "url", Verified: true, ExpiresAt: now.Add(time.Hour), RateRPM: 2}
	on := Settings{Enabled: true, KillSwitch: false}

	if err := VerifyScope("https://app.example.org", scope, Settings{Enabled: false}, now); !errors.Is(err, ErrDisabled) {
		t.Fatalf("expected ErrDisabled, got %v", err)
	}
	if err := VerifyScope("https://app.example.org", scope, Settings{Enabled: true, KillSwitch: true}, now); !errors.Is(err, ErrKillSwitchActive) {
		t.Fatalf("expected ErrKillSwitchActive, got %v", err)
	}
	if err := VerifyScope("https://other.example.org", scope, on, now); !errors.Is(err, ErrOutOfScope) {
		t.Fatalf("expected ErrOutOfScope, got %v", err)
	}
	if err := VerifyScope("https://app.example.org", Scope{Target: "https://app.example.org", Verified: false, ExpiresAt: now.Add(time.Hour)}, on, now); !errors.Is(err, ErrScopeUnverified) {
		t.Fatalf("expected ErrScopeUnverified, got %v", err)
	}
	if err := VerifyScope("https://app.example.org", scope, on, now.Add(2*time.Hour)); !errors.Is(err, ErrScopeExpired) {
		t.Fatalf("expected ErrScopeExpired, got %v", err)
	}
	if err := VerifyScope("https://app.example.org/admin", Scope{ID: "s2", Target: "https://app.example.org/public", TargetType: "url", Verified: true, ExpiresAt: now.Add(time.Hour)}, on, now); !errors.Is(err, ErrOutOfScope) {
		t.Fatalf("expected ErrOutOfScope for sibling URL path, got %v", err)
	}
	if err := VerifyScope("https://app.example.org/public/health", Scope{ID: "s2", Target: "https://app.example.org/public", TargetType: "url", Verified: true, ExpiresAt: now.Add(time.Hour)}, on, now); err != nil {
		t.Fatalf("expected subpath URL to match scope, got %v", err)
	}
	if err := VerifyScope("https://app.example.org", scope, on, now); err != nil {
		t.Fatalf("expected valid scope, got %v", err)
	}

	egress.Install(true)
	defer egress.Install(false)
	offlineRes := RunChecks(context.Background(), "https://external.example.com", []string{"dns_email_posture", "dangling_dns"}, RunOptions{
		Client: &http.Client{Transport: egress.WrapTransport(&http.Transport{})},
	})
	if len(offlineRes.Findings) != 0 {
		t.Fatalf("expected offline DNS checks to fail closed with zero findings, got %+v", offlineRes.Findings)
	}

	locker := NewTargetLocker()
	rel1, err := locker.Acquire("https://app.example.org", 2, now)
	if err != nil {
		t.Fatalf("acquire 1: %v", err)
	}
	if _, err := locker.Acquire("https://app.example.org", 2, now); !errors.Is(err, ErrTargetLocked) {
		t.Fatalf("expected ErrTargetLocked, got %v", err)
	}
	rel1()
	rel2, err := locker.Acquire("https://app.example.org", 2, now.Add(time.Second))
	if err != nil {
		t.Fatalf("acquire 2: %v", err)
	}
	rel2()
	if _, err := locker.Acquire("https://app.example.org", 2, now.Add(2*time.Second)); !errors.Is(err, ErrRateLimited) {
		t.Fatalf("expected ErrRateLimited, got %v", err)
	}
}

func TestRunChecksFixtureExposureScan(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("User-Agent") != DefaultUserAgent {
			t.Errorf("unexpected User-Agent: %q", r.Header.Get("User-Agent"))
		}
		if r.URL.Path == "/.git/HEAD" {
			_, _ = w.Write([]byte("ref: refs/heads/main\n"))
			return
		}
		w.Header().Set("X-Powered-By", "ExampleCMS 1.0")
		_, _ = w.Write([]byte("<html><head><title>Index of /</title></head></html>"))
	}))
	defer srv.Close()

	res := RunChecks(context.Background(), srv.URL, []string{"exposed_vcs", "directory_index", "security_headers", "cms_exposure", "dns_email_posture"}, RunOptions{
		Client:   srv.Client(),
		Resolver: stubResolver{txt: map[string][]string{"127.0.0.1": {}, "_dmarc.127.0.0.1": {}}},
	})
	rules := map[string]bool{}
	for _, f := range res.Findings {
		rules[f.RuleID] = true
	}
	for _, want := range []string{"AS-VCS-GIT-EXPOSED", "AS-HTTP-DIR-INDEX", "AS-HTTP-HEADERS-MISSING", "AS-CMS-VERSION-HEADER", "AS-EMAIL-SPF-MISSING", "AS-EMAIL-DMARC-MISSING"} {
		if !rules[want] {
			t.Fatalf("missing finding %q in %+v", want, res.Findings)
		}
	}
	if !strings.Contains(res.ReportMarkdown, "AS-VCS-GIT-EXPOSED") {
		t.Fatalf("markdown report missing rule: %s", res.ReportMarkdown)
	}
}
