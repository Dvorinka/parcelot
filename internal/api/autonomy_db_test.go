//go:build dbtest

package api

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"go.uber.org/zap"

	"github.com/dvorinka/parcelot/internal/config"
	"github.com/dvorinka/parcelot/internal/secrets"
)

func TestSystemAutonomyAPIDB(t *testing.T) {
	st, ctx := openAPIDBTestStore(t)
	password := "parcelot-dbtest-pass-1234"
	owner := seedAuthOrgUser(t, st, ctx, password)
	cipher, err := secrets.New([]byte("01234567890123456789012345678901"))
	if err != nil {
		t.Fatal(err)
	}
	secretDSN := "https://super-secret-key@sentry.example.invalid/42"
	cfg := &config.Config{
		Env:           "development",
		SessionTTL:    time.Hour,
		PublicBaseURL: "http://localhost:18080",
		DatabaseURL:   "postgres://parcelot:super-secret-db-pass@localhost:15432/parcelot?sslmode=disable",
		OSVBaseURL:    "https://api.osv.dev",
		SentryDSN:     secretDSN,
	}
	srv := New(cfg, st, cipher, zap.NewNop(), nil)

	// Unauthenticated requests must be rejected.
	unauth := doJSONRequest(srv, http.MethodGet, "/api/v1/system/autonomy", nil, nil)
	if unauth.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated status = %d, want 401", unauth.Code)
	}

	cookie := sessionCookieFromLogin(t, srv, owner.Email, password)
	rec := doJSONRequest(srv, http.MethodGet, "/api/v1/system/autonomy", nil, nil, cookie)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /system/autonomy = %d: %s", rec.Code, rec.Body.String())
	}
	body := rec.Body.String()
	for _, leak := range []string{"super-secret-key", "super-secret-db-pass", password} {
		if strings.Contains(body, leak) {
			t.Fatalf("autonomy response leaked secret %q: %s", leak, body)
		}
	}
	if !strings.Contains(rec.Header().Get("Content-Security-Policy"), "font-src 'self' data:;") ||
		strings.Contains(rec.Header().Get("Content-Security-Policy"), "fonts.googleapis.com") {
		t.Fatalf("unexpected CSP header: %q", rec.Header().Get("Content-Security-Policy"))
	}
	if got := rec.Header().Get("Server-Timing"); !strings.HasPrefix(got, "app;dur=") {
		t.Fatalf("expected Server-Timing header, got %q", got)
	}

	var decoded struct {
		Components []struct {
			ID      string `json:"id"`
			Control string `json:"control"`
			Active  bool   `json:"active"`
		} `json:"components"`
		Summary struct {
			SelfHostedCount int    `json:"self_hosted_count"`
			AirgapReadyPct  int    `json:"airgap_ready_pct"`
			NextAction      string `json:"next_action"`
		} `json:"summary"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &decoded); err != nil {
		t.Fatalf("decode autonomy response: %v", err)
	}
	if len(decoded.Components) < 10 || decoded.Summary.SelfHostedCount == 0 || decoded.Summary.NextAction == "" {
		t.Fatalf("unexpected autonomy payload: %+v", decoded)
	}
	if decoded.Summary.AirgapReadyPct < 0 || decoded.Summary.AirgapReadyPct > 100 {
		t.Fatalf("airgap_ready_pct out of bounds: %d", decoded.Summary.AirgapReadyPct)
	}

	// Board bootstrap returns every expected top-level key for the authenticated viewer.
	boot := doJSONRequest(srv, http.MethodGet, "/api/v1/board/bootstrap?trend_days=30", nil, nil, cookie)
	if boot.Code != http.StatusOK {
		t.Fatalf("GET /board/bootstrap = %d: %s", boot.Code, boot.Body.String())
	}
	var bootMap map[string]json.RawMessage
	if err := json.Unmarshal(boot.Body.Bytes(), &bootMap); err != nil {
		t.Fatalf("decode bootstrap: %v", err)
	}
	for _, k := range []string{"overview", "scans", "portfolio", "trends", "fleet", "connections", "intelligence", "packages"} {
		if _, ok := bootMap[k]; !ok {
			t.Fatalf("board bootstrap missing key %q", k)
		}
	}
}
