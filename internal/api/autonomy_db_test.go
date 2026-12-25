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
		OSVBaseURL:    "https://osv.internal.example/api",
		SentryDSN:     secretDSN,
		OfflineMode:   true,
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
		OfflineMode bool `json:"offline_mode"`
		Components  []struct {
			ID      string `json:"id"`
			Control string `json:"control"`
			Active  bool   `json:"active"`
			Target  string `json:"target"`
			Detail  string `json:"detail"`
		} `json:"components"`
		Summary struct {
			SelfHostedCount int    `json:"self_hosted_count"`
			AirgapReadyPct  int    `json:"airgap_ready_pct"`
			OfflineMode     bool   `json:"offline_mode"`
			NextAction      string `json:"next_action"`
		} `json:"summary"`
		Freshness []struct {
			Key      string `json:"key"`
			Stale    bool   `json:"stale"`
			Detail   string `json:"detail"`
			Required bool   `json:"required"`
		} `json:"freshness"`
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
	if !decoded.OfflineMode || !decoded.Summary.OfflineMode {
		t.Fatalf("offline_mode not exposed in autonomy response: %+v", decoded)
	}
	foundOSV := false
	for _, comp := range decoded.Components {
		if comp.ID == "osv-api" {
			foundOSV = true
			if comp.Target != "https://osv.internal.example" {
				t.Fatalf("osv-api target = %q, want configured sanitized URL", comp.Target)
			}
			if !strings.Contains(comp.Detail, "PARCELOT_OFFLINE_MODE") {
				t.Fatalf("osv-api detail does not mention offline mode: %q", comp.Detail)
			}
		}
	}
	if !foundOSV {
		t.Fatal("osv-api component missing")
	}
	freshKeys := map[string]bool{}
	for _, entry := range decoded.Freshness {
		if entry.Key == "" || entry.Detail == "" {
			t.Fatalf("freshness entry missing key/detail: %+v", entry)
		}
		freshKeys[entry.Key] = true
	}
	for _, want := range []string{"osv-mirror", "feed-cisa-kev", "notifications"} {
		if !freshKeys[want] {
			t.Fatalf("freshness missing %q: %+v", want, decoded.Freshness)
		}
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
