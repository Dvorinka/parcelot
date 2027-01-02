//go:build dbtest

package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"go.uber.org/zap"

	"github.com/dvorinka/parcelot/internal/config"
	"github.com/dvorinka/parcelot/internal/secrets"
)

func TestAttackSurfaceOptInKillSwitchScopeAuditAndLoopbackScanDB(t *testing.T) {
	st, ctx := openAPIDBTestStore(t)
	pw := "parcelot-as-owner-1234"
	owner := seedAuthOrgUser(t, st, ctx, pw)
	cipher, err := secrets.New([]byte("01234567890123456789012345678901"))
	if err != nil {
		t.Fatal(err)
	}
	srv := New(&config.Config{Env: "development", SessionTTL: time.Hour, PublicBaseURL: "http://localhost:18080"}, st, cipher, zap.NewNop(), nil)
	cookie := sessionCookieFromLogin(t, srv, owner.Email, pw)

	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/.git/HEAD":
			_, _ = w.Write([]byte("ref: refs/heads/main\n"))
		case "/redirect":
			http.Redirect(w, r, "http://example.invalid/", http.StatusFound)
		default:
			w.Header().Set("X-Powered-By", "DemoCMS/1.0")
			_, _ = w.Write([]byte("<html><head><title>Index of /</title></head></html>"))
		}
	}))
	defer target.Close()

	// Create scope (starts unverified).
	scopeRec := doJSONRequest(srv, http.MethodPost, "/api/v1/attack-surface/scopes", map[string]any{
		"target":         target.URL,
		"target_type":    "url",
		"expires_at":     time.Now().UTC().Add(time.Hour).Format(time.RFC3339),
		"rate_limit_rpm": 2,
	}, nil, cookie)
	if scopeRec.Code != http.StatusCreated {
		t.Fatalf("create scope status=%d body=%s", scopeRec.Code, scopeRec.Body.String())
	}
	var scopeResp struct {
		Scope struct {
			ID string `json:"id"`
		} `json:"scope"`
	}
	if err := json.Unmarshal(scopeRec.Body.Bytes(), &scopeResp); err != nil {
		t.Fatal(err)
	}
	scopeID := scopeResp.Scope.ID

	// Disabled by default -> 403.
	if rec := doJSONRequest(srv, http.MethodPost, "/api/v1/attack-surface/scans", map[string]any{"scope_id": scopeID}, nil, cookie); rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 when disabled, got %d %s", rec.Code, rec.Body.String())
	}

	// Enable with kill switch on -> 409.
	if rec := doJSONRequest(srv, http.MethodPut, "/api/v1/attack-surface/settings", map[string]any{"enabled": true, "kill_switch": true}, nil, cookie); rec.Code != http.StatusOK {
		t.Fatalf("enable kill switch status=%d %s", rec.Code, rec.Body.String())
	}
	if rec := doJSONRequest(srv, http.MethodPost, "/api/v1/attack-surface/scans", map[string]any{"scope_id": scopeID}, nil, cookie); rec.Code != http.StatusConflict {
		t.Fatalf("expected 409 when kill switch active, got %d %s", rec.Code, rec.Body.String())
	}

	// Clear kill switch, still unverified -> 403.
	if rec := doJSONRequest(srv, http.MethodPut, "/api/v1/attack-surface/settings", map[string]any{"enabled": true, "kill_switch": false}, nil, cookie); rec.Code != http.StatusOK {
		t.Fatalf("clear kill switch status=%d %s", rec.Code, rec.Body.String())
	}
	if rec := doJSONRequest(srv, http.MethodPost, "/api/v1/attack-surface/scans", map[string]any{"scope_id": scopeID}, nil, cookie); rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for unverified scope, got %d %s", rec.Code, rec.Body.String())
	}

	// Verify with already-expired timestamp -> 403.
	if rec := doJSONRequest(srv, http.MethodPost, "/api/v1/attack-surface/scopes/"+scopeID+"/verify", map[string]any{
		"expires_at": time.Now().UTC().Add(-time.Minute).Format(time.RFC3339),
	}, nil, cookie); rec.Code != http.StatusOK {
		t.Fatalf("verify expired status=%d %s", rec.Code, rec.Body.String())
	}
	if rec := doJSONRequest(srv, http.MethodPost, "/api/v1/attack-surface/scans", map[string]any{"scope_id": scopeID}, nil, cookie); rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for expired scope, got %d %s", rec.Code, rec.Body.String())
	}

	// Verify with future expiry; out-of-scope target -> 403.
	if rec := doJSONRequest(srv, http.MethodPost, "/api/v1/attack-surface/scopes/"+scopeID+"/verify", map[string]any{
		"expires_at": time.Now().UTC().Add(time.Hour).Format(time.RFC3339),
	}, nil, cookie); rec.Code != http.StatusOK {
		t.Fatalf("verify valid status=%d %s", rec.Code, rec.Body.String())
	}
	if rec := doJSONRequest(srv, http.MethodPost, "/api/v1/attack-surface/scans", map[string]any{"scope_id": scopeID, "target": "http://other.example.invalid"}, nil, cookie); rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for out-of-scope target, got %d %s", rec.Code, rec.Body.String())
	}

	// Execute valid loopback scan -> 201 with findings.
	scanRec := doJSONRequest(srv, http.MethodPost, "/api/v1/attack-surface/scans", map[string]any{
		"scope_id": scopeID,
		"modules":  []string{"exposed_vcs", "directory_index", "security_headers", "cms_exposure"},
	}, nil, cookie)
	if scanRec.Code != http.StatusCreated {
		t.Fatalf("expected 201 for valid scan, got %d %s", scanRec.Code, scanRec.Body.String())
	}
	var scanResp struct {
		Scan struct {
			ID           string `json:"id"`
			FindingCount int    `json:"finding_count"`
		} `json:"scan"`
	}
	if err := json.Unmarshal(scanRec.Body.Bytes(), &scanResp); err != nil {
		t.Fatal(err)
	}
	if scanResp.Scan.FindingCount < 4 {
		t.Fatalf("expected >=4 findings, got %d body=%s", scanResp.Scan.FindingCount, scanRec.Body.String())
	}

	// Second scan allowed (rpm=2), third scan rate-limited -> 429.
	if rec := doJSONRequest(srv, http.MethodPost, "/api/v1/attack-surface/scans", map[string]any{
		"scope_id": scopeID,
		"modules":  []string{"security_headers"},
	}, nil, cookie); rec.Code != http.StatusCreated {
		t.Fatalf("second scan status=%d %s", rec.Code, rec.Body.String())
	}
	if rec := doJSONRequest(srv, http.MethodPost, "/api/v1/attack-surface/scans", map[string]any{
		"scope_id": scopeID,
		"modules":  []string{"security_headers"},
	}, nil, cookie); rec.Code != http.StatusTooManyRequests {
		t.Fatalf("expected 429 rate limited, got %d %s", rec.Code, rec.Body.String())
	}

	// Confirm audit trail captured denied events for the org.
	var deniedCount int
	if err := st.Pool().QueryRow(ctx, `SELECT count(*)::int FROM audit_events WHERE org_id=$1 AND action='attack_surface.scan.denied'`, owner.OrgID).Scan(&deniedCount); err != nil {
		t.Fatalf("query audit_events: %v", err)
	}
	if deniedCount < 4 {
		t.Fatalf("expected >=4 denied audit events, got %d", deniedCount)
	}
}
