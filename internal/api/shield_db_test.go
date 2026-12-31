//go:build dbtest

package api

import (
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"go.uber.org/zap"

	"github.com/dvorinka/parcelot/internal/config"
	"github.com/dvorinka/parcelot/internal/shield"
	"github.com/dvorinka/parcelot/internal/store"
)

func TestShieldDecisionEventAuditDB(t *testing.T) {
	st, ctx := openAPIDBTestStore(t)
	password := "parcelot-shield-dbtest-1234"
	user := seedAuthOrgUser(t, st, ctx, password)
	srv := New(&config.Config{Env: "development", SessionTTL: time.Hour, PublicBaseURL: "http://localhost:18080"}, st, nil, zap.NewNop(), nil)
	cookie := sessionCookieFromLogin(t, srv, user.Email, password)

	payload := map[string]any{
		"schema": shield.AuditSchema, "occurred_at": time.Now().UTC(),
		"manager": "npm", "ecosystem": "npm", "package_name": "evil-package", "package_version": "1.0.0",
		"purl": "pkg:npm/evil-package@1.0.0", "decision": "block",
		"reason": "local malicious feed fixture-feed entry MAL-2026-0001", "signals": []string{"pkg.malware.feed"},
		"source": "local-feed", "offline": false, "fail_open": false, "override": false,
		"policy_file": ".parcelot-shield.json", "client_version": "2.3.1",
	}
	rec := doJSONRequest(srv, http.MethodPost, "/api/v1/shield/events", payload, map[string]string{}, cookie)
	if rec.Code != http.StatusCreated {
		t.Fatalf("POST /shield/events = %d: %s", rec.Code, rec.Body.String())
	}
	var response struct {
		OK bool `json:"ok"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &response); err != nil || !response.OK {
		t.Fatalf("POST response = %s err=%v", rec.Body.String(), err)
	}
	var auditCount int
	if err := st.Pool().QueryRow(ctx, `SELECT count(*)::int FROM audit_events WHERE org_id=$1 AND action='shield.decision' AND subject=$2 AND metadata->>'decision'='block' AND metadata->>'source'='local-feed'`, user.OrgID, "pkg:npm/evil-package@1.0.0").Scan(&auditCount); err != nil {
		t.Fatal(err)
	}
	if auditCount != 1 {
		t.Fatalf("shield.decision audit rows = %d", auditCount)
	}
	// Invalid decisions and oversized payloads are rejected explicitly.
	bad := map[string]any{"manager": "npm", "ecosystem": "npm", "package_name": "x", "purl": "pkg:npm/x@1.0.0", "decision": "maybe"}
	if rec := doJSONRequest(srv, http.MethodPost, "/api/v1/shield/events", bad, nil, cookie); rec.Code != http.StatusBadRequest {
		t.Fatalf("invalid shield event = %d: %s", rec.Code, rec.Body.String())
	}
	rec = doJSONRequest(srv, http.MethodGet, "/api/v1/shield/events?q=evil-package", nil, nil, cookie)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /shield/events = %d: %s", rec.Code, rec.Body.String())
	}
	var page struct {
		Events []store.AuditEvent `json:"events"`
		Page   struct {
			Total int `json:"total"`
		} `json:"page"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &page); err != nil {
		t.Fatal(err)
	}
	if page.Page.Total != 1 || len(page.Events) != 1 || page.Events[0].Subject != "pkg:npm/evil-package@1.0.0" {
		t.Fatalf("shield events page = %+v", page)
	}
}
