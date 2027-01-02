//go:build dbtest

package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"go.uber.org/zap"

	"github.com/dvorinka/parcelot/internal/auth"
	"github.com/dvorinka/parcelot/internal/config"
	"github.com/dvorinka/parcelot/internal/store"
)

func TestMitigationRuleDraftLogOnlyDualControlApprovalAndExpiryDB(t *testing.T) {
	st, ctx := openAPIDBTestStore(t)
	ownerPassword := "parcelot-mitigation-owner-1234"
	owner := seedAuthOrgUser(t, st, ctx, ownerPassword)
	approverPassword := "parcelot-mitigation-approver-1234"
	approverHash, err := auth.HashPassword(approverPassword)
	if err != nil {
		t.Fatal(err)
	}
	approver, err := st.CreateOrgMember(ctx, owner.OrgID, "mitigation-approver-"+owner.ID.String()[:8]+"@example.invalid", "Mitigation Approver", approverHash, "admin")
	if err != nil {
		t.Fatalf("CreateOrgMember approver: %v", err)
	}
	srv := New(&config.Config{Env: "development", SessionTTL: time.Hour, PublicBaseURL: "http://localhost:18080"}, st, nil, zap.NewNop(), nil)
	ownerCookie := sessionCookieFromLogin(t, srv, owner.Email, ownerPassword)
	approverCookie := sessionCookieFromLogin(t, srv, approver.Email, approverPassword)
	project := seedUpdateProjectWithSnapshot(t, st, owner, "mitigation", false)

	createBody := func(overrides map[string]any) map[string]any {
		body := map[string]any{
			"vulnerability_id": "CVE-2026-9999", "package_name": "example-web", "ecosystem": "npm",
			"installed_version": "1.2.3", "fixed_version": "1.2.4", "affected_range": "< 1.2.4",
			"target": "query", "pattern": `(?i)\.\./\.\./etc/passwd`,
		}
		for k, v := range overrides {
			body[k] = v
		}
		return body
	}
	postRule := func(body map[string]any) *httptest.ResponseRecorder {
		t.Helper()
		payload, _ := json.Marshal(body)
		req, err := http.NewRequest(http.MethodPost, "/api/v1/projects/"+project.ID.String()+"/mitigation-rules", strings.NewReader(string(payload)))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Content-Type", "application/json")
		req.AddCookie(ownerCookie)
		rec := httptest.NewRecorder()
		srv.Engine.ServeHTTP(rec, req)
		return rec
	}
	rec := postRule(createBody(nil))
	if rec.Code != http.StatusCreated {
		t.Fatalf("create draft = %d: %s", rec.Code, rec.Body.String())
	}
	var created struct {
		MitigationRule store.MitigationRule `json:"mitigation_rule"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &created); err != nil {
		t.Fatal(err)
	}
	rule := created.MitigationRule
	if rule.Status != "draft" || !rule.LogOnly || rule.Mode != "log_only" || !strings.Contains(rule.SecLang, "DetectionOnly") {
		t.Fatalf("new rule = %+v", rule)
	}
	if !strings.Contains(rule.IngressAnnotations["nginx.ingress.kubernetes.io/modsecurity-snippet"], "SecRule ARGS") {
		// target query maps to ARGS
		t.Fatalf("ingress snippet = %q", rule.IngressAnnotations["nginx.ingress.kubernetes.io/modsecurity-snippet"])
	}
	if rule.VersionEvidence["fixed_version"] != "1.2.4" || len(rule.VersionEvidence) == 0 {
		t.Fatalf("version evidence = %+v", rule.VersionEvidence)
	}

	// Invalid version evidence is rejected.
	if res := postRule(createBody(map[string]any{"fixed_version": "1.2.3"})); res.Code != http.StatusBadRequest {
		t.Fatalf("equal fixed version status = %d", res.Code)
	}

	// Requester cannot approve their own rule; a different admin can.
	rec = doJSONRequest(srv, http.MethodPost, "/api/v1/mitigation-rules/"+rule.ID.String()+"/approve", nil, nil, ownerCookie)
	if rec.Code != http.StatusBadRequest && rec.Code != http.StatusConflict {
		t.Fatalf("self approve = %d: %s", rec.Code, rec.Body.String())
	}
	rec = doJSONRequest(srv, http.MethodPost, "/api/v1/mitigation-rules/"+rule.ID.String()+"/approve", map[string]any{"note": "approved for logging"}, nil, approverCookie)
	if rec.Code != http.StatusOK {
		t.Fatalf("approve = %d: %s", rec.Code, rec.Body.String())
	}
	var approved struct {
		MitigationRule store.MitigationRule `json:"mitigation_rule"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &approved); err != nil {
		t.Fatal(err)
	}
	if approved.MitigationRule.Status != "active" || !approved.MitigationRule.LogOnly || approved.MitigationRule.ApprovedBy == nil {
		t.Fatalf("approved rule = %+v", approved.MitigationRule)
	}
	// Approving again conflicts.
	rec = doJSONRequest(srv, http.MethodPost, "/api/v1/mitigation-rules/"+rule.ID.String()+"/approve", nil, nil, approverCookie)
	if rec.Code != http.StatusConflict {
		t.Fatalf("re-approve = %d: %s", rec.Code, rec.Body.String())
	}
	// Revoke active rule.
	rec = doJSONRequest(srv, http.MethodPost, "/api/v1/mitigation-rules/"+rule.ID.String()+"/revoke", map[string]any{"note": "done"}, nil, ownerCookie)
	if rec.Code != http.StatusOK {
		t.Fatalf("revoke = %d: %s", rec.Code, rec.Body.String())
	}

	// Create a block-mode rule, then expire it via the database and prove it
	// cannot be approved and lists as expired.
	if res := postRule(createBody(map[string]any{"mode": "block"})); res.Code != http.StatusCreated {
		t.Fatalf("create block rule = %d: %s", res.Code, res.Body.String())
	}
	blockRule, err := st.ListMitigationRules(ctx, owner.OrgID, store.MitigationRuleFilter{ProjectID: &project.ID})
	if err != nil || len(blockRule) == 0 {
		t.Fatalf("list rules = %+v err=%v", blockRule, err)
	}
	block := blockRule[0]
	if block.LogOnly || block.Mode != "block" || !strings.Contains(block.SecLang, "deny,status:403") {
		t.Fatalf("block rule = %+v", block)
	}
	if _, err := st.Pool().Exec(ctx, `UPDATE mitigation_rules SET expires_at = now() - interval '1 hour' WHERE id=$1`, block.ID); err != nil {
		t.Fatal(err)
	}
	rec = doJSONRequest(srv, http.MethodGet, "/api/v1/mitigation-rules/"+block.ID.String(), nil, nil, ownerCookie)
	if rec.Code != http.StatusOK {
		t.Fatalf("get expired = %d: %s", rec.Code, rec.Body.String())
	}
	var got struct {
		MitigationRule store.MitigationRule `json:"mitigation_rule"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if !got.MitigationRule.Expired || got.MitigationRule.Status != "expired" {
		t.Fatalf("expired rule = %+v", got.MitigationRule)
	}
	rec = doJSONRequest(srv, http.MethodPost, "/api/v1/mitigation-rules/"+block.ID.String()+"/approve", nil, nil, approverCookie)
	if rec.Code != http.StatusConflict {
		t.Fatalf("approve expired = %d: %s", rec.Code, rec.Body.String())
	}
	// List filter accepts status.
	rec = doJSONRequest(srv, http.MethodGet, "/api/v1/mitigation-rules?project_id="+project.ID.String()+"&status=expired", nil, nil, ownerCookie)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), block.ID.String()) {
		t.Fatalf("list expired = %d: %s", rec.Code, rec.Body.String())
	}
}
