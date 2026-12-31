//go:build dbtest

package api

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"go.uber.org/zap"

	"github.com/dvorinka/parcelot/internal/auth"
	"github.com/dvorinka/parcelot/internal/config"
	"github.com/dvorinka/parcelot/internal/risk"
	"github.com/dvorinka/parcelot/internal/shieldpolicy"
	"github.com/dvorinka/parcelot/internal/store"
)

func TestShieldPolicyProfilesDualControlExpiryAuditAndSIEMFeedDB(t *testing.T) {
	st, ctx := openAPIDBTestStore(t)
	ownerPassword := "parcelot-shield-policy-owner-1234"
	owner := seedAuthOrgUser(t, st, ctx, ownerPassword)
	approverPassword := "parcelot-shield-policy-approver-1234"
	approverHash, err := auth.HashPassword(approverPassword)
	if err != nil {
		t.Fatal(err)
	}
	approver, err := st.CreateOrgMember(ctx, owner.OrgID, "shield-approver-"+owner.ID.String()[:8]+"@example.invalid", "Shield Approver", approverHash, "admin")
	if err != nil {
		t.Fatalf("CreateOrgMember approver: %v", err)
	}
	srv := New(&config.Config{Env: "development", SessionTTL: time.Hour, PublicBaseURL: "http://localhost:18080"}, st, nil, zap.NewNop(), nil)
	ownerCookie := sessionCookieFromLogin(t, srv, owner.Email, ownerPassword)
	approverCookie := sessionCookieFromLogin(t, srv, approver.Email, approverPassword)

	// Seed a stored malicious package risk signal for one PURL.
	purl := "pkg:npm/evil-package@1.0.0"
	_, err = st.UpsertRiskSignal(ctx, owner.OrgID, risk.Signal{
		SignalID: "pkg.malware.feed", SignalVersion: "1.0.0", SubjectType: risk.SubjectTypePackage,
		SubjectKey: purl, Severity: risk.SeverityCritical, Confidence: risk.ConfidenceConfirmed,
		Title: "Malicious package feed match", Explanation: "fixture malicious package", License: "Parcelot",
		Evidence: []risk.EvidenceLink{{EvidenceType: risk.EvidenceAdvisory, EvidenceRef: "MAL-2026-0001"}},
	})
	if err != nil {
		t.Fatalf("UpsertRiskSignal: %v", err)
	}
	evalBody := map[string]any{"ecosystem": "npm", "package_name": "evil-package", "version": "1.0.0", "environment": "dev"}

	// Default policy blocks malware in dev; profiles can override only dev.
	rec := doJSONRequest(srv, http.MethodPost, "/api/v1/shield/evaluate", evalBody, nil, ownerCookie)
	if rec.Code != http.StatusOK {
		t.Fatalf("evaluate default = %d: %s", rec.Code, rec.Body.String())
	}
	var evalResp struct {
		Decision shieldpolicy.Decision `json:"decision"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &evalResp); err != nil {
		t.Fatal(err)
	}
	if evalResp.Decision.Decision != shieldpolicy.DecisionBlock {
		t.Fatalf("default decision = %+v", evalResp.Decision)
	}

	policy := shieldpolicy.DefaultPolicy()
	policy.Allow = []string{"pkg:npm/org-allowed@1.0.0"}
	policy.Block = []string{"pkg:npm/org-blocked@1.0.0"}
	policy.Profiles = map[string]shieldpolicy.Profile{
		"dev": {SignalPolicy: map[string]string{"pkg.malware.feed": "allow"}},
		"ci":  {FailOpen: func() *bool { v := true; return &v }()},
	}
	rec = doJSONRequest(srv, http.MethodPut, "/api/v1/shield/policy", policy, nil, ownerCookie)
	if rec.Code != http.StatusOK {
		t.Fatalf("PUT shield policy = %d: %s", rec.Code, rec.Body.String())
	}
	var policyResp struct {
		Policy store.ShieldPolicyRecord `json:"policy"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &policyResp); err != nil {
		t.Fatal(err)
	}
	if policyResp.Policy.Revision != 1 || len(policyResp.Policy.Policy.Profiles) != 2 {
		t.Fatalf("stored policy = %+v", policyResp.Policy)
	}
	rec = doJSONRequest(srv, http.MethodPost, "/api/v1/shield/evaluate", evalBody, nil, ownerCookie)
	if rec.Code != http.StatusOK {
		t.Fatalf("evaluate dev = %d: %s", rec.Code, rec.Body.String())
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &evalResp)
	if evalResp.Decision.Decision != shieldpolicy.DecisionAllow || evalResp.Decision.Environment != "dev" {
		t.Fatalf("dev profile decision = %+v", evalResp.Decision)
	}
	prodBody := map[string]any{"ecosystem": "npm", "package_name": "evil-package", "version": "1.0.0", "environment": "prod"}
	rec = doJSONRequest(srv, http.MethodPost, "/api/v1/shield/evaluate", prodBody, nil, ownerCookie)
	_ = json.Unmarshal(rec.Body.Bytes(), &evalResp)
	if evalResp.Decision.Decision != shieldpolicy.DecisionBlock {
		t.Fatalf("prod decision = %+v", evalResp.Decision)
	}
	// Invalid policy signal mapping rejected.
	badPolicy := shieldpolicy.DefaultPolicy()
	badPolicy.SignalPolicy["not.a.real.signal"] = "block"
	if rec := doJSONRequest(srv, http.MethodPut, "/api/v1/shield/policy", badPolicy, nil, ownerCookie); rec.Code != http.StatusBadRequest {
		t.Fatalf("invalid policy = %d: %s", rec.Code, rec.Body.String())
	}

	// Create exception request; requester cannot self-approve (dual control).
	createBody := map[string]any{
		"ecosystem": "npm", "package_name": "evil-package", "version": "1.0.0",
		"environment": "prod", "signal_id": "pkg.malware.feed", "effect": "allow",
		"reason": "dual-control fixture exception", "expires_at": time.Now().UTC().Add(1500 * time.Millisecond).Format(time.RFC3339Nano),
	}
	rec = doJSONRequest(srv, http.MethodPost, "/api/v1/shield/exceptions", createBody, nil, ownerCookie)
	if rec.Code != http.StatusCreated {
		t.Fatalf("create exception = %d: %s", rec.Code, rec.Body.String())
	}
	var created struct {
		Exception store.ShieldException `json:"exception"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &created); err != nil {
		t.Fatal(err)
	}
	if created.Exception.Status != "pending" {
		t.Fatalf("created exception status = %s", created.Exception.Status)
	}
	rec = doJSONRequest(srv, http.MethodPost, "/api/v1/shield/exceptions/"+created.Exception.ID.String()+"/approve", map[string]any{"decision_note": "self attempt"}, nil, ownerCookie)
	if rec.Code != http.StatusConflict {
		t.Fatalf("self approval = %d: %s", rec.Code, rec.Body.String())
	}
	rec = doJSONRequest(srv, http.MethodPost, "/api/v1/shield/exceptions/"+created.Exception.ID.String()+"/approve", map[string]any{"decision_note": "approved by second admin"}, nil, approverCookie)
	if rec.Code != http.StatusOK {
		t.Fatalf("approver approval = %d: %s", rec.Code, rec.Body.String())
	}
	// Active exception allows prod evaluation; audit row carries exception id.
	rec = doJSONRequest(srv, http.MethodPost, "/api/v1/shield/evaluate", prodBody, nil, ownerCookie)
	if rec.Code != http.StatusOK {
		t.Fatalf("evaluate prod with exception = %d: %s", rec.Code, rec.Body.String())
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &evalResp)
	if evalResp.Decision.Decision != shieldpolicy.DecisionAllow || evalResp.Decision.ExceptionID != created.Exception.ID.String() {
		t.Fatalf("exception decision = %+v", evalResp.Decision)
	}
	// Wait for expiry; evaluation blocks again and list shows computed expired.
	time.Sleep(1700 * time.Millisecond)
	rec = doJSONRequest(srv, http.MethodPost, "/api/v1/shield/evaluate", prodBody, nil, ownerCookie)
	evalResp.Decision = shieldpolicy.Decision{}
	_ = json.Unmarshal(rec.Body.Bytes(), &evalResp)
	if evalResp.Decision.Decision != shieldpolicy.DecisionBlock || evalResp.Decision.ExceptionID != "" {
		t.Fatalf("expired exception decision = %+v", evalResp.Decision)
	}
	rec = doJSONRequest(srv, http.MethodGet, "/api/v1/shield/exceptions/"+created.Exception.ID.String(), nil, nil, ownerCookie)
	var expired struct {
		Exception store.ShieldException `json:"exception"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &expired)
	if expired.Exception.Status != "expired" {
		t.Fatalf("expired exception status = %s", expired.Exception.Status)
	}
	// Audit export CSV includes shield.decision rows and metadata decisions.
	rec = doJSONRequest(srv, http.MethodGet, "/api/v1/audit-events?format=csv&action=shield.decision&limit=100", nil, nil, ownerCookie)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "shield.decision") || !strings.Contains(rec.Body.String(), "evil-package") {
		t.Fatalf("audit CSV export = %d: %s", rec.Code, rec.Body.String())
	}
	// SIEM stream feed (AuditEventsAfterCursor) includes shield.decision events.
	events, err := st.AuditEventsAfterCursor(ctx, owner.OrgID, nil, nil, 200)
	if err != nil {
		t.Fatal(err)
	}
	sawShieldDecision := false
	for _, ev := range events {
		if ev.Action == "shield.decision" && strings.Contains(string(ev.Metadata), "evil-package") {
			sawShieldDecision = true
		}
	}
	if !sawShieldDecision {
		t.Fatalf("SIEM event feed missing shield.decision: %+v", events)
	}
	// Revoked active exception stops applying.
	createBody["expires_at"] = time.Now().UTC().Add(time.Hour).Format(time.RFC3339Nano)
	rec = doJSONRequest(srv, http.MethodPost, "/api/v1/shield/exceptions", createBody, nil, ownerCookie)
	_ = json.Unmarshal(rec.Body.Bytes(), &created)
	if rec := doJSONRequest(srv, http.MethodPost, "/api/v1/shield/exceptions/"+created.Exception.ID.String()+"/approve", nil, nil, approverCookie); rec.Code != http.StatusOK {
		t.Fatalf("approve revoke fixture = %d: %s", rec.Code, rec.Body.String())
	}
	if rec := doJSONRequest(srv, http.MethodPost, "/api/v1/shield/exceptions/"+created.Exception.ID.String()+"/revoke", map[string]any{"decision_note": "revoked"}, nil, ownerCookie); rec.Code != http.StatusOK {
		t.Fatalf("revoke = %d: %s", rec.Code, rec.Body.String())
	}
	rec = doJSONRequest(srv, http.MethodPost, "/api/v1/shield/evaluate", prodBody, nil, ownerCookie)
	evalResp.Decision = shieldpolicy.Decision{}
	_ = json.Unmarshal(rec.Body.Bytes(), &evalResp)
	if evalResp.Decision.Decision != shieldpolicy.DecisionBlock {
		t.Fatalf("revoked exception decision = %+v", evalResp.Decision)
	}
}
