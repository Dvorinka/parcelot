//go:build dbtest

package api

import (
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"go.uber.org/zap"

	"github.com/dvorinka/parcelot/internal/config"
	"github.com/dvorinka/parcelot/internal/risk"
	"github.com/dvorinka/parcelot/internal/secrets"
)

func TestRiskSignalAPIRoundTripDB(t *testing.T) {
	st, ctx := openAPIDBTestStore(t)
	password := "parcelot-risk-dbtest-1234"
	owner := seedAuthOrgUser(t, st, ctx, password)
	other := seedAuthOrgUser(t, st, ctx, password)

	cipher, err := secrets.New([]byte("01234567890123456789012345678901"))
	if err != nil {
		t.Fatalf("secrets.New: %v", err)
	}
	srv := New(&config.Config{
		Env: "development", SessionTTL: time.Hour, ManifestMaxBytes: 4 << 20,
		PublicBaseURL: "http://localhost:18080",
		SecretKey:     []byte("01234567890123456789012345678901"),
	}, st, cipher, zap.NewNop(), nil)
	cookie := sessionCookieFromLogin(t, srv, owner.Email, password)
	otherCookie := sessionCookieFromLogin(t, srv, other.Email, password)

	if rec := doJSONRequest(srv, http.MethodGet, "/api/v1/risk-signals", nil, nil); rec.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated risk-signal list = %d, want 401", rec.Code)
	}

	body := map[string]any{
		"signal_id":    "pkg.install-script.network",
		"subject_type": "package",
		"subject_key":  "pkg:npm/example@1.0.0",
		"severity":     "high",
		"confidence":   "medium",
		"title":        "Install script makes a network request",
		"explanation":  "The postinstall hook downloads an executable during install.",
		"license":      "MIT",
		"detail":       map[string]any{"hook": "postinstall"},
		"evidence": []map[string]any{{
			"evidence_type": "artifact",
			"evidence_ref":  "sha256:abc",
			"description":   "Static archive analysis",
		}},
	}
	rec := doJSONRequest(srv, http.MethodPost, "/api/v1/risk-signals", body, nil, cookie)
	if rec.Code != http.StatusOK {
		t.Fatalf("POST /risk-signals = %d: %s", rec.Code, rec.Body.String())
	}
	var stored struct {
		Signal risk.Signal `json:"signal"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &stored); err != nil {
		t.Fatalf("decode stored signal: %v", err)
	}
	if stored.Signal.ID.String() == "00000000-0000-0000-0000-000000000000" ||
		stored.Signal.SignalID != "pkg.install-script.network" ||
		stored.Signal.SubjectType != "package" ||
		stored.Signal.SignalVersion != "1.0.0" ||
		len(stored.Signal.Evidence) != 1 || stored.Signal.Evidence[0].EvidenceRef != "sha256:abc" {
		t.Fatalf("stored signal = %+v", stored.Signal)
	}

	var listed struct {
		Signals []risk.Signal `json:"signals"`
		Page    struct {
			Limit  int `json:"limit"`
			Offset int `json:"offset"`
			Total  int `json:"total"`
		} `json:"page"`
	}
	rec = doJSONRequest(srv, http.MethodGet, "/api/v1/risk-signals?subject_type=package&subject_key=pkg%3Anpm%2Fexample%401.0.0&signal_id=pkg.install-script.network", nil, nil, cookie)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /risk-signals = %d: %s", rec.Code, rec.Body.String())
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &listed); err != nil {
		t.Fatalf("decode listed signals: %v", err)
	}
	if listed.Page.Total != 1 || len(listed.Signals) != 1 || listed.Signals[0].ID != stored.Signal.ID || listed.Signals[0].Detail["hook"] != "postinstall" {
		t.Fatalf("listed signals = %+v", listed)
	}

	// Tenant isolation: another organization cannot list the signal.
	rec = doJSONRequest(srv, http.MethodGet, "/api/v1/risk-signals", nil, nil, otherCookie)
	if rec.Code != http.StatusOK {
		t.Fatalf("other org GET /risk-signals = %d: %s", rec.Code, rec.Body.String())
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &listed); err != nil {
		t.Fatalf("decode other-org signals: %v", err)
	}
	if listed.Page.Total != 0 || len(listed.Signals) != 0 {
		t.Fatalf("other org saw signals: %+v", listed)
	}

	// Legend exposes the enums used by clients.
	rec = doJSONRequest(srv, http.MethodGet, "/api/v1/risk-signals/legend", nil, nil, cookie)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /risk-signals/legend = %d: %s", rec.Code, rec.Body.String())
	}
	var legend struct {
		FindingKinds     []string `json:"finding_kinds"`
		ReachabilityTier []string `json:"reachability_tiers"`
		EvidenceTypes    []string `json:"evidence_types"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &legend); err != nil {
		t.Fatalf("decode legend: %v", err)
	}
	if len(legend.FindingKinds) == 0 || len(legend.ReachabilityTier) == 0 || len(legend.EvidenceTypes) == 0 {
		t.Fatalf("legend = %+v", legend)
	}

	// Missing evidence is rejected explicitly.
	bad := map[string]any{
		"signal_id":    "pkg.install-script.network",
		"subject_type": "package",
		"subject_key":  "pkg:npm/other@1.0.0",
		"license":      "MIT",
	}
	if rec := doJSONRequest(srv, http.MethodPost, "/api/v1/risk-signals", bad, nil, cookie); rec.Code != http.StatusBadRequest || apiErrorCode(t, rec) != "invalid_signal" {
		t.Fatalf("bad signal = %d body=%s, want 400 invalid_signal", rec.Code, rec.Body.String())
	}
	if rec := doJSONRequest(srv, http.MethodGet, "/api/v1/risk-signals?subject_type=host", nil, nil, cookie); rec.Code != http.StatusBadRequest || apiErrorCode(t, rec) != "invalid_filter" {
		t.Fatalf("bad filter = %d body=%s, want 400 invalid_filter", rec.Code, rec.Body.String())
	}

	// Read-only tokens can read but cannot write signals.
	mint := doJSONRequest(srv, http.MethodPost, "/api/v1/auth/tokens", map[string]any{
		"name": "risk-readonly", "scopes": []string{"read"}, "days": 1,
	}, nil, cookie)
	if mint.Code != http.StatusCreated {
		t.Fatalf("mint read token = %d: %s", mint.Code, mint.Body.String())
	}
	var tokenResp struct {
		Token string `json:"token"`
	}
	if err := json.Unmarshal(mint.Body.Bytes(), &tokenResp); err != nil {
		t.Fatalf("decode token: %v", err)
	}
	readAuth := map[string]string{"Authorization": "Bearer " + tokenResp.Token}
	if rec := doJSONRequest(srv, http.MethodGet, "/api/v1/risk-signals", nil, readAuth); rec.Code != http.StatusOK {
		t.Fatalf("read token GET risk-signals = %d: %s", rec.Code, rec.Body.String())
	}
	if rec := doJSONRequest(srv, http.MethodPost, "/api/v1/risk-signals", body, readAuth); rec.Code != http.StatusForbidden || apiErrorCode(t, rec) != "insufficient_scope" {
		t.Fatalf("read token POST risk-signals = %d body=%s, want 403 insufficient_scope", rec.Code, rec.Body.String())
	}

	var auditCount int
	if err := st.Pool().QueryRow(ctx, `SELECT count(*) FROM audit_events WHERE org_id=$1 AND action='risk_signal.upserted'`, owner.OrgID).Scan(&auditCount); err != nil {
		t.Fatalf("count audit rows: %v", err)
	}
	if auditCount != 1 {
		t.Fatalf("risk_signal.upserted audit rows = %d, want 1", auditCount)
	}
}
