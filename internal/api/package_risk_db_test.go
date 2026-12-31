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

func TestPackageRiskRegistryAndPageDB(t *testing.T) {
	st, ctx := openAPIDBTestStore(t)
	password := "parcelot-pkgrisk-dbtest-1234"
	owner := seedAuthOrgUser(t, st, ctx, password)
	cipher, err := secrets.New([]byte("01234567890123456789012345678901"))
	if err != nil {
		t.Fatal(err)
	}
	srv := New(&config.Config{Env: "development", SessionTTL: time.Hour, PublicBaseURL: "http://localhost:18080"}, st, cipher, zap.NewNop(), nil)
	cookie := sessionCookieFromLogin(t, srv, owner.Email, password)
	purl := "pkg:npm/fixture-risk@1.2.3"

	// Registry endpoint exposes every deterministic definition with docs.
	rec := doJSONRequest(srv, http.MethodGet, "/api/v1/risk-signals/registry", nil, nil, cookie)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET registry = %d: %s", rec.Code, rec.Body.String())
	}
	var registry struct {
		Signals []risk.Definition `json:"signals"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &registry); err != nil {
		t.Fatal(err)
	}
	if len(registry.Signals) != 10 {
		t.Fatalf("registry signals = %d, want 10", len(registry.Signals))
	}

	// Seed all ten fixture package signals through the API.
	severities := []string{"critical", "critical", "high", "medium", "medium", "high", "high", "medium", "high", "high"}
	for i, def := range risk.Registry() {
		body := map[string]any{
			"signal_id": def.ID, "signal_version": def.Version, "subject_type": "package", "subject_key": purl,
			"severity": severities[i], "confidence": "high", "title": def.Title, "explanation": def.Explanation,
			"license": def.License, "evidence": []map[string]any{{
				"evidence_type": "package", "evidence_ref": purl, "description": "fixture " + def.Category,
			}},
		}
		if rec := doJSONRequest(srv, http.MethodPost, "/api/v1/risk-signals", body, nil, cookie); rec.Code != http.StatusOK {
			t.Fatalf("POST signal %s = %d: %s", def.ID, rec.Code, rec.Body.String())
		}
	}

	rec = doJSONRequest(srv, http.MethodGet, "/api/v1/packages/risk?subject_key="+purl, nil, nil, cookie)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET package risk = %d: %s", rec.Code, rec.Body.String())
	}
	var page struct {
		SubjectKey string            `json:"subject_key"`
		Signals    []risk.Signal     `json:"signals"`
		Registry   []risk.Definition `json:"registry"`
		Missing    []string          `json:"missing"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &page); err != nil {
		t.Fatal(err)
	}
	if page.SubjectKey != purl || len(page.Signals) != 10 || len(page.Registry) != 10 || len(page.Missing) != 0 {
		t.Fatalf("package risk page = subject=%s signals=%d registry=%d missing=%v", page.SubjectKey, len(page.Signals), len(page.Registry), page.Missing)
	}
	seen := map[string]bool{}
	for _, sig := range page.Signals {
		if len(sig.Evidence) == 0 || sig.Confidence == "" || sig.DocsURL == "" || sig.License == "" || sig.SignalVersion == "" {
			t.Fatalf("signal not explainable: %+v", sig)
		}
		seen[sig.SignalID] = true
	}
	for _, def := range risk.Registry() {
		if !seen[def.ID] {
			t.Fatalf("package page missing signal %s", def.ID)
		}
	}
	// Another org cannot see these signals; an unknown package lists all missing.
	other := seedAuthOrgUser(t, st, ctx, password)
	otherCookie := sessionCookieFromLogin(t, srv, other.Email, password)
	rec = doJSONRequest(srv, http.MethodGet, "/api/v1/packages/risk?subject_key="+purl, nil, nil, otherCookie)
	if rec.Code != http.StatusOK {
		t.Fatalf("other org package risk = %d: %s", rec.Code, rec.Body.String())
	}
	var otherPage struct {
		Signals []risk.Signal `json:"signals"`
		Missing []string      `json:"missing"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &otherPage); err != nil {
		t.Fatal(err)
	}
	if len(otherPage.Signals) != 0 || len(otherPage.Missing) != 10 {
		t.Fatalf("other org page signals=%d missing=%d", len(otherPage.Signals), len(otherPage.Missing))
	}
	if rec := doJSONRequest(srv, http.MethodGet, "/api/v1/packages/risk", nil, nil, cookie); rec.Code != http.StatusBadRequest {
		t.Fatalf("missing subject_key = %d: %s", rec.Code, rec.Body.String())
	}
}
