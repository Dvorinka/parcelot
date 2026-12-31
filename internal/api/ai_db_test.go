//go:build dbtest

package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"go.uber.org/zap"

	"github.com/dvorinka/parcelot/internal/config"
	"github.com/dvorinka/parcelot/internal/secrets"
	"github.com/dvorinka/parcelot/internal/store"
)

func TestOptionalAIProviderAndPolicyDB(t *testing.T) {
	st, ctx := openAPIDBTestStore(t)
	password := "parcelot-ai-dbtest-1234"
	owner := seedAuthOrgUser(t, st, ctx, password)

	providerSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/chat/completions" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"id":"req_ai_test","model":"test-model","choices":[{"message":{"content":"OK"},"finish_reason":"stop"}],"usage":{"prompt_tokens":11,"completion_tokens":3}}`))
	}))
	defer providerSrv.Close()

	cipher, err := secrets.New([]byte("01234567890123456789012345678901"))
	if err != nil {
		t.Fatalf("secrets.New: %v", err)
	}
	cfg := &config.Config{
		Env: "development", SessionTTL: time.Hour, ManifestMaxBytes: 4 << 20,
		PublicBaseURL: "http://localhost:18080",
		SecretKey:     []byte("01234567890123456789012345678901"),
	}
	srv := New(cfg, st, cipher, zap.NewNop(), nil)
	cookie := sessionCookieFromLogin(t, srv, owner.Email, password)

	project, err := st.UpsertProject(ctx, store.Project{
		OrgID: owner.OrgID, Slug: "ai-" + uuid.NewString()[:8], Name: "ai-app",
		Provider: "github", RepoFullName: "acme/ai-app", DefaultBranch: "main", Status: "active",
	})
	if err != nil {
		t.Fatalf("upsert project: %v", err)
	}

	// Unauthenticated reads are rejected.
	if rec := doJSONRequest(srv, http.MethodGet, "/api/v1/ai/providers", nil, nil); rec.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated provider list = %d, want 401", rec.Code)
	}

	// Create a provider with a sealed write-only API key.
	rec := doJSONRequest(srv, http.MethodPost, "/api/v1/ai/providers", map[string]any{
		"name": "dbtest-provider", "preset": "custom-openai-compatible",
		"protocol": "openai-compatible", "base_url": providerSrv.URL + "/v1",
		"model": "test-model", "api_key": "sk-ai-dbtest-secret",
	}, nil, cookie)
	if rec.Code != http.StatusCreated {
		t.Fatalf("create provider = %d: %s", rec.Code, rec.Body.String())
	}
	var created struct {
		Provider store.AIProvider `json:"provider"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &created); err != nil {
		t.Fatalf("decode provider: %v", err)
	}
	if created.Provider.ID == uuid.Nil || !created.Provider.HasAPIKey || created.Provider.Status != "untested" {
		t.Fatalf("created provider = %+v", created.Provider)
	}
	if strings.Contains(rec.Body.String(), "sk-ai-dbtest-secret") {
		t.Fatalf("provider response leaked API key: %s", rec.Body.String())
	}
	var ciphertextLen int
	var nonceLen int
	if err := st.Pool().QueryRow(ctx, `SELECT octet_length(api_key_ciphertext), octet_length(api_key_nonce) FROM ai_providers WHERE id=$1`, created.Provider.ID).Scan(&ciphertextLen, &nonceLen); err != nil {
		t.Fatal(err)
	}
	if ciphertextLen == 0 || nonceLen == 0 {
		t.Fatal("provider API key was not sealed")
	}

	// Duplicate name is a conflict; invalid protocol is rejected.
	if rec := doJSONRequest(srv, http.MethodPost, "/api/v1/ai/providers", map[string]any{
		"name": "dbtest-provider", "protocol": "openai-compatible", "base_url": providerSrv.URL + "/v1", "model": "test-model",
	}, nil, cookie); rec.Code != http.StatusConflict {
		t.Fatalf("duplicate provider = %d: %s", rec.Code, rec.Body.String())
	}
	if rec := doJSONRequest(srv, http.MethodPost, "/api/v1/ai/providers", map[string]any{
		"name": "bad-provider", "protocol": "not-real", "base_url": "https://api.example.com", "model": "m",
	}, nil, cookie); rec.Code != http.StatusBadRequest {
		t.Fatalf("invalid protocol = %d: %s", rec.Code, rec.Body.String())
	}

	// Test connection calls the local fake provider and records usage.
	testRec := doJSONRequest(srv, http.MethodPost, "/api/v1/ai/providers/"+created.Provider.ID.String()+"/test", nil, nil, cookie)
	if testRec.Code != http.StatusOK {
		t.Fatalf("test provider = %d: %s", testRec.Code, testRec.Body.String())
	}
	var testOut struct {
		OK       bool             `json:"ok"`
		Provider store.AIProvider `json:"provider"`
		Result   struct {
			Model string `json:"model"`
		} `json:"result"`
	}
	if err := json.Unmarshal(testRec.Body.Bytes(), &testOut); err != nil {
		t.Fatalf("decode test: %v", err)
	}
	if !testOut.OK || testOut.Provider.Status != "ok" || testOut.Provider.LastTestedAt == nil {
		t.Fatalf("provider test = %+v", testOut)
	}
	var usageCount int
	var inputTokens, outputTokens int64
	if err := st.Pool().QueryRow(ctx, `
		SELECT count(*), COALESCE(sum(input_tokens),0), COALESCE(sum(output_tokens),0)
		FROM ai_usage WHERE org_id=$1 AND provider_id=$2 AND use_case='connection_test'`,
		owner.OrgID, created.Provider.ID).Scan(&usageCount, &inputTokens, &outputTokens); err != nil {
		t.Fatal(err)
	}
	if usageCount != 1 || inputTokens != 11 || outputTokens != 3 {
		t.Fatalf("usage rows=%d input=%d output=%d, want 1/11/3", usageCount, inputTokens, outputTokens)
	}

	// Update without api_key keeps the sealed key; empty api_key clears it.
	updateRec := doJSONRequest(srv, http.MethodPut, "/api/v1/ai/providers/"+created.Provider.ID.String(), map[string]any{
		"model": "test-model-2",
	}, nil, cookie)
	if updateRec.Code != http.StatusOK {
		t.Fatalf("update provider = %d: %s", updateRec.Code, updateRec.Body.String())
	}
	var updated struct {
		Provider store.AIProvider `json:"provider"`
	}
	_ = json.Unmarshal(updateRec.Body.Bytes(), &updated)
	if updated.Provider.Model != "test-model-2" || !updated.Provider.HasAPIKey {
		t.Fatalf("updated provider = %+v", updated.Provider)
	}
	clearRec := doJSONRequest(srv, http.MethodPut, "/api/v1/ai/providers/"+created.Provider.ID.String(), map[string]any{
		"api_key": "",
	}, nil, cookie)
	if clearRec.Code != http.StatusOK {
		t.Fatalf("clear key = %d: %s", clearRec.Code, clearRec.Body.String())
	}
	var cleared struct {
		Provider store.AIProvider `json:"provider"`
	}
	_ = json.Unmarshal(clearRec.Body.Bytes(), &cleared)
	if cleared.Provider.HasAPIKey {
		t.Fatal("clearing api_key left a sealed key")
	}

	// Org policy defaults off, then saves an explicit all-projects scope.
	getPolicy := doJSONRequest(srv, http.MethodGet, "/api/v1/ai/policy", nil, nil, cookie)
	if getPolicy.Code != http.StatusOK || !strings.Contains(getPolicy.Body.String(), `"enabled":false`) {
		t.Fatalf("default policy = %d: %s", getPolicy.Code, getPolicy.Body.String())
	}
	putPolicy := doJSONRequest(srv, http.MethodPut, "/api/v1/ai/policy", map[string]any{
		"enabled": true, "all_projects": true,
		"use_cases":         []string{"triage_explanation", "pr_draft"},
		"daily_token_limit": 100000, "monthly_token_limit": 1000000,
		"daily_cost_micros_limit": 5000000, "hard_stop": true,
	}, nil, cookie)
	if putPolicy.Code != http.StatusOK {
		t.Fatalf("put org policy = %d: %s", putPolicy.Code, putPolicy.Body.String())
	}
	if !strings.Contains(putPolicy.Body.String(), `"all_projects":true`) || !strings.Contains(putPolicy.Body.String(), "triage_explanation") {
		t.Fatalf("org policy payload = %s", putPolicy.Body.String())
	}
	if rec := doJSONRequest(srv, http.MethodPut, "/api/v1/ai/policy", map[string]any{
		"enabled": true, "use_cases": []string{"not_real"},
	}, nil, cookie); rec.Code != http.StatusBadRequest {
		t.Fatalf("invalid use case = %d: %s", rec.Code, rec.Body.String())
	}

	// Project policy override is scoped and cannot claim all projects.
	putProject := doJSONRequest(srv, http.MethodPut, "/api/v1/projects/"+project.ID.String()+"/ai-policy", map[string]any{
		"enabled": true, "use_cases": []string{"pr_draft"}, "hard_stop": true,
	}, nil, cookie)
	if putProject.Code != http.StatusOK {
		t.Fatalf("put project policy = %d: %s", putProject.Code, putProject.Body.String())
	}
	if rec := doJSONRequest(srv, http.MethodPut, "/api/v1/projects/"+project.ID.String()+"/ai-policy", map[string]any{
		"enabled": true, "all_projects": true,
	}, nil, cookie); rec.Code != http.StatusBadRequest {
		t.Fatalf("project all_projects = %d: %s", rec.Code, rec.Body.String())
	}
	getProject := doJSONRequest(srv, http.MethodGet, "/api/v1/projects/"+project.ID.String()+"/ai-policy", nil, nil, cookie)
	if getProject.Code != http.StatusOK || !strings.Contains(getProject.Body.String(), project.ID.String()) {
		t.Fatalf("get project policy = %d: %s", getProject.Code, getProject.Body.String())
	}

	// Usage summary reports tokens and unknown cost explicitly.
	summaryRec := doJSONRequest(srv, http.MethodGet, "/api/v1/ai/usage/summary?project_id="+project.ID.String(), nil, nil, cookie)
	if summaryRec.Code != http.StatusOK {
		t.Fatalf("usage summary = %d: %s", summaryRec.Code, summaryRec.Body.String())
	}
	var summaryOut struct {
		Summary store.AIUsageSummary `json:"summary"`
	}
	if err := json.Unmarshal(summaryRec.Body.Bytes(), &summaryOut); err != nil {
		t.Fatalf("decode summary: %v", err)
	}
	if summaryOut.Summary.Totals.Requests != 0 {
		t.Fatalf("project-scoped usage should exclude the projectless connection test: %+v", summaryOut.Summary.Totals)
	}
	orgSummary := doJSONRequest(srv, http.MethodGet, "/api/v1/ai/usage/summary", nil, nil, cookie)
	if orgSummary.Code != http.StatusOK || !strings.Contains(orgSummary.Body.String(), `"requests":1`) {
		t.Fatalf("org usage summary = %d: %s", orgSummary.Code, orgSummary.Body.String())
	}
	if rec := doJSONRequest(srv, http.MethodGet, "/api/v1/ai/usage/summary?use_case=not_real", nil, nil, cookie); rec.Code != http.StatusBadRequest {
		t.Fatalf("invalid usage filter = %d: %s", rec.Code, rec.Body.String())
	}

	// Delete removes the provider; usage rows remain with provider_id nulled.
	deleteRec := doJSONRequest(srv, http.MethodDelete, "/api/v1/ai/providers/"+created.Provider.ID.String(), nil, nil, cookie)
	if deleteRec.Code != http.StatusNoContent {
		t.Fatalf("delete provider = %d: %s", deleteRec.Code, deleteRec.Body.String())
	}
	if rec := doJSONRequest(srv, http.MethodGet, "/api/v1/ai/providers", nil, nil, cookie); strings.Contains(rec.Body.String(), "dbtest-provider") {
		t.Fatalf("deleted provider still listed: %s", rec.Body.String())
	}
}
