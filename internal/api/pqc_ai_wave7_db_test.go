//go:build dbtest

package api

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"go.uber.org/zap"

	"github.com/dvorinka/parcelot/internal/config"
	"github.com/dvorinka/parcelot/internal/egress"
	"github.com/dvorinka/parcelot/internal/secrets"
)

func TestPQCDepthAndAIWave7DB(t *testing.T) {
	st, ctx := openAPIDBTestStore(t)
	pw := "parcelot-w7-pw-1234"
	owner := seedAuthOrgUser(t, st, ctx, pw)
	cipher, err := secrets.New([]byte("01234567890123456789012345678901"))
	if err != nil {
		t.Fatal(err)
	}
	srv := New(&config.Config{Env: "development", SessionTTL: time.Hour, PublicBaseURL: "http://localhost:18080"}, st, cipher, zap.NewNop(), nil)
	cookie := sessionCookieFromLogin(t, srv, owner.Email, pw)

	// 1. PQC compliance profiles + custody health + watch list upsert.
	cpRec := doJSONRequest(srv, http.MethodGet, "/api/v1/pqc/compliance-profiles", nil, nil, cookie)
	if cpRec.Code != http.StatusOK || !strings.Contains(cpRec.Body.String(), "nist-ir-8547") || !strings.Contains(cpRec.Body.String(), "not legal") {
		t.Fatalf("compliance profiles = %d: %s", cpRec.Code, cpRec.Body.String())
	}
	cuRec := doJSONRequest(srv, http.MethodGet, "/api/v1/pqc/custody", nil, nil, cookie)
	if cuRec.Code != http.StatusOK || !strings.Contains(cuRec.Body.String(), `"healthy":true`) {
		t.Fatalf("custody = %d: %s", cuRec.Code, cuRec.Body.String())
	}
	wRec := doJSONRequest(srv, http.MethodPost, "/api/v1/pqc/watch", map[string]any{
		"standard_id": "CUSTOM-PQC-2029", "title": "Internal migration cutoff", "authority": "SecEng", "status": "planned", "effective_year": 2029,
	}, nil, cookie)
	if wRec.Code != http.StatusOK || !strings.Contains(wRec.Body.String(), "CUSTOM-PQC-2029") {
		t.Fatalf("watch upsert = %d: %s", wRec.Code, wRec.Body.String())
	}

	// 2. Offline mode refuses outbound live TLS probe with 403.
	prevOffline := egress.Offline()
	egress.Install(true)
	defer egress.Install(prevOffline)
	pRec := doJSONRequest(srv, http.MethodPost, "/api/v1/pqc/probes/tls", map[string]any{"host": "example.com", "port": 443}, nil, cookie)
	if pRec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 offline probe refusal, got %d: %s", pRec.Code, pRec.Body.String())
	}
	egress.Install(false)

	// 3. AI provider model discovery via loopback httptest with key redaction.
	mockAI := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/models" && r.Header.Get("Authorization") == "Bearer test-api-key-99" {
			_, _ = io.WriteString(w, `{"data":[{"id":"demo-model-a"},{"id":"demo-model-b"}]}`)
			return
		}
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = io.WriteString(w, `{"error":"bad test-api-key-99"}`)
	}))
	defer mockAI.Close()

	crRec := doJSONRequest(srv, http.MethodPost, "/api/v1/ai/providers", map[string]any{
		"name": "Loopback AI", "protocol": "openai-compatible", "base_url": mockAI.URL + "/v1",
		"model": "demo-model-a", "api_key": "test-api-key-99", "enabled": true,
	}, nil, cookie)
	if crRec.Code != http.StatusCreated {
		t.Fatalf("create provider = %d: %s", crRec.Code, crRec.Body.String())
	}
	var crBody struct {
		Provider struct {
			ID string `json:"id"`
		} `json:"provider"`
	}
	if err := json.Unmarshal(crRec.Body.Bytes(), &crBody); err != nil || crBody.Provider.ID == "" {
		t.Fatalf("decode provider id: %v (%s)", err, crRec.Body.String())
	}
	provID := crBody.Provider.ID
	mRec := doJSONRequest(srv, http.MethodGet, "/api/v1/ai/providers/"+provID+"/models", nil, nil, cookie)
	if mRec.Code != http.StatusOK || !strings.Contains(mRec.Body.String(), "demo-model-b") || strings.Contains(mRec.Body.String(), "test-api-key-99") {
		t.Fatalf("discover models = %d: %s", mRec.Code, mRec.Body.String())
	}

	// 4. Per-user AI opt-out preference persistence.
	prefPut := doJSONRequest(srv, http.MethodPut, "/api/v1/ai/preferences", map[string]any{
		"ai_opt_out": true, "default_use_case": "triage_explanation", "preferred_model": "demo-model-a",
	}, nil, cookie)
	if prefPut.Code != http.StatusOK || !strings.Contains(prefPut.Body.String(), `"ai_opt_out":true`) {
		t.Fatalf("put ai prefs = %d: %s", prefPut.Code, prefPut.Body.String())
	}
	prefGet := doJSONRequest(srv, http.MethodGet, "/api/v1/ai/preferences", nil, nil, cookie)
	if prefGet.Code != http.StatusOK || !strings.Contains(prefGet.Body.String(), `"ai_opt_out":true`) {
		t.Fatalf("get ai prefs = %d: %s", prefGet.Code, prefGet.Body.String())
	}

	// 5. Invoice reconciliation math.
	recRec := doJSONRequest(srv, http.MethodGet, "/api/v1/ai/usage/reconcile?invoice_total_usd=12.50&invoice_tokens=5000", nil, nil, cookie)
	if recRec.Code != http.StatusOK || !strings.Contains(recRec.Body.String(), `"cost_delta_usd":12.5`) || !strings.Contains(recRec.Body.String(), `"token_delta":5000`) {
		t.Fatalf("reconcile = %d: %s", recRec.Code, recRec.Body.String())
	}
}
