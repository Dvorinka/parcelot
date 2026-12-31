package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"go.uber.org/zap"

	"github.com/dvorinka/parcelot/internal/config"
)

func TestAgentDiscoveryEndpointsArePublicAndSafe(t *testing.T) {
	srv := New(&config.Config{
		Env:           "development",
		PublicBaseURL: "https://parcelot.example",
	}, nil, nil, zap.NewNop(), nil)

	t.Run("llms.txt", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/llms.txt", nil)
		rec := httptest.NewRecorder()
		srv.Engine.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("status = %d, body=%s", rec.Code, rec.Body.String())
		}
		if ct := rec.Header().Get("Content-Type"); !strings.HasPrefix(ct, "text/plain") {
			t.Fatalf("content-type = %q", ct)
		}
		body := rec.Body.String()
		if !strings.Contains(body, "# Parcelot") || !strings.Contains(body, "Agent discovery") {
			t.Fatalf("llms.txt missing expected sections: %s", body)
		}
	})

	t.Run("agents.json", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/.well-known/agents.json", nil)
		rec := httptest.NewRecorder()
		srv.Engine.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("status = %d, body=%s", rec.Code, rec.Body.String())
		}
		var doc map[string]any
		if err := json.Unmarshal(rec.Body.Bytes(), &doc); err != nil {
			t.Fatalf("decode: %v body=%s", err, rec.Body.String())
		}
		if doc["schema"] != "parcelot.agents.v1" || doc["name"] != "Parcelot" {
			t.Fatalf("discovery identity = %#v", doc)
		}
		if doc["base_url"] != "https://parcelot.example" || doc["version"] == "" {
			t.Fatalf("discovery runtime fields = %#v", doc)
		}
		mcp, ok := doc["mcp"].(map[string]any)
		if !ok || mcp["http_endpoint"] != "/api/v1/mcp" || mcp["tools"] != float64(27) {
			t.Fatalf("mcp discovery = %#v", doc["mcp"])
		}
		safety, ok := doc["safety"].(map[string]any)
		if !ok || safety["read_only_default"] != true || safety["writes_require_scope"] != true {
			t.Fatalf("safety discovery = %#v", doc["safety"])
		}
		raw := strings.ToLower(rec.Body.String())
		for _, forbidden := range []string{"password", "secret_key", "authored by"} {
			if strings.Contains(raw, forbidden) {
				t.Fatalf("discovery document leaked %q: %s", forbidden, rec.Body.String())
			}
		}
	})
}
