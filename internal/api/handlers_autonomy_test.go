package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"go.uber.org/zap"

	"github.com/dvorinka/parcelot/internal/config"
)

func TestIsLoopbackOrInternalParsesHostnames(t *testing.T) {
	allowed := []string{
		"http://localhost:18080",
		"https://localhost",
		"http://app.local",
		"https://db.internal:5432/path",
		"http://127.0.0.1:5432/db",
		"http://10.0.0.5",
		"http://172.16.4.2:9000",
		"http://192.168.1.10",
		"http://[fd00::1]:9000",
		"http://[::1]:8080",
		"http://100.64.0.1:8080",
		"postgres://parcelot:secret@127.0.0.1:15432/parcelot",
		"localhost",
		"db.internal",
	}
	for _, raw := range allowed {
		if !isLoopbackOrInternal(raw) {
			t.Errorf("isLoopbackOrInternal(%q) = false, want true", raw)
		}
	}
	rejected := []string{
		"",
		"https://example.com",
		"https://evil-localhost.example.com",
		"http://localhost.evil.example",
		"http://evil-localhost",
		"http://notlocalhost:8080",
		"http://10.0.0.1.evil.example",
		"http://127.0.0.1.evil.example",
		"https://mylocal.example",
		"http://db.internal.evil.com",
		"http://[::ffff:8.8.8.8]",
		"http://8.8.8.8",
	}
	for _, raw := range rejected {
		if isLoopbackOrInternal(raw) {
			t.Errorf("isLoopbackOrInternal(%q) = true, want false", raw)
		}
	}
}

func TestSanitizeHostTargetAndRegistryMirrorTarget(t *testing.T) {
	if got := sanitizeHostTarget("https://user:super-secret@mirror.internal:8443/path?token=abc#frag"); got != "https://mirror.internal:8443" {
		t.Fatalf("sanitizeHostTarget = %q", got)
	}
	cfg := &config.Config{}
	def := registryMirrorTarget(cfg)
	if !strings.Contains(def, "9 public package registries") {
		t.Fatalf("default registry target = %q", def)
	}
	cfg.NPMRegistryURL = "https://user:pass@npm-mirror.internal/artifactory/api/npm/npm"
	cfg.PyPIURL = "https://pypi-mirror.internal/simple"
	custom := registryMirrorTarget(cfg)
	if !strings.Contains(custom, "custom registry mirrors") {
		t.Fatalf("custom registry target = %q", custom)
	}
	for _, leak := range []string{"user", "pass", "/artifactory", "/simple"} {
		if strings.Contains(custom, leak) {
			t.Fatalf("registry target leaked %q: %q", leak, custom)
		}
	}
	if !strings.Contains(custom, "https://npm-mirror.internal") || !strings.Contains(custom, "https://pypi-mirror.internal") {
		t.Fatalf("registry target missing mirror hosts: %q", custom)
	}
}

func TestMetaExposesOfflineMode(t *testing.T) {
	for _, offline := range []bool{false, true} {
		cfg := &config.Config{Env: "development", SessionTTL: time.Hour, OfflineMode: offline}
		srv := New(cfg, nil, nil, zap.NewNop(), nil)
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "/api/v1/meta", nil)
		srv.Engine.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("GET /meta offline=%v status=%d body=%s", offline, rec.Code, rec.Body.String())
		}
		var body map[string]any
		if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
			t.Fatal(err)
		}
		if got, ok := body["offline_mode"].(bool); !ok || got != offline {
			t.Fatalf("meta offline_mode = %v, want %v (body=%s)", body["offline_mode"], offline, rec.Body.String())
		}
	}
}

func TestSovereignRoutesRegistered(t *testing.T) {
	cfg := &config.Config{Env: "development", SessionTTL: time.Hour}
	srv := New(cfg, nil, nil, zap.NewNop(), nil)
	want := map[string]bool{
		"POST /api/v1/intelligence/osv-mirror/bootstrap": false,
		"POST /api/v1/airgap/export":                     false,
		"POST /api/v1/airgap/import":                     false,
	}
	for _, route := range srv.Engine.Routes() {
		key := route.Method + " " + route.Path
		if _, ok := want[key]; ok {
			want[key] = true
		}
	}
	for key, found := range want {
		if !found {
			t.Errorf("route %s not registered", key)
		}
	}
}
