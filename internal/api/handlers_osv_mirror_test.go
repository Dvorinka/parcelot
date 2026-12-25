package api

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"go.uber.org/zap"

	"github.com/dvorinka/parcelot/internal/config"
	"github.com/dvorinka/parcelot/internal/store"
)

func TestOSVMirrorStatusReportsRuntimeEcosystems(t *testing.T) {
	cfg := &config.Config{
		OSVMirrorEcosystems:  []string{"npm"},
		OSVMirrorURL:         "https://osv-vulnerabilities.storage.googleapis.com",
		OSVMirrorInterval:    time.Hour,
		OSVMirrorFullRefresh: 7 * 24 * time.Hour,
		OfflineMode:          true,
	}
	rows := []store.OSVMirrorEcosystem{
		{Ecosystem: "npm", Status: "ready", RecordCount: 5},
		{Ecosystem: "PyPI", Status: "ready", RecordCount: 3},
	}
	payload := osvMirrorStatusPayload(cfg, rows)
	if payload["enabled"] != true {
		t.Fatalf("enabled = %v", payload["enabled"])
	}
	if payload["offline_mode"] != true || payload["sync_allowed"] != false {
		t.Fatalf("offline flags = %v / %v", payload["offline_mode"], payload["sync_allowed"])
	}
	if payload["source"] != "https://osv-vulnerabilities.storage.googleapis.com" {
		t.Fatalf("source = %v", payload["source"])
	}
	ecos, ok := payload["ecosystems"].([]osvMirrorEcosystemStatus)
	if !ok {
		t.Fatalf("ecosystems type = %T", payload["ecosystems"])
	}
	if len(ecos) != 2 {
		t.Fatalf("ecosystems = %+v", ecos)
	}
	foundRuntime := false
	for _, e := range ecos {
		if e.Ecosystem == "PyPI" && !e.Configured && e.RecordCount == 3 {
			foundRuntime = true
		}
	}
	if !foundRuntime {
		t.Fatalf("runtime-mirrored PyPI not reported as unconfigured runtime ecosystem: %+v", ecos)
	}

	// With no configured ecosystems, a runtime-mirrored ecosystem still lists
	// and the sanitized source is still reported.
	payload = osvMirrorStatusPayload(&config.Config{OSVMirrorURL: "https://osv.example/prefix?secret=1"}, rows)
	if payload["enabled"] != false {
		t.Fatalf("enabled without configured ecosystems = %v", payload["enabled"])
	}
	if payload["source"] == "" {
		t.Fatal("source empty despite configured URL")
	}
	if _, ok := payload["source"].(string); !ok {
		t.Fatal("source not string")
	}
	if ecos, _ := payload["ecosystems"].([]osvMirrorEcosystemStatus); len(ecos) == 0 {
		t.Fatal("ecosystems omitted")
	}
}

func serveHandler(t *testing.T, handler gin.HandlerFunc, method, path string, body []byte, contentType string) *httptest.ResponseRecorder {
	t.Helper()
	gin.SetMode(gin.TestMode)
	r := gin.New()
	r.Handle(method, path, handler)
	req := httptest.NewRequest(method, path, bytes.NewReader(body))
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	rec := httptest.NewRecorder()
	r.ServeHTTP(rec, req)
	return rec
}

func decodeErrorCode(t *testing.T, rec *httptest.ResponseRecorder) string {
	t.Helper()
	var payload struct {
		Error struct {
			Code string `json:"code"`
		} `json:"error"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &payload); err != nil {
		t.Fatalf("decode error: %v body=%s", err, rec.Body.String())
	}
	return payload.Error.Code
}

func TestBootstrapOSVMirrorValidationAndSuccess(t *testing.T) {
	baseCfg := func() *config.Config {
		return &config.Config{
			OSVMirrorURL:         "https://osv-vulnerabilities.storage.googleapis.com",
			OSVMirrorInterval:    time.Hour,
			OSVMirrorFullRefresh: 7 * 24 * time.Hour,
		}
	}

	t.Run("disabled without configured or requested ecosystems", func(t *testing.T) {
		s := &Server{Cfg: baseCfg(), Log: zap.NewNop()}
		rec := serveHandler(t, s.bootstrapOSVMirror, http.MethodPost, "/bootstrap", nil, "application/json")
		if rec.Code != http.StatusConflict || decodeErrorCode(t, rec) != "osv_mirror_disabled" {
			t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
		}
	})

	t.Run("invalid ecosystems and empty array rejected", func(t *testing.T) {
		s := &Server{Cfg: baseCfg(), Log: zap.NewNop()}
		for _, body := range []string{`{"ecosystems":["bogus"]}`, `{"ecosystems":[]}`, `not-json`} {
			rec := serveHandler(t, s.bootstrapOSVMirror, http.MethodPost, "/bootstrap", []byte(body), "application/json")
			if rec.Code != http.StatusBadRequest {
				t.Fatalf("body=%s status=%d resp=%s", body, rec.Code, rec.Body.String())
			}
		}
	})

	t.Run("offline mode rejects external mirror", func(t *testing.T) {
		cfg := baseCfg()
		cfg.OfflineMode = true
		s := &Server{Cfg: cfg, Log: zap.NewNop()}
		rec := serveHandler(t, s.bootstrapOSVMirror, http.MethodPost, "/bootstrap", []byte(`{"ecosystems":["npm"]}`), "application/json")
		if rec.Code != http.StatusConflict || decodeErrorCode(t, rec) != "offline_mode" {
			t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
		}
	})

	t.Run("accepted starts bounded runner once and rejects race", func(t *testing.T) {
		cfg := baseCfg()
		cfg.OfflineMode = true
		cfg.OSVMirrorURL = "file:///srv/osv-mirror"
		started := make(chan []string, 1)
		release := make(chan struct{})
		s := &Server{Cfg: cfg, Log: zap.NewNop()}
		s.osvBootstrap = func(_ context.Context, ecos []string) error {
			started <- ecos
			<-release
			return nil
		}
		rec := serveHandler(t, s.bootstrapOSVMirror, http.MethodPost, "/bootstrap", []byte(`{"ecosystems":["npm","PyPI"]}`), "application/json")
		if rec.Code != http.StatusAccepted {
			t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
		}
		var resp struct {
			Status      string   `json:"status"`
			Ecosystems  []string `json:"ecosystems"`
			OfflineMode bool     `json:"offline_mode"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
			t.Fatal(err)
		}
		if resp.Status != "started" || len(resp.Ecosystems) != 2 || resp.Ecosystems[1] != "PyPI" || !resp.OfflineMode {
			t.Fatalf("response = %+v", resp)
		}
		select {
		case got := <-started:
			if len(got) != 2 || got[0] != "npm" || got[1] != "PyPI" {
				t.Fatalf("runner ecosystems = %v", got)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("runner did not start")
		}
		// Second concurrent call must conflict while running.
		rec2 := serveHandler(t, s.bootstrapOSVMirror, http.MethodPost, "/bootstrap", []byte(`{"ecosystems":["npm"]}`), "application/json")
		if rec2.Code != http.StatusConflict || decodeErrorCode(t, rec2) != "osv_mirror_bootstrap_running" {
			t.Fatalf("concurrent status=%d body=%s", rec2.Code, rec2.Body.String())
		}
		close(release)
		waitFor(t, func() bool { return !s.osvBootstrapRunning.Load() })
	})

	t.Run("uses configured ecosystems when body omitted", func(t *testing.T) {
		cfg := baseCfg()
		cfg.OSVMirrorEcosystems = []string{"Go"}
		var mu sync.Mutex
		var got []string
		s := &Server{Cfg: cfg, Log: zap.NewNop()}
		s.osvBootstrap = func(_ context.Context, ecos []string) error {
			mu.Lock()
			got = append([]string(nil), ecos...)
			mu.Unlock()
			return nil
		}
		rec := serveHandler(t, s.bootstrapOSVMirror, http.MethodPost, "/bootstrap", nil, "application/json")
		if rec.Code != http.StatusAccepted {
			t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
		}
		waitFor(t, func() bool { return !s.osvBootstrapRunning.Load() })
		mu.Lock()
		defer mu.Unlock()
		if len(got) != 1 || got[0] != "Go" {
			t.Fatalf("runner ecosystems = %v, want [Go]", got)
		}
	})
}

func waitFor(t *testing.T, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatal("condition not reached in time")
}
