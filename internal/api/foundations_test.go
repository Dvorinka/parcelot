package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"go.uber.org/zap"

	"github.com/dvorinka/parcelot/internal/config"
	"github.com/dvorinka/parcelot/internal/reports"
	"github.com/dvorinka/parcelot/internal/store"
)

func TestHealthReadinessAndMetaProbes(t *testing.T) {
	srv := New(&config.Config{Env: "development"}, nil, nil, zap.NewNop(), nil)

	health := httptest.NewRecorder()
	srv.Engine.ServeHTTP(health, httptest.NewRequest(http.MethodGet, "/healthz", nil))
	if health.Code != http.StatusOK {
		t.Fatalf("GET /healthz status = %d, want 200", health.Code)
	}
	var healthBody map[string]any
	if err := json.Unmarshal(health.Body.Bytes(), &healthBody); err != nil {
		t.Fatalf("decode /healthz: %v", err)
	}
	if healthBody["ok"] != true || healthBody["service"] != "parcelot" {
		t.Fatalf("unexpected /healthz payload: %v", healthBody)
	}

	ready := httptest.NewRecorder()
	srv.Engine.ServeHTTP(ready, httptest.NewRequest(http.MethodGet, "/readyz", nil))
	if ready.Code != http.StatusServiceUnavailable {
		t.Fatalf("GET /readyz without store status = %d, want 503", ready.Code)
	}
	var readyBody map[string]any
	if err := json.Unmarshal(ready.Body.Bytes(), &readyBody); err != nil {
		t.Fatalf("decode /readyz: %v", err)
	}
	if readyBody["ok"] != false || readyBody["database"] != "unavailable" {
		t.Fatalf("unexpected /readyz payload: %v", readyBody)
	}

	meta := httptest.NewRecorder()
	srv.Engine.ServeHTTP(meta, httptest.NewRequest(http.MethodGet, "/api/v1/meta", nil))
	if meta.Code != http.StatusOK {
		t.Fatalf("GET /api/v1/meta status = %d, want 200", meta.Code)
	}
	var metaBody map[string]any
	if err := json.Unmarshal(meta.Body.Bytes(), &metaBody); err != nil {
		t.Fatalf("decode /meta: %v", err)
	}
	if metaBody["name"] != "Parcelot" || metaBody["api"] != "v1" {
		t.Fatalf("unexpected /meta payload: %v", metaBody)
	}
}

func TestOriginAllowListRules(t *testing.T) {
	prod := &Server{Cfg: &config.Config{Env: "production", AllowedOrigins: []string{"https://parcelot.example"}}}
	if !prod.originAllowed("https://parcelot.example") {
		t.Fatal("configured production origin rejected")
	}
	if !prod.originAllowed("HTTPS://PARCELOT.EXAMPLE") {
		t.Fatal("origin comparison should be case-insensitive")
	}
	if prod.originAllowed("https://evil.example") || prod.originAllowed("") {
		t.Fatal("production allowed an unlisted or missing origin")
	}
	dev := &Server{Cfg: &config.Config{Env: "development"}}
	if !dev.originAllowed("https://local.example") || !dev.originAllowed("") {
		t.Fatal("development origin rules changed")
	}
	if (*Server)(&Server{}).originAllowed("https://parcelot.example") {
		t.Fatal("server without config must reject origins")
	}
}

func TestLimiterResetAndSlidingWindow(t *testing.T) {
	lim := newBoundedLimiter(1, time.Minute, 8)
	if !lim.checkAndRecord("client-a") {
		t.Fatal("first attempt rejected")
	}
	if lim.checkAndRecord("client-a") {
		t.Fatal("second attempt within window accepted")
	}
	if !lim.allow("client-b") {
		t.Fatal("independent key was denied")
	}
	lim.reset("client-a")
	if !lim.checkAndRecord("client-a") {
		t.Fatal("reset did not clear bucket")
	}
}

func TestAuditCSVNeutralizesCells(t *testing.T) {
	gin.SetMode(gin.TestMode)
	rec := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(rec)
	c.Request = httptest.NewRequest(http.MethodGet, "/api/v1/audit-events?format=csv", nil)
	events := []store.AuditEvent{{
		Action:     "=cmd|' /C calc'!A0",
		Subject:    "+subject",
		ActorEmail: "@email",
		ActorName:  "-name",
		Metadata:   json.RawMessage(`{"ok":true}`),
		CreatedAt:  time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC),
	}}
	streamCSV(c, "parcelot-audit-events.csv", []string{"id", "created_at", "action", "subject", "actor_email", "actor_name", "user_id", "metadata"}, func(w csvRowWriter) error {
		e := events[0]
		return w.Write([]string{
			e.ID.String(),
			e.CreatedAt.UTC().Format(time.RFC3339),
			reports.NeutralizeCSVCell(e.Action),
			reports.NeutralizeCSVCell(e.Subject),
			reports.NeutralizeCSVCell(e.ActorEmail),
			reports.NeutralizeCSVCell(e.ActorName),
			"",
			reports.NeutralizeCSVCell(string(e.Metadata)),
		})
	})
	encoded := rec.Body.String()
	lines := strings.Split(strings.TrimSpace(encoded), "\n")
	if len(lines) != 2 {
		t.Fatalf("CSV lines = %d, want 2: %q", len(lines), encoded)
	}
	if lines[0] != "id,created_at,action,subject,actor_email,actor_name,user_id,metadata" {
		t.Fatalf("CSV header = %q", lines[0])
	}
	for _, cell := range []string{"=cmd", "+subject", "@email", "-name"} {
		if strings.Contains(lines[1], ","+cell) {
			t.Fatalf("CSV cell %q was not neutralized: %s", cell, lines[1])
		}
	}
	if !strings.Contains(lines[1], "2026-01-02T03:04:05Z") {
		t.Fatalf("CSV timestamp missing: %s", lines[1])
	}
}

func TestTokenHelpers(t *testing.T) {
	if roleRank("owner") <= roleRank("admin") || roleRank("admin") <= roleRank("member") || roleRank("guest") != 0 {
		t.Fatal("role hierarchy changed")
	}
	if validateTokenDays(-1) || !validateTokenDays(0) || !validateTokenDays(365) || validateTokenDays(366) {
		t.Fatal("token day bounds changed")
	}
	if tokenExpiry(0) != nil {
		t.Fatal("zero-day token should not expire")
	}
	expires := tokenExpiry(2)
	if expires == nil || time.Until(*expires) < 47*time.Hour || time.Until(*expires) > 49*time.Hour {
		t.Fatalf("unexpected token expiry: %v", expires)
	}
	if got := scopesFrom(json.RawMessage(`["read","write"]`)); len(got) != 2 || got[0] != "read" {
		t.Fatalf("scopesFrom = %v", got)
	}
	if scopesFrom(json.RawMessage(`not-json`)) != nil {
		t.Fatal("malformed scopes accepted")
	}
}

func TestAcceptsGzipAndCompressibleTypes(t *testing.T) {
	cases := map[string]bool{
		"gzip":          true,
		"gzip, deflate": true,
		"deflate, gzip": true,
		"gzip;q=0.5":    true,
		"gzip;q=0":      false,
		"br, gzip;q=0":  false,
		"identity":      false,
		"":              false,
		"deflate":       false,
	}
	for header, want := range cases {
		if got := acceptsGzip(header); got != want {
			t.Fatalf("acceptsGzip(%q) = %v, want %v", header, got, want)
		}
	}
	for contentType, want := range map[string]bool{
		"application/json; charset=utf-8": true,
		"application/problem+json":        true,
		"text/plain; charset=utf-8":       true,
		"application/octet-stream":        false,
		"image/png":                       false,
		"":                                false,
	} {
		if got := compressibleContentType(contentType); got != want {
			t.Fatalf("compressibleContentType(%q) = %v, want %v", contentType, got, want)
		}
	}
}
