package api

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"go.uber.org/zap"

	"github.com/dvorinka/parcelot/internal/config"
)

func TestPublicLandingHostServesLandingAndRedirectsAppPaths(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "index.html"), []byte("<app>"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "welcome.html"), []byte("<landing>"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "welcome.js"), []byte("console.log(1)"), 0o600); err != nil {
		t.Fatal(err)
	}
	srv := New(&config.Config{
		Env:           "development",
		PublicBaseURL: "https://parcelot-app.example",
		LandingURL:    "https://parcelot.example",
		WebDir:        dir,
	}, nil, nil, zap.NewNop(), nil)

	cases := []struct {
		name     string
		host     string
		method   string
		path     string
		status   int
		body     string
		location string
	}{
		{name: "landing root", host: "parcelot.example", method: http.MethodGet, path: "/", status: http.StatusOK, body: "<landing>"},
		{name: "landing explicit", host: "parcelot.example:443", method: http.MethodGet, path: "/welcome", status: http.StatusOK, body: "<landing>"},
		{name: "landing docs", host: "parcelot.example", method: http.MethodGet, path: "/docs", status: http.StatusOK, body: "<app>"},
		{name: "landing redirect", host: "parcelot.example", method: http.MethodGet, path: "/login?next=%2Fp", status: http.StatusPermanentRedirect, location: "https://parcelot-app.example/login?next=%2Fp"},
		{name: "landing post rejected", host: "parcelot.example", method: http.MethodPost, path: "/anything", status: http.StatusNotFound},
		{name: "app root", host: "parcelot-app.example", method: http.MethodGet, path: "/", status: http.StatusOK, body: "<app>"},
		{name: "app deep link", host: "parcelot-app.example", method: http.MethodGet, path: "/p/acme/board", status: http.StatusOK, body: "<app>"},
		{name: "default host", host: "localhost:18080", method: http.MethodGet, path: "/", status: http.StatusOK, body: "<app>"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(tc.method, tc.path, nil)
			req.Host = tc.host
			rec := httptest.NewRecorder()
			srv.Engine.ServeHTTP(rec, req)
			if rec.Code != tc.status {
				t.Fatalf("%s %s with Host %s: status = %d, want %d (%s)", tc.method, tc.path, tc.host, rec.Code, tc.status, rec.Body.String())
			}
			if tc.body != "" && rec.Body.String() != tc.body {
				t.Fatalf("body = %q, want %q", rec.Body.String(), tc.body)
			}
			if tc.location != "" && rec.Header().Get("Location") != tc.location {
				t.Fatalf("Location = %q, want %q", rec.Header().Get("Location"), tc.location)
			}
		})
	}
}
