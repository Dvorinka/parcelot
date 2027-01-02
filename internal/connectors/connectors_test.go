package connectors

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestRecordedFixtureParsingPreservesFieldsAndRawDigest(t *testing.T) {
	cases := []struct {
		provider   string
		fixture    string
		id, cve    string
		severity   string
		pkg        string
		eco        string
		fixed      string
		authHeader string
	}{
		{"patchstack", "patchstack.json", "PATCH-2026-0001", "CVE-2026-1111", "critical", "example-plugin", "wordpress", "1.2.4", "Bearer test-key"},
		{"snyk", "snyk.json", "SNYK-JS-EXAMPLE-1", "CVE-2026-2222", "high", "example-pkg", "npm", "2.0.0", "token test-key"},
		{"socket", "socket.json", "SOCKET-2026-0001", "CVE-2026-3333", "medium", "learn-and-teach", "npm", "1.0.5", "Bearer test-key"},
		{"gen", "gen.json", "GEN-2026-0001", "CVE-2026-4444", "low", "gen-example", "npm", "3.0.0", "Bearer test-key"},
	}
	for _, tc := range cases {
		t.Run(tc.provider, func(t *testing.T) {
			raw, err := os.ReadFile(filepath.Join("testdata", tc.fixture))
			if err != nil {
				t.Fatal(err)
			}
			items, err := Parse(tc.provider, raw)
			if err != nil {
				t.Fatalf("Parse: %v", err)
			}
			if len(items) != 1 {
				t.Fatalf("items = %+v", items)
			}
			it := items[0]
			if it.ExternalID != tc.id || it.Severity != tc.severity || it.PackageName != tc.pkg || it.Ecosystem != tc.eco {
				t.Fatalf("parsed item = %+v", it)
			}
			if !containsString(it.Aliases, tc.cve) {
				t.Fatalf("aliases = %v missing %s", it.Aliases, tc.cve)
			}
			if len(it.FixedVersions) != 1 || it.FixedVersions[0] != tc.fixed {
				t.Fatalf("fixed versions = %v", it.FixedVersions)
			}
			if len(it.Raw) == 0 || len(it.RawSHA256) != 64 || it.Title == "" || it.EvidenceURL == "" {
				t.Fatalf("missing raw/digest/title/url: %+v", it)
			}

			// Fetch against a loopback server proves auth header, envelope shape,
			// provenance stamping and key redaction on HTTP failures.
			provider, _ := Lookup(tc.provider)
			var seenAuth string
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				seenAuth = r.Header.Get("Authorization")
				if r.URL.Path != provider.Path {
					t.Errorf("path = %s want %s", r.URL.Path, provider.Path)
				}
				if r.Header.Get("X-Parcelot-Connector") != provider.Key {
					t.Errorf("connector header = %q", r.Header.Get("X-Parcelot-Connector"))
				}
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write(raw)
			}))
			defer server.Close()
			cfg := Config{BaseURL: server.URL, APIKey: "test-key"}
			res, err := Fetch(context.Background(), provider, cfg, server.Client(), time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC))
			if err != nil {
				t.Fatalf("Fetch: %v", err)
			}
			if seenAuth != tc.authHeader {
				t.Fatalf("auth = %q want %q", seenAuth, tc.authHeader)
			}
			if len(res.Items) != 1 || res.Items[0].License != provider.License ||
				res.Items[0].RedistributionClass != RedistributionTenantLocal ||
				res.Items[0].Provenance["provider"] != tc.provider ||
				res.Items[0].Provenance["base_url"] != server.URL ||
				res.Items[0].Provenance["data_scope"] != "tenant_local" {
				t.Fatalf("fetch result = %+v", res)
			}

			// Upstream errors include status, never the API key.
			bad := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				http.Error(w, "upstream denied "+cfg.APIKey, http.StatusUnauthorized)
			}))
			defer bad.Close()
			if _, err := Fetch(context.Background(), provider, Config{BaseURL: bad.URL, APIKey: "super-secret-key"}, bad.Client(), time.Now()); err == nil || strings.Contains(err.Error(), "super-secret-key") {
				t.Fatalf("upstream error redaction failed: %v", err)
			}
		})
	}
}

func TestConnectorValidationRejectsUnsafeBaseURLsAndBadPayloads(t *testing.T) {
	good := []string{"https://api.example.com", "https://api.example.com/base", "http://localhost:8080", "http://127.0.0.1:9000"}
	for _, u := range good {
		if _, err := ValidateBaseURL(u); err != nil {
			t.Fatalf("ValidateBaseURL(%q) = %v", u, err)
		}
	}
	bad := []string{
		"http://api.example.com", "ftp://example.com", "https://user:pass@example.com",
		"https://169.254.169.254", "https://metadata.google.internal", "https://example.com?x=1",
		"", strings.Repeat("a", 400),
	}
	for _, u := range bad {
		if _, err := ValidateBaseURL(u); err == nil {
			t.Fatalf("ValidateBaseURL(%q) accepted", u)
		}
	}
	if _, err := Parse("unknown", []byte(`{"items":[]}`)); err == nil {
		t.Fatal("unknown provider accepted")
	}
	if _, err := Parse("patchstack", []byte(`{"data":[{"title":"no id"}]}`)); err == nil {
		t.Fatal("record without identifier accepted")
	}
	if _, err := Parse("patchstack", []byte(`{"unexpected":[{"id":"x"}]}`)); err == nil {
		t.Fatal("unsupported envelope accepted")
	}
	if _, err := Parse("patchstack", []byte(`not-json`)); err == nil {
		t.Fatal("invalid JSON accepted")
	}
	if _, err := BuildRequest(context.Background(), providers[0], Config{BaseURL: "https://api.example.com", APIKey: ""}); err == nil {
		t.Fatal("empty API key accepted")
	}
}
