package config

import (
	"strings"
	"testing"
)

func TestLoadSovereignDefaults(t *testing.T) {
	for _, key := range []string{
		"PARCELOT_OFFLINE_MODE",
		"PARCELOT_NPM_REGISTRY_URL",
		"PARCELOT_PYPI_URL",
		"PARCELOT_GO_PROXY_URL",
		"PARCELOT_CRATES_IO_URL",
		"PARCELOT_RUBYGEMS_URL",
		"PARCELOT_PACKAGIST_URL",
		"PARCELOT_NUGET_URL",
		"PARCELOT_PUB_URL",
		"PARCELOT_MAVEN_URL",
		"PARCELOT_EOL_API_URL",
	} {
		t.Setenv(key, "")
	}
	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load defaults: %v", err)
	}
	if cfg.OfflineMode {
		t.Fatal("OfflineMode default = true, want false")
	}
	want := map[string]string{
		"npm":       "https://registry.npmjs.org",
		"pypi":      "https://pypi.org",
		"go":        "https://proxy.golang.org",
		"crates.io": "https://crates.io",
		"rubygems":  "https://rubygems.org",
		"packagist": "https://repo.packagist.org",
		"nuget":     "https://api.nuget.org",
		"pub":       "https://pub.dev",
		"maven":     "https://search.maven.org",
		"eol":       "https://endoflife.date",
	}
	got := map[string]string{
		"npm":       cfg.NPMRegistryURL,
		"pypi":      cfg.PyPIURL,
		"go":        cfg.GoProxyURL,
		"crates.io": cfg.CratesIOURL,
		"rubygems":  cfg.RubyGemsURL,
		"packagist": cfg.PackagistURL,
		"nuget":     cfg.NuGetURL,
		"pub":       cfg.PubURL,
		"maven":     cfg.MavenURL,
		"eol":       cfg.EOLAPIURL,
	}
	for k, wantURL := range want {
		if got[k] != wantURL {
			t.Errorf("%s default URL = %q, want %q", k, got[k], wantURL)
		}
	}
}

func TestLoadOfflineModeValidation(t *testing.T) {
	t.Setenv("PARCELOT_OFFLINE_MODE", "true")
	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load offline true: %v", err)
	}
	if !cfg.OfflineMode {
		t.Fatal("OfflineMode = false, want true")
	}
	t.Setenv("PARCELOT_OFFLINE_MODE", "false")
	cfg, err = Load()
	if err != nil {
		t.Fatalf("Load offline false: %v", err)
	}
	if cfg.OfflineMode {
		t.Fatal("OfflineMode = true, want false")
	}
	t.Setenv("PARCELOT_OFFLINE_MODE", "sometimes")
	if _, err := Load(); err == nil || !strings.Contains(err.Error(), "PARCELOT_OFFLINE_MODE") {
		t.Fatalf("invalid offline mode error = %v", err)
	}
}

func TestLoadPrivateRegistryMirrorOverrides(t *testing.T) {
	t.Setenv("PARCELOT_NPM_REGISTRY_URL", "https://npm-mirror.internal/artifactory/api/npm/npm/")
	t.Setenv("PARCELOT_PYPI_URL", "http://10.0.0.5:8080/simple")
	t.Setenv("PARCELOT_GO_PROXY_URL", "https://proxy.internal")
	t.Setenv("PARCELOT_EOL_API_URL", "http://endoflife.internal:8090")
	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load mirror overrides: %v", err)
	}
	if cfg.NPMRegistryURL != "https://npm-mirror.internal/artifactory/api/npm/npm" {
		t.Errorf("NPMRegistryURL = %q", cfg.NPMRegistryURL)
	}
	if cfg.PyPIURL != "http://10.0.0.5:8080/simple" {
		t.Errorf("PyPIURL = %q", cfg.PyPIURL)
	}
	if cfg.GoProxyURL != "https://proxy.internal" {
		t.Errorf("GoProxyURL = %q", cfg.GoProxyURL)
	}
	if cfg.EOLAPIURL != "http://endoflife.internal:8090" {
		t.Errorf("EOLAPIURL = %q", cfg.EOLAPIURL)
	}
}

func TestLoadRegistryURLRejectsUnsafeValues(t *testing.T) {
	cases := []struct {
		key string
		val string
	}{
		{"PARCELOT_NPM_REGISTRY_URL", "http://registry.npmjs.org"},
		{"PARCELOT_PYPI_URL", "ftp://pypi.org"},
		{"PARCELOT_GO_PROXY_URL", "https://user:pass@proxy.golang.org"},
		{"PARCELOT_CRATES_IO_URL", "https://crates.io?token=abc"},
		{"PARCELOT_RUBYGEMS_URL", "https://rubygems.org#frag"},
		{"PARCELOT_PACKAGIST_URL", "not a url"},
		{"PARCELOT_NUGET_URL", ""},
		{"PARCELOT_PUB_URL", "file:///srv/pub"},
		{"PARCELOT_EOL_API_URL", "http://endoflife.date"},
	}
	for _, tc := range cases {
		t.Run(tc.key, func(t *testing.T) {
			if tc.val == "" {
				// empty env falls back to default; test explicit whitespace rejection via helper
				if _, err := validateExternalBaseURL(tc.key, "   "); err == nil {
					t.Fatalf("%s whitespace accepted", tc.key)
				}
				return
			}
			t.Setenv(tc.key, tc.val)
			if _, err := Load(); err == nil {
				t.Fatalf("%s=%q accepted, want error", tc.key, tc.val)
			}
		})
	}
}

func TestValidateExternalBaseURL(t *testing.T) {
	ok := []struct {
		raw  string
		want string
	}{
		{"https://registry.example.com/", "https://registry.example.com"},
		{"https://registry.example.com/prefix/", "https://registry.example.com/prefix"},
		{"http://localhost:4873", "http://localhost:4873"},
		{"http://127.0.0.1:4873", "http://127.0.0.1:4873"},
		{"http://mirror.local/", "http://mirror.local"},
	}
	for _, tc := range ok {
		got, err := validateExternalBaseURL("TEST_URL", tc.raw)
		if err != nil || got != tc.want {
			t.Errorf("validateExternalBaseURL(%q) = (%q, %v), want (%q, nil)", tc.raw, got, err, tc.want)
		}
	}
	bad := []string{
		"",
		"http://example.com",
		"https://user@example.com",
		"https://example.com?a=b",
		"https://example.com#frag",
		"https://example.com/\n",
		"http://evil-localhost.example.com",
	}
	for _, raw := range bad {
		if _, err := validateExternalBaseURL("TEST_URL", raw); err == nil {
			t.Errorf("validateExternalBaseURL(%q) accepted", raw)
		}
	}
}

func TestOSVMirrorSyncAllowedOffline(t *testing.T) {
	base := &Config{OSVMirrorEcosystems: []string{"npm"}, OSVMirrorURL: "https://osv-vulnerabilities.storage.googleapis.com"}
	if !base.OSVMirrorSyncAllowed() {
		t.Fatal("online external mirror should be allowed")
	}
	base.OfflineMode = true
	if base.OSVMirrorSyncAllowed() {
		t.Fatal("offline external mirror should be disabled")
	}
	base.OSVMirrorURL = "file:///srv/osv-mirror"
	if !base.OSVMirrorSyncAllowed() {
		t.Fatal("offline file:// mirror should stay allowed")
	}
	base.OSVMirrorEcosystems = nil
	if base.OSVMirrorSyncAllowed() {
		t.Fatal("no ecosystems should not be allowed")
	}
	var nilCfg *Config
	if nilCfg.OSVMirrorSyncAllowed() {
		t.Fatal("nil config should not be allowed")
	}
}
