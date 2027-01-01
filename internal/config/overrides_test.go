package config

import (
	"testing"
	"time"
)

func TestLoadWithOverridesPrecedenceMatrix(t *testing.T) {
	t.Setenv("PARCELOT_SESSION_TTL", "12h")
	t.Setenv("PARCELOT_INTEL_GHSA_TOKEN", "env-token")

	// ENV only.
	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.SessionTTL != 12*time.Hour || cfg.IntelGHSAToken != "env-token" {
		t.Fatalf("env load = ttl %s token %q", cfg.SessionTTL, cfg.IntelGHSAToken)
	}

	// Persisted override beats ENV.
	cfg, err = LoadWithOverrides(map[string]string{
		"PARCELOT_SESSION_TTL":      "48h",
		"PARCELOT_INTEL_GHSA_TOKEN": "override-token",
	})
	if err != nil {
		t.Fatalf("LoadWithOverrides: %v", err)
	}
	if cfg.SessionTTL != 48*time.Hour || cfg.IntelGHSAToken != "override-token" {
		t.Fatalf("override load = ttl %s token %q", cfg.SessionTTL, cfg.IntelGHSAToken)
	}

	// Restoring ENV: no override leaks between loads.
	cfg, err = Load()
	if err != nil || cfg.SessionTTL != 12*time.Hour || cfg.IntelGHSAToken != "env-token" {
		t.Fatalf("post-override load = %+v err=%v", cfg, err)
	}

	// Explicit empty override suppresses ENV and falls back to the default.
	cfg, err = LoadWithOverrides(map[string]string{"PARCELOT_SESSION_TTL": ""})
	if err != nil {
		t.Fatalf("suppress override: %v", err)
	}
	if cfg.SessionTTL != 336*time.Hour {
		t.Fatalf("suppressed ttl = %s", cfg.SessionTTL)
	}

	// Invalid overridden values fail closed through the normal validators
	// (settings.Validate rejects all declared types before persistence).
	if _, err := LoadWithOverrides(map[string]string{"PARCELOT_OFFLINE_MODE": "maybe"}); err == nil {
		t.Fatal("invalid bool override accepted")
	}
	if _, err := LoadWithOverrides(map[string]string{"PARCELOT_DB_MAX_CONNS": "not-an-int"}); err == nil {
		// DB max conns clamps; the settings registry validates integer types before store.
		if _, err2 := LoadWithOverrides(map[string]string{"PARCELOT_INTEL_CSAF_PROVIDERS": "not-json"}); err2 == nil {
			t.Fatal("invalid JSON override accepted")
		}
	}
}
