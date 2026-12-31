package config

import (
	"strings"
	"testing"
)

func TestCSAFProviderConfigurationRequiresLicenseMetadata(t *testing.T) {
	t.Setenv("PARCELOT_INTEL_CSAF_PROVIDERS", `[{"key":"csaf-acme","url":"https://advisories.example.invalid/csaf.json","attribution":"ACME","license":"","redistribution_class":"attribution"}]`)
	if _, err := Load(); err == nil || !strings.Contains(err.Error(), "unlicensed") {
		t.Fatalf("unlicensed CSAF provider config error = %v", err)
	}
	t.Setenv("PARCELOT_INTEL_CSAF_PROVIDERS", `[{"key":"csaf-acme","name":"ACME CSAF","url":"https://advisories.example.invalid/csaf.json","license":"CC-BY-4.0","attribution":"ACME PSIRT","redistribution_class":"attribution"}]`)
	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load valid CSAF providers: %v", err)
	}
	if len(cfg.IntelCSAFProviders) != 1 || cfg.IntelCSAFProviders[0].Key != "csaf-acme" || cfg.IntelCSAFProviders[0].License != "CC-BY-4.0" {
		t.Fatalf("CSAF providers = %+v", cfg.IntelCSAFProviders)
	}
}
