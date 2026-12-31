package intel

import (
	"strings"
	"testing"
)

func TestSourceRegistryRejectsUnlicensedMirroring(t *testing.T) {
	all := append(Definitions(), EOLDefinition("https://endoflife.internal.example"), ScorecardDefinition(), ResearchDefinition("https://example.invalid/feed.json"))
	if err := ValidateDefinitions(all); err != nil {
		t.Fatalf("built-in registry invalid: %v", err)
	}
	seen := map[string]bool{}
	for _, def := range Definitions() {
		if seen[def.Key] {
			t.Fatalf("duplicate source key %s", def.Key)
		}
		seen[def.Key] = true
		if def.License == "" || def.Attribution == "" || def.RedistributionClass == "" || def.Owner == "" || def.FreshnessSLOHours <= 0 {
			t.Fatalf("source %s missing registry metadata: %+v", def.Key, def)
		}
	}
	for _, key := range []string{KEVKey, EPSSKey, OSVKey, GHSAKey, NVDKey, RustSecKey, GoVulnDBKey, OpenSSFMaliciousKey, PyPAKey, VulnrichmentKey, OSVNPMKey, OSVMavenKey, OSVRubyGemsKey, OSVNuGetKey, OSVComposerKey, OSVPubKey} {
		if !seen[key] {
			t.Fatalf("source registry missing %s", key)
		}
	}
	base := SourceDefinition{
		Key: "fixture-source", Name: "Fixture", UpstreamURL: "https://example.invalid/feed.json",
		License: "CC-BY-4.0", Attribution: "Fixture provider", RedistributionClass: RedistributionAttribution,
		Transformer: "fixture", NormalizationVersion: 1, Owner: "Fixture owner", FreshnessSLOHours: 24,
	}
	if err := ValidateSourceDefinition(base); err != nil {
		t.Fatalf("valid base definition rejected: %v", err)
	}
	mutations := []struct {
		name string
		mut  func(*SourceDefinition)
		want string
	}{
		{"empty license", func(d *SourceDefinition) { d.License = "" }, "unlicensed"},
		{"unlicensed marker", func(d *SourceDefinition) { d.License = "unlicensed" }, "unlicensed"},
		{"unknown marker", func(d *SourceDefinition) { d.License = " unknown " }, "unlicensed"},
		{"missing attribution", func(d *SourceDefinition) { d.Attribution = " " }, "attribution"},
		{"unknown redistribution", func(d *SourceDefinition) { d.RedistributionClass = "public" }, "redistribution"},
		{"missing owner", func(d *SourceDefinition) { d.Owner = "" }, "owner"},
		{"missing freshness", func(d *SourceDefinition) { d.FreshnessSLOHours = 0 }, "freshness SLO"},
		{"missing transformer", func(d *SourceDefinition) { d.Transformer = "" }, "transformer"},
		{"bad version", func(d *SourceDefinition) { d.NormalizationVersion = 0 }, "normalization version"},
		{"bad url", func(d *SourceDefinition) { d.UpstreamURL = "ftp://example.invalid/feed" }, "HTTP(S)"},
	}
	for _, tc := range mutations {
		t.Run(tc.name, func(t *testing.T) {
			def := base
			tc.mut(&def)
			err := ValidateSourceDefinition(def)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("ValidateSourceDefinition() error = %v, want containing %q", err, tc.want)
			}
		})
	}
	dup := []SourceDefinition{base, base}
	if err := ValidateDefinitions(dup); err == nil || !strings.Contains(err.Error(), "duplicate") {
		t.Fatalf("duplicate definitions error = %v", err)
	}
}

func TestCSAFProviderDefinitionsRequireLicenseMetadata(t *testing.T) {
	valid := `[{"key":"csaf-acme","name":"ACME CSAF","url":"https://advisories.example.invalid/csaf.json","license":"CC-BY-4.0","attribution":"ACME PSIRT","redistribution_class":"attribution"}]`
	defs, err := CSAFProviderDefinitions(valid)
	if err != nil || len(defs) != 1 || defs[0].Key != "csaf-acme" || defs[0].Transformer != CSAFTransformer || defs[0].FreshnessSLOHours != 24 {
		t.Fatalf("valid CSAF providers = %+v err=%v", defs, err)
	}
	if err := ValidateDefinitions(defs); err != nil {
		t.Fatalf("CSAF provider definition invalid: %v", err)
	}
	bad := []string{
		`[{"key":"csaf-acme","name":"ACME","url":"https://example.invalid/c.json","license":"","attribution":"ACME","redistribution_class":"attribution"}]`,
		`[{"key":"csaf-acme","name":"ACME","url":"https://example.invalid/c.json","license":"CC-BY-4.0","attribution":"","redistribution_class":"attribution"}]`,
		`[{"key":"acme","name":"ACME","url":"https://example.invalid/c.json","license":"CC-BY-4.0","attribution":"ACME","redistribution_class":"attribution"}]`,
		`[{"key":"csaf-a","name":"A","url":"https://example.invalid/a.json","license":"CC-BY-4.0","attribution":"A","redistribution_class":"unknown"}]`,
		`[{"key":"csaf-a","name":"A","url":"https://example.invalid/a.json","license":"CC-BY-4.0","attribution":"A","redistribution_class":"attribution"},{"key":"csaf-a","name":"B","url":"https://example.invalid/b.json","license":"CC-BY-4.0","attribution":"B","redistribution_class":"attribution"}]`,
		`[]`,
	}
	for _, raw := range bad {
		if _, err := CSAFProviderDefinitions(raw); err == nil {
			t.Fatalf("invalid CSAF provider config accepted: %s", raw)
		}
	}
	mapped, err := CSAFProviderDefinitions(`{"csaf-vendor":{"name":"Vendor CSAF","url":"https://vendor.example.invalid/csaf.json","license":"CC-BY-4.0","attribution":"Vendor","redistribution_class":"attribution"}}`)
	if err != nil || len(mapped) != 1 || mapped[0].Key != "csaf-vendor" {
		t.Fatalf("map CSAF providers = %+v err=%v", mapped, err)
	}
}
