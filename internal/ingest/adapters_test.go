package ingest

import (
	"os"
	"path/filepath"
	"testing"
)

func TestEngineAdaptersCatalogAndFixtures(t *testing.T) {
	adapters := EngineAdapters()
	if len(adapters) == 0 {
		t.Fatal("EngineAdapters returned empty catalog")
	}
	requiredCategories := map[string]bool{
		"sast":      false,
		"secrets":   false,
		"iac":       false,
		"dast":      false,
		"container": false,
		"license":   false,
	}
	validPostures := map[string]bool{
		"permissive_optional":     true,
		"external_only":           true,
		"rules_non_osi_forbidden": true,
	}
	validModes := map[string]bool{
		"ci_sarif_import": true,
		"module_sandbox":  true,
		"license_adapter": true,
	}
	seenIDs := map[string]bool{}
	repoRoot := filepath.Join("..", "..")
	for _, a := range adapters {
		if a.ID == "" || a.DisplayName == "" || a.PinnedVersion == "" {
			t.Fatalf("adapter missing identity fields: %+v", a)
		}
		if seenIDs[a.ID] {
			t.Fatalf("duplicate adapter id %q", a.ID)
		}
		seenIDs[a.ID] = true
		if _, ok := requiredCategories[a.Category]; !ok {
			t.Fatalf("adapter %s has unexpected category %q", a.ID, a.Category)
		}
		requiredCategories[a.Category] = true
		if !validModes[a.IntegrationMode] {
			t.Fatalf("adapter %s has invalid integration_mode %q", a.ID, a.IntegrationMode)
		}
		if a.License == "" || a.LicenseNotes == "" || !validPostures[a.RedistributionPosture] {
			t.Fatalf("adapter %s missing license governance fields: %+v", a.ID, a)
		}
		if len(a.LinksTo) == 0 {
			t.Fatalf("adapter %s missing links_to metadata", a.ID)
		}
		if a.FixturePath != "" {
			full := filepath.Join(repoRoot, filepath.FromSlash(a.FixturePath))
			if info, err := os.Stat(full); err != nil || !info.Mode().IsRegular() {
				t.Fatalf("adapter %s fixture %q missing: %v", a.ID, a.FixturePath, err)
			}
		}
	}
	for cat, found := range requiredCategories {
		if !found {
			t.Fatalf("required adapter category %q missing from EngineAdapters()", cat)
		}
	}
}
