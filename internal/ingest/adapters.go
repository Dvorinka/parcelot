package ingest

// EngineAdapterSpec describes one optional external engine adapter, its pinned
// artifact coordinates, license/redistribution boundary, correlation links, and
// checked-in fixture proof. External engines never execute inside parcelot-api.
type EngineAdapterSpec struct {
	ID                    string   `json:"id"`
	DisplayName           string   `json:"display_name"`
	Category              string   `json:"category"`         // sast | secrets | iac | dast | container | license
	IntegrationMode       string   `json:"integration_mode"` // ci_sarif_import | module_sandbox | license_adapter
	PinnedImage           string   `json:"pinned_image,omitempty"`
	PinnedVersion         string   `json:"pinned_version"`
	License               string   `json:"license"`
	RedistributionPosture string   `json:"redistribution_posture"` // permissive_optional | external_only | rules_non_osi_forbidden
	LicenseNotes          string   `json:"license_notes"`
	LinksTo               []string `json:"links_to"`
	FixturePath           string   `json:"fixture_path,omitempty"`
}

// EngineAdapters returns the curated optional engine consolidation catalog.
// Callers must honor redistribution_posture and supply their own third-party
// binaries, images, or non-OSI rule sets.
func EngineAdapters() []EngineAdapterSpec {
	return []EngineAdapterSpec{
		{
			ID:                    "semgrep-oss",
			DisplayName:           "Semgrep OSS",
			Category:              "sast",
			IntegrationMode:       "ci_sarif_import",
			PinnedImage:           "semgrep/semgrep:1.95.0",
			PinnedVersion:         "1.95.0",
			License:               "LGPL-2.1",
			RedistributionPosture: "rules_non_osi_forbidden",
			LicenseNotes:          "Engine is LGPL-2.1; Semgrep Registry rules use the non-OSI Semgrep Rules License and are never bundled in Parcelot.",
			LinksTo:               []string{"source_path", "rule_id"},
			FixturePath:           "internal/ingest/testdata/multi-engine.sarif",
		},
		{
			ID:                    "opengrep",
			DisplayName:           "Opengrep",
			Category:              "sast",
			IntegrationMode:       "module_sandbox",
			PinnedVersion:         "1.0.0",
			License:               "LGPL-2.1",
			RedistributionPosture: "external_only",
			LicenseNotes:          "LGPL-2.1 fork operated externally or as an operator-supplied sandbox module; verify license obligations of any imported rule pack.",
			LinksTo:               []string{"source_path", "rule_id"},
			FixturePath:           "internal/ingest/testdata/multi-engine.sarif",
		},
		{
			ID:                    "gitleaks",
			DisplayName:           "Gitleaks",
			Category:              "secrets",
			IntegrationMode:       "ci_sarif_import",
			PinnedImage:           "zricethezav/gitleaks:v8.22.0",
			PinnedVersion:         "8.22.0",
			License:               "MIT",
			RedistributionPosture: "permissive_optional",
			LicenseNotes:          "MIT licensed optional secret scanner supplementing Parcelot's built-in secret walker; redact secret matches before SARIF upload.",
			LinksTo:               []string{"source_path", "rule_id"},
			FixturePath:           "internal/ingest/testdata/multi-engine.sarif",
		},
		{
			ID:                    "checkov",
			DisplayName:           "Checkov",
			Category:              "iac",
			IntegrationMode:       "ci_sarif_import",
			PinnedImage:           "bridgecrew/checkov:3.2.0",
			PinnedVersion:         "3.2.0",
			License:               "Apache-2.0",
			RedistributionPosture: "permissive_optional",
			LicenseNotes:          "Apache-2.0 licensed IaC policy scanner importing normalized SARIF 2.1.0 findings without running Python inside parcelot-api.",
			LinksTo:               []string{"source_path", "rule_id"},
			FixturePath:           "internal/ingest/testdata/multi-engine.sarif",
		},
		{
			ID:                    "trivy-iac",
			DisplayName:           "Trivy IaC (Misconfiguration)",
			Category:              "iac",
			IntegrationMode:       "module_sandbox",
			PinnedImage:           "aquasec/trivy:0.76.2",
			PinnedVersion:         "0.76.2",
			License:               "Apache-2.0",
			RedistributionPosture: "permissive_optional",
			LicenseNotes:          "Apache-2.0 built-in misconfiguration policies executed offline inside parcelot-scan-worker under bubblewrap isolation.",
			LinksTo:               []string{"source_path", "rule_id"},
			FixturePath:           "internal/ingest/testdata/multi-engine.sarif",
		},
		{
			ID:                    "zap",
			DisplayName:           "OWASP ZAP",
			Category:              "dast",
			IntegrationMode:       "ci_sarif_import",
			PinnedImage:           "ghcr.io/zaproxy/zaproxy:2.15.0",
			PinnedVersion:         "2.15.0",
			License:               "Apache-2.0",
			RedistributionPosture: "permissive_optional",
			LicenseNotes:          "Apache-2.0 DAST engine; run only against verified, authorized targets in CI or isolated workers and import redacted SARIF reports.",
			LinksTo:               []string{"source_path", "rule_id"},
			FixturePath:           "internal/ingest/testdata/multi-engine.sarif",
		},
		{
			ID:                    "nuclei",
			DisplayName:           "ProjectDiscovery Nuclei",
			Category:              "dast",
			IntegrationMode:       "ci_sarif_import",
			PinnedImage:           "projectdiscovery/nuclei:v3.3.7",
			PinnedVersion:         "3.3.7",
			License:               "MIT",
			RedistributionPosture: "permissive_optional",
			LicenseNotes:          "MIT licensed opt-in template scanner for authorized targets only; review third-party template licenses before redistribution.",
			LinksTo:               []string{"source_path", "rule_id"},
			FixturePath:           "internal/ingest/testdata/multi-engine.sarif",
		},
		{
			ID:                    "trivy",
			DisplayName:           "Trivy",
			Category:              "container",
			IntegrationMode:       "module_sandbox",
			PinnedImage:           "aquasec/trivy:0.76.2",
			PinnedVersion:         "0.76.2",
			License:               "Apache-2.0",
			RedistributionPosture: "permissive_optional",
			LicenseNotes:          "Apache-2.0 container and manifest vulnerability scanner; provisioned DB mounted read-only in parcelot-scan-worker.",
			LinksTo:               []string{"package_purl", "vulnerability_id", "image_digest"},
			FixturePath:           "internal/ingest/testdata/multi-engine.sarif",
		},
		{
			ID:                    "grype",
			DisplayName:           "Grype",
			Category:              "container",
			IntegrationMode:       "module_sandbox",
			PinnedImage:           "anchore/grype:v0.122.1",
			PinnedVersion:         "0.122.1",
			License:               "Apache-2.0",
			RedistributionPosture: "permissive_optional",
			LicenseNotes:          "Apache-2.0 container and lockfile vulnerability scanner; offline DB mounted read-only in parcelot-scan-worker.",
			LinksTo:               []string{"package_purl", "vulnerability_id", "image_digest"},
			FixturePath:           "internal/ingest/testdata/multi-engine.sarif",
		},
		{
			ID:                    "scancode",
			DisplayName:           "ScanCode Toolkit",
			Category:              "license",
			IntegrationMode:       "license_adapter",
			PinnedVersion:         "32.3.0",
			License:               "Apache-2.0",
			RedistributionPosture: "permissive_optional",
			LicenseNotes:          "Apache-2.0 license evidence scanner (some data/rule files carry CC-BY-4.0 attribution terms); imported as JSON evidence, never legal advice.",
			LinksTo:               []string{"package_purl", "source_path"},
			FixturePath:           "internal/licenseevidence/testdata/scancode.json",
		},
		{
			ID:                    "ort",
			DisplayName:           "OSS Review Toolkit (ORT)",
			Category:              "license",
			IntegrationMode:       "license_adapter",
			PinnedVersion:         "54.0.0",
			License:               "Apache-2.0",
			RedistributionPosture: "permissive_optional",
			LicenseNotes:          "Apache-2.0 license analyzer; imported via bounded JSON adapter with explicit legal-review states, never legal advice.",
			LinksTo:               []string{"package_purl", "source_path"},
			FixturePath:           "internal/licenseevidence/testdata/ort.json",
		},
	}
}
