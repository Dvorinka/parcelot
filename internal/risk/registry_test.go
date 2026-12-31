package risk

import (
	"encoding/hex"
	"testing"
)

func TestRegistryDefinitionsAreCompleteAndUnique(t *testing.T) {
	defs := Registry()
	if len(defs) != 10 {
		t.Fatalf("definitions = %d, want 10", len(defs))
	}
	seen := map[string]bool{}
	for _, def := range defs {
		if def.ID == "" || def.Version == "" || def.Title == "" || def.Explanation == "" || def.License == "" || def.DocsURL == "" || def.Category == "" {
			t.Fatalf("incomplete definition: %+v", def)
		}
		if seen[def.ID] {
			t.Fatalf("duplicate definition %s", def.ID)
		}
		seen[def.ID] = true
		if _, ok := LookupDefinition(def.ID); !ok {
			t.Fatalf("LookupDefinition(%q) failed", def.ID)
		}
	}
}

func TestEvaluatePackageSignalsEmitsEverySignalWithEvidence(t *testing.T) {
	signals := EvaluatePackageSignals(PackageFacts{
		SubjectKey:          "pkg:npm/example-risk@1.2.3",
		AdvisoryIDs:         []string{"CVE-2026-1", "GHSA-abcd-1234-efgh"},
		KEVExploited:        true,
		MalwareSources:      []string{"openssf-malicious:MAL-2026-1"},
		InstallHooks:        []string{"postinstall"},
		InstallRedFlags:     []string{"network-request"},
		PackageAgeDays:      2,
		VersionBurstCount:   12,
		MaintainerChanged:   true,
		TyposquatTargets:    []string{"express"},
		DependencyConfusion: true,
		RepositoryURL:       "",
		BinaryFiles:         []string{"bin/payload.node"},
		ObfuscatedFiles:     []string{"index.js"},
		License:             "AGPL-3.0",
		AllowedLicenses:     []string{"MIT", "Apache-2.0"},
		NeedsLegalReview:    true,
	})
	if len(signals) != 10 {
		t.Fatalf("signals = %d, want 10: %+v", len(signals), signals)
	}
	seen := map[string]bool{}
	for _, sig := range signals {
		if sig.SubjectType != SubjectTypePackage || sig.SubjectKey != "pkg:npm/example-risk@1.2.3" {
			t.Fatalf("signal subject = %+v", sig)
		}
		if len(sig.Evidence) == 0 || sig.License == "" || sig.Confidence == "" || sig.DocsURL == "" {
			t.Fatalf("signal not explainable: %+v", sig)
		}
		if err := sig.Validate(); err != nil {
			t.Fatalf("emitted signal invalid: %v: %+v", err, sig)
		}
		if err := ValidateAgainstRegistry(sig); err != nil {
			t.Fatalf("signal not registered: %v", err)
		}
		if len(EvidenceDigest(sig)) != 64 {
			t.Fatalf("digest not sha256: %s", EvidenceDigest(sig))
		}
		if _, err := hex.DecodeString(EvidenceDigest(sig)); err != nil {
			t.Fatal(err)
		}
		seen[sig.SignalID] = true
	}
	for _, def := range Registry() {
		if !seen[def.ID] {
			t.Fatalf("no signal emitted for %s", def.ID)
		}
	}
}

func TestEvaluatePackageSignalsOmitsAbsentFacts(t *testing.T) {
	if signals := EvaluatePackageSignals(PackageFacts{SubjectKey: "pkg:npm/clean@1.0.0", RepositoryURL: "https://github.com/example/clean", License: "MIT", AllowedLicenses: []string{"MIT"}}); len(signals) != 0 {
		t.Fatalf("clean facts emitted signals: %+v", signals)
	}
	if signals := EvaluatePackageSignals(PackageFacts{}); len(signals) != 0 {
		t.Fatalf("missing subject emitted signals: %+v", signals)
	}
}
