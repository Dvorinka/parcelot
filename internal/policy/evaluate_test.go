package policy

import (
	"strings"
	"testing"
	"time"
)

func TestEvaluateLicenseDeny(t *testing.T) {
	p := Default()
	p.DeniedLicenses = []string{"GPL-3.0"}
	now := time.Date(2026, 1, 20, 0, 0, 0, 0, time.UTC)
	res := Evaluate(p, []Package{{Name: "copyleft", PURL: "pkg:npm/copyleft@1.0.0", License: "GPLv3"}}, nil, now)
	if res.Verdict != "fail" || res.ViolationCount != 1 {
		t.Fatalf("verdict=%s violations=%+v", res.Verdict, res.Violations)
	}
	if res.Violations[0].Kind != "denied_license" {
		t.Fatalf("kind=%s", res.Violations[0].Kind)
	}
}

func TestEvaluateMaliciousHardBlock(t *testing.T) {
	p := Default() // BlockMalicious true
	now := time.Now().UTC()
	res := Evaluate(p, nil, []Finding{{VulnerabilityID: "MAL-2026-1", Severity: "CRITICAL", PackageName: "evil", PackagePURL: "pkg:npm/evil@1"}}, now)
	if res.Verdict != "fail" {
		t.Fatalf("verdict=%s %+v", res.Verdict, res.Violations)
	}
}

func TestEvaluateUnpinnedActionWarning(t *testing.T) {
	p := Default()
	p.WarnUnpinnedActions = true
	now := time.Now().UTC()
	res := Evaluate(p, []Package{{Name: "checkout", PURL: "pkg:githubactions/actions/checkout@v4"}}, nil, now)
	if res.Verdict != "warn" || res.WarningCount != 1 {
		t.Fatalf("verdict=%s %+v", res.Verdict, res.Violations)
	}
	// Pinned by SHA passes.
	res2 := Evaluate(p, []Package{{Name: "checkout", PURL: "pkg:githubactions/actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683"}}, nil, now)
	if res2.Verdict != "pass" {
		t.Fatalf("pinned verdict=%s %+v", res2.Verdict, res2.Violations)
	}
}

func TestEvaluateSLAAndSeverityFail(t *testing.T) {
	p := Default()
	p.SLADays = map[string]int{"critical": 7}
	p.FailOnSeverity = "high"
	now := time.Date(2026, 1, 20, 0, 0, 0, 0, time.UTC)
	published := now.AddDate(0, 0, -10).Format(time.RFC3339)
	res := Evaluate(p, nil, []Finding{{VulnerabilityID: "GHSA-1", Severity: "CRITICAL", Published: published}}, now)
	if res.Verdict != "fail" {
		t.Fatalf("verdict=%s %+v", res.Verdict, res.Violations)
	}
	foundSLA := false
	for _, v := range res.Violations {
		if v.Kind == "sla_breach" {
			foundSLA = true
		}
	}
	if !foundSLA {
		t.Fatalf("expected sla_breach in %+v", res.Violations)
	}
}

func TestEvaluateFloatingImageAndUnknownLicense(t *testing.T) {
	p := Default()
	p.WarnFloatingImages = true
	p.WarnUnknownLicenses = true
	now := time.Now().UTC()
	res := Evaluate(p, []Package{{Name: "nginx", PURL: "pkg:docker/library/nginx@latest"}}, nil, now)
	if res.WarningCount < 1 {
		t.Fatalf("expected warnings %+v", res.Violations)
	}
}

func TestEvaluatePass(t *testing.T) {
	p := Default()
	p.AllowedLicenses = []string{"MIT"}
	res := Evaluate(p, []Package{{Name: "ok", PURL: "pkg:npm/ok@1", License: "MIT License"}}, nil, time.Now().UTC())
	if res.Verdict != "pass" {
		t.Fatalf("%+v", res)
	}
}

func TestEvaluateEOLRuntimeSignals(t *testing.T) {
	now := time.Now().UTC()
	sigs := []SignalRef{{Kind: "eol_runtime", Title: "nodejs 18 runtime is end-of-life (EOL 2025-04-30)", PackageName: "nodejs", Severity: "high", IsEOL: true}}
	// Opted out: no verdict.
	res := EvaluateWithSignals(Default(), nil, nil, sigs, now)
	if res.Verdict != "pass" {
		t.Fatalf("opt-out verdict=%s %+v", res.Verdict, res.Violations)
	}
	p := Default()
	p.WarnEOLRuntimes = true
	res = EvaluateWithSignals(p, nil, nil, sigs, now)
	if res.Verdict != "warn" || res.WarningCount != 1 || res.Violations[0].Kind != "eol.runtime" {
		t.Fatalf("warn verdict=%s %+v", res.Verdict, res.Violations)
	}
	p.BlockEOLRuntimes = true
	res = EvaluateWithSignals(p, nil, nil, sigs, now)
	if res.Verdict != "fail" || res.ViolationCount != 1 {
		t.Fatalf("block verdict=%s %+v", res.Verdict, res.Violations)
	}
	// Approaching-EOL (IsEOL false) must not emit.
	res = EvaluateWithSignals(p, nil, nil, []SignalRef{{Kind: "eol_runtime", PackageName: "nodejs", IsEOL: false}}, now)
	if res.Verdict != "pass" {
		t.Fatalf("approaching verdict=%s %+v", res.Verdict, res.Violations)
	}
}

func TestEvaluateLicenseEvidenceRationaleAndLegalReview(t *testing.T) {
	p := Default()
	p.AllowedLicenses = []string{"MIT", "AGPL-3.0-only"}
	now := time.Date(2026, 1, 20, 0, 0, 0, 0, time.UTC)
	res := Evaluate(p, []Package{
		{Name: "agpl", PURL: "pkg:npm/agpl@1.0.0", License: "AGPL-3.0-only"},
		{Name: "mit", PURL: "pkg:npm/mit@1.0.0", License: "MIT License"},
	}, nil, now)
	if res.Verdict != "warn" || res.WarningCount != 1 {
		t.Fatalf("verdict=%s warnings=%d %+v", res.Verdict, res.WarningCount, res.Violations)
	}
	v := res.Violations[0]
	if v.Kind != "license_needs_legal_review" || v.LicenseEvidence == nil {
		t.Fatalf("agpl violation = %+v", v)
	}
	if !v.LicenseEvidence.NeedsLegalReview || v.LicenseEvidence.LegalReview != "needs_legal_review" ||
		v.LicenseEvidence.Category != "network_copyleft" || !strings.Contains(v.Detail, "not legal advice") ||
		len(v.LicenseEvidence.Obligations) == 0 {
		t.Fatalf("license evidence = %+v detail=%q", v.LicenseEvidence, v.Detail)
	}
	if strings.Contains(v.Detail, "mit@") {
		t.Fatalf("MIT should not require legal review: %+v", res.Violations)
	}

	p2 := Default()
	p2.DeniedLicenses = []string{"GPL-3.0"}
	res2 := Evaluate(p2, []Package{{Name: "gpl", PURL: "pkg:npm/gpl@1.0.0", License: "GPL-3.0-only"}}, nil, now)
	if len(res2.Violations) != 1 || res2.Violations[0].LicenseEvidence == nil ||
		res2.Violations[0].LicenseEvidence.LegalReview != "needs_legal_review" {
		t.Fatalf("denied license evidence = %+v", res2.Violations)
	}
}

func TestEvaluateAttestationRequirements(t *testing.T) {
	now := time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)
	dSigned := "sha256:" + strings.Repeat("1", 64)
	dUnsigned := "sha256:" + strings.Repeat("2", 64)

	p := Default()
	p.RequireVerifiedProvenance = true
	p.RequireSBOMAttestation = true

	// Signed image with both provenance and SBOM attestation passes.
	resPass := EvaluateWithEvidence(p, nil, nil, nil, []AttestationRef{
		{SubjectType: "image", SubjectRef: "ghcr.io/example/app:1", SubjectDigest: dSigned, Kind: "slsa_provenance", Status: "verified"},
		{SubjectType: "image", SubjectRef: "ghcr.io/example/app:1", SubjectDigest: dSigned, Kind: "sbom_attestation", Status: "verified"},
	}, now)
	if resPass.Verdict != "pass" || resPass.ViolationCount != 0 {
		t.Fatalf("expected pass for verified image, got %+v", resPass)
	}

	// Unsigned image fails with both violations.
	resFail := EvaluateWithEvidence(p, []Package{{Name: "app", PURL: "pkg:oci/app@" + dUnsigned}}, nil, nil, nil, now)
	if resFail.Verdict != "fail" || resFail.ViolationCount != 2 {
		t.Fatalf("expected fail with 2 violations, got %+v", resFail)
	}
	kinds := map[string]bool{}
	for _, v := range resFail.Violations {
		kinds[v.Kind] = true
	}
	if !kinds["provenance_unverified"] || !kinds["sbom_attestation_missing"] {
		t.Fatalf("expected provenance_unverified and sbom_attestation_missing, got %+v", resFail.Violations)
	}
}
