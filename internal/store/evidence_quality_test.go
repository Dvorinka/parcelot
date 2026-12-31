package store

import (
	"strings"
	"testing"

	"github.com/dvorinka/parcelot/internal/scanner/evidence"
)

func TestEvaluateEvidenceQualityStates(t *testing.T) {
	epss := 0.42
	base := EvidenceQualityInput{
		VulnerabilityID: "CVE-2026-1",
		PackageName:     "example",
		PackageVersion:  "1.0.0",
		Ecosystem:       "npm",
		SourcePath:      "package-lock.json",
	}

	unverified := EvaluateEvidenceQuality(base)
	if unverified.Verification != "unverified" || unverified.Grade != 1 {
		t.Fatalf("scanner-only quality = %+v", unverified)
	}
	if len(unverified.Gaps) == 0 || len(unverified.Counterevidence) != 0 || !strings.Contains(unverified.Rationale, "example@1.0.0") {
		t.Fatalf("unexpected scanner-only detail = %+v", unverified)
	}

	corroborated := base
	corroborated.SourceKeys = []string{"osv", "nvd"}
	corroborated.MaxEPSS = &epss
	q := EvaluateEvidenceQuality(corroborated)
	if q.Verification != "corroborated" || q.Grade != 2 || !strings.Contains(q.Rationale, "nvd, osv") || !strings.Contains(q.Rationale, "Max EPSS 0.42") {
		t.Fatalf("corroborated quality = %+v", q)
	}

	confirmed := corroborated
	confirmed.RangeEvaluation = evidence.RangeConfirmedSemver
	confirmed.Reachability = "reachable"
	confirmed.ReachabilitySource = "govulncheck"
	confirmed.FixedVersions = []string{"1.0.2"}
	q = EvaluateEvidenceQuality(confirmed)
	if q.Verification != "verified" || q.Grade != 4 {
		t.Fatalf("confirmed quality = %+v", q)
	}
	if len(q.Counterevidence) != 0 || len(q.Gaps) != 0 {
		t.Fatalf("confirmed quality unexpectedly has counterevidence/gaps: %+v", q)
	}
	if !strings.Contains(q.Rationale, "confirmed_semver_range") || !strings.Contains(q.Rationale, "Reachability: reachable (govulncheck)") {
		t.Fatalf("confirmed rationale = %q", q.Rationale)
	}

	epssOnly := base
	epssOnly.SourceKeys = []string{"first-epss"}
	epssOnly.RangeEvaluation = evidence.RangeConfirmedSemver
	q = EvaluateEvidenceQuality(epssOnly)
	if q.Verification != "verified" || q.Grade != 2 || strings.Contains(q.Rationale, "Corroborated by intelligence mirrors") {
		t.Fatalf("EPSS-only quality = %+v, want verified grade 2 without mirror corroboration", q)
	}

	contested := base
	contested.RangeEvaluation = evidence.RangeNotAffectedSemver
	contested.Reachability = "unreachable"
	contested.ReachabilitySource = "govulncheck"
	contested.AssessmentState = "not_affected"
	contested.Exposure = ExposureDevelopment
	q = EvaluateEvidenceQuality(contested)
	if q.Verification != "contested" {
		t.Fatalf("contested verification = %q", q.Verification)
	}
	if len(q.Counterevidence) != 4 {
		t.Fatalf("contested counterevidence = %v (want 4 entries)", q.Counterevidence)
	}
	if !strings.Contains(q.Rationale, "disagrees") {
		t.Fatalf("contested rationale = %q", q.Rationale)
	}
}

func TestPopulateScanFindingEvidenceQuality(t *testing.T) {
	f := ScanFinding{
		PackageName: "pkg", PackageVersion: "2.0.0", Ecosystem: "go",
		RangeEvaluation: evidence.RangeConfirmedEcosystem, Reachability: "reachable",
		FixedVersions: []string{"2.0.1"},
		Assessment:    &FindingAssessment{State: "under_investigation"},
	}
	PopulateScanFindingEvidenceQuality(&f)
	if f.EvidenceQuality.Verification != "verified" || f.EvidenceQuality.Grade != 3 {
		t.Fatalf("scan finding quality = %+v", f.EvidenceQuality)
	}
	if !ValidEvidenceVerification(f.EvidenceQuality.Verification) {
		t.Fatalf("invalid verification %q", f.EvidenceQuality.Verification)
	}
}

func TestEvidenceQualityNewFindingKindIsExplicit(t *testing.T) {
	dep := EvaluateEvidenceQuality(EvidenceQualityInput{
		VulnerabilityID: "CVE-2026-1",
		PackageName:     "example",
		PackageVersion:  "1.0.0",
	})
	if dep.FindingKind != "dependency_vulnerability" || dep.ReachabilityTier != "dependency" {
		t.Fatalf("legacy finding kind/tier = %+v", dep)
	}
	if strings.Contains(dep.Rationale, "Finding kind:") {
		t.Fatalf("legacy rationale changed: %q", dep.Rationale)
	}
	if strings.Contains(dep.Gaps[0], "this") {
		t.Fatalf("legacy gap wording changed: %v", dep.Gaps)
	}

	malware := EvaluateEvidenceQuality(EvidenceQualityInput{
		VulnerabilityID:    "MAL-2026-1",
		FindingKind:        "artifact_malware",
		ReachabilityTier:   "runtime",
		Reachability:       "reachable",
		ReachabilitySource: "runtime-agent",
	})
	if malware.FindingKind != "artifact_malware" || malware.ReachabilityTier != "runtime" {
		t.Fatalf("new finding kind/tier = %+v", malware)
	}
	if !strings.Contains(malware.Rationale, "Finding kind: artifact_malware (reachability tier: runtime).") {
		t.Fatalf("new rationale missing explicit kind/tier: %q", malware.Rationale)
	}
	if len(malware.Gaps) == 0 || !strings.Contains(malware.Gaps[0], "artifact_malware") {
		t.Fatalf("new finding gaps = %v", malware.Gaps)
	}
}
