package store

import (
	"fmt"
	"sort"
	"strings"

	"github.com/dvorinka/parcelot/internal/risk"
	"github.com/dvorinka/parcelot/internal/scanner/evidence"
)

// EvidenceQuality summarizes how strongly Parcelot's recorded evidence supports
// a finding. It measures proof strength, not risk: grade 1 is a scanner report
// only, while higher grades add independent range, intelligence-mirror and
// reachability evidence. Verification is derived deterministically from those
// same facts and never from free-form model output.
type EvidenceQuality struct {
	// Grade is 1..4 independent supporting evidence layers.
	Grade int `json:"grade"`
	// Verification is one of verified, corroborated, unverified or contested.
	// verified means an independent OSV affected-range evaluation confirmed the
	// installed version; contested means it found the version outside the range.
	Verification    string   `json:"verification"`
	Rationale       string   `json:"rationale"`
	Counterevidence []string `json:"counterevidence"`
	Gaps            []string `json:"gaps"`
	// FindingKind and ReachabilityTier identify the schema class and the tier
	// at which reachability evidence was recorded; legacy dependency findings
	// default to dependency_vulnerability and dependency.
	FindingKind      string `json:"finding_kind"`
	ReachabilityTier string `json:"reachability_tier"`
}

// EvidenceQualityInput is the normalized set of recorded facts used to derive
// EvidenceQuality for a single finding.
type EvidenceQualityInput struct {
	VulnerabilityID    string
	PackageName        string
	PackageVersion     string
	Ecosystem          string
	SourcePath         string
	RangeEvaluation    string
	Reachability       string
	ReachabilitySource string
	SourceKeys         []string
	KEVExploited       bool
	MaxEPSS            *float64
	FixedVersions      []string
	Exposure           string
	AssessmentState    string
	FindingKind        string
	ReachabilityTier   string
}

// EvaluateEvidenceQuality deterministically grades recorded finding evidence.
func EvaluateEvidenceQuality(in EvidenceQualityInput) EvidenceQuality {
	rangeEval := strings.TrimSpace(in.RangeEvaluation)
	reach := strings.ToLower(strings.TrimSpace(in.Reachability))
	exposure := strings.ToLower(strings.TrimSpace(in.Exposure))
	assessment := strings.ToLower(strings.TrimSpace(in.AssessmentState))
	kind := risk.NormalizeFindingKind(in.FindingKind)
	if !risk.ValidFindingKind(kind) {
		kind = risk.FindingKindDependencyVulnerability
	}
	tier := risk.NormalizeReachabilityTier(in.ReachabilityTier)
	if !risk.ValidReachabilityTier(tier) {
		tier = risk.ReachabilityTierDependency
	}
	dependencyFinding := kind == risk.FindingKindDependencyVulnerability
	allKeys := append([]string(nil), in.SourceKeys...)
	sort.Strings(allKeys)
	// EPSS is an exploitation-likelihood score, not an advisory or exploitation
	// report; it must not raise the advisory evidence grade by itself.
	keys := make([]string, 0, len(allKeys))
	for _, key := range allKeys {
		if strings.EqualFold(strings.TrimSpace(key), "first-epss") {
			continue
		}
		keys = append(keys, key)
	}

	rangeConfirmed := strings.HasPrefix(rangeEval, "confirmed_")
	rangeContested := strings.HasPrefix(rangeEval, "not_affected_")
	reachReachable := reach == "reachable"

	verification := "unverified"
	switch {
	case rangeConfirmed:
		verification = "verified"
	case rangeContested:
		verification = "contested"
	case len(keys) > 0:
		verification = "corroborated"
	}

	grade := 1 // scanner-reported finding with immutable normalized evidence
	if rangeConfirmed {
		grade++
	}
	if len(keys) > 0 {
		grade++
	}
	if reachReachable && !rangeContested {
		grade++
	}
	if grade > 4 {
		grade = 4
	}

	counter := []string{}
	if rangeContested {
		counter = append(counter, fmt.Sprintf("Independent OSV affected-range evaluation says the installed version is outside the advisory range (%s).", rangeEval))
	}
	if reach == "unreachable" {
		if src := strings.TrimSpace(in.ReachabilitySource); src != "" {
			counter = append(counter, fmt.Sprintf("Reachability analysis (%s) did not find a path to the vulnerable code.", src))
		} else {
			counter = append(counter, "Reachability analysis did not find a path to the vulnerable code.")
		}
	}
	switch assessment {
	case "not_affected":
		counter = append(counter, "A recorded VEX assessment marks this finding not affected.")
	case "fixed":
		counter = append(counter, "A recorded assessment marks this finding fixed; confirm with a fresh scan.")
	}
	if exposure == ExposureDevelopment {
		counter = append(counter, "The package appears only in development, test, or build dependencies.")
	}

	gaps := []string{}
	if !rangeConfirmed && !rangeContested {
		detail := rangeEval
		if detail == "" {
			detail = "not recorded"
		}
		if dependencyFinding {
			gaps = append(gaps, fmt.Sprintf("No independent affected-range confirmation (%s); an advisory identifier alone does not prove the installed version is affected.", detail))
		} else {
			gaps = append(gaps, fmt.Sprintf("No independent confirmation is recorded for this %s finding (%s).", kind, detail))
		}
	}
	if reach == "" || reach == "unknown" {
		if tier == risk.ReachabilityTierDependency {
			gaps = append(gaps, "Reachability is unknown; no call-graph or import evidence was recorded.")
		} else {
			gaps = append(gaps, fmt.Sprintf("Reachability is unknown at the %s evidence tier.", tier))
		}
	}
	if len(keys) == 0 {
		gaps = append(gaps, "No customer-local advisory or exploitation mirror corroborated this advisory identifier.")
	}
	if len(in.FixedVersions) == 0 {
		gaps = append(gaps, "No fixed version is reported by the scanner or intelligence mirrors.")
	}

	parts := []string{}
	pkg := strings.TrimSpace(in.PackageName)
	if strings.TrimSpace(in.PackageVersion) != "" {
		if pkg != "" {
			pkg += "@" + strings.TrimSpace(in.PackageVersion)
		} else {
			pkg = strings.TrimSpace(in.PackageVersion)
		}
	}
	if pkg != "" {
		parts = append(parts, fmt.Sprintf("Scanner finding in %s", pkg))
	} else {
		parts = append(parts, "Scanner finding")
	}
	if src := strings.TrimSpace(in.SourcePath); src != "" {
		parts[len(parts)-1] += " (" + src + ")"
	}
	parts[len(parts)-1] += "."

	switch {
	case rangeConfirmed:
		parts = append(parts, fmt.Sprintf("Independent range check confirmed the installed version is affected (%s).", rangeEval))
	case rangeContested:
		parts = append(parts, fmt.Sprintf("Independent range check disagrees and reports the installed version not affected (%s).", rangeEval))
	default:
		if rangeEval == "" {
			parts = append(parts, "Affected-range verdict: not recorded.")
		} else {
			parts = append(parts, fmt.Sprintf("Affected-range verdict: %s.", rangeEval))
		}
	}
	if len(keys) > 0 {
		shown := keys
		if len(shown) > 5 {
			shown = shown[:5]
		}
		suffix := ""
		if len(keys) > len(shown) {
			suffix = fmt.Sprintf(" +%d more", len(keys)-len(shown))
		}
		parts = append(parts, fmt.Sprintf("Corroborated by intelligence mirrors: %s%s.", strings.Join(shown, ", "), suffix))
	}
	if reach != "" && reach != "unknown" {
		if src := strings.TrimSpace(in.ReachabilitySource); src != "" {
			parts = append(parts, fmt.Sprintf("Reachability: %s (%s).", reach, src))
		} else {
			parts = append(parts, fmt.Sprintf("Reachability: %s.", reach))
		}
	} else {
		parts = append(parts, "Reachability: unknown.")
	}
	if in.KEVExploited {
		parts = append(parts, "CISA KEV-listed.")
	}
	if in.MaxEPSS != nil {
		parts = append(parts, fmt.Sprintf("Max EPSS %.2f.", *in.MaxEPSS))
	}
	if assessment != "" {
		parts = append(parts, fmt.Sprintf("Assessment: %s.", assessment))
	}
	if in.Ecosystem != "" {
		parts = append(parts, fmt.Sprintf("Ecosystem: %s.", in.Ecosystem))
	}
	if !dependencyFinding || tier != risk.ReachabilityTierDependency {
		parts = append(parts, fmt.Sprintf("Finding kind: %s (reachability tier: %s).", kind, tier))
	}

	return EvidenceQuality{
		Grade:            grade,
		Verification:     verification,
		Rationale:        strings.Join(parts, " "),
		Counterevidence:  counter,
		Gaps:             nonNil(gaps),
		FindingKind:      kind,
		ReachabilityTier: tier,
	}
}

// EvidenceQualityForPortfolioFinding derives quality for a portfolio finding.
func EvidenceQualityForPortfolioFinding(f PortfolioFinding) EvidenceQuality {
	return EvaluateEvidenceQuality(EvidenceQualityInput{
		VulnerabilityID:    f.VulnerabilityID,
		PackageName:        f.PackageName,
		PackageVersion:     f.PackageVersion,
		Ecosystem:          f.Ecosystem,
		SourcePath:         f.SourcePath,
		RangeEvaluation:    f.RangeEvaluation,
		Reachability:       f.Reachability,
		ReachabilitySource: f.ReachabilitySource,
		SourceKeys:         f.SourceKeys,
		KEVExploited:       f.KEVExploited,
		MaxEPSS:            f.MaxEPSS,
		FixedVersions:      f.FixedVersions,
		Exposure:           f.Exposure,
		AssessmentState:    f.AssessmentState,
		FindingKind:        f.FindingKind,
		ReachabilityTier:   f.ReachabilityTier,
	})
}

// PopulateScanFindingEvidenceQuality derives quality for a scan finding using
// its embedded VEX assessment when present.
func PopulateScanFindingEvidenceQuality(f *ScanFinding) {
	if f == nil {
		return
	}
	state := ""
	if f.Assessment != nil {
		state = f.Assessment.State
	}
	f.EvidenceQuality = EvaluateEvidenceQuality(EvidenceQualityInput{
		VulnerabilityID:    f.VulnerabilityID,
		PackageName:        f.PackageName,
		PackageVersion:     f.PackageVersion,
		Ecosystem:          f.Ecosystem,
		SourcePath:         f.SourcePath,
		RangeEvaluation:    f.RangeEvaluation,
		Reachability:       f.Reachability,
		ReachabilitySource: f.ReachabilitySource,
		FixedVersions:      f.FixedVersions,
		AssessmentState:    state,
		FindingKind:        f.FindingKind,
		ReachabilityTier:   f.ReachabilityTier,
	})
}

// ValidEvidenceVerification reports whether a derived value is a known
// verification state.
func ValidEvidenceVerification(value string) bool {
	switch value {
	case "verified", "corroborated", "unverified", "contested":
		return true
	default:
		return false
	}
}

// EvidenceRangeEvaluationKnown is exposed for callers that want to assert the
// underlying range verdict without importing the scanner evidence package.
func EvidenceRangeEvaluationKnown(value string) bool {
	return evidence.ValidRangeEvaluation(value)
}
