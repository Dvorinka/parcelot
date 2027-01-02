package intel

import (
	"fmt"
	"strings"
)

// SSVC decision outcomes per CISA Stakeholder-Specific Vulnerability Categorization v2.1.
const (
	SSVCAct       = "Act"
	SSVCAttend    = "Attend"
	SSVCTrackStar = "Track*"
	SSVCTrack     = "Track"
)

// SSVCInput captures advisory, exploitation, reachability, and optional CVSS v4.0 inputs.
type SSVCInput struct {
	Severity         string   `json:"severity"`
	KEVExploited     bool     `json:"kev_exploited"`
	MaxEPSS          *float64 `json:"max_epss,omitempty"`
	Exploitation     string   `json:"exploitation,omitempty"`     // active | poc | none
	Automatable      string   `json:"automatable,omitempty"`      // yes | no
	TechnicalImpact  string   `json:"technical_impact,omitempty"` // total | partial
	Reachability     string   `json:"reachability,omitempty"`
	ReachabilityTier string   `json:"reachability_tier,omitempty"`
	Exposure         string   `json:"exposure,omitempty"`
	CVSSV4Vector     string   `json:"cvss_v4_vector,omitempty"`
}

// SSVCEvaluation is the deterministic SSVC decision-tree output with optional CVSS v4.0 score.
type SSVCEvaluation struct {
	Decision          string   `json:"decision"`
	Exploitation      string   `json:"exploitation"`
	Automatable       string   `json:"automatable"`
	TechnicalImpact   string   `json:"technical_impact"`
	MissionPrevalence string   `json:"mission_prevalence"`
	CVSSV4Score       *float64 `json:"cvss_v4_score,omitempty"`
	CVSSV4Vector      string   `json:"cvss_v4_vector,omitempty"`
	Rationale         []string `json:"rationale"`
}

// EvaluateSSVC computes a deterministic CISA SSVC v2.1 decision reusing CVSSV4Score
// (github.com/pandatix/go-cvss/40) whenever a CVSS v4.0 vector is supplied.
func EvaluateSSVC(in SSVCInput) SSVCEvaluation {
	rationale := []string{}
	sev := NormalizeSeverity(in.Severity)

	var cvssScore *float64
	vec := strings.TrimSpace(in.CVSSV4Vector)
	if strings.HasPrefix(strings.ToUpper(vec), "CVSS:4.") {
		if sc, ok := CVSSV4Score(vec); ok {
			val := sc
			cvssScore = &val
			rationale = append(rationale, fmt.Sprintf("CVSS v4.0 score %.1f computed from vector.", sc))
			if sev == "UNKNOWN" {
				sev = SeverityFromCVSSScore(sc)
			}
		}
	}

	// Exploitation: explicit override -> KEV -> EPSS >= 0.5 -> none.
	expl := strings.ToLower(strings.TrimSpace(in.Exploitation))
	switch expl {
	case "active", "poc", "none":
		rationale = append(rationale, "Exploitation set explicitly to "+expl+".")
	default:
		if in.KEVExploited {
			expl = "active"
			rationale = append(rationale, "CISA KEV confirms active exploitation.")
		} else if in.MaxEPSS != nil && clampUnit(*in.MaxEPSS) >= 0.5 {
			expl = "poc"
			rationale = append(rationale, fmt.Sprintf("EPSS %.3f >= 0.500 treated as elevated/PoC likelihood.", clampUnit(*in.MaxEPSS)))
		} else {
			expl = "none"
			rationale = append(rationale, "No active exploitation or high EPSS PoC indicator observed.")
		}
	}

	// Technical impact: explicit override -> total for CRITICAL/HIGH, else partial.
	impact := strings.ToLower(strings.TrimSpace(in.TechnicalImpact))
	if impact != "total" && impact != "partial" {
		if sev == "CRITICAL" || sev == "HIGH" {
			impact = "total"
		} else {
			impact = "partial"
		}
		rationale = append(rationale, fmt.Sprintf("Technical impact derived as %s from severity %s.", impact, sev))
	}

	// Exposure / mission prevalence.
	reach := strings.ToLower(strings.TrimSpace(in.Reachability))
	tier := strings.ToLower(strings.TrimSpace(in.ReachabilityTier))
	exp := strings.ToLower(strings.TrimSpace(in.Exposure))
	mission := "support"
	switch {
	case reach == "reachable" || tier == "runtime_observed" || exp == "runtime":
		mission = "essential"
	case reach == "unreachable" || exp == "development":
		mission = "minimal"
	}
	rationale = append(rationale, fmt.Sprintf("Mission/exposure context classified as %s.", mission))

	// Automatable: explicit override -> yes for CRITICAL/HIGH unless dev or unreachable.
	auto := strings.ToLower(strings.TrimSpace(in.Automatable))
	if auto != "yes" && auto != "no" {
		if (sev == "CRITICAL" || sev == "HIGH") && exp != "development" && reach != "unreachable" {
			auto = "yes"
		} else {
			auto = "no"
		}
		rationale = append(rationale, fmt.Sprintf("Automatable derived as %s.", auto))
	}

	// CISA SSVC v2.1 decision tree.
	var decision string
	switch expl {
	case "active":
		if impact == "total" || mission == "essential" {
			decision = SSVCAct
		} else {
			decision = SSVCAttend
		}
	case "poc":
		if auto == "yes" && impact == "total" {
			if mission == "essential" {
				decision = SSVCAct
			} else {
				decision = SSVCAttend
			}
		} else if impact == "total" {
			decision = SSVCAttend
		} else {
			decision = SSVCTrackStar
		}
	default: // none
		if auto == "yes" && impact == "total" && mission == "essential" {
			decision = SSVCTrackStar
		} else {
			decision = SSVCTrack
		}
	}

	return SSVCEvaluation{
		Decision:          decision,
		Exploitation:      expl,
		Automatable:       auto,
		TechnicalImpact:   impact,
		MissionPrevalence: mission,
		CVSSV4Score:       cvssScore,
		CVSSV4Vector:      vec,
		Rationale:         rationale,
	}
}
