package remediation

// AutoMergePolicy configures policy-gated auto-merge (P26-04). Enabled defaults
// to false as an explicit kill switch.
type AutoMergePolicy struct {
	Enabled                 bool   `json:"enabled"`
	RequireCIGreen          bool   `json:"require_ci_green"`
	MinConfidence           string `json:"min_confidence"` // high | medium | low
	BlockOnBreakingChanges  bool   `json:"block_on_breaking_changes"`
	RequireOwnerApproval    bool   `json:"require_owner_approval"`
	RespectBranchProtection bool   `json:"respect_branch_protection"`
}

// AutoMergeCandidate describes one remediation PR evaluated against AutoMergePolicy.
type AutoMergeCandidate struct {
	CIGreen                   bool   `json:"ci_green"`
	Confidence                string `json:"confidence"`
	HasBreakingRisk           bool   `json:"has_breaking_risk"`
	OwnerApproved             bool   `json:"owner_approved"`
	BranchProtectionSatisfied bool   `json:"branch_protection_satisfied"`
}

// AutoMergeDecision is the deterministic preview verdict; it never performs a merge.
type AutoMergeDecision struct {
	Allowed         bool     `json:"allowed"`
	KillSwitchOff   bool     `json:"kill_switch_off"`
	BlockingReasons []string `json:"blocking_reasons"`
	DryRun          bool     `json:"dry_run"`
}

func confidenceRank(c string) int {
	switch c {
	case "high":
		return 3
	case "medium":
		return 2
	case "low":
		return 1
	default:
		return 0
	}
}

// EvaluateAutoMerge determines whether a PR satisfies every gate required for
// auto-merge. When policy.Enabled is false the kill switch always denies.
func EvaluateAutoMerge(policy AutoMergePolicy, cand AutoMergeCandidate) AutoMergeDecision {
	reasons := []string{}
	if !policy.Enabled {
		return AutoMergeDecision{
			Allowed:         false,
			KillSwitchOff:   true,
			BlockingReasons: []string{"auto-merge is disabled (kill switch off)"},
			DryRun:          true,
		}
	}
	if policy.RequireCIGreen && !cand.CIGreen {
		reasons = append(reasons, "CI checks have not passed")
	}
	minConf := policy.MinConfidence
	if minConf == "" {
		minConf = "high"
	}
	if confidenceRank(cand.Confidence) < confidenceRank(minConf) {
		reasons = append(reasons, "upgrade confidence below policy minimum ("+minConf+")")
	}
	if policy.BlockOnBreakingChanges && cand.HasBreakingRisk {
		reasons = append(reasons, "breaking-change risk flagged by semver or release notes")
	}
	if policy.RequireOwnerApproval && !cand.OwnerApproved {
		reasons = append(reasons, "code owner approval is required")
	}
	if policy.RespectBranchProtection && !cand.BranchProtectionSatisfied {
		reasons = append(reasons, "repository branch protection checks are not satisfied")
	}
	return AutoMergeDecision{
		Allowed:         len(reasons) == 0,
		KillSwitchOff:   false,
		BlockingReasons: reasons,
		DryRun:          true,
	}
}
