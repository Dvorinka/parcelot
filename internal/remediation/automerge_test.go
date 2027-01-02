package remediation

import "testing"

func TestEvaluateAutoMergeGatesAndKillSwitch(t *testing.T) {
	off := EvaluateAutoMerge(AutoMergePolicy{Enabled: false, RequireCIGreen: true}, AutoMergeCandidate{CIGreen: true, Confidence: "high", OwnerApproved: true, BranchProtectionSatisfied: true})
	if off.Allowed || !off.KillSwitchOff {
		t.Fatalf("expected kill switch denial, got %+v", off)
	}

	pol := AutoMergePolicy{
		Enabled:                 true,
		RequireCIGreen:          true,
		MinConfidence:           "high",
		BlockOnBreakingChanges:  true,
		RequireOwnerApproval:    true,
		RespectBranchProtection: true,
	}
	blocked := EvaluateAutoMerge(pol, AutoMergeCandidate{CIGreen: false, Confidence: "medium", HasBreakingRisk: true, OwnerApproved: false, BranchProtectionSatisfied: false})
	if blocked.Allowed || len(blocked.BlockingReasons) != 5 {
		t.Fatalf("expected 5 blocking reasons, got %+v", blocked)
	}
	allowed := EvaluateAutoMerge(pol, AutoMergeCandidate{CIGreen: true, Confidence: "high", HasBreakingRisk: false, OwnerApproved: true, BranchProtectionSatisfied: true})
	if !allowed.Allowed || !allowed.DryRun {
		t.Fatalf("expected dry-run allow, got %+v", allowed)
	}
}
