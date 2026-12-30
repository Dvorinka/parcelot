package evidence

import "testing"

func TestNotAffectedRangeEvaluation(t *testing.T) {
	for _, verdict := range []string{RangeNotAffectedSemver, RangeNotAffectedEcosystem} {
		if !NotAffectedRangeEvaluation(verdict) {
			t.Errorf("NotAffectedRangeEvaluation(%q) = false, want true", verdict)
		}
	}
	for _, verdict := range []string{"", RangeConfirmedDeclaredVersion, RangeConfirmedSemver, RangeConfirmedEcosystem, RangeUnauditedNoEvidence, RangeUnauditedUnsupported, RangeUnauditedVersion} {
		if NotAffectedRangeEvaluation(verdict) {
			t.Errorf("NotAffectedRangeEvaluation(%q) = true, want false", verdict)
		}
	}
}
