package store

import (
	"testing"

	"github.com/dvorinka/parcelot/internal/scanner/evidence"
)

func TestFindingSuppressed(t *testing.T) {
	for _, tc := range []struct {
		name      string
		rangeEval string
		state     string
		want      bool
	}{
		{"active confirmed unassessed", evidence.RangeConfirmedSemver, "", false},
		{"active unaudited", evidence.RangeUnauditedNoEvidence, "", false},
		{"not affected semver range", evidence.RangeNotAffectedSemver, "", true},
		{"not affected ecosystem range", evidence.RangeNotAffectedEcosystem, "", true},
		{"assessment not affected", evidence.RangeConfirmedSemver, "not_affected", true},
		{"assessment fixed", evidence.RangeConfirmedSemver, "fixed", true},
		{"assessment affected", evidence.RangeConfirmedSemver, "affected", false},
		{"assessment under investigation", evidence.RangeConfirmedSemver, "under_investigation", false},
	} {
		if got := FindingSuppressed(tc.rangeEval, tc.state); got != tc.want {
			t.Errorf("%s: FindingSuppressed(%q, %q) = %v, want %v", tc.name, tc.rangeEval, tc.state, got, tc.want)
		}
	}
}
