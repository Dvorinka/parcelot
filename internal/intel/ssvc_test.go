package intel

import "testing"

func TestEvaluateSSVCAllOutcomesAndCVSSv4(t *testing.T) {
	highEPSS := 0.72
	cases := []struct {
		name string
		in   SSVCInput
		want string
	}{
		{
			name: "KEV active total -> Act",
			in:   SSVCInput{Severity: "HIGH", KEVExploited: true, CVSSV4Vector: "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"},
			want: SSVCAct,
		},
		{
			name: "active low minimal -> Attend",
			in:   SSVCInput{Severity: "LOW", Exploitation: "active", TechnicalImpact: "partial", Reachability: "unreachable", Exposure: "development"},
			want: SSVCAttend,
		},
		{
			name: "PoC automatable total support -> Attend",
			in:   SSVCInput{Severity: "HIGH", MaxEPSS: &highEPSS, Exposure: "unknown"},
			want: SSVCAttend,
		},
		{
			name: "PoC partial -> Track*",
			in:   SSVCInput{Severity: "MEDIUM", Exploitation: "poc", TechnicalImpact: "partial"},
			want: SSVCTrackStar,
		},
		{
			name: "none total automatable essential -> Track*",
			in:   SSVCInput{Severity: "CRITICAL", Exposure: "runtime"},
			want: SSVCTrackStar,
		},
		{
			name: "none low dev -> Track",
			in:   SSVCInput{Severity: "LOW", Exposure: "development", Reachability: "unreachable"},
			want: SSVCTrack,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := EvaluateSSVC(tc.in)
			if got.Decision != tc.want {
				t.Fatalf("decision=%s want=%s eval=%+v", got.Decision, tc.want, got)
			}
			if tc.in.CVSSV4Vector != "" && (got.CVSSV4Score == nil || *got.CVSSV4Score < 9.0) {
				t.Fatalf("expected CVSS v4.0 score >= 9.0, got %+v", got.CVSSV4Score)
			}
		})
	}
}
