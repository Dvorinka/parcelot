package upgradeconfidence

import "testing"

func TestComputeSemverDistance(t *testing.T) {
	tests := []struct {
		name          string
		from          string
		to            string
		wantType      string
		wantParseable bool
		wantMajors    int
		wantMinors    int
		wantPatches   int
	}{
		{name: "patch bump", from: "1.2.3", to: "1.2.4", wantType: "patch", wantParseable: true, wantPatches: 1},
		{name: "minor bump", from: "1.2.3", to: "1.3.0", wantType: "minor", wantParseable: true, wantMinors: 1},
		{name: "major bump", from: "1.2.3", to: "2.0.0", wantType: "major", wantParseable: true, wantMajors: 1},
		{name: "multi-major jump", from: "1.0.0", to: "4.2.1", wantType: "major", wantParseable: true, wantMajors: 3},
		{name: "multi-minor jump", from: "2.1.0", to: "2.5.3", wantType: "minor", wantParseable: true, wantMinors: 4},
		{name: "multi-patch jump", from: "3.1.0", to: "3.1.7", wantType: "patch", wantParseable: true, wantPatches: 7},
		{name: "same version", from: "1.2.3", to: "1.2.3", wantType: "none", wantParseable: true},
		{name: "downgrade", from: "2.0.0", to: "1.9.9", wantType: "downgrade", wantParseable: true},
		{name: "zero-major minor counts as major", from: "0.2.0", to: "0.3.0", wantType: "major", wantParseable: true, wantMinors: 1},
		{name: "zero-major patch stays patch", from: "0.2.1", to: "0.2.2", wantType: "patch", wantParseable: true, wantPatches: 1},
		{name: "v-prefixed", from: "v1.2.3", to: "v1.3.0", wantType: "minor", wantParseable: true, wantMinors: 1},
		{name: "prerelease target", from: "1.2.3", to: "1.3.0-beta.1", wantType: "minor", wantParseable: true, wantMinors: 1},
		{name: "unparseable from", from: "latest", to: "1.2.3", wantType: "unknown", wantParseable: false},
		{name: "unparseable to", from: "1.2.3", to: "abc", wantType: "unknown", wantParseable: false},
		{name: "empty from", from: "", to: "1.2.3", wantType: "unknown", wantParseable: false},
		{name: "empty to", from: "1.2.3", to: "", wantType: "unknown", wantParseable: false},
		{name: "both empty", from: "", to: "", wantType: "unknown", wantParseable: false},
		{name: "go pseudo-version", from: "v0.0.0-20230101000000-abcdef123456", to: "v1.0.0", wantType: "major", wantParseable: true, wantMajors: 1},
		{name: "large numbers", from: "10.20.30", to: "11.0.0", wantType: "major", wantParseable: true, wantMajors: 1},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			d := ComputeSemverDistance(tt.from, tt.to)
			if d.UpdateType != tt.wantType {
				t.Errorf("UpdateType = %q, want %q", d.UpdateType, tt.wantType)
			}
			if d.Parseable != tt.wantParseable {
				t.Errorf("Parseable = %v, want %v", d.Parseable, tt.wantParseable)
			}
			if d.MajorsBehind != tt.wantMajors {
				t.Errorf("MajorsBehind = %d, want %d", d.MajorsBehind, tt.wantMajors)
			}
			if d.MinorsBehind != tt.wantMinors {
				t.Errorf("MinorsBehind = %d, want %d", d.MinorsBehind, tt.wantMinors)
			}
			if d.PatchesBehind != tt.wantPatches {
				t.Errorf("PatchesBehind = %d, want %d", d.PatchesBehind, tt.wantPatches)
			}
			if d.FromVersion != tt.from {
				t.Errorf("FromVersion = %q, want %q", d.FromVersion, tt.from)
			}
			if d.ToVersion != tt.to {
				t.Errorf("ToVersion = %q, want %q", d.ToVersion, tt.to)
			}
		})
	}
}

func TestComputeSemverDistanceParts(t *testing.T) {
	d := ComputeSemverDistance("1.2.3", "4.5.6")
	if d.FromMajor != 1 || d.FromMinor != 2 || d.FromPatch != 3 {
		t.Errorf("from parts = %d.%d.%d, want 1.2.3", d.FromMajor, d.FromMinor, d.FromPatch)
	}
	if d.ToMajor != 4 || d.ToMinor != 5 || d.ToPatch != 6 {
		t.Errorf("to parts = %d.%d.%d, want 4.5.6", d.ToMajor, d.ToMinor, d.ToPatch)
	}
}

func TestComputeSemverDistanceUnparseableHasZeroParts(t *testing.T) {
	d := ComputeSemverDistance("not-a-version", "also-not")
	if d.FromMajor != 0 || d.FromMinor != 0 || d.FromPatch != 0 {
		t.Errorf("unparseable from parts should be zero, got %d.%d.%d", d.FromMajor, d.FromMinor, d.FromPatch)
	}
	if d.ToMajor != 0 || d.ToMinor != 0 || d.ToPatch != 0 {
		t.Errorf("unparseable to parts should be zero, got %d.%d.%d", d.ToMajor, d.ToMinor, d.ToPatch)
	}
}
