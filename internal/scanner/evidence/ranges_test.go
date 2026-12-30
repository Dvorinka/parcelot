package evidence

import "testing"

func TestEvaluateSemverRangeFollowsOSVPseudocode(t *testing.T) {
	events := []RangeEvent{{Introduced: "1.0.0"}, {Fixed: "1.0.2"}, {Introduced: "3.0.0"}, {LastAffected: "3.2.5"}}
	for _, tc := range []struct {
		version string
		want    bool
	}{
		{"0.9.9", false}, {"1.0.0", true}, {"1.0.1", true}, {"1.0.2", false},
		{"2.0.0", false}, {"3.0.0", true}, {"3.2.5", true}, {"3.2.6", false},
	} {
		got, invalid := evaluateSemverRange(tc.version, events)
		if invalid || got != tc.want {
			t.Fatalf("evaluateSemverRange(%s) = %v invalid=%t, want %v", tc.version, got, invalid, tc.want)
		}
	}
	affected, invalid := evaluateSemverRange("1.3.1", []RangeEvent{{Introduced: "0"}, {Fixed: "1.3.2"}})
	if invalid || !affected {
		t.Fatalf("zero-introduced fixed range rejected: affected=%t invalid=%t", affected, invalid)
	}
	if _, invalid := evaluateSemverRange("1.0b1", []RangeEvent{{Introduced: "0"}}); !invalid {
		t.Fatal("non-semver package version was evaluated as semver")
	}
}

func TestEvaluateAffectedDeclaredVersionWithoutRanges(t *testing.T) {
	entries := []AffectedEntry{{Ecosystem: "npm", Versions: []string{"1.0.0", "1.0.1"}}}
	if _, got := EvaluateAffected(entries, "1.0.1"); got != RangeConfirmedDeclaredVersion {
		t.Errorf("declared version with no ranges = %s, want %s", got, RangeConfirmedDeclaredVersion)
	}
	if _, got := EvaluateAffected(entries, "9.9.9"); got != RangeUnauditedNoEvidence {
		t.Errorf("undeclared version with no ranges = %s, want %s", got, RangeUnauditedNoEvidence)
	}
	if _, got := EvaluateAffected(nil, "1.0.0"); got != RangeUnauditedNoEvidence {
		t.Errorf("no entries = %s, want %s", got, RangeUnauditedNoEvidence)
	}
}

func TestEvaluateAffectedUsesLastKnownAffectedVersionRangeWhenRangeHasNoClosingEvent(t *testing.T) {
	// Mirrors GHSA-fjhj-hvgg-j937: the retired base Go module range has only an
	// introduced event; GitHub's database_specific bound says < 1.3.0.
	entry := AffectedEntry{
		Ecosystem:                     "Go",
		Ranges:                        []AffectedRange{{Type: "SEMVER", Events: []RangeEvent{{Introduced: "1.0.0-RC1"}}}},
		LastKnownAffectedVersionRange: "< 1.3.0",
	}
	ranges, got := EvaluateAffected([]AffectedEntry{entry}, "v1.48.0")
	if got != RangeNotAffectedSemver {
		t.Fatalf("v1.48.0 base module verdict = %s, want %s", got, RangeNotAffectedSemver)
	}
	if len(ranges) != 1 || len(ranges[0].Events) != 1 || ranges[0].Events[0].Fixed != "" {
		t.Fatalf("last-known bound must not rewrite stored range evidence: %+v", ranges)
	}
	if _, got := EvaluateAffected([]AffectedEntry{entry}, "v1.2.0"); got != RangeConfirmedSemver {
		t.Fatalf("v1.2.0 verdict = %s, want %s", got, RangeConfirmedSemver)
	}
	if _, got := EvaluateAffected([]AffectedEntry{entry}, "v1.3.0"); got != RangeNotAffectedSemver {
		t.Fatalf("v1.3.0 boundary verdict = %s, want %s", got, RangeNotAffectedSemver)
	}

	entry.LastKnownAffectedVersionRange = ">= 0, <= 1.2.0"
	if _, got := EvaluateAffected([]AffectedEntry{entry}, "1.2.0"); got != RangeConfirmedSemver {
		t.Fatalf("<= boundary inclusive verdict = %s, want %s", got, RangeConfirmedSemver)
	}
	if _, got := EvaluateAffected([]AffectedEntry{entry}, "1.2.1"); got != RangeNotAffectedSemver {
		t.Fatalf("<= boundary past verdict = %s, want %s", got, RangeNotAffectedSemver)
	}

	// An explicit fixed event must win over the advisory fallback.
	explicit := entry
	explicit.LastKnownAffectedVersionRange = "< 2.0.0"
	explicit.Ranges = []AffectedRange{{Type: "SEMVER", Events: []RangeEvent{{Introduced: "1.0.0"}, {Fixed: "1.5.0"}}}}
	if _, got := EvaluateAffected([]AffectedEntry{explicit}, "1.6.0"); got != RangeNotAffectedSemver {
		t.Fatalf("explicit fixed event was overridden: %s", got)
	}
}

func TestEvaluateAffectedUsesEcosystemVersionOrdering(t *testing.T) {
	ecosystemRange := func(eco string, events ...RangeEvent) []AffectedEntry {
		return []AffectedEntry{{Ecosystem: eco, Ranges: []AffectedRange{{Type: "ECOSYSTEM", Events: events}}}}
	}
	for _, tc := range []struct {
		name    string
		entries []AffectedEntry
		version string
		want    string
	}{
		// PEP 440: a release candidate precedes its release, a post-release follows it.
		{"pypi rc before fix", ecosystemRange("PyPI", RangeEvent{Introduced: "0"}, RangeEvent{Fixed: "2.0.0"}), "2.0.0rc1", RangeConfirmedEcosystem},
		{"pypi post after fix", ecosystemRange("PyPI", RangeEvent{Introduced: "0"}, RangeEvent{Fixed: "2.0.0"}), "2.0.0.post1", RangeNotAffectedEcosystem},
		{"pypi last_affected", ecosystemRange("PyPI", RangeEvent{Introduced: "1.0"}, RangeEvent{LastAffected: "1.4"}), "1.4", RangeConfirmedEcosystem},
		{"pypi past last_affected", ecosystemRange("PyPI", RangeEvent{Introduced: "1.0"}, RangeEvent{LastAffected: "1.4"}), "1.4.1", RangeNotAffectedEcosystem},
		// Maven: a qualifier such as -beta9 sorts before the release; SNAPSHOT before its release.
		{"maven log4shell", ecosystemRange("Maven", RangeEvent{Introduced: "2.0-beta9"}, RangeEvent{Fixed: "2.15.0"}), "2.14.1", RangeConfirmedEcosystem},
		{"maven fixed", ecosystemRange("Maven", RangeEvent{Introduced: "2.0-beta9"}, RangeEvent{Fixed: "2.15.0"}), "2.15.0", RangeNotAffectedEcosystem},
		{"maven snapshot of fix", ecosystemRange("Maven", RangeEvent{Introduced: "0"}, RangeEvent{Fixed: "1.0"}), "1.0-SNAPSHOT", RangeConfirmedEcosystem},
		// RubyGems: a prerelease precedes its release.
		{"rubygems prerelease", ecosystemRange("RubyGems", RangeEvent{Introduced: "0"}, RangeEvent{Fixed: "1.0.0"}), "1.0.0.pre", RangeConfirmedEcosystem},
		{"no ordering for ecosystem", ecosystemRange("NoSuchEcosystem", RangeEvent{Introduced: "0"}), "1.0.0", RangeUnauditedUnsupported},
		{"no ecosystem", ecosystemRange("", RangeEvent{Introduced: "0"}), "1.0.0", RangeUnauditedUnsupported},
		{"semver miss, ecosystem hit", []AffectedEntry{
			{Ecosystem: "npm", Ranges: []AffectedRange{{Type: "SEMVER", Events: []RangeEvent{{Introduced: "2.0.0"}}}}},
			{Ecosystem: "npm", Ranges: []AffectedRange{{Type: "ECOSYSTEM", Events: []RangeEvent{{Introduced: "0"}, {Fixed: "1.5.0"}}}}},
		}, "1.2.0", RangeConfirmedEcosystem},
	} {
		if _, got := EvaluateAffected(tc.entries, tc.version); got != tc.want {
			t.Errorf("%s: EvaluateAffected(%s) = %s, want %s", tc.name, tc.version, got, tc.want)
		}
	}
	if got := MergeRangeEvaluation("", RangeConfirmedEcosystem); got != RangeConfirmedEcosystem {
		t.Errorf("merge dropped the ecosystem verdict: %q", got)
	}
}
