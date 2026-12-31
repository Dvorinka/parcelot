package risk

import (
	"strings"
	"testing"
	"time"
)

func validSignal() Signal {
	return Signal{
		SignalID:      "pkg.install-script.network",
		SignalVersion: "1.0.0",
		SubjectType:   SubjectTypePackage,
		SubjectKey:    "pkg:npm/example@1.0.0",
		Severity:      SeverityHigh,
		Confidence:    ConfidenceMedium,
		Title:         "Install script makes a network request",
		Explanation:   "The package postinstall hook downloads an executable during install.",
		License:       "MIT",
		Detail:        map[string]any{"hook": "postinstall"},
		Evidence: []EvidenceLink{{
			EvidenceType: EvidenceArtifact,
			EvidenceRef:  "sha256:abc",
			Description:  "Static archive analysis",
		}},
	}
}

func TestSignalNormalizeAndValidate(t *testing.T) {
	base := validSignal()
	sig := base
	sig.SignalID = "  " + sig.SignalID + " "
	sig.SubjectType = " Package "
	sig.Severity = " HIGH "
	sig.Confidence = " medium "
	sig.Evidence = append(sig.Evidence, sig.Evidence[0])
	if err := sig.NormalizeAndValidate(); err != nil {
		t.Fatalf("valid signal rejected: %v", err)
	}
	if sig.SubjectType != SubjectTypePackage || sig.Severity != SeverityHigh || sig.Confidence != ConfidenceMedium {
		t.Fatalf("normalized signal = %+v", sig)
	}
	if len(sig.Evidence) != 1 {
		t.Fatalf("duplicate evidence not deduplicated: %+v", sig.Evidence)
	}
	if sig.ObservedAt.IsZero() {
		t.Fatal("ObservedAt was not defaulted")
	}
}

func TestSignalValidationRejectsBadInputs(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(*Signal)
		want   string
	}{
		{"signal id", func(s *Signal) { s.SignalID = "Bad ID" }, "signal_id"},
		{"version", func(s *Signal) { s.SignalVersion = "has space" }, "signal_version"},
		{"subject type", func(s *Signal) { s.SubjectType = "host" }, "subject_type"},
		{"subject key", func(s *Signal) { s.SubjectKey = strings.Repeat("x", 513) }, "subject_key"},
		{"severity", func(s *Signal) { s.Severity = "urgent" }, "severity"},
		{"confidence", func(s *Signal) { s.Confidence = "certain" }, "confidence"},
		{"license", func(s *Signal) { s.License = "" }, "license"},
		{"title newline", func(s *Signal) { s.Title = "bad\ntitle" }, "title"},
		{"explanation nul", func(s *Signal) { s.Explanation = "bad\x00" }, "explanation"},
		{"detail bytes", func(s *Signal) { s.Detail = map[string]any{"x": strings.Repeat("a", 9000)} }, "detail"},
		{"no evidence", func(s *Signal) { s.Evidence = nil }, "evidence link"},
		{"evidence type", func(s *Signal) { s.Evidence[0].EvidenceType = "rumor" }, "evidence_type"},
		{"evidence ref", func(s *Signal) { s.Evidence[0].EvidenceRef = "" }, "evidence_ref"},
		{"evidence sha", func(s *Signal) { s.Evidence[0].SHA256 = "ABC" }, "sha256"},
		{"expiry before observed", func(s *Signal) {
			now := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
			s.ObservedAt = now
			earlier := now.Add(-time.Minute)
			s.ExpiresAt = &earlier
		}, "expires_at"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			sig := validSignal()
			tc.mutate(&sig)
			err := sig.NormalizeAndValidate()
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("error = %v, want substring %q", err, tc.want)
			}
		})
	}
}

func TestFindingMetadataValidators(t *testing.T) {
	validKinds := []string{"", FindingKindDependencyVulnerability, FindingKindArtifactMalware, FindingKindThreatIndicator, FindingKindSAST, FindingKindSecret, FindingKindMisconfiguration, FindingKindIaC, FindingKindLicense, FindingKindPackageRisk, FindingKindAIComponent}
	for _, kind := range validKinds {
		if !ValidFindingKind(kind) {
			t.Fatalf("ValidFindingKind(%q) = false", kind)
		}
	}
	if ValidFindingKind("made_up_kind") {
		t.Fatal("ValidFindingKind accepted made_up_kind")
	}
	if NormalizeFindingKind("") != FindingKindDependencyVulnerability {
		t.Fatal("empty kind did not default to dependency_vulnerability")
	}
	validTiers := []string{"", ReachabilityTierDependency, ReachabilityTierSymbol, ReachabilityTierRuntime, ReachabilityTierUnknown}
	for _, tier := range validTiers {
		if !ValidReachabilityTier(tier) {
			t.Fatalf("ValidReachabilityTier(%q) = false", tier)
		}
	}
	if ValidReachabilityTier("guessed") {
		t.Fatal("ValidReachabilityTier accepted guessed")
	}
	if NormalizeReachabilityTier("") != ReachabilityTierDependency {
		t.Fatal("empty tier did not default to dependency")
	}
}
