package mitigation

import (
	"strings"
	"testing"
	"time"
)

func baseSpec() Spec {
	return Spec{
		VulnerabilityID:  "CVE-2026-9999",
		PackageName:      "example-web",
		Ecosystem:        "npm",
		InstalledVersion: "1.2.3",
		FixedVersion:     "1.2.4",
		AffectedRange:    "< 1.2.4",
		Target:           "query",
		Pattern:          `(?i)\.\./\.\./etc/passwd`,
	}
}

func fixtures() []FixtureRequest {
	return []FixtureRequest{
		{Name: "vulnerable-traversal", Method: "GET", URI: "/download", Query: map[string]string{"file": "../../etc/passwd"}},
		{Name: "benign-file", Method: "GET", URI: "/download", Query: map[string]string{"file": "readme.txt"}},
		{Name: "benign-path", Method: "GET", URI: "/docs/passwd-help", Query: map[string]string{"file": "help.txt"}},
	}
}

func TestGeneratedRuleBlocksVulnerableFixtureAndAllowsBenignSuite(t *testing.T) {
	now := time.Date(2027, 1, 1, 12, 0, 0, 0, time.UTC)
	spec := baseSpec()
	spec.Mode = ModeBlock
	rule, err := Generate(spec, now)
	if err != nil {
		t.Fatalf("Generate block: %v", err)
	}
	if rule.LogOnly || rule.Mode != ModeBlock {
		t.Fatalf("block rule log_only=%v mode=%q", rule.LogOnly, rule.Mode)
	}
	if !strings.Contains(rule.SecLang, "deny,status:403") || !strings.Contains(rule.SecLang, "SecRuleEngine On") {
		t.Fatalf("block seclang = %s", rule.SecLang)
	}
	if rule.IngressAnnotations["nginx.ingress.kubernetes.io/modsecurity-snippet"] != rule.SecLang {
		t.Fatal("ingress annotation missing seclang snippet")
	}
	results := RunSuite(rule, fixtures())
	if !results[0].Matched || !results[0].Blocked || results[0].Action != "block" {
		t.Fatalf("vulnerable fixture result = %+v", results[0])
	}
	for _, r := range results[1:] {
		if r.Matched || r.Blocked {
			t.Fatalf("benign fixture matched: %+v", r)
		}
	}
}

func TestRuleDefaultsToLogOnlyAndNeverAutoEnables(t *testing.T) {
	now := time.Date(2027, 1, 1, 12, 0, 0, 0, time.UTC)
	rule, err := Generate(baseSpec(), now)
	if err != nil {
		t.Fatalf("Generate: %v", err)
	}
	if rule.Mode != ModeLogOnly || !rule.LogOnly {
		t.Fatalf("default mode=%q log_only=%v", rule.Mode, rule.LogOnly)
	}
	if !strings.Contains(rule.SecLang, "SecRuleEngine DetectionOnly") || !strings.Contains(rule.SecLang, ",pass,log,") {
		t.Fatalf("log-only seclang = %s", rule.SecLang)
	}
	results := RunSuite(rule, fixtures())
	if !results[0].Matched || results[0].Blocked || results[0].Action != "pass" {
		t.Fatalf("log-only vulnerable fixture result = %+v", results[0])
	}
	// Expiry is bounded by the supplied TTL and version evidence is recorded.
	if !rule.ExpiresAt.Equal(now.Add(defaultTTLHours * time.Hour)) {
		t.Fatalf("expires_at = %s", rule.ExpiresAt)
	}
	if rule.VersionEvidence["fixed_version"] != "1.2.4" || rule.VersionEvidence["installed_version"] != "1.2.3" {
		t.Fatalf("version evidence = %+v", rule.VersionEvidence)
	}
	// Deterministic generation.
	again, err := Generate(baseSpec(), now)
	if err != nil || again.RuleID != rule.RuleID || again.SecLang != rule.SecLang {
		t.Fatalf("non-deterministic generation: %v", err)
	}
}

func TestGenerateRejectsInvalidSpecs(t *testing.T) {
	now := time.Now().UTC()
	cases := []Spec{}
	badVersion := baseSpec()
	badVersion.FixedVersion = "1.2.3"
	cases = append(cases, badVersion)
	badRegex := baseSpec()
	badRegex.Pattern = "(["
	cases = append(cases, badRegex)
	badTarget := baseSpec()
	badTarget.Target = "cookies"
	cases = append(cases, badTarget)
	badMode := baseSpec()
	badMode.Mode = "enforce-later"
	cases = append(cases, badMode)
	badTTL := baseSpec()
	badTTL.TTLHours = maxTTLHours + 1
	cases = append(cases, badTTL)
	badVuln := baseSpec()
	badVuln.VulnerabilityID = "bad id\nSecRuleEngine On"
	cases = append(cases, badVuln)
	for i, spec := range cases {
		if _, err := Generate(spec, now); err == nil {
			t.Fatalf("case %d accepted invalid spec: %+v", i, spec)
		}
	}
}
