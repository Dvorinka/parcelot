package secfinding

import (
	"strings"
	"testing"
)

func TestTaxonomyNormalizeAndEvaluateAllActions(t *testing.T) {
	cats := AllCategories()
	if len(cats) != 12 {
		t.Fatalf("categories = %d, want 12", len(cats))
	}
	for _, c := range cats {
		if !ValidCategory(c) {
			t.Fatalf("category %q not valid", c)
		}
	}
	actions := AllActions()
	if len(actions) != 5 {
		t.Fatalf("actions = %d, want 5", len(actions))
	}
	if got := NormalizeCategory("sarif", "", "", "Semgrep OSS"); got != CategorySAST {
		t.Fatalf("semgrep category = %q, want sast", got)
	}
	if got := NormalizeCategory("sarif", "", "", "Gitleaks"); got != CategorySecret {
		t.Fatalf("gitleaks category = %q, want secret", got)
	}
	if got := NormalizeCategory("", "malware-scan", "", "yara"); got != CategoryMalware {
		t.Fatalf("malware category = %q, want malware", got)
	}

	rules := []PolicyRule{
		{ID: "r1", Category: CategoryMalware, Environment: "production", MinSeverity: "HIGH", Action: ActionQuarantineFlag, Enabled: true},
		{ID: "r2", Category: CategoryMalware, Environment: "all", MinSeverity: "HIGH", Action: ActionFailGate, Enabled: true},
		{ID: "r3", Category: CategoryMalware, Environment: "production", MinSeverity: "MEDIUM", Action: ActionBlockInstall, Enabled: true},
		{ID: "r4", Category: CategoryMalware, Environment: "all", MinSeverity: "LOW", Action: ActionNotify, Enabled: true},
		{ID: "r5", Category: CategorySAST, Environment: "production", MinSeverity: "LOW", Action: ActionWarn, Enabled: true},
	}
	fakeToken := "ghp_" + strings.Repeat("A1b2", 8)
	eval := EvaluateRules(rules, []NormalizedFinding{
		{
			RefID:    "f1",
			Category: CategoryMalware,
			Severity: "CRITICAL",
			Title:    "Found " + fakeToken,
			Message:  "url https://admin:supersecret@registry.example/pkg",
			Evidence: map[string]any{"header": "Bearer secret-token-value-12345"},
		},
		{
			RefID:    "f2",
			Category: CategorySAST,
			Severity: "LOW",
			Title:    "Minor lint",
		},
	}, "production")

	if !eval.FailGate || !eval.BlockInstall || eval.QuarantineCount != 1 {
		t.Fatalf("unexpected flags: %+v", eval)
	}
	if eval.ActionCounts[ActionNotify] != 1 || eval.ActionCounts[ActionWarn] != 1 {
		t.Fatalf("unexpected counts: %+v", eval.ActionCounts)
	}
	if strings.Contains(eval.Findings[0].Title, fakeToken) || strings.Contains(eval.Findings[0].Message, "supersecret") {
		t.Fatalf("secret leaked in evaluation: %+v", eval.Findings[0])
	}
	hdr, _ := eval.Findings[0].Evidence["header"].(string)
	if strings.Contains(hdr, "secret-token-value-12345") {
		t.Fatalf("bearer token leaked in evidence: %q", hdr)
	}
	if !eval.Findings[0].Untrusted || eval.UntrustedDataNotice == "" {
		t.Fatal("missing untrusted data marker")
	}
}

func TestRedactSecretsPEMAndKeys(t *testing.T) {
	pemText := "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEAtest\n-----END RSA PRIVATE KEY-----"
	aws := "AKIA" + strings.Repeat("1", 16)
	slack := "xoxb-1234567890-abcdef"
	npm := "npm_" + strings.Repeat("x", 24)
	pypi := "pypi-" + strings.Repeat("y", 24)
	in := strings.Join([]string{pemText, aws, slack, npm, pypi}, " ")
	out := RedactSecrets(in)
	for _, secret := range []string{"MIIEowIBAAKCAQEAtest", aws, slack, npm, pypi} {
		if strings.Contains(out, secret) {
			t.Fatalf("secret %q leaked in %q", secret, out)
		}
	}
}
