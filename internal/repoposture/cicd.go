// Package repoposture implements deterministic GitHub Actions / CI/CD workflow
// hardening checks (PARCELOT-CICD-001..008) and a read-only GitHub repository
// posture auditor using Parcelot's offline-guarded HTTP transport.
package repoposture

import (
	"fmt"
	"regexp"
	"sort"
	"strings"
)

// CICDFinding is one deterministic workflow security finding.
type CICDFinding struct {
	RuleID      string `json:"rule_id"`
	Severity    string `json:"severity"`
	FilePath    string `json:"file_path"`
	LineNumber  int    `json:"line_number"`
	Title       string `json:"title"`
	Detail      string `json:"detail"`
	Remediation string `json:"remediation"`
}

var (
	usesActionRe = regexp.MustCompile(`^\s*(?:-\s*)?uses:\s*([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)?)@([^\s#]+)`)
	hexSHARe     = regexp.MustCompile(`^[0-9a-f]{40}$`)
	scriptExprRe = regexp.MustCompile(`\$\{\{\s*github\.event\.(?:issue|pull_request|comment|review|head_commit|commits|discussion|workflow_run)[^}]*\}\}`)
	curlPipeShRe = regexp.MustCompile(`(?i)\b(?:curl|wget)\b[^\n|]*\|\s*(?:sudo\s+)?(?:ba|z|da)?sh\b`)
	containerRe  = regexp.MustCompile(`^\s*image:\s*([^\s#]+)`)
	selfHostedRe = regexp.MustCompile(`(?i)runs-on:.*self-hosted`)
	writeAllRe   = regexp.MustCompile(`(?i)^\s*permissions:\s*write-all\b`)
	topPermRe    = regexp.MustCompile(`(?m)^permissions\s*:`)
	prTargetRe   = regexp.MustCompile(`(?m)^\s*pull_request_target\s*:`)
	prHeadRefRe  = regexp.MustCompile(`(?i)github\.event\.pull_request\.head\.(?:sha|ref)`)
	secretsInhRe = regexp.MustCompile(`(?i)^\s*secrets:\s*inherit\b`)
	sha256PinRe  = regexp.MustCompile(`@sha256:[0-9a-f]{64}$`)
)

// ScanWorkflows runs PARCELOT-CICD-001..008 deterministically over workflow YAML files.
func ScanWorkflows(files map[string][]byte) []CICDFinding {
	paths := make([]string, 0, len(files))
	for p := range files {
		paths = append(paths, p)
	}
	sort.Strings(paths)

	out := []CICDFinding{}
	for _, rel := range paths {
		text := string(files[rel])
		lines := strings.Split(text, "\n")

		hasTopPerms := topPermRe.MatchString(text)
		hasPRTarget := prTargetRe.MatchString(text)

		if !hasTopPerms {
			out = append(out, CICDFinding{
				RuleID:      "PARCELOT-CICD-004",
				Severity:    "MEDIUM",
				FilePath:    rel,
				LineNumber:  1,
				Title:       "Missing top-level permissions block",
				Detail:      "Workflow omits explicit top-level GITHUB_TOKEN permissions.",
				Remediation: "Declare least-privilege top-level `permissions: read-all` or scoped write keys per job.",
			})
		}

		for i, line := range lines {
			lineNo := i + 1
			trimmed := strings.TrimSpace(line)
			if strings.HasPrefix(trimmed, "#") {
				continue
			}

			// PARCELOT-CICD-001: unpinned third-party action.
			if m := usesActionRe.FindStringSubmatch(line); len(m) == 3 {
				ref := m[2]
				if !hexSHARe.MatchString(ref) {
					out = append(out, CICDFinding{
						RuleID:      "PARCELOT-CICD-001",
						Severity:    "HIGH",
						FilePath:    rel,
						LineNumber:  lineNo,
						Title:       "Unpinned GitHub Action",
						Detail:      fmt.Sprintf("Action %s@%s is not pinned to a full 40-char commit SHA.", m[1], ref),
						Remediation: "Pin third-party actions to a full immutable commit SHA with a version comment.",
					})
				}
			}

			// PARCELOT-CICD-002: pull_request_target with untrusted PR head checkout.
			if hasPRTarget && prHeadRefRe.MatchString(line) {
				out = append(out, CICDFinding{
					RuleID:      "PARCELOT-CICD-002",
					Severity:    "CRITICAL",
					FilePath:    rel,
					LineNumber:  lineNo,
					Title:       "Untrusted checkout under pull_request_target",
					Detail:      "Workflow triggers on pull_request_target and references untrusted PR head ref/SHA.",
					Remediation: "Avoid checking out untrusted fork code under pull_request_target; use pull_request or split privileged upload jobs.",
				})
			}

			// PARCELOT-CICD-003: expression injection in run/shell context.
			if scriptExprRe.MatchString(line) {
				out = append(out, CICDFinding{
					RuleID:      "PARCELOT-CICD-003",
					Severity:    "HIGH",
					FilePath:    rel,
					LineNumber:  lineNo,
					Title:       "Potential GitHub expression injection",
					Detail:      "Untrusted github.event.* context is interpolated directly in workflow YAML.",
					Remediation: "Bind untrusted context values to step `env:` variables and reference them quoted in shell.",
				})
			}

			// PARCELOT-CICD-004 (write-all variant): overly broad permissions.
			if writeAllRe.MatchString(line) {
				out = append(out, CICDFinding{
					RuleID:      "PARCELOT-CICD-004",
					Severity:    "HIGH",
					FilePath:    rel,
					LineNumber:  lineNo,
					Title:       "Overly broad permissions: write-all",
					Detail:      "Workflow grants write-all permissions to GITHUB_TOKEN.",
					Remediation: "Replace write-all with explicit minimal permissions.",
				})
			}

			// PARCELOT-CICD-005: secrets: inherit.
			if secretsInhRe.MatchString(line) {
				out = append(out, CICDFinding{
					RuleID:      "PARCELOT-CICD-005",
					Severity:    "MEDIUM",
					FilePath:    rel,
					LineNumber:  lineNo,
					Title:       "Reusable workflow inherits all secrets",
					Detail:      "`secrets: inherit` passes every repository/org secret to the called workflow.",
					Remediation: "Pass only the explicitly required secret names to reusable workflows.",
				})
			}

			// PARCELOT-CICD-006: self-hosted runner.
			if selfHostedRe.MatchString(line) && (hasPRTarget || strings.Contains(text, "pull_request:")) {
				out = append(out, CICDFinding{
					RuleID:      "PARCELOT-CICD-006",
					Severity:    "HIGH",
					FilePath:    rel,
					LineNumber:  lineNo,
					Title:       "Self-hosted runner exposed to PR triggers",
					Detail:      "Job runs on a self-hosted runner in a workflow accepting pull request triggers.",
					Remediation: "Use ephemeral GitHub-hosted runners for untrusted pull requests or enforce approval gates.",
				})
			}

			// PARCELOT-CICD-007: unverified curl | sh.
			if curlPipeShRe.MatchString(line) {
				out = append(out, CICDFinding{
					RuleID:      "PARCELOT-CICD-007",
					Severity:    "HIGH",
					FilePath:    rel,
					LineNumber:  lineNo,
					Title:       "Unverified remote script execution (curl | sh)",
					Detail:      "Workflow pipes downloaded remote content straight into a shell interpreter.",
					Remediation: "Download to a file, verify SHA-256 digest or Sigstore signature, then execute.",
				})
			}

			// PARCELOT-CICD-008: unpinned container image.
			if m := containerRe.FindStringSubmatch(line); len(m) == 2 {
				img := strings.Trim(m[1], `"'`)
				if img != "" && !strings.HasPrefix(img, "${{") && !sha256PinRe.MatchString(img) {
					out = append(out, CICDFinding{
						RuleID:      "PARCELOT-CICD-008",
						Severity:    "MEDIUM",
						FilePath:    rel,
						LineNumber:  lineNo,
						Title:       "Unpinned CI container image",
						Detail:      fmt.Sprintf("Container image %q is not pinned by sha256 digest.", img),
						Remediation: "Pin CI job container images to `@sha256:<digest>`.",
					})
				}
			}
		}
	}
	return out
}
