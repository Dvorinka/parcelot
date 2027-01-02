package repoposture

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/dvorinka/parcelot/internal/egress"
)

// RepoPostureReport summarizes a read-only GitHub repository posture audit.
type RepoPostureReport struct {
	Repository              string            `json:"repository"`
	AuditedAt               time.Time         `json:"audited_at"`
	Score                   int               `json:"score"` // 0..100
	BranchProtectionEnabled bool              `json:"branch_protection_enabled"`
	RequiredReviews         int               `json:"required_reviews"`
	RequiredStatusChecks    bool              `json:"required_status_checks"`
	SignedCommitsRequired   bool              `json:"signed_commits_required"`
	SecretScanningEnabled   bool              `json:"secret_scanning_enabled"`
	DependabotAlertsEnabled bool              `json:"dependabot_alerts_enabled"`
	DefaultTokenPermissions string            `json:"default_token_permissions"`
	Findings                []string          `json:"findings"`
	Evidence                map[string]string `json:"evidence,omitempty"`
}

// AuditGitHubRepo performs read-only REST checks against apiBaseURL (defaults to https://api.github.com).
// Uses egress.WrapTransport so PARCELOT_OFFLINE_MODE is strictly enforced.
func AuditGitHubRepo(ctx context.Context, apiBaseURL, repoFullName, defaultBranch, token string, client *http.Client) (RepoPostureReport, error) {
	base := strings.TrimRight(strings.TrimSpace(apiBaseURL), "/")
	if base == "" {
		base = "https://api.github.com"
	}
	repo := strings.Trim(strings.TrimSpace(repoFullName), "/")
	if !strings.Contains(repo, "/") {
		return RepoPostureReport{}, fmt.Errorf("invalid repository name %q (expected owner/repo)", repoFullName)
	}
	branch := strings.TrimSpace(defaultBranch)
	if branch == "" {
		branch = "main"
	}
	if client == nil {
		client = &http.Client{
			Timeout:   10 * time.Second,
			Transport: egress.WrapTransport(&http.Transport{}),
		}
	}

	getJSON := func(path string, out any) (int, error) {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, base+path, nil)
		if err != nil {
			return 0, err
		}
		req.Header.Set("Accept", "application/vnd.github+json")
		req.Header.Set("User-Agent", "Parcelot-RepoPosture/2.5.0")
		if strings.TrimSpace(token) != "" {
			req.Header.Set("Authorization", "Bearer "+strings.TrimSpace(token))
		}
		resp, err := client.Do(req)
		if err != nil {
			return 0, err
		}
		defer func() { _ = resp.Body.Close() }()
		if resp.StatusCode >= 200 && resp.StatusCode < 300 && out != nil {
			if err := json.NewDecoder(resp.Body).Decode(out); err != nil {
				return resp.StatusCode, err
			}
		}
		return resp.StatusCode, nil
	}

	report := RepoPostureReport{
		Repository: repo,
		AuditedAt:  time.Now().UTC(),
		Findings:   []string{},
		Evidence:   map[string]string{"default_branch": branch},
	}

	// 1. Repository metadata (security_and_analysis).
	var repoMeta struct {
		DefaultBranch       string `json:"default_branch"`
		SecurityAndAnalysis struct {
			SecretScanning struct {
				Status string `json:"status"`
			} `json:"secret_scanning"`
			DependabotSecurityUpdates struct {
				Status string `json:"status"`
			} `json:"dependabot_security_updates"`
		} `json:"security_and_analysis"`
	}
	status, err := getJSON("/repos/"+repo, &repoMeta)
	if err != nil {
		return report, err
	}
	if status == http.StatusOK {
		if repoMeta.DefaultBranch != "" {
			branch = repoMeta.DefaultBranch
			report.Evidence["default_branch"] = branch
		}
		report.SecretScanningEnabled = repoMeta.SecurityAndAnalysis.SecretScanning.Status == "enabled"
		report.DependabotAlertsEnabled = repoMeta.SecurityAndAnalysis.DependabotSecurityUpdates.Status == "enabled"
	}

	// 2. Branch protection.
	var bp struct {
		RequiredPullRequestReviews *struct {
			RequiredApprovingReviewCount int `json:"required_approving_review_count"`
		} `json:"required_pull_request_reviews"`
		RequiredStatusChecks *struct {
			Contexts []string `json:"contexts"`
		} `json:"required_status_checks"`
		RequiredSignatures *struct {
			Enabled bool `json:"enabled"`
		} `json:"required_signatures"`
	}
	bpStatus, err := getJSON("/repos/"+repo+"/branches/"+branch+"/protection", &bp)
	if err == nil && bpStatus == http.StatusOK {
		report.BranchProtectionEnabled = true
		if bp.RequiredPullRequestReviews != nil {
			report.RequiredReviews = bp.RequiredPullRequestReviews.RequiredApprovingReviewCount
		}
		if bp.RequiredStatusChecks != nil && len(bp.RequiredStatusChecks.Contexts) > 0 {
			report.RequiredStatusChecks = true
		}
		if bp.RequiredSignatures != nil {
			report.SignedCommitsRequired = bp.RequiredSignatures.Enabled
		}
	}

	// 3. Actions default workflow permissions.
	var wfPerms struct {
		DefaultWorkflowPermissions string `json:"default_workflow_permissions"`
	}
	if pStatus, err := getJSON("/repos/"+repo+"/actions/permissions/workflow", &wfPerms); err == nil && pStatus == http.StatusOK {
		report.DefaultTokenPermissions = wfPerms.DefaultWorkflowPermissions
	}

	// Deterministic posture score (0..100).
	score := 0
	if report.BranchProtectionEnabled {
		score += 20
	} else {
		report.Findings = append(report.Findings, "Branch protection is not enabled on "+branch)
	}
	if report.RequiredReviews >= 1 {
		score += 15
	} else {
		report.Findings = append(report.Findings, "Required pull request review count is 0")
	}
	if report.RequiredStatusChecks {
		score += 15
	} else {
		report.Findings = append(report.Findings, "Required status checks are missing")
	}
	if report.SignedCommitsRequired {
		score += 10
	} else {
		report.Findings = append(report.Findings, "Signed commits are not enforced on "+branch)
	}
	if report.SecretScanningEnabled {
		score += 15
	} else {
		report.Findings = append(report.Findings, "Secret scanning is disabled")
	}
	if report.DependabotAlertsEnabled {
		score += 10
	} else {
		report.Findings = append(report.Findings, "Dependabot security updates are disabled")
	}
	if report.DefaultTokenPermissions == "read" {
		score += 15
	} else {
		report.Findings = append(report.Findings, "Default GITHUB_TOKEN workflow permission is not read-only")
	}
	report.Score = score
	return report, nil
}
