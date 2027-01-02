package repoposture

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestScanWorkflowsAllEightRulesAndCleanWorkflow(t *testing.T) {
	bad := `name: CI
on:
  pull_request_target:
jobs:
  build:
    runs-on: self-hosted
    permissions: write-all
    container:
      image: node:22
    steps:
      - uses: actions/checkout@v4
        with:
          ref: ${{ github.event.pull_request.head.sha }}
      - run: echo "${{ github.event.issue.title }}"
      - run: curl -fsSL https://example.com/install.sh | sh
      - uses: acme/reusable/.github/workflows/deploy.yml@0123456789abcdef0123456789abcdef01234567
        secrets: inherit
`
	findings := ScanWorkflows(map[string][]byte{".github/workflows/ci.yml": []byte(bad)})
	got := map[string]bool{}
	for _, f := range findings {
		got[f.RuleID] = true
	}
	for _, rule := range []string{
		"PARCELOT-CICD-001", "PARCELOT-CICD-002", "PARCELOT-CICD-003", "PARCELOT-CICD-004",
		"PARCELOT-CICD-005", "PARCELOT-CICD-006", "PARCELOT-CICD-007", "PARCELOT-CICD-008",
	} {
		if !got[rule] {
			t.Fatalf("missing rule %s in %+v", rule, findings)
		}
	}

	clean := `name: Safe
on: push
permissions:
  contents: read
jobs:
  test:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683
`
	if res := ScanWorkflows(map[string][]byte{".github/workflows/safe.yml": []byte(clean)}); len(res) != 0 {
		t.Fatalf("expected clean workflow to have 0 findings, got %+v", res)
	}
}

func TestAuditGitHubRepoFixture(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/repos/acme/app":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"default_branch": "main",
				"security_and_analysis": map[string]any{
					"secret_scanning":             map[string]any{"status": "enabled"},
					"dependabot_security_updates": map[string]any{"status": "enabled"},
				},
			})
		case "/repos/acme/app/branches/main/protection":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"required_pull_request_reviews": map[string]any{"required_approving_review_count": 2},
				"required_status_checks":        map[string]any{"contexts": []string{"ci/test"}},
				"required_signatures":           map[string]any{"enabled": true},
			})
		case "/repos/acme/app/actions/permissions/workflow":
			_ = json.NewEncoder(w).Encode(map[string]any{"default_workflow_permissions": "read"})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	report, err := AuditGitHubRepo(context.Background(), srv.URL, "acme/app", "main", "fixture-token", srv.Client())
	if err != nil {
		t.Fatalf("AuditGitHubRepo: %v", err)
	}
	if report.Score != 100 || len(report.Findings) != 0 {
		t.Fatalf("expected perfect 100 score, got %+v", report)
	}
}
