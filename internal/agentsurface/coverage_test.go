package agentsurface

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func repoRoot(t *testing.T) string {
	t.Helper()
	root, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	return root
}

func TestGeneratedCatalogAndDocsAreFresh(t *testing.T) {
	root := repoRoot(t)
	ops, err := Build(root)
	if err != nil {
		t.Fatalf("Build catalog: %v", err)
	}
	if err := ValidateCoverage(ops); err != nil {
		t.Fatalf("ValidateCoverage: %v", err)
	}
	checks := []struct {
		path string
		gen  func(string) ([]byte, error)
	}{
		{"internal/agentsurface/catalog_gen.go", GenerateCatalog},
		{"docs/api-coverage.md", GenerateCoverageDoc},
		{"docs/cli.md", GenerateCLIDoc},
		{"llms.txt", GenerateLLMS},
		{"internal/agentsurface/llms_gen.go", GenerateLLMSGo},
	}
	for _, tc := range checks {
		want, err := tc.gen(root)
		if err != nil {
			t.Fatalf("generate %s: %v", tc.path, err)
		}
		got, err := os.ReadFile(filepath.Join(root, tc.path))
		if err != nil {
			t.Fatalf("read %s: %v", tc.path, err)
		}
		if string(got) != string(want) {
			t.Fatalf("%s is stale; run: go run ./internal/agentsurface/gen", tc.path)
		}
	}
}

func TestEveryAPIOperationHasCoverageDecision(t *testing.T) {
	ops, err := Build(repoRoot(t))
	if err != nil {
		t.Fatalf("Build: %v", err)
	}
	total, cli, mcp, _, _ := CoverageStats(ops)
	if total < 258 {
		t.Fatalf("operation count = %d, want at least 258 (255 original + streamable HTTP transport paths)", total)
	}
	if cli == 0 || mcp == 0 {
		t.Fatalf("coverage stats implausible: total=%d cli=%d mcp=%d", total, cli, mcp)
	}
	// Deliberately excluded categories (worker protocol, webhooks, SCIM, login/session, approval) are
	// mapped to explicit exclusions, so executable coverage is counted over the remaining operations.
	if cli < 180 || mcp < 165 {
		t.Fatalf("coverage too low: cli=%d/%d mcp=%d/%d", cli, total, mcp, total)
	}
	cliExcluded, mcpExcluded := 0, 0
	for _, op := range ops {
		if op.ExcludedCLI() != "" {
			cliExcluded++
		}
		if op.ExcludedMCP() != "" {
			mcpExcluded++
		}
	}
	if cliExcluded+mcpExcluded == 0 || cli+cliExcluded != total || mcp+mcpExcluded != total {
		t.Fatalf("coverage accounting mismatch: total=%d cli=%d+%d mcp=%d+%d", total, cli, cliExcluded, mcp, mcpExcluded)
	}
	// Every operation must have both a CLI and MCP decision (command/tool/resource or exclusion).
	for _, op := range ops {
		if op.CLI == "" || op.MCP == "" {
			t.Fatalf("%s has empty CLI or MCP decision", op.OperationID)
		}
	}
	// Spot-check deliberate exclusion categories exist and no approval operation is exposed over MCP.
	approvalOps := []string{"approveAgentTask", "rejectAgentTask", "approveUpdateRequest", "rejectUpdateRequest", "approveRiskAcceptance", "rejectRiskAcceptance", "approveCLIDeviceAuth"}
	for _, id := range approvalOps {
		op, ok := ByID(id)
		if !ok {
			t.Fatalf("approval operation %s missing from catalog", id)
		}
		if !strings.HasPrefix(op.MCP, "excluded:") {
			t.Fatalf("approval operation %s must be excluded from MCP, got %q", id, op.MCP)
		}
	}
	// No MCP tool name may contain approve.
	for _, spec := range ToolSpecs {
		if strings.Contains(strings.ToLower(spec.Name), "approve") {
			t.Fatalf("approval tool exposed: %s", spec.Name)
		}
	}
}

func TestMCPActionLookupIsUniqueAndSyncConnectionIsReachable(t *testing.T) {
	ops, err := Build(repoRoot(t))
	if err != nil {
		t.Fatalf("Build: %v", err)
	}
	if err := ValidateCoverage(ops); err != nil {
		t.Fatalf("ValidateCoverage: %v", err)
	}
	seen := map[string]string{}
	for _, op := range ops {
		if op.ExcludedMCP() != "" {
			continue
		}
		if strings.HasPrefix(op.MCP, "resource:") {
			continue
		}
		tool, action := op.MCPTool(), op.MCPAction()
		key := tool + "\x00" + action
		if previous, exists := seen[key]; exists {
			t.Fatalf("duplicate MCP action %s:%s mapped by both %s and %s", tool, action, previous, op.OperationID)
		}
		seen[key] = op.OperationID
		resolved, ok := LookupMCP(tool, action)
		if !ok || resolved.OperationID != op.OperationID {
			t.Fatalf("LookupMCP(%s, %s) = (%s, %v), want %s", tool, action, resolved.OperationID, ok, op.OperationID)
		}
	}
	for _, spec := range ToolSpecs {
		actions := MCPActions(spec.Name)
		if len(actions) == 0 {
			t.Fatalf("tool %s has no actions", spec.Name)
		}
		seenActions := map[string]bool{}
		for _, action := range actions {
			if seenActions[action] {
				t.Fatalf("tool %s action enum contains duplicate %q", spec.Name, action)
			}
			seenActions[action] = true
		}
	}
	connection, ok := LookupMCP("parcelot_automation_actions", "sync_connection")
	if !ok || connection.OperationID != "syncConnection" || connection.Method != "POST" || connection.Path != "/connections/{id}/sync" {
		t.Fatalf("sync_connection lookup = %+v ok=%v, want syncConnection POST /connections/{id}/sync", connection, ok)
	}
	automation, ok := LookupMCP("parcelot_automation_actions", "sync")
	if !ok || automation.OperationID != "syncAutomationItems" || automation.Path != "/automation/sync" {
		t.Fatalf("sync lookup = %+v ok=%v, want syncAutomationItems /automation/sync", automation, ok)
	}
}

func TestCoverageDocMCPCellsUseSinglePrefix(t *testing.T) {
	root := repoRoot(t)
	doc, err := GenerateCoverageDoc(root)
	if err != nil {
		t.Fatalf("GenerateCoverageDoc: %v", err)
	}
	text := string(doc)
	if strings.Contains(text, "`parcelot parcelot_") {
		t.Fatal("generated coverage doc duplicates the parcelot prefix on MCP cells")
	}
	if !strings.Contains(text, "| `syncConnection` | POST | `/connections/{id}/sync` | `parcelot connection sync` | `parcelot_automation_actions:sync_connection` |") {
		t.Fatal("generated coverage doc missing expected CLI and MCP cells for syncConnection")
	}
}

func TestExternalSideEffectOperationsRequireConfirmation(t *testing.T) {
	ids := []string{
		"openSecurityPR", "openSecurityIssue", "sendNotificationDigest", "evaluateNotificationAlerts",
		"publishCommitStatus", "publishProjectGate", "applyAllAutomationPolicies",
		"consolidatePortfolioSprawl", "createPortfolioUpdateCampaign", "importAirgapBundle", "bootstrapOSVMirror",
	}
	for _, id := range ids {
		op, ok := ByID(id)
		if !ok {
			t.Fatalf("operation %s missing", id)
		}
		if !op.ConfirmRequired {
			t.Fatalf("%s ConfirmRequired = false, want true", id)
		}
		if !op.IsDestructive() {
			t.Fatalf("%s IsDestructive = false, want true", id)
		}
	}
}

func TestNewOperationWithoutDecisionFailsBuild(t *testing.T) {
	root := t.TempDir()
	openapi := `openapi: 3.1.0
info: {title: test, version: 1.0.0}
servers: [{url: /api/v1}]
paths:
  /brand-new:
    post:
      operationId: brandNewOperation
      responses: {'200': {description: ok}}
`
	if err := os.WriteFile(filepath.Join(root, "openapi.yaml"), []byte(openapi), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(root, "internal", "agentsurface"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "internal", "agentsurface", "decisions.json"), []byte(`{}`), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := Build(root)
	if err == nil || !strings.Contains(err.Error(), "brandNewOperation") {
		t.Fatalf("Build error = %v, want missing decision for brandNewOperation", err)
	}
}

func TestValidateCoverageRejectsUnknownReferences(t *testing.T) {
	ops := []Operation{{OperationID: "x", Method: "GET", Path: "/x", CLI: "nope missing", MCP: "parcelot_missing:action"}}
	if err := ValidateCoverage(ops); err == nil || !strings.Contains(err.Error(), "unknown CLI command") {
		t.Fatalf("unknown CLI decision error = %v", err)
	}
	ops[0].CLI = "scan list"
	if err := ValidateCoverage(ops); err == nil || !strings.Contains(err.Error(), "unknown MCP tool") {
		t.Fatalf("unknown MCP decision error = %v", err)
	}
	ops[0].MCP = "excluded:not_a_category"
	if err := ValidateCoverage(ops); err == nil || !strings.Contains(err.Error(), "unknown MCP exclusion") {
		t.Fatalf("unknown exclusion error = %v", err)
	}
}
