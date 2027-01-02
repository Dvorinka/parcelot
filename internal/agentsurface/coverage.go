package agentsurface

import "fmt"

// ValidateCoverage verifies every OpenAPI operation has decisions referencing
// known CLI commands, MCP tools/actions/resources, or controlled exclusions.
func ValidateCoverage(ops []Operation) error {
	cli := map[string]bool{}
	for noun, verbs := range CLINouns() {
		for _, verb := range verbs {
			cli[noun+" "+verb] = true
		}
	}
	specialCLI := map[string]bool{
		"login": true, "logout": true, "connect": true, "whoami": true,
		"ci scan": true, "airgap remote-export": true, "airgap remote-import": true,
		"github-app status": true, "github-app reconcile": true,
	}
	tools := map[string]ToolSpec{}
	for _, spec := range ToolSpecs {
		tools[spec.Name] = spec
	}
	resources := map[string]bool{}
	for _, rt := range ResourceTemplates {
		resources[rt.Name] = true
	}
	mcpActions := map[string]string{}
	exclusions := map[string]bool{
		"login_session": true, "identity_provisioning": true, "human_approval_only": true,
		"ingest_endpoint": true, "webhook_receiver": true, "worker_protocol": true,
		"internal_ingestion": true, "browser_only_stream": true, "binary_download_stream": true, "mcp_transport": true,
		"file_upload": true, "shield_cli_protocol": true, "shield_policy_admin": true, "mitigation_rule_admin": true,
		"public_share_admin": true, "public_share_read": true,
	}
	for _, op := range ops {
		cliVal := op.CLI
		if op.ExcludedCLI() != "" {
			if !exclusions[op.ExcludedCLI()] {
				return fmt.Errorf("%s has unknown CLI exclusion %q", op.OperationID, op.ExcludedCLI())
			}
		} else if !cli[cliVal] && !specialCLI[cliVal] {
			return fmt.Errorf("%s references unknown CLI command %q", op.OperationID, cliVal)
		}
		mcpVal := op.MCP
		if op.ExcludedMCP() != "" {
			if !exclusions[op.ExcludedMCP()] {
				return fmt.Errorf("%s has unknown MCP exclusion %q", op.OperationID, op.ExcludedMCP())
			}
		} else if len(mcpVal) > 9 && mcpVal[:9] == "resource:" {
			if !resources[mcpVal[9:]] {
				return fmt.Errorf("%s references unknown MCP resource %q", op.OperationID, mcpVal)
			}
		} else {
			tool := op.MCPTool()
			action := op.MCPAction()
			if _, ok := tools[tool]; !ok || action == "" {
				return fmt.Errorf("%s references unknown MCP tool/action %q", op.OperationID, mcpVal)
			}
			key := tool + "\x00" + action
			if previous, exists := mcpActions[key]; exists {
				return fmt.Errorf("%s duplicates MCP action %s already mapped by %s", op.OperationID, mcpVal, previous)
			}
			mcpActions[key] = op.OperationID
		}
	}
	return nil
}
