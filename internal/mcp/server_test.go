package mcp

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

func serveInput(t *testing.T, server *Server, input string) []map[string]any {
	t.Helper()
	var output bytes.Buffer
	if err := server.Serve(context.Background(), strings.NewReader(input), &output); err != nil {
		t.Fatalf("serve: %v", err)
	}
	return decodeResponses(t, output.Bytes())
}

func decodeResponses(t *testing.T, data []byte) []map[string]any {
	t.Helper()
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 {
		return nil
	}
	lines := bytes.Split(trimmed, []byte("\n"))
	responses := make([]map[string]any, 0, len(lines))
	for _, line := range lines {
		var response map[string]any
		if err := json.Unmarshal(line, &response); err != nil {
			t.Fatalf("response line is not JSON: %q: %v", line, err)
		}
		responses = append(responses, response)
	}
	return responses
}

func initializeFrame(id int, version string) string {
	return fmt.Sprintf(`{"jsonrpc":"2.0","id":%d,"method":"initialize","params":{"protocolVersion":%q,"capabilities":{},"clientInfo":{"name":"test-client","version":"1.0"}}}`, id, version) + "\n"
}

func initializedFrame() string {
	return `{"jsonrpc":"2.0","method":"notifications/initialized"}` + "\n"
}

func testServer() *Server {
	return NewServer(NewClient("http://127.0.0.1:9", "test-secret"))
}

func TestInitializeNegotiatesCurrentProtocol(t *testing.T) {
	responses := serveInput(t, testServer(), initializeFrame(1, "2024-11-05")+initializedFrame())
	if len(responses) != 1 {
		t.Fatalf("expected one response, got %d", len(responses))
	}
	result, ok := responses[0]["result"].(map[string]any)
	if !ok {
		t.Fatalf("initialize did not return a result: %#v", responses[0])
	}
	if result["protocolVersion"] != protocolVersion {
		t.Fatalf("protocolVersion = %v, want %s", result["protocolVersion"], protocolVersion)
	}
	capabilities, ok := result["capabilities"].(map[string]any)
	if !ok || capabilities["tools"] == nil {
		t.Fatalf("tools capability missing: %#v", result)
	}
	serverInfo, ok := result["serverInfo"].(map[string]any)
	if !ok || serverInfo["name"] != "parcelot-mcp" {
		t.Fatalf("serverInfo incorrect: %#v", result)
	}
}

func TestProtocolErrorsAndLifecycle(t *testing.T) {
	tests := []struct {
		name     string
		input    string
		wantCode float64
	}{
		{"parse error", `{not json}` + "\n", parseError},
		{"request before initialize", `{"jsonrpc":"2.0","id":2,"method":"tools/list"}` + "\n", invalidRequest},
		{"unknown method", initializeFrame(1, protocolVersion) + initializedFrame() + `{"jsonrpc":"2.0","id":3,"method":"resources/list"}` + "\n", methodNotFound},
		{"unknown tool", initializeFrame(1, protocolVersion) + initializedFrame() + `{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"parcelot_write_everything","arguments":{}}}` + "\n", invalidParams},
		{"operation before initialized", initializeFrame(1, protocolVersion) + `{"jsonrpc":"2.0","id":5,"method":"tools/list"}` + "\n", invalidRequest},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			responses := serveInput(t, testServer(), tc.input)
			if len(responses) == 0 {
				t.Fatalf("expected an error response")
			}
			last := responses[len(responses)-1]
			errObject, ok := last["error"].(map[string]any)
			if !ok {
				t.Fatalf("response is not an error: %#v", last)
			}
			if errObject["code"] != tc.wantCode {
				t.Fatalf("error code = %v, want %v in %#v", errObject["code"], tc.wantCode, errObject)
			}
		})
	}
}

func TestUnknownNotificationsProduceNoResponse(t *testing.T) {
	responses := serveInput(t, testServer(), `{"jsonrpc":"2.0","method":"notifications/does-not-exist"}`+"\n")
	if len(responses) != 0 {
		t.Fatalf("notification produced a response: %#v", responses)
	}
}

func TestOversizedFrameIsErrorAndFramingRecovers(t *testing.T) {
	oversized := `{"jsonrpc":"2.0","id":1,"method":"` + strings.Repeat("x", maxFrameBytes) + `"}` + "\n"
	responses := serveInput(t, testServer(), oversized+initializeFrame(2, protocolVersion))
	if len(responses) != 2 {
		t.Fatalf("expected oversized error plus initialize response, got %d", len(responses))
	}
	firstError, ok := responses[0]["error"].(map[string]any)
	if !ok || firstError["code"] != float64(invalidRequest) {
		t.Fatalf("first response is not invalid request: %#v", responses[0])
	}
	if responses[1]["result"] == nil {
		t.Fatalf("framing did not recover for initialize: %#v", responses[1])
	}
}

func TestToolsListSchemas(t *testing.T) {
	input := initializeFrame(1, protocolVersion) + initializedFrame() + `{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}` + "\n"
	responses := serveInput(t, testServer(), input)
	if len(responses) != 2 {
		t.Fatalf("expected initialize and tools/list responses, got %d", len(responses))
	}
	result := responses[1]["result"].(map[string]any)
	list, ok := result["tools"].([]any)
	if !ok {
		t.Fatalf("tools/list result malformed: %#v", result)
	}
	if len(list) != 47 {
		t.Fatalf("read-only tool count = %d, want 47", len(list))
	}
	seen := map[string]map[string]any{}
	for _, item := range list {
		tool := item.(map[string]any)
		name := tool["name"].(string)
		seen[name] = tool
		schema := tool["inputSchema"].(map[string]any)
		if schema["type"] != "object" || schema["additionalProperties"] != false {
			t.Fatalf("%s schema is not a strict object: %#v", name, schema)
		}
		annotations := tool["annotations"].(map[string]any)
		if annotations["readOnlyHint"] != true || annotations["destructiveHint"] != false {
			t.Fatalf("%s annotations do not prove read-only behavior: %#v", name, annotations)
		}
	}
	for _, name := range []string{
		"parcelot_overview", "parcelot_get_autonomy_status", "parcelot_list_projects", "parcelot_get_project_inventory", "parcelot_list_jobs", "parcelot_get_job",
		"parcelot_list_scan_requests", "parcelot_get_scan_request", "parcelot_list_scan_findings", "parcelot_list_scan_packages",
		"parcelot_list_project_findings", "parcelot_get_scan_diff", "parcelot_list_scan_artifacts",
		"parcelot_list_intelligence_sources", "parcelot_list_intelligence_items", "parcelot_list_intelligence_matches", "parcelot_list_finding_assessments",
		"parcelot_list_sboms", "parcelot_get_portfolio_report", "parcelot_get_project_report",
		"parcelot_list_project_workspaces", "parcelot_list_portfolio_campaigns",
		"parcelot_list_update_requests", "parcelot_get_update_schedule", "parcelot_list_credential_grants", "parcelot_get_dependency_graph",
		"parcelot_list_remediation_plans", "parcelot_get_remediation_plan", "parcelot_get_severity_policy",
		"parcelot_list_risk_acceptances", "parcelot_get_risk_acceptance",
		"parcelot_list_org_members", "parcelot_list_teams", "parcelot_get_team",
		"parcelot_get_observability_status", "parcelot_get_fleet_status",
		"parcelot_list_agent_workers", "parcelot_list_agent_tasks", "parcelot_get_agent_task",
		"parcelot_get_github_app_status", "parcelot_list_connections", "parcelot_list_webhook_deliveries",
		"parcelot_list_portfolio_findings", "parcelot_list_portfolio_advisories", "parcelot_list_automation_items", "parcelot_list_audit_events",
	} {
		if seen[name] == nil {
			t.Fatalf("required tool %s missing", name)
		}
	}
	inventory := seen["parcelot_get_project_inventory"]
	schema := inventory["inputSchema"].(map[string]any)
	required := schema["required"].([]any)
	if len(required) != 1 || required[0] != "project_id" {
		t.Fatalf("inventory required arguments incorrect: %#v", required)
	}
	properties := schema["properties"].(map[string]any)
	limit := properties["limit"].(map[string]any)
	offset := properties["offset"].(map[string]any)
	if limit["maximum"] != float64(maxPageLimit) || offset["maximum"] != float64(maxPageOffset) {
		t.Fatalf("pagination bounds missing: limit=%#v offset=%#v", limit, offset)
	}

	// Default server must block write tools even if invoked directly.
	blockedCall := serveInput(t, testServer(), initializeFrame(1, protocolVersion)+initializedFrame()+`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"parcelot_queue_agent_task","arguments":{"project_id":"550e8400-e29b-41d4-a716-446655440000","title":"Test","objective":"Should be disabled without opt-in"}}}`+"\n")
	if blockedCall[1]["error"] == nil {
		t.Fatalf("expected disabled write tool call to return JSON-RPC error, got %#v", blockedCall[1])
	}

	// Opt-in write server exposes 51 tools with accurate annotations for write tools.
	writeSrv := NewServerWithOptions(NewClient("http://127.0.0.1:9", "test-secret"), ServerOptions{EnableWrite: true})
	writeResponses := serveInput(t, writeSrv, input)
	writeList := writeResponses[1]["result"].(map[string]any)["tools"].([]any)
	if len(writeList) != 54 {
		t.Fatalf("write-enabled tool count = %d, want 54", len(writeList))
	}
	foundWrite := map[string]bool{}
	for _, item := range writeList {
		tool := item.(map[string]any)
		name := tool["name"].(string)
		ann := tool["annotations"].(map[string]any)
		if name == "parcelot_queue_agent_task" || name == "parcelot_cancel_agent_task" ||
			name == "parcelot_reconcile_github_app" || name == "parcelot_sync_connection" ||
			name == "parcelot_quick_scan_project" || name == "parcelot_open_security_pr" || name == "parcelot_open_security_issue" {
			foundWrite[name] = true
			if ann["readOnlyHint"] != false {
				t.Fatalf("%s readOnlyHint = %v, want false", name, ann["readOnlyHint"])
			}
		}
	}
	if !foundWrite["parcelot_queue_agent_task"] || !foundWrite["parcelot_cancel_agent_task"] ||
		!foundWrite["parcelot_reconcile_github_app"] || !foundWrite["parcelot_sync_connection"] ||
		!foundWrite["parcelot_quick_scan_project"] || !foundWrite["parcelot_open_security_pr"] || !foundWrite["parcelot_open_security_issue"] {
		t.Fatalf("missing opt-in write tools: %#v", foundWrite)
	}
}
