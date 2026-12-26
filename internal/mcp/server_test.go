package mcp

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"strings"
	"testing"

	"github.com/dvorinka/parcelot/internal/agentsurface"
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
		{"unknown method", initializeFrame(1, protocolVersion) + initializedFrame() + `{"jsonrpc":"2.0","id":3,"method":"unknown/method"}` + "\n", methodNotFound},
		{"unknown tool", initializeFrame(1, protocolVersion) + initializedFrame() + `{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"parcelot_write_everything","arguments":{}}}` + "\n", invalidParams},
		{"legacy write alias disabled", initializeFrame(1, protocolVersion) + initializedFrame() + `{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"parcelot_queue_agent_task","arguments":{"project_id":"550e8400-e29b-41d4-a716-446655440000","title":"Test","objective":"disabled alias"}}}` + "\n", invalidParams},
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

type oversizedRawBackend struct{}

func (oversizedRawBackend) BaseURL() string { return "" }
func (oversizedRawBackend) Get(context.Context, string, url.Values) (map[string]any, error) {
	return nil, nil
}
func (oversizedRawBackend) Post(context.Context, string, map[string]any) (map[string]any, error) {
	return nil, nil
}
func (oversizedRawBackend) Do(context.Context, string, string, url.Values, map[string]any, []byte, string, map[string]string) (map[string]any, error) {
	return nil, nil
}
func (oversizedRawBackend) GetRaw(context.Context, string, string, url.Values, map[string]string) (RawResponse, error) {
	return RawResponse{Status: 200, ContentType: "application/json", Body: bytes.Repeat([]byte("x"), MaxResourceBytes+1)}, nil
}

func TestResourceReadRejectsOversizedDocument(t *testing.T) {
	server := NewServerWithBackend(oversizedRawBackend{}, ServerOptions{})
	_, _, err := server.readResource(context.Background(), "parcelot://scan-requests/"+testUUID+"/sbom")
	if err == nil || !strings.Contains(err.Error(), "limit") || !strings.Contains(err.Error(), fmt.Sprint(MaxResourceBytes)) {
		t.Fatalf("oversized readResource error = %v, want clear limit error", err)
	}
	input := initializeFrame(1, protocolVersion) + initializedFrame() +
		`{"jsonrpc":"2.0","id":2,"method":"resources/read","params":{"uri":"parcelot://scan-requests/` + testUUID + `/sbom"}}` + "\n"
	responses := serveInput(t, server, input)
	last := responses[len(responses)-1]
	errObject, ok := last["error"].(map[string]any)
	if !ok || !strings.Contains(fmt.Sprint(errObject["message"]), "limit") {
		t.Fatalf("oversized resources/read response = %#v, want limit error", last)
	}
}

func TestMCPClientRedactsMapKeys(t *testing.T) {
	const token = "parcelot_secret_map_token"
	value := map[string]any{"key-" + token: []any{"value-" + token}}
	redactJSONStrings(value, token)
	encoded, _ := json.Marshal(value)
	if strings.Contains(string(encoded), token) || !strings.Contains(string(encoded), "[redacted]") {
		t.Fatalf("redactJSONStrings did not redact map keys and values: %s", encoded)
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
	if len(list) != 20 {
		t.Fatalf("read-only tool count = %d, want 20", len(list))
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
		required, _ := schema["required"].([]any)
		if len(required) != 1 || required[0] != "action" {
			t.Fatalf("%s required arguments must be only action: %#v", name, schema["required"])
		}
		properties := schema["properties"].(map[string]any)
		actionSchema, ok := properties["action"].(map[string]any)
		if !ok || actionSchema["type"] != "string" {
			t.Fatalf("%s action schema missing: %#v", name, properties["action"])
		}
		if enum, ok := actionSchema["enum"].([]any); !ok || len(enum) < 1 {
			t.Fatalf("%s action enum missing: %#v", name, actionSchema)
		}
		if examples, ok := schema["examples"].([]any); !ok || len(examples) < 1 {
			t.Fatalf("%s input schema examples missing: %#v", name, schema)
		}
	}
	for _, spec := range agentsurface.ToolSpecs {
		if spec.Write {
			continue
		}
		if seen[spec.Name] == nil {
			t.Fatalf("required read tool %s missing", spec.Name)
		}
	}
	if seen["parcelot_overview"] == nil {
		t.Fatal("parcelot_overview missing")
	}

	// Default server blocks write task tools and legacy write aliases.
	blockedTask := serveInput(t, testServer(), initializeFrame(1, protocolVersion)+initializedFrame()+`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"parcelot_remediation_actions","arguments":{"action":"queue_agent_task","id":"550e8400-e29b-41d4-a716-446655440000","title":"Test","objective":"Should be disabled without opt-in"}}}`+"\n")
	if blockedTask[1]["error"] == nil {
		t.Fatalf("expected disabled write task tool call to return JSON-RPC error, got %#v", blockedTask[1])
	}
	blockedAlias := serveInput(t, testServer(), initializeFrame(1, protocolVersion)+initializedFrame()+`{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"parcelot_queue_agent_task","arguments":{"project_id":"550e8400-e29b-41d4-a716-446655440000","title":"Test","objective":"Should be disabled without opt-in"}}}`+"\n")
	if blockedAlias[1]["error"] == nil {
		t.Fatalf("expected disabled legacy write tool call to return JSON-RPC error, got %#v", blockedAlias[1])
	}

	// Opt-in write server exposes 27 tools with accurate annotations.
	writeSrv := NewServerWithOptions(NewClient("http://127.0.0.1:9", "test-secret"), ServerOptions{EnableWrite: true})
	writeResponses := serveInput(t, writeSrv, input)
	writeList := writeResponses[1]["result"].(map[string]any)["tools"].([]any)
	if len(writeList) != 27 {
		t.Fatalf("write-enabled tool count = %d, want 27", len(writeList))
	}
	foundWrite := map[string]bool{}
	for _, item := range writeList {
		tool := item.(map[string]any)
		name := tool["name"].(string)
		ann := tool["annotations"].(map[string]any)
		for _, spec := range agentsurface.ToolSpecs {
			if spec.Name == name && spec.Write {
				foundWrite[name] = true
				if ann["readOnlyHint"] != false {
					t.Fatalf("%s readOnlyHint = %v, want false", name, ann["readOnlyHint"])
				}
				if ann["destructiveHint"] != true {
					t.Fatalf("%s destructiveHint = %v, want true", name, ann["destructiveHint"])
				}
			}
		}
	}
	for _, spec := range agentsurface.ToolSpecs {
		if spec.Write && !foundWrite[spec.Name] {
			t.Fatalf("missing opt-in write tool %s", spec.Name)
		}
	}
	// Legacy aliases are callable but never listed.
	if writeList[0].(map[string]any)["name"] == "parcelot_get_scan_request" {
		t.Fatal("legacy alias leaked into tools/list")
	}
}
