package api

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"

	"github.com/dvorinka/parcelot/internal/config"
)

func newMCPTransportTestServer(t *testing.T, scopes string) (*Server, *gin.Engine) {
	t.Helper()
	gin.SetMode(gin.TestMode)
	s := &Server{Cfg: &config.Config{PublicBaseURL: "https://parcelot.example"}}
	router := gin.New()
	s.Engine = router
	inject := func(c *gin.Context) {
		c.Set(ctxAuthKind, authKindAPIToken)
		c.Set(ctxAPIScopes, json.RawMessage(scopes))
		c.Next()
	}
	router.POST("/api/v1/mcp", inject, s.mcpPOST)
	router.GET("/api/v1/mcp", inject, s.mcpGET)
	router.DELETE("/api/v1/mcp", inject, s.mcpDELETE)
	return s, router
}

func mcpPOSTRequest(t *testing.T, router http.Handler, body string, sessionID string, accept string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, "/api/v1/mcp", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	if accept != "" {
		req.Header.Set("Accept", accept)
	} else {
		req.Header.Set("Accept", "application/json, text/event-stream")
	}
	if sessionID != "" {
		req.Header.Set(mcpSessionHeader, sessionID)
	}
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	return rec
}

func TestStreamableHTTPTransportLifecycle(t *testing.T) {
	_, router := newMCPTransportTestServer(t, `["read"]`)

	// Non-initialize without session is rejected.
	rec := mcpPOSTRequest(t, router, `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`, "", "")
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("missing session status = %d, want 400", rec.Code)
	}
	// Wrong content type and invalid body.
	req := httptest.NewRequest(http.MethodPost, "/api/v1/mcp", strings.NewReader("{}"))
	req.Header.Set("Content-Type", "text/plain")
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnsupportedMediaType {
		t.Fatalf("wrong content-type status = %d, want 415", rec.Code)
	}
	rec = mcpPOSTRequest(t, router, `{not-json`, "", "")
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("invalid JSON status = %d, want 400", rec.Code)
	}
	oversized := `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"x":"` + strings.Repeat("a", mcpHTTPMaxBody) + `"}}`
	rec = mcpPOSTRequest(t, router, oversized, "", "")
	if rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversized body status = %d, want 413", rec.Code)
	}

	// Initialize creates a session and returns JSON.
	init := `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"http-test","version":"1.0"}}}`
	rec = mcpPOSTRequest(t, router, init, "", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("initialize status = %d: %s", rec.Code, rec.Body.String())
	}
	sessionID := rec.Header().Get(mcpSessionHeader)
	if sessionID == "" {
		t.Fatal("initialize response missing Mcp-Session-Id")
	}
	initBody := decodeJSONMap(t, rec.Body.Bytes())
	result := initBody["result"].(map[string]any)
	capabilities := result["capabilities"].(map[string]any)
	if capabilities["resources"] == nil || capabilities["prompts"] == nil {
		t.Fatalf("capabilities missing resources/prompts: %#v", capabilities)
	}

	// Unknown session is 404.
	rec = mcpPOSTRequest(t, router, `{"jsonrpc":"2.0","id":2,"method":"tools/list"}`, "bogus-session", "")
	if rec.Code != http.StatusNotFound {
		t.Fatalf("unknown session status = %d, want 404", rec.Code)
	}
	// Notification returns 202 with no body.
	rec = mcpPOSTRequest(t, router, `{"jsonrpc":"2.0","method":"notifications/initialized"}`, sessionID, "")
	if rec.Code != http.StatusAccepted || rec.Body.Len() != 0 {
		t.Fatalf("notification status=%d body=%q", rec.Code, rec.Body.String())
	}
	// Read-only token lists 20 task-shaped tools and no legacy aliases.
	rec = mcpPOSTRequest(t, router, `{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}`, sessionID, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("tools/list status = %d", rec.Code)
	}
	listBody := decodeJSONMap(t, rec.Body.Bytes())
	tools := listBody["result"].(map[string]any)["tools"].([]any)
	if len(tools) != 20 {
		t.Fatalf("read-only HTTP tools = %d, want 20", len(tools))
	}
	for _, item := range tools {
		tool := item.(map[string]any)
		if tool["name"] == "parcelot_queue_agent_task" {
			t.Fatal("legacy alias listed over HTTP")
		}
	}

	// Multiple requests may reuse the session sequentially.
	rec = mcpPOSTRequest(t, router, `{"jsonrpc":"2.0","id":3,"method":"prompts/list","params":{}}`, sessionID, "")
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "triage_fix_this_week") {
		t.Fatalf("prompts/list failed: %d %s", rec.Code, rec.Body.String())
	}
	rec = mcpPOSTRequest(t, router, `{"jsonrpc":"2.0","id":4,"method":"resources/read","params":{"uri":"parcelot://docs/agent-guide"}}`, sessionID, "")
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "untrusted data") {
		t.Fatalf("guide resource read failed: %d %s", rec.Code, rec.Body.String())
	}

	// SSE response when client accepts only text/event-stream.
	rec = mcpPOSTRequest(t, router, `{"jsonrpc":"2.0","id":5,"method":"ping"}`, sessionID, "text/event-stream")
	if rec.Code != http.StatusOK || !strings.HasPrefix(rec.Header().Get("Content-Type"), "text/event-stream") || !strings.Contains(rec.Body.String(), "data: {") {
		t.Fatalf("SSE response incorrect: %d %q %q", rec.Code, rec.Header().Get("Content-Type"), rec.Body.String())
	}
	if rec.Header().Get(mcpSessionHeader) != sessionID {
		t.Fatal("session header missing on SSE response")
	}

	// GET is 405 with Allow, DELETE terminates the session and then 404s.
	req = httptest.NewRequest(http.MethodGet, "/api/v1/mcp", nil)
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	if rec.Code != http.StatusMethodNotAllowed || rec.Header().Get("Allow") == "" {
		t.Fatalf("GET status=%d allow=%q", rec.Code, rec.Header().Get("Allow"))
	}
	req = httptest.NewRequest(http.MethodDelete, "/api/v1/mcp", nil)
	req.Header.Set(mcpSessionHeader, sessionID)
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("DELETE status = %d", rec.Code)
	}
	rec = mcpPOSTRequest(t, router, `{"jsonrpc":"2.0","id":6,"method":"ping"}`, sessionID, "")
	if rec.Code != http.StatusNotFound {
		t.Fatalf("terminated session status = %d, want 404", rec.Code)
	}
}

func TestStreamableHTTPWritePreviewAndScopeGating(t *testing.T) {
	_, routerRO := newMCPTransportTestServer(t, `["read"]`)
	init := `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"http-test","version":"1.0"}}}`
	rec := mcpPOSTRequest(t, routerRO, init, "", "")
	sessionRO := rec.Header().Get(mcpSessionHeader)
	mcpPOSTRequest(t, routerRO, `{"jsonrpc":"2.0","method":"notifications/initialized"}`, sessionRO, "")
	call := `{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"parcelot_remediation_actions","arguments":{"action":"queue_agent_task","id":"550e8400-e29b-41d4-a716-446655440000","title":"Upgrade lodash","objective":"Bump lodash safely"}}}`
	rec = mcpPOSTRequest(t, routerRO, call, sessionRO, "")
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"code":-32602`) {
		t.Fatalf("read-only HTTP write tool call should be rejected as unknown tool: %d %s", rec.Code, rec.Body.String())
	}

	_, routerRW := newMCPTransportTestServer(t, `["read","agent:write"]`)
	rec = mcpPOSTRequest(t, routerRW, init, "", "")
	sessionRW := rec.Header().Get(mcpSessionHeader)
	mcpPOSTRequest(t, routerRW, `{"jsonrpc":"2.0","method":"notifications/initialized"}`, sessionRW, "")
	rec = mcpPOSTRequest(t, routerRW, call, sessionRW, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("write preview status = %d", rec.Code)
	}
	body := decodeJSONMap(t, rec.Body.Bytes())
	result := body["result"].(map[string]any)
	if result["isError"] != false {
		t.Fatalf("write preview errored: %#v", result)
	}
	structured := result["structuredContent"].(map[string]any)
	if structured["requires_confirmation"] != true || structured["dry_run"] != true {
		t.Fatalf("write tool did not preview before confirm: %#v", structured)
	}
	if structured["path"] != "/api/v1/projects/550e8400-e29b-41d4-a716-446655440000/agent-tasks" {
		t.Fatalf("unexpected preview path: %v", structured["path"])
	}
}

func TestStreamableHTTPSessionBoundToCallerToken(t *testing.T) {
	gin.SetMode(gin.TestMode)
	s := &Server{Cfg: &config.Config{PublicBaseURL: "https://parcelot.example"}}
	router := gin.New()
	// Auth middleware reads the token from the Authorization header so we can
	// prove a session cannot be reused with a different credential.
	router.POST("/api/v1/mcp", func(c *gin.Context) {
		auth := c.GetHeader("Authorization")
		if !strings.HasPrefix(auth, "Bearer ") {
			c.AbortWithStatus(http.StatusUnauthorized)
			return
		}
		c.Set(ctxAuthKind, authKindAPIToken)
		c.Set(ctxAPIScopes, json.RawMessage(`["read"]`))
		c.Next()
	}, s.mcpPOST)
	init := `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"http-test","version":"1.0"}}}`
	do := func(token, body, session string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "/api/v1/mcp", strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", "Bearer "+token)
		if session != "" {
			req.Header.Set(mcpSessionHeader, session)
		}
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, req)
		return rec
	}
	rec := do("token-a", init, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("initialize status = %d", rec.Code)
	}
	session := rec.Header().Get(mcpSessionHeader)
	if session == "" {
		t.Fatal("missing session header")
	}
	do("token-a", `{"jsonrpc":"2.0","method":"notifications/initialized"}`, session)
	// Same caller works.
	if rec := do("token-a", `{"jsonrpc":"2.0","id":2,"method":"ping"}`, session); rec.Code != http.StatusOK {
		t.Fatalf("same token ping status = %d", rec.Code)
	}
	// Different caller cannot hijack the session.
	if rec := do("token-b", `{"jsonrpc":"2.0","id":3,"method":"ping"}`, session); rec.Code != http.StatusNotFound {
		t.Fatalf("cross-caller session reuse status = %d, want 404", rec.Code)
	}
}

func decodeJSONMap(t *testing.T, data []byte) map[string]any {
	t.Helper()
	var value map[string]any
	decoder := json.NewDecoder(bytes.NewReader(data))
	if err := decoder.Decode(&value); err != nil {
		t.Fatalf("decode JSON: %v: %s", err, data)
	}
	return value
}
