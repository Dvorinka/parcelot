package api

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"

	"github.com/dvorinka/parcelot/internal/config"
	"github.com/dvorinka/parcelot/internal/mcp"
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

func TestMCPAPIAdapterBoundsResponseBytes(t *testing.T) {
	gin.SetMode(gin.TestMode)
	router := gin.New()
	router.GET("/api/v1/large", func(c *gin.Context) {
		c.Header("Content-Type", "application/json")
		c.Status(http.StatusOK)
		_, _ = c.Writer.Write(bytes.Repeat([]byte("x"), 4096))
	})
	router.GET("/api/v1/resource", func(c *gin.Context) {
		c.Header("Content-Type", "application/json")
		c.Status(http.StatusOK)
		_, _ = c.Writer.Write(bytes.Repeat([]byte("r"), mcp.MaxResourceBytes+1))
	})
	adapter := mcpAPIAdapter{engine: router, headers: http.Header{}, token: "tok", responseLimit: 1024}
	status, _, data, err := adapter.do(context.Background(), http.MethodGet, "/api/v1/large", nil, nil, "", nil)
	if err == nil || status != 0 || len(data) != 0 || !strings.Contains(err.Error(), "1024") {
		t.Fatalf("oversized JSON response = status=%d len=%d err=%v, want bounded error", status, len(data), err)
	}
	if _, err := adapter.GetRaw(context.Background(), http.MethodGet, "/api/v1/resource", nil, nil); err == nil || !strings.Contains(err.Error(), "exceeds") {
		t.Fatalf("oversized resource response error = %v, want limit error", err)
	}
}

func TestMCPMalformedInitializeStoresNoSession(t *testing.T) {
	s, router := newMCPTransportTestServer(t, `["read"]`)
	rec := mcpPOSTRequest(t, router, `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}`, "", "")
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"code":-32602`) {
		t.Fatalf("malformed initialize status=%d body=%s, want JSON-RPC invalid params", rec.Code, rec.Body.String())
	}
	if header := rec.Header().Get(mcpSessionHeader); header != "" {
		t.Fatalf("malformed initialize returned session header %q", header)
	}
	s.mcpSessionsMu.Lock()
	defer s.mcpSessionsMu.Unlock()
	if len(s.mcpSessions) != 0 {
		t.Fatalf("malformed initialize stored %d sessions", len(s.mcpSessions))
	}
}

func TestMCPSessionCapLeavesActiveSessionsIntact(t *testing.T) {
	s, router := newMCPTransportTestServer(t, `["read"]`)
	init := `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"http-test","version":"1.0"}}}`
	rec := mcpPOSTRequest(t, router, init, "", "")
	victim := rec.Header().Get(mcpSessionHeader)
	if rec.Code != http.StatusOK || victim == "" {
		t.Fatalf("victim initialize status=%d session=%q", rec.Code, victim)
	}
	rejected := 0
	for i := 0; i < mcpMaxSessionsPerCaller+10; i++ {
		rec = mcpPOSTRequest(t, router, init, "", "")
		if rec.Code == http.StatusTooManyRequests {
			rejected++
			if rec.Header().Get(mcpSessionHeader) != "" {
				t.Fatal("rejected initialize returned a session header")
			}
			if !strings.Contains(rec.Body.String(), "too many active MCP sessions") {
				t.Fatalf("rejected initialize body = %s", rec.Body.String())
			}
			continue
		}
		if rec.Code != http.StatusOK || rec.Header().Get(mcpSessionHeader) == "" {
			t.Fatalf("initialize %d status=%d header=%q", i, rec.Code, rec.Header().Get(mcpSessionHeader))
		}
	}
	if rejected == 0 {
		t.Fatal("per-caller session cap never rejected excess sessions")
	}
	rec = mcpPOSTRequest(t, router, `{"jsonrpc":"2.0","id":9,"method":"ping"}`, victim, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("active victim session evicted: status=%d body=%s", rec.Code, rec.Body.String())
	}
	s.mcpSessionsMu.Lock()
	defer s.mcpSessionsMu.Unlock()
	if s.mcpSessions[victim] == nil {
		t.Fatal("victim session missing from active map")
	}
	if len(s.mcpSessions) > mcpMaxSessionsPerCaller {
		t.Fatalf("active sessions = %d, want <= caller cap %d", len(s.mcpSessions), mcpMaxSessionsPerCaller)
	}
}

func TestMCPSessionStoreEvictsOnlyExpiredSessions(t *testing.T) {
	s := &Server{mcpSessions: map[string]*mcpHTTPSession{}}
	now := time.Now()
	for i := 0; i < mcpMaxSessions-1; i++ {
		s.mcpSessions[fmt.Sprintf("active-%d", i)] = &mcpHTTPSession{
			callerHash: "active-caller",
			lastSeen:   now,
		}
	}
	s.mcpSessions["expired"] = &mcpHTTPSession{
		callerHash: "expired-caller",
		lastSeen:   now.Add(-mcpSessionTTL - time.Minute),
	}
	if !s.putMCPSession("new-caller-session", &mcpHTTPSession{callerHash: "new-caller", lastSeen: now}) {
		t.Fatal("expired session was not purged to admit a new session")
	}
	if _, ok := s.mcpSessions["expired"]; ok {
		t.Fatal("expired session was not removed")
	}
	if _, ok := s.mcpSessions["new-caller-session"]; !ok {
		t.Fatal("new session missing after expired eviction")
	}
	if len(s.mcpSessions) != mcpMaxSessions {
		t.Fatalf("active sessions after purge = %d, want %d", len(s.mcpSessions), mcpMaxSessions)
	}
	// Global cap is full of active sessions: a new caller is rejected without
	// evicting any active session.
	added := s.putMCPSession("overflow", &mcpHTTPSession{callerHash: "overflow-caller", lastSeen: now})
	if added {
		t.Fatal("global session cap did not reject overflow session")
	}
	if _, ok := s.mcpSessions["overflow"]; ok {
		t.Fatal("overflow session was stored")
	}
	if _, ok := s.mcpSessions["active-0"]; !ok {
		t.Fatal("active session was evicted when global cap was full")
	}
	if len(s.mcpSessions) != mcpMaxSessions {
		t.Fatalf("global cap changed active session count to %d", len(s.mcpSessions))
	}
}

func TestMCPSessionCapIgnoresCookieVariantsAndSeparatesTokens(t *testing.T) {
	gin.SetMode(gin.TestMode)
	s := &Server{}
	router := gin.New()
	router.POST("/api/v1/mcp", func(c *gin.Context) {
		if bearer(c) == "" {
			c.AbortWithStatus(http.StatusUnauthorized)
			return
		}
		c.Set(ctxAuthKind, authKindAPIToken)
		c.Set(ctxAPIScopes, json.RawMessage(`["read"]`))
		c.Next()
	}, s.mcpPOST)
	init := `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"c-session","version":"1.0"}}}`
	call := func(authHeader, cookie, body, session string) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequest(http.MethodPost, "/api/v1/mcp", strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		if authHeader != "" {
			req.Header.Set("Authorization", authHeader)
		}
		if cookie != "" {
			req.Header.Set("Cookie", cookie)
		}
		if session != "" {
			req.Header.Set(mcpSessionHeader, session)
		}
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, req)
		return rec
	}
	rec := call("Bearer token-a", "mcp_probe=1", init, "")
	victim := rec.Header().Get(mcpSessionHeader)
	if rec.Code != http.StatusOK || victim == "" {
		t.Fatalf("token-a initialize status=%d session=%q body=%s", rec.Code, victim, rec.Body.String())
	}
	// Cookie variants and header casing/spacing do not change token identity.
	rec = call("bearer    token-a", "mcp_probe=2; other=value", `{"jsonrpc":"2.0","id":2,"method":"ping"}`, victim)
	if rec.Code != http.StatusOK {
		t.Fatalf("same token with cookie variant ping status=%d body=%s", rec.Code, rec.Body.String())
	}
	rejected := 0
	for i := 0; i < mcpMaxSessionsPerCaller+8; i++ {
		rec = call("Bearer token-a", fmt.Sprintf("mcp_probe=%d", i), init, "")
		if rec.Code == http.StatusTooManyRequests {
			rejected++
			if rec.Header().Get(mcpSessionHeader) != "" {
				t.Fatal("cookie-variant capped initialize returned a session header")
			}
			continue
		}
		if rec.Code != http.StatusOK || rec.Header().Get(mcpSessionHeader) == "" {
			t.Fatalf("token-a cookie variant %d status=%d body=%s", i, rec.Code, rec.Body.String())
		}
	}
	if rejected == 0 {
		t.Fatal("cookie variants bypassed the per-caller session cap")
	}
	if rec := call("Bearer token-a", "mcp_probe=again", `{"jsonrpc":"2.0","id":3,"method":"ping"}`, victim); rec.Code != http.StatusOK {
		t.Fatalf("active token-a victim session evicted: %d %s", rec.Code, rec.Body.String())
	}
	// A second token must still initialize while the first token sits at its cap.
	rec = call("Bearer token-b", "mcp_probe=1000", init, "")
	if rec.Code != http.StatusOK || rec.Header().Get(mcpSessionHeader) == "" {
		t.Fatalf("token-b initialize blocked by token-a cap: status=%d body=%s", rec.Code, rec.Body.String())
	}
	// A different token cannot hijack token-a's session.
	if rec := call("Bearer token-b", "mcp_probe=1", `{"jsonrpc":"2.0","id":4,"method":"ping"}`, victim); rec.Code != http.StatusNotFound {
		t.Fatalf("cross-token session reuse status=%d, want 404", rec.Code)
	}
}

func TestMCPTokenRedactionErrorAndMapKeys(t *testing.T) {
	gin.SetMode(gin.TestMode)
	const token = "parcelot_secret_token_123"
	router := gin.New()
	router.GET("/api/v1/fail", func(c *gin.Context) {
		c.JSON(http.StatusBadRequest, gin.H{"error": gin.H{"message": "rejected token " + token}})
	})
	adapter := mcpAPIAdapter{engine: router, headers: http.Header{}, token: token}
	_, err := adapter.Get(context.Background(), "/api/v1/fail", nil)
	if err == nil {
		t.Fatal("adapter.Get error = nil, want 400 error")
	}
	if strings.Contains(err.Error(), token) || !strings.Contains(err.Error(), "[redacted]") {
		t.Fatalf("adapter.Get error did not redact token: %v", err)
	}
	object, err := decodeMCPMap([]byte(`{"`+token+`":"value `+token+`","nested":{"k-`+token+`":["`+token+`"]}}`), token)
	if err != nil {
		t.Fatalf("decodeMCPMap: %v", err)
	}
	encoded, _ := json.Marshal(object)
	if strings.Contains(string(encoded), token) || !strings.Contains(string(encoded), "[redacted]") {
		t.Fatalf("decodeMCPMap did not redact map keys and values: %s", encoded)
	}
}

func TestMCPErrorDetailRedactsBeforeTruncation(t *testing.T) {
	const token = "parcelot_long_secret_value_1234567890"
	prefix := strings.Repeat("p", 290)
	for name, body := range map[string]string{
		"plain text": prefix + token,
		"envelope":   `{"error":{"message":"` + prefix + token + `"}}`,
	} {
		detail := mcpErrorDetail([]byte(body), token)
		if strings.Contains(detail, token) || strings.Contains(detail, token[:12]) {
			t.Fatalf("%s leaked a truncated token prefix: %q", name, detail)
		}
		if !strings.Contains(detail, "[redacted]") {
			t.Fatalf("%s missing redaction marker: %q", name, detail)
		}
		if len(detail) > 304 {
			t.Fatalf("%s detail length = %d, want bounded ~300", name, len(detail))
		}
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
