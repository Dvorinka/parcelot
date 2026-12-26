package api

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/gin-gonic/gin"

	"github.com/dvorinka/parcelot/internal/mcp"
)

const (
	mcpHTTPMaxBody   = 1 << 20
	mcpSessionHeader = "Mcp-Session-Id"
	mcpSessionTTL    = 24 * time.Hour
	mcpMaxSessions   = 256
)

type mcpHTTPSession struct {
	mu         sync.Mutex
	server     *mcp.Server
	callerHash string
	lastSeen   time.Time
}

// mcpAPIAdapter routes MCP tool calls through the API's own Gin engine using
// the caller's credentials. Every call therefore passes through requireAuth,
// team/project ACL checks, token scope checks and the token-write audit
// middleware exactly like a direct HTTP API request.
type mcpAPIAdapter struct {
	engine  *gin.Engine
	headers http.Header
	token   string
	baseURL string
}

func newMCPAPIAdapter(s *Server, c *gin.Context) mcpAPIAdapter {
	headers := http.Header{}
	for _, key := range []string{"Authorization", "Cookie", "Origin", "User-Agent"} {
		if value := c.Request.Header.Get(key); value != "" {
			headers.Set(key, value)
		}
	}
	baseURL := ""
	if s.Cfg != nil {
		baseURL = strings.TrimRight(s.Cfg.PublicBaseURL, "/")
	}
	if baseURL == "" {
		scheme := "http"
		if c.Request.TLS != nil {
			scheme = "https"
		}
		if c.Request.Host != "" {
			baseURL = scheme + "://" + c.Request.Host
		}
	}
	return mcpAPIAdapter{engine: s.Engine, headers: headers, token: bearer(c), baseURL: baseURL}
}

func (a mcpAPIAdapter) BaseURL() string { return a.baseURL }

func (a mcpAPIAdapter) do(ctx context.Context, method, path string, query url.Values, rawBody []byte, contentType string, headers map[string]string) (int, http.Header, []byte, error) {
	target := path
	if encoded := query.Encode(); encoded != "" {
		target += "?" + encoded
	}
	var reader io.Reader
	if rawBody != nil {
		reader = bytes.NewReader(rawBody)
	}
	req, err := http.NewRequestWithContext(ctx, method, target, reader)
	if err != nil {
		return 0, nil, nil, err
	}
	req.Header = a.headers.Clone()
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	for key, value := range headers {
		req.Header.Set(key, value)
	}
	if req.Header.Get("Accept") == "" {
		req.Header.Set("Accept", "application/json")
	}
	rec := httptest.NewRecorder()
	a.engine.ServeHTTP(rec, req)
	data := rec.Body.Bytes()
	return rec.Code, rec.Header(), data, nil
}

func mcpErrorDetail(data []byte) string {
	var envelope struct {
		Error struct {
			Message string `json:"message"`
		} `json:"error"`
	}
	if json.Unmarshal(data, &envelope) == nil && strings.TrimSpace(envelope.Error.Message) != "" {
		return strings.TrimSpace(envelope.Error.Message)
	}
	text := strings.TrimSpace(string(data))
	if len(text) > 300 {
		text = text[:300] + "..."
	}
	return text
}

func decodeMCPMap(data []byte, token string) (map[string]any, error) {
	if len(bytes.TrimSpace(data)) == 0 {
		return map[string]any{}, nil
	}
	var value any
	decoder := json.NewDecoder(bytes.NewReader(data))
	if err := decoder.Decode(&value); err != nil {
		return nil, fmt.Errorf("the Parcelot API returned malformed JSON")
	}
	if _, err := decoder.Token(); err != io.EOF {
		return nil, fmt.Errorf("the Parcelot API returned trailing data after the JSON document")
	}
	object, ok := value.(map[string]any)
	if !ok {
		return nil, fmt.Errorf("the Parcelot API returned JSON %T instead of an object", value)
	}
	if token != "" {
		redactTokenInValue(object, token)
	}
	return object, nil
}

func redactTokenInValue(value any, token string) {
	switch typed := value.(type) {
	case map[string]any:
		for key, item := range typed {
			if text, ok := item.(string); ok {
				typed[key] = strings.ReplaceAll(text, token, "[redacted]")
			} else {
				redactTokenInValue(item, token)
			}
		}
	case []any:
		for i, item := range typed {
			if text, ok := item.(string); ok {
				typed[i] = strings.ReplaceAll(text, token, "[redacted]")
			} else {
				redactTokenInValue(item, token)
			}
		}
	}
}

func (a mcpAPIAdapter) doJSON(ctx context.Context, method, path string, query url.Values, body map[string]any) (map[string]any, error) {
	var raw []byte
	contentType := ""
	if body != nil {
		encoded, err := json.Marshal(body)
		if err != nil {
			return nil, err
		}
		raw = encoded
		contentType = "application/json"
	}
	status, _, data, err := a.do(ctx, method, path, query, raw, contentType, nil)
	if err != nil {
		return nil, err
	}
	if status < 200 || status >= 300 {
		return nil, fmt.Errorf("the Parcelot API returned status %d: %s", status, mcpErrorDetail(data))
	}
	return decodeMCPMap(data, a.token)
}

func (a mcpAPIAdapter) Get(ctx context.Context, path string, query url.Values) (map[string]any, error) {
	return a.doJSON(ctx, http.MethodGet, path, query, nil)
}

func (a mcpAPIAdapter) Post(ctx context.Context, path string, payload map[string]any) (map[string]any, error) {
	if payload == nil {
		payload = map[string]any{}
	}
	return a.doJSON(ctx, http.MethodPost, path, nil, payload)
}

func (a mcpAPIAdapter) Do(ctx context.Context, method, path string, query url.Values, body map[string]any, rawBody []byte, contentType string, headers map[string]string) (map[string]any, error) {
	raw := rawBody
	if raw == nil && body != nil {
		encoded, err := json.Marshal(body)
		if err != nil {
			return nil, err
		}
		raw = encoded
		if contentType == "" {
			contentType = "application/json"
		}
	}
	status, _, data, err := a.do(ctx, method, path, query, raw, contentType, headers)
	if err != nil {
		return nil, err
	}
	if status < 200 || status >= 300 {
		return nil, fmt.Errorf("the Parcelot API returned status %d: %s", status, mcpErrorDetail(data))
	}
	return decodeMCPMap(data, a.token)
}

func (a mcpAPIAdapter) GetRaw(ctx context.Context, method, path string, query url.Values, headers map[string]string) (mcp.RawResponse, error) {
	status, respHeaders, data, err := a.do(ctx, method, path, query, nil, "", headers)
	if err != nil {
		return mcp.RawResponse{}, err
	}
	if status < 200 || status >= 300 {
		return mcp.RawResponse{}, fmt.Errorf("the Parcelot API returned status %d: %s", status, mcpErrorDetail(data))
	}
	if a.token != "" {
		data = bytes.ReplaceAll(data, []byte(a.token), []byte("[redacted]"))
	}
	return mcp.RawResponse{Status: status, ContentType: respHeaders.Get("Content-Type"), Body: data}, nil
}

func mcpCallerFingerprint(c *gin.Context) string {
	h := sha256.New()
	_, _ = h.Write([]byte(c.GetHeader("Authorization")))
	_, _ = h.Write([]byte{0})
	_, _ = h.Write([]byte(c.GetHeader("Cookie")))
	return hex.EncodeToString(h.Sum(nil))
}

func mcpCanWrite(c *gin.Context) bool {
	if c.GetString(ctxAuthKind) != authKindAPIToken {
		return false
	}
	for _, scope := range []string{"write", "admin", "agent:write"} {
		if hasTokenScope(c, scope) {
			return true
		}
	}
	return false
}

func randomMCPSessionID() (string, error) {
	buf := make([]byte, 24)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return hex.EncodeToString(buf), nil
}

func (s *Server) getMCPSession(id string) *mcpHTTPSession {
	s.mcpSessionsMu.Lock()
	defer s.mcpSessionsMu.Unlock()
	sess, ok := s.mcpSessions[id]
	if !ok {
		return nil
	}
	if time.Since(sess.lastSeen) > mcpSessionTTL {
		delete(s.mcpSessions, id)
		return nil
	}
	sess.lastSeen = time.Now()
	return sess
}

func (s *Server) putMCPSession(id string, sess *mcpHTTPSession) {
	s.mcpSessionsMu.Lock()
	defer s.mcpSessionsMu.Unlock()
	if s.mcpSessions == nil {
		s.mcpSessions = map[string]*mcpHTTPSession{}
	}
	if len(s.mcpSessions) >= mcpMaxSessions {
		var oldestID string
		var oldest time.Time
		for key, value := range s.mcpSessions {
			if oldestID == "" || value.lastSeen.Before(oldest) {
				oldestID, oldest = key, value.lastSeen
			}
		}
		if oldestID != "" {
			delete(s.mcpSessions, oldestID)
		}
	}
	s.mcpSessions[id] = sess
}

func (s *Server) deleteMCPSession(id string) bool {
	s.mcpSessionsMu.Lock()
	defer s.mcpSessionsMu.Unlock()
	if _, ok := s.mcpSessions[id]; !ok {
		return false
	}
	delete(s.mcpSessions, id)
	return true
}

func mcpHTTPError(c *gin.Context, status int, message string) {
	c.JSON(status, gin.H{
		"jsonrpc": "2.0",
		"id":      nil,
		"error":   gin.H{"code": -32600, "message": message},
	})
}

func (s *Server) mcpPOST(c *gin.Context) {
	if c.GetString(ctxAuthKind) == authKindAPIToken && !hasTokenScope(c, "read") {
		fail(c, http.StatusForbidden, "insufficient_scope", "API token requires the read scope")
		return
	}
	contentType := strings.ToLower(strings.TrimSpace(strings.Split(c.GetHeader("Content-Type"), ";")[0]))
	if contentType != "application/json" {
		mcpHTTPError(c, http.StatusUnsupportedMediaType, "Content-Type must be application/json")
		return
	}
	body, err := io.ReadAll(io.LimitReader(c.Request.Body, mcpHTTPMaxBody+1))
	if err != nil {
		mcpHTTPError(c, http.StatusBadRequest, "failed to read request body")
		return
	}
	if len(body) > mcpHTTPMaxBody {
		mcpHTTPError(c, http.StatusRequestEntityTooLarge, "request body exceeds 1 MiB")
		return
	}
	if !json.Valid(body) {
		mcpHTTPError(c, http.StatusBadRequest, "request body must be valid JSON")
		return
	}
	var probe struct {
		Method string `json:"method"`
	}
	if err := json.Unmarshal(body, &probe); err != nil {
		mcpHTTPError(c, http.StatusBadRequest, "request body must be a JSON-RPC object")
		return
	}
	sessionID := strings.TrimSpace(c.GetHeader(mcpSessionHeader))
	var sess *mcpHTTPSession
	if sessionID == "" {
		if probe.Method != "initialize" {
			mcpHTTPError(c, http.StatusBadRequest, "initialize must be the first request; Mcp-Session-Id is required after initialization")
			return
		}
		sessionID, err = randomMCPSessionID()
		if err != nil {
			s.internalError(c, err)
			return
		}
		adapter := newMCPAPIAdapter(s, c)
		sess = &mcpHTTPSession{server: mcp.NewServerWithBackend(adapter, mcp.ServerOptions{EnableWrite: mcpCanWrite(c)}), callerHash: mcpCallerFingerprint(c), lastSeen: time.Now()}
		s.putMCPSession(sessionID, sess)
	} else {
		sess = s.getMCPSession(sessionID)
		if sess == nil || sess.callerHash != mcpCallerFingerprint(c) {
			mcpHTTPError(c, http.StatusNotFound, "unknown or expired MCP session")
			return
		}
	}
	sess.mu.Lock()
	response, hasResponse, err := sess.server.Process(c.Request.Context(), body)
	sess.mu.Unlock()
	c.Header(mcpSessionHeader, sessionID)
	if err != nil {
		s.internalError(c, err)
		return
	}
	if !hasResponse {
		c.Status(http.StatusAccepted)
		return
	}
	accept := c.GetHeader("Accept")
	if strings.Contains(accept, "text/event-stream") && !strings.Contains(accept, "application/json") && !strings.Contains(accept, "*/*") {
		c.Header("Content-Type", "text/event-stream")
		c.Header("Cache-Control", "no-cache")
		c.Status(http.StatusOK)
		_, _ = c.Writer.Write([]byte("event: message\ndata: " + string(response) + "\n\n"))
		return
	}
	c.Header("Content-Type", "application/json")
	c.Status(http.StatusOK)
	_, _ = c.Writer.Write(response)
}

func (s *Server) mcpGET(c *gin.Context) {
	if c.GetString(ctxAuthKind) == authKindAPIToken && !hasTokenScope(c, "read") {
		fail(c, http.StatusForbidden, "insufficient_scope", "API token requires the read scope")
		return
	}
	c.Header("Allow", "POST, DELETE")
	mcpHTTPError(c, http.StatusMethodNotAllowed, "GET stream is not offered; POST JSON-RPC messages to this endpoint")
}

func (s *Server) mcpDELETE(c *gin.Context) {
	if c.GetString(ctxAuthKind) == authKindAPIToken && !hasTokenScope(c, "read") {
		fail(c, http.StatusForbidden, "insufficient_scope", "API token requires the read scope")
		return
	}
	sessionID := strings.TrimSpace(c.GetHeader(mcpSessionHeader))
	if sessionID == "" {
		mcpHTTPError(c, http.StatusBadRequest, "Mcp-Session-Id header is required")
		return
	}
	sess := s.getMCPSession(sessionID)
	if sess == nil || sess.callerHash != mcpCallerFingerprint(c) {
		mcpHTTPError(c, http.StatusNotFound, "unknown or expired MCP session")
		return
	}
	if !s.deleteMCPSession(sessionID) {
		mcpHTTPError(c, http.StatusNotFound, "unknown or expired MCP session")
		return
	}
	c.Status(http.StatusNoContent)
}
