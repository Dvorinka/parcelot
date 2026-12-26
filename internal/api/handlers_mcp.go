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
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/gin-gonic/gin"

	"github.com/dvorinka/parcelot/internal/auth"
	"github.com/dvorinka/parcelot/internal/mcp"
	"github.com/dvorinka/parcelot/internal/store"
)

const (
	mcpHTTPMaxBody          = 1 << 20
	mcpAPIResponseMaxBytes  = 8 << 20
	mcpSessionHeader        = "Mcp-Session-Id"
	mcpSessionTTL           = 24 * time.Hour
	mcpMaxSessions          = 256
	mcpMaxSessionsPerCaller = 32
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
	engine        *gin.Engine
	headers       http.Header
	token         string
	baseURL       string
	responseLimit int
}

type mcpBoundedResponseWriter struct {
	header   http.Header
	status   int
	body     bytes.Buffer
	limit    int
	exceeded bool
}

func newMCPBoundedResponseWriter(limit int) *mcpBoundedResponseWriter {
	return &mcpBoundedResponseWriter{header: http.Header{}, limit: limit}
}

func (w *mcpBoundedResponseWriter) Header() http.Header { return w.header }

func (w *mcpBoundedResponseWriter) WriteHeader(status int) {
	if w.status == 0 {
		w.status = status
	}
}

func (w *mcpBoundedResponseWriter) Write(data []byte) (int, error) {
	if w.status == 0 {
		w.status = http.StatusOK
	}
	if len(data) == 0 {
		return 0, nil
	}
	remaining := w.limit - w.body.Len()
	if remaining <= 0 {
		w.exceeded = true
		return len(data), nil
	}
	if len(data) > remaining {
		_, _ = w.body.Write(data[:remaining])
		w.exceeded = true
		return len(data), nil
	}
	_, _ = w.body.Write(data)
	return len(data), nil
}

func (w *mcpBoundedResponseWriter) Flush() {}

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

func (a mcpAPIAdapter) responseCap() int {
	if a.responseLimit > 0 {
		return a.responseLimit
	}
	return mcpAPIResponseMaxBytes
}

func (a mcpAPIAdapter) do(ctx context.Context, method, path string, query url.Values, rawBody []byte, contentType string, headers map[string]string) (int, http.Header, []byte, error) {
	return a.doLimited(ctx, method, path, query, rawBody, contentType, headers, a.responseCap())
}

func (a mcpAPIAdapter) doLimited(ctx context.Context, method, path string, query url.Values, rawBody []byte, contentType string, headers map[string]string, limit int) (int, http.Header, []byte, error) {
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
	writer := newMCPBoundedResponseWriter(limit)
	a.engine.ServeHTTP(writer, req)
	if writer.exceeded {
		return 0, nil, nil, fmt.Errorf("the Parcelot API response exceeds the %d byte limit", limit)
	}
	status := writer.status
	if status == 0 {
		status = http.StatusOK
	}
	return status, writer.header, writer.body.Bytes(), nil
}

func mcpErrorDetail(data []byte, token string) string {
	var detail string
	var envelope struct {
		Error struct {
			Message string `json:"message"`
		} `json:"error"`
	}
	if json.Unmarshal(data, &envelope) == nil && strings.TrimSpace(envelope.Error.Message) != "" {
		detail = strings.TrimSpace(envelope.Error.Message)
	} else {
		detail = strings.TrimSpace(string(data))
	}
	if token != "" {
		detail = strings.ReplaceAll(detail, token, "[redacted]")
	}
	if len(detail) > 300 {
		detail = detail[:300] + "..."
	}
	return detail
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
	if token == "" {
		return
	}
	switch typed := value.(type) {
	case map[string]any:
		cleaned := make(map[string]any, len(typed))
		for key, item := range typed {
			cleaned[strings.ReplaceAll(key, token, "[redacted]")] = redactTokenValue(item, token)
		}
		for key := range typed {
			delete(typed, key)
		}
		for key, item := range cleaned {
			typed[key] = item
		}
	case []any:
		for i, item := range typed {
			typed[i] = redactTokenValue(item, token)
		}
	}
}

func redactTokenValue(value any, token string) any {
	switch typed := value.(type) {
	case string:
		return strings.ReplaceAll(typed, token, "[redacted]")
	case map[string]any:
		cleaned := make(map[string]any, len(typed))
		for key, item := range typed {
			cleaned[strings.ReplaceAll(key, token, "[redacted]")] = redactTokenValue(item, token)
		}
		return cleaned
	case []any:
		out := make([]any, len(typed))
		for i, item := range typed {
			out[i] = redactTokenValue(item, token)
		}
		return out
	default:
		return value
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
		return nil, fmt.Errorf("the Parcelot API returned status %d: %s", status, mcpErrorDetail(data, a.token))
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
		return nil, fmt.Errorf("the Parcelot API returned status %d: %s", status, mcpErrorDetail(data, a.token))
	}
	return decodeMCPMap(data, a.token)
}

func (a mcpAPIAdapter) GetRaw(ctx context.Context, method, path string, query url.Values, headers map[string]string) (mcp.RawResponse, error) {
	status, respHeaders, data, err := a.doLimited(ctx, method, path, query, nil, "", headers, mcp.MaxResourceBytes)
	if err != nil {
		return mcp.RawResponse{}, err
	}
	if status < 200 || status >= 300 {
		return mcp.RawResponse{}, fmt.Errorf("the Parcelot API returned status %d: %s", status, mcpErrorDetail(data, a.token))
	}
	if len(data) > mcp.MaxResourceBytes {
		return mcp.RawResponse{}, fmt.Errorf("the Parcelot API resource response exceeds the %d byte limit", mcp.MaxResourceBytes)
	}
	if a.token != "" {
		data = bytes.ReplaceAll(data, []byte(a.token), []byte("[redacted]"))
	}
	return mcp.RawResponse{Status: status, ContentType: respHeaders.Get("Content-Type"), Body: data}, nil
}

func mcpCallerFingerprint(c *gin.Context) string {
	h := sha256.New()
	switch c.GetString(ctxAuthKind) {
	case authKindAPIToken:
		if actor, ok := store.AuditActorFromContext(c.Request.Context()); ok && actor.TokenID != "" {
			_, _ = h.Write([]byte("token-id\x00"))
			_, _ = h.Write([]byte(actor.TokenID))
		} else if token := bearer(c); token != "" {
			_, _ = h.Write([]byte("bearer\x00"))
			_, _ = h.Write([]byte(token))
		} else {
			_, _ = h.Write([]byte("api-token\x00"))
		}
	case authKindSession:
		if cookie, err := c.Cookie(auth.SessionCookie); err == nil && cookie != "" {
			_, _ = h.Write([]byte("session\x00"))
			_, _ = h.Write([]byte(cookie))
		} else if user, ok := currentUser(c); ok {
			_, _ = h.Write([]byte("user\x00"))
			_, _ = h.Write([]byte(user.ID.String()))
		} else {
			_, _ = h.Write([]byte("session\x00"))
		}
	default:
		if token := bearer(c); token != "" {
			_, _ = h.Write([]byte("bearer\x00"))
			_, _ = h.Write([]byte(token))
		} else if cookie, err := c.Cookie(auth.SessionCookie); err == nil && cookie != "" {
			_, _ = h.Write([]byte("session\x00"))
			_, _ = h.Write([]byte(cookie))
		}
	}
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

func (s *Server) putMCPSession(id string, sess *mcpHTTPSession) bool {
	s.mcpSessionsMu.Lock()
	defer s.mcpSessionsMu.Unlock()
	if s.mcpSessions == nil {
		s.mcpSessions = map[string]*mcpHTTPSession{}
	}
	now := time.Now()
	for key, value := range s.mcpSessions {
		if now.Sub(value.lastSeen) > mcpSessionTTL {
			delete(s.mcpSessions, key)
		}
	}
	callerSessions := 0
	for _, value := range s.mcpSessions {
		if value.callerHash == sess.callerHash {
			callerSessions++
		}
	}
	if callerSessions >= mcpMaxSessionsPerCaller || len(s.mcpSessions) >= mcpMaxSessions {
		return false
	}
	s.mcpSessions[id] = sess
	return true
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
		adapter := newMCPAPIAdapter(s, c)
		candidate := &mcpHTTPSession{
			server:     mcp.NewServerWithBackend(adapter, mcp.ServerOptions{EnableWrite: mcpCanWrite(c)}),
			callerHash: mcpCallerFingerprint(c),
			lastSeen:   time.Now(),
		}
		candidate.mu.Lock()
		response, hasResponse, err := candidate.server.Process(c.Request.Context(), body)
		candidate.mu.Unlock()
		if err != nil {
			s.internalError(c, err)
			return
		}
		if !hasResponse {
			mcpHTTPError(c, http.StatusBadRequest, "initialize must be a request with an id")
			return
		}
		if mcpResponseHasError(response) {
			writeMCPResponse(c, response)
			return
		}
		sessionID, err = randomMCPSessionID()
		if err != nil {
			s.internalError(c, err)
			return
		}
		if !s.putMCPSession(sessionID, candidate) {
			mcpHTTPError(c, http.StatusTooManyRequests, "too many active MCP sessions; close idle sessions or retry later")
			return
		}
		c.Header(mcpSessionHeader, sessionID)
		writeMCPResponse(c, response)
		return
	}
	sess = s.getMCPSession(sessionID)
	if sess == nil || sess.callerHash != mcpCallerFingerprint(c) {
		mcpHTTPError(c, http.StatusNotFound, "unknown or expired MCP session")
		return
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
	writeMCPResponse(c, response)
}

func mcpResponseHasError(response []byte) bool {
	var envelope struct {
		Result json.RawMessage `json:"result"`
		Error  json.RawMessage `json:"error"`
	}
	if err := json.Unmarshal(response, &envelope); err != nil {
		return true
	}
	if len(envelope.Error) > 0 && string(envelope.Error) != "null" {
		return true
	}
	return len(envelope.Result) == 0 || string(envelope.Result) == "null"
}

func writeMCPResponse(c *gin.Context, response []byte) {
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
