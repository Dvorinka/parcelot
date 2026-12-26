package api

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"
	"sync"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"

	"github.com/dvorinka/parcelot/internal/auth"
	"github.com/dvorinka/parcelot/internal/store"
	"github.com/dvorinka/parcelot/internal/telemetry"
)

const (
	ctxUser      = "parcelot.user"
	ctxAuthKind  = "parcelot.auth_kind"
	ctxAPIScopes = "parcelot.api_scopes"

	authKindAPIToken = "api_token"
	authKindSession  = "session"
)

func fail(c *gin.Context, status int, code, message string) {
	c.AbortWithStatusJSON(status, gin.H{"error": gin.H{"code": code, "message": message}})
}

func bearer(c *gin.Context) string {
	header := c.GetHeader("Authorization")
	if len(header) <= len("bearer ") || !strings.EqualFold(header[:len("bearer ")], "bearer ") {
		return ""
	}
	return strings.TrimSpace(header[len("bearer "):])
}

func currentUser(c *gin.Context) (store.User, bool) {
	raw, exists := c.Get(ctxUser)
	if !exists {
		return store.User{}, false
	}
	user, ok := raw.(store.User)
	return user, ok
}

// attachUser stores the resolved identity and narrows project-scoped queries
// for organisation members. Admins and owners keep org-wide visibility.
func attachUser(c *gin.Context, user store.User, kind string, scopes json.RawMessage) {
	c.Set(ctxUser, user)
	c.Set(ctxAuthKind, kind)
	if len(scopes) > 0 {
		c.Set(ctxAPIScopes, scopes)
	}
	if roleRank(user.Role) < roleRank("admin") {
		c.Request = c.Request.WithContext(store.WithProjectViewer(c.Request.Context(), user.ID))
	}
}

func isReadMethod(method string) bool {
	return method == http.MethodGet || method == http.MethodHead
}

func (s *Server) requireAuth() gin.HandlerFunc {
	return func(c *gin.Context) {
		ctx := c.Request.Context()
		if token := bearer(c); token != "" {
			user, grant, err := s.Store.UserAndTokenByAPIToken(ctx, auth.HashToken(token))
			if err != nil {
				s.authLookup(c, err, "API token is invalid or expired")
				return
			}
			c.Request = c.Request.WithContext(store.WithAuditActor(c.Request.Context(), store.AuditActor{
				TokenID: grant.ID.String(), TokenName: grant.Name, TokenPrefix: grant.Prefix,
				Scopes: scopesFrom(grant.Scopes), AuthKind: authKindAPIToken,
			}))
			attachUser(c, user, authKindAPIToken, grant.Scopes)
			if isReadMethod(c.Request.Method) && !hasTokenScope(c, "read") {
				fail(c, http.StatusForbidden, "insufficient_scope", "API token requires the read scope")
				return
			}
			c.Next()
			return
		}
		if sessionToken, err := c.Cookie(auth.SessionCookie); err == nil && sessionToken != "" {
			user, lookupErr := s.Store.UserBySession(ctx, auth.HashToken(sessionToken))
			if lookupErr != nil {
				s.authLookup(c, lookupErr, "session is invalid or expired")
				return
			}
			if !isReadMethod(c.Request.Method) && !s.originAllowed(c.GetHeader("Origin")) {
				fail(c, http.StatusForbidden, "csrf", "request origin is not allowed")
				return
			}
			attachUser(c, user, authKindSession, nil)
			c.Next()
			return
		}
		fail(c, http.StatusUnauthorized, "unauthenticated", "authentication required")
	}
}

func scopesFrom(raw json.RawMessage) []string {
	var scopes []string
	_ = json.Unmarshal(raw, &scopes)
	return scopes
}

func tokenScopes(c *gin.Context) []string {
	raw, ok := c.Get(ctxAPIScopes)
	if !ok {
		return nil
	}
	encoded, ok := raw.(json.RawMessage)
	if !ok {
		return nil
	}
	return scopesFrom(encoded)
}

func hasTokenScope(c *gin.Context, wanted string) bool {
	for _, granted := range tokenScopes(c) {
		if granted == wanted {
			return true
		}
	}
	return false
}

// requireScope limits API tokens without changing interactive session access.
// Sessions rely on same-site cookies and Origin validation for mutations.
func (s *Server) requireScope(scope string) gin.HandlerFunc {
	return func(c *gin.Context) {
		if c.GetString(ctxAuthKind) != authKindAPIToken {
			c.Next()
			return
		}
		if !hasTokenScope(c, scope) {
			fail(c, http.StatusForbidden, "insufficient_scope", "API token requires the "+scope+" scope")
			return
		}
		c.Next()
	}
}

func (s *Server) authLookup(c *gin.Context, err error, notFoundMessage string) {
	if errors.Is(err, store.ErrNotFound) {
		fail(c, http.StatusUnauthorized, "invalid_token", notFoundMessage)
		return
	}
	s.internalError(c, err)
}

func roleRank(role string) int {
	switch role {
	case "owner":
		return 3
	case "admin":
		return 2
	case "member":
		return 1
	default:
		return 0
	}
}

func (s *Server) requireRole(minimum string) gin.HandlerFunc {
	required := roleRank(minimum)
	return func(c *gin.Context) {
		user, ok := currentUser(c)
		if !ok {
			fail(c, http.StatusUnauthorized, "unauthenticated", "authentication required")
			return
		}
		if roleRank(user.Role) < required {
			fail(c, http.StatusForbidden, "forbidden", "requires the "+minimum+" role")
			return
		}
		c.Next()
	}
}

// ensureProjectPermission checks team repository ACLs for members. Org
// admins and owners retain org-wide access.
func (s *Server) ensureProjectPermission(c *gin.Context, user store.User, projectID uuid.UUID, minPerm string) bool {
	if roleRank(user.Role) >= roleRank("admin") {
		return true
	}
	perm, exists, err := s.Store.EffectiveProjectPermission(c.Request.Context(), user.OrgID, user.ID, projectID)
	if err != nil {
		s.internalError(c, err)
		return false
	}
	if !exists {
		fail(c, http.StatusNotFound, "not_found", "project not found")
		return false
	}
	if store.ProjectPermissionRank(perm) < store.ProjectPermissionRank(minPerm) {
		fail(c, http.StatusForbidden, "project_access_denied", "repository ACL requires "+minPerm+" permission")
		return false
	}
	return true
}

func (s *Server) requireProjectPermission(minPerm string) gin.HandlerFunc {
	return func(c *gin.Context) {
		user, ok := currentUser(c)
		if !ok {
			fail(c, http.StatusUnauthorized, "unauthenticated", "authentication required")
			return
		}
		projectID, err := uuid.Parse(c.Param("id"))
		if err != nil {
			fail(c, http.StatusBadRequest, "invalid_id", "project id must be a uuid")
			return
		}
		if !s.ensureProjectPermission(c, user, projectID, minPerm) {
			return
		}
		c.Next()
	}
}

func (s *Server) ensureOptionalProjectRead(c *gin.Context, user store.User, projectID *uuid.UUID) bool {
	if projectID == nil || *projectID == uuid.Nil {
		return true
	}
	return s.ensureProjectPermission(c, user, *projectID, "read")
}

// sentryConnectOrigin returns the single origin allowed in connect-src.
func (s *Server) sentryConnectOrigin() string {
	if s == nil || s.Cfg == nil {
		return ""
	}
	if explicit := strings.TrimSpace(s.Cfg.SentryConnectOrigin); explicit != "" && telemetry.IsValidConnectOrigin(explicit) {
		return telemetry.SentryOrigin(explicit)
	}
	if dsn := strings.TrimSpace(s.Cfg.SentryDSN); dsn != "" {
		if _, err := telemetry.ParseSentryDSN(dsn); err == nil {
			return telemetry.SentryOrigin(dsn)
		}
	}
	return ""
}

func captureHeaders(c *gin.Context) map[string]string {
	headers := make(map[string]string, len(c.Request.Header))
	for key, values := range c.Request.Header {
		if len(values) > 0 {
			headers[key] = values[0]
		}
	}
	return headers
}

func (s *Server) sentryRecovery() gin.HandlerFunc {
	return func(c *gin.Context) {
		defer func() {
			recovered := recover()
			if recovered == nil {
				return
			}
			if s != nil && s.sentry != nil {
				s.sentry.Capture(telemetry.Event{
					TraceID:   telemetry.TraceIDFromContext(c.Request.Context()),
					URLPath:   c.Request.URL.Path,
					Query:     c.Request.URL.RawQuery,
					Headers:   captureHeaders(c),
					Recovered: recovered,
				})
			}
			c.AbortWithStatus(http.StatusInternalServerError)
		}()
		c.Next()
	}
}

func (s *Server) sentryCapture(c *gin.Context, err error) {
	if s == nil || s.sentry == nil || err == nil {
		return
	}
	headers := map[string]string{}
	var path, query, traceID string
	if c != nil && c.Request != nil {
		headers = captureHeaders(c)
		path = c.Request.URL.Path
		query = c.Request.URL.RawQuery
		traceID = telemetry.TraceIDFromContext(c.Request.Context())
	}
	s.sentry.Capture(telemetry.Event{
		Message: err.Error(),
		TraceID: traceID,
		URLPath: path,
		Query:   query,
		Headers: headers,
		Level:   "error",
	})
}

func (s *Server) securityHeaders() gin.HandlerFunc {
	return func(c *gin.Context) {
		h := c.Writer.Header()
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "no-referrer")

		connectSrc := "connect-src 'self'"
		if origin := s.sentryConnectOrigin(); origin != "" {
			connectSrc += " " + origin
		}
		h.Set("Content-Security-Policy",
			"default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; "+
				"font-src 'self' data:; img-src 'self' data:; "+connectSrc+
				"; object-src 'none'; frame-ancestors 'none'; base-uri 'self'; form-action 'self' https://github.com")
		h.Set("Permissions-Policy",
			"accelerometer=(), camera=(), geolocation=(), gyroscope=(), magnetometer=(), microphone=(), payment=(), usb=()")
		h.Set("Cross-Origin-Opener-Policy", "same-origin")
		h.Set("X-Permitted-Cross-Domain-Policies", "none")

		if strings.HasPrefix(c.Request.URL.Path, "/api/") {
			h.Set("Cache-Control", "no-store")
			h.Set("Pragma", "no-cache")
		}
		if s.Cfg != nil && s.Cfg.Env == "production" &&
			(c.Request.TLS != nil || strings.HasPrefix(strings.ToLower(s.Cfg.PublicBaseURL), "https://")) {
			h.Set("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
		}
		c.Next()
	}
}

func (s *Server) originAllowed(origin string) bool {
	if s.Cfg == nil {
		return false
	}
	if origin == "" {
		return s.Cfg.Env == "development"
	}
	if s.Cfg.Env == "development" {
		return true
	}
	for _, allowed := range s.Cfg.AllowedOrigins {
		if strings.EqualFold(origin, allowed) {
			return true
		}
	}
	return false
}

func (s *Server) cors() gin.HandlerFunc {
	return func(c *gin.Context) {
		origin := c.GetHeader("Origin")
		if origin != "" && s.originAllowed(origin) {
			h := c.Writer.Header()
			h.Set("Access-Control-Allow-Origin", origin)
			h.Set("Vary", "Origin")
			h.Set("Access-Control-Allow-Credentials", "true")
			h.Set("Access-Control-Allow-Headers", "Authorization, Content-Type")
			h.Set("Access-Control-Allow-Methods", "GET, POST, PUT, PATCH, DELETE, OPTIONS")
		}
		if c.Request.Method == http.MethodOptions {
			c.AbortWithStatus(http.StatusNoContent)
			return
		}
		c.Next()
	}
}

// staticCacheHeaders marks fingerprinted asset responses immutable; API
// responses keep the no-store policy applied by securityHeaders.
func (s *Server) staticCacheHeaders() gin.HandlerFunc {
	return func(c *gin.Context) {
		if strings.HasPrefix(c.Request.URL.Path, "/assets/") {
			c.Writer.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
		}
		c.Next()
	}
}

const gzipMinBytes = 1024

var gzipWriterPool = sync.Pool{New: func() any { return gzip.NewWriter(io.Discard) }}

func acceptsGzip(header string) bool {
	for _, part := range strings.Split(header, ",") {
		token := strings.TrimSpace(part)
		if token == "" {
			continue
		}
		coding, params, _ := strings.Cut(token, ";")
		if !strings.EqualFold(strings.TrimSpace(coding), "gzip") {
			continue
		}
		quality := 1.0
		for _, rawParam := range strings.Split(params, ";") {
			name, value, ok := strings.Cut(strings.TrimSpace(rawParam), "=")
			if !ok || !strings.EqualFold(strings.TrimSpace(name), "q") {
				continue
			}
			if parsed, err := strconv.ParseFloat(strings.TrimSpace(value), 64); err == nil {
				quality = parsed
			}
		}
		return quality > 0
	}
	return false
}

func compressibleContentType(contentType string) bool {
	mediaType, _, _ := strings.Cut(contentType, ";")
	mediaType = strings.ToLower(strings.TrimSpace(mediaType))
	switch {
	case mediaType == "application/json" || strings.HasSuffix(mediaType, "+json"):
		return true
	case strings.HasPrefix(mediaType, "text/"):
		return true
	case mediaType == "application/javascript" || mediaType == "text/javascript":
		return true
	case mediaType == "image/svg+xml" || strings.HasSuffix(mediaType, "+xml"):
		return true
	default:
		return false
	}
}

// gzipResponseWriter holds back the first bytes of a response so the final
// Content-Type and size decide whether compression applies. Bodies below the
// 1 KiB threshold and already-encoded/binary responses pass through untouched.
type gzipResponseWriter struct {
	gin.ResponseWriter
	buf         bytes.Buffer
	gz          *gzip.Writer
	decided     bool
	compress    bool
	acceptsGzip bool
	status      int
	wroteHead   bool
}

func (w *gzipResponseWriter) WriteHeader(status int) {
	w.status = status
}

func (w *gzipResponseWriter) WriteString(s string) (int, error) {
	return w.Write([]byte(s))
}

func (w *gzipResponseWriter) WriteHeaderNow() {
	if !w.decided {
		w.finishDecision()
	}
}

func (w *gzipResponseWriter) Write(data []byte) (int, error) {
	if !w.decided {
		n, err := w.buf.Write(data)
		if w.buf.Len() < gzipMinBytes {
			return n, err
		}
		w.finishDecision()
		return n, err
	}
	if w.compress {
		return w.gz.Write(data)
	}
	return w.ResponseWriter.Write(data)
}

func (w *gzipResponseWriter) finishDecision() {
	if w.decided {
		return
	}
	w.decided = true
	if w.status == 0 {
		w.status = http.StatusOK
	}
	header := w.Header()
	compress := w.acceptsGzip && w.buf.Len() >= gzipMinBytes
	if compress && w.status != http.StatusNoContent && w.status != http.StatusNotModified {
		compress = compressibleContentType(header.Get("Content-Type")) && header.Get("Content-Encoding") == ""
	}
	w.compress = compress
	if compress {
		header.Set("Content-Encoding", "gzip")
		header.Del("Content-Length")
		vary := header.Get("Vary")
		switch {
		case vary == "":
			header.Set("Vary", "Accept-Encoding")
		case !strings.Contains(strings.ToLower(vary), "accept-encoding"):
			header.Set("Vary", vary+", Accept-Encoding")
		}
		w.gz = gzipWriterPool.Get().(*gzip.Writer)
		w.gz.Reset(w.ResponseWriter)
	}
	w.ResponseWriter.WriteHeader(w.status)
	w.wroteHead = true
	if w.buf.Len() > 0 {
		buffered := w.buf.Bytes()
		w.buf.Reset()
		if w.compress {
			_, _ = w.gz.Write(buffered)
		} else {
			_, _ = w.ResponseWriter.Write(buffered)
		}
	}
}

func (w *gzipResponseWriter) Flush() {
	if !w.decided {
		// Stream data immediately instead of holding it until the threshold.
		w.finishDecision()
	}
	if w.compress && w.gz != nil {
		_ = w.gz.Flush()
	}
	w.ResponseWriter.Flush()
}

func (w *gzipResponseWriter) Close() error {
	if w.gz == nil {
		return nil
	}
	err := w.gz.Close()
	gzipWriterPool.Put(w.gz)
	w.gz = nil
	return err
}

func (s *Server) gzipMiddleware() gin.HandlerFunc {
	return func(c *gin.Context) {
		if !acceptsGzip(c.GetHeader("Accept-Encoding")) {
			c.Next()
			return
		}
		writer := &gzipResponseWriter{ResponseWriter: c.Writer, acceptsGzip: true}
		c.Writer = writer
		c.Next()
		if !writer.decided {
			writer.finishDecision()
		}
		_ = writer.Close()
		c.Writer = writer.ResponseWriter
	}
}

// auditTokenWrites records every successful write performed with an API token,
// including requests whose handler did not emit its own audit event. The
// token identity is attached by store.AuditWithMeta from the request context.
func (s *Server) auditTokenWrites() gin.HandlerFunc {
	return func(c *gin.Context) {
		c.Next()
		if s.Store == nil || c.GetString(ctxAuthKind) != authKindAPIToken || isReadMethod(c.Request.Method) || c.FullPath() == "/api/v1/mcp" {
			return
		}
		status := c.Writer.Status()
		if status < 200 || status >= 400 {
			return
		}
		user, ok := currentUser(c)
		if !ok {
			return
		}
		meta := map[string]any{
			"method": c.Request.Method,
			"path":   c.FullPath(),
			"status": status,
		}
		s.Store.AuditWithMeta(c.Request.Context(), user.OrgID, &user.ID, "api.write", c.Request.Method+" "+c.FullPath(), meta)
	}
}
