package api

import (
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"

	"github.com/dvorinka/parcelot/internal/auth"
	"github.com/dvorinka/parcelot/internal/store"
)

const (
	maxAuthBodyBytes = 16 << 10
	maxTokenNameLen  = 120
	maxTokenDays     = 365
)

type loginRequest struct {
	Email    string `json:"email"`
	Password string `json:"password"`
}

type tokenMintRequest struct {
	Email    string   `json:"email"`
	Password string   `json:"password"`
	Name     string   `json:"name"`
	Days     int      `json:"days"`
	Scopes   []string `json:"scopes"`
}

type cliTokenRequest struct {
	Email    string `json:"email"`
	Password string `json:"password"`
	Name     string `json:"name"`
	Days     int    `json:"days"`
}

func loginLimitKey(c *gin.Context, email string) string {
	return c.ClientIP() + "|" + email
}

// authenticatePassword performs bounded credential checking with uniform error
// responses. Unknown emails still pay the Argon2id verification cost.
func (s *Server) authenticatePassword(c *gin.Context, rawEmail, password string) (store.User, bool) {
	email := strings.ToLower(strings.TrimSpace(rawEmail))
	key := loginLimitKey(c, email)
	if s.limiter != nil && !s.limiter.allow(key) {
		fail(c, http.StatusTooManyRequests, "rate_limited", "too many login attempts; try again later")
		return store.User{}, false
	}
	reject := func() (store.User, bool) {
		if s.limiter != nil {
			s.limiter.record(key)
		}
		fail(c, http.StatusUnauthorized, "invalid_credentials", "email or password is incorrect")
		return store.User{}, false
	}
	if len(password) > auth.MaxPasswordBytes {
		return reject()
	}
	user, err := s.Store.UserByEmail(c.Request.Context(), email)
	if err != nil {
		if !errors.Is(err, store.ErrNotFound) {
			s.internalError(c, err)
			return store.User{}, false
		}
		_ = auth.VerifyDummyPassword(password)
		return reject()
	}
	if !auth.VerifyPassword(user.PasswordHash, password) {
		return reject()
	}
	if deactivated, err := s.Store.UserDeactivated(c.Request.Context(), user.ID); err != nil {
		s.internalError(c, err)
		return store.User{}, false
	} else if deactivated {
		return reject()
	}
	if s.limiter != nil {
		s.limiter.reset(key)
	}
	return user, true
}

func validateTokenDays(days int) bool {
	return days >= 0 && days <= maxTokenDays
}

func tokenExpiry(days int) *time.Time {
	if days <= 0 {
		return nil
	}
	expires := time.Now().Add(time.Duration(days) * 24 * time.Hour)
	return &expires
}

func (s *Server) setSessionCookie(c *gin.Context, value string, maxAge int) {
	c.SetSameSite(http.SameSiteLaxMode)
	c.SetCookie(auth.SessionCookie, value, maxAge, "/", "", s.Cfg.Env == "production", true)
}

func (s *Server) login(c *gin.Context) {
	c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, maxAuthBodyBytes)
	var req loginRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		fail(c, http.StatusBadRequest, "invalid_body", "email and password are required")
		return
	}
	user, ok := s.authenticatePassword(c, req.Email, req.Password)
	if !ok {
		return
	}
	token, hash, err := auth.NewToken("")
	if err != nil {
		s.internalError(c, err)
		return
	}
	expires := time.Now().Add(s.Cfg.SessionTTL)
	if err := s.Store.CreateSession(c.Request.Context(), user.ID, hash, expires); err != nil {
		s.internalError(c, err)
		return
	}
	s.setSessionCookie(c, token, int(s.Cfg.SessionTTL.Seconds()))
	s.Store.Audit(c.Request.Context(), user.OrgID, &user.ID, "auth.login", user.Email)
	c.JSON(http.StatusOK, gin.H{"user": user, "expires_at": expires})
}

func (s *Server) logout(c *gin.Context) {
	if token, err := c.Cookie(auth.SessionCookie); err == nil && token != "" {
		_ = s.Store.DeleteSession(c.Request.Context(), auth.HashToken(token))
	}
	s.setSessionCookie(c, "", -1)
	c.Status(http.StatusNoContent)
}

func (s *Server) me(c *gin.Context) {
	user, _ := currentUser(c)
	c.JSON(http.StatusOK, gin.H{"user": user})
}

// cliToken mints an API token through password authentication for the CLI.
// Admin scope is added only for organisation admin/owner accounts.
func (s *Server) cliToken(c *gin.Context) {
	c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, maxAuthBodyBytes)
	var req cliTokenRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		fail(c, http.StatusBadRequest, "invalid_body", "email and password are required")
		return
	}
	if !validateTokenDays(req.Days) {
		fail(c, http.StatusBadRequest, "invalid_body", "days must be between 0 and 365")
		return
	}
	user, ok := s.authenticatePassword(c, req.Email, req.Password)
	if !ok {
		return
	}
	name := strings.TrimSpace(req.Name)
	if name == "" {
		name = "parcelot-cli"
	}
	if len(name) > maxTokenNameLen {
		name = name[:maxTokenNameLen]
	}
	scopes := []string{"read", "write"}
	if roleRank(user.Role) >= roleRank("admin") {
		scopes = append(scopes, "admin")
	}
	s.mintToken(c, user, name, scopes, tokenExpiry(req.Days), http.StatusCreated)
}

func validTokenScope(scope string) bool {
	switch scope {
	case "read", "write", "admin", "agent:write":
		return true
	default:
		return false
	}
}

func (s *Server) createToken(c *gin.Context) {
	c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, maxAuthBodyBytes)
	user, _ := currentUser(c)
	var req tokenMintRequest
	if err := c.ShouldBindJSON(&req); err != nil || strings.TrimSpace(req.Name) == "" {
		fail(c, http.StatusBadRequest, "invalid_body", "token name is required")
		return
	}
	name := strings.TrimSpace(req.Name)
	if len(name) > maxTokenNameLen {
		fail(c, http.StatusBadRequest, "invalid_body", "token name must be at most 120 characters")
		return
	}
	if !validateTokenDays(req.Days) {
		fail(c, http.StatusBadRequest, "invalid_body", "days must be between 0 and 365")
		return
	}
	scopes := req.Scopes
	if len(scopes) == 0 {
		scopes = []string{"read"}
	}
	for _, scope := range scopes {
		if !validTokenScope(scope) {
			fail(c, http.StatusBadRequest, "invalid_scope", "scopes must be read, write, admin or agent:write")
			return
		}
		if scope == "admin" && roleRank(user.Role) < roleRank("admin") {
			fail(c, http.StatusForbidden, "forbidden", "non-admin users cannot mint tokens with the admin scope")
			return
		}
	}
	if c.GetString(ctxAuthKind) == authKindAPIToken {
		granted := make(map[string]bool)
		for _, scope := range tokenScopes(c) {
			granted[scope] = true
		}
		for _, scope := range scopes {
			if !granted[scope] {
				fail(c, http.StatusForbidden, "scope_escalation", "API tokens cannot mint scopes they do not hold")
				return
			}
		}
	}
	s.mintToken(c, user, name, scopes, tokenExpiry(req.Days), http.StatusCreated)
}

func (s *Server) mintToken(c *gin.Context, user store.User, name string, scopes []string, expires *time.Time, status int) {
	token, hash, err := auth.NewToken(auth.APIPrefix)
	if err != nil {
		s.internalError(c, err)
		return
	}
	record, err := s.Store.CreateAPIToken(c.Request.Context(), user.ID, name, auth.TokenPrefix(token), hash, scopes, expires)
	if err != nil {
		s.internalError(c, err)
		return
	}
	s.Store.Audit(c.Request.Context(), user.OrgID, &user.ID, "token.create", name)
	c.JSON(status, gin.H{"token": token, "record": record})
}

func (s *Server) listTokens(c *gin.Context) {
	user, _ := currentUser(c)
	tokens, err := s.Store.ListAPITokens(c.Request.Context(), user.ID)
	if err != nil {
		s.internalError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"tokens": tokens})
}

func (s *Server) revokeToken(c *gin.Context) {
	user, _ := currentUser(c)
	id, err := uuid.Parse(c.Param("id"))
	if err != nil {
		fail(c, http.StatusBadRequest, "invalid_id", "token id must be a uuid")
		return
	}
	if err := s.Store.RevokeAPIToken(c.Request.Context(), user.ID, id); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			fail(c, http.StatusNotFound, "not_found", "token not found")
			return
		}
		s.internalError(c, err)
		return
	}
	s.Store.Audit(c.Request.Context(), user.OrgID, &user.ID, "token.revoke", id.String())
	c.Status(http.StatusNoContent)
}
