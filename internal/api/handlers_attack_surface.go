package api

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"

	"github.com/dvorinka/parcelot/internal/attacksurface"
	"github.com/dvorinka/parcelot/internal/egress"
	"github.com/dvorinka/parcelot/internal/store"
)

var orgAttackSurfaceLockers sync.Map

func lockerForOrg(orgID uuid.UUID) *attacksurface.TargetLocker {
	if existing, ok := orgAttackSurfaceLockers.Load(orgID); ok {
		return existing.(*attacksurface.TargetLocker)
	}
	created := attacksurface.NewTargetLocker()
	actual, _ := orgAttackSurfaceLockers.LoadOrStore(orgID, created)
	return actual.(*attacksurface.TargetLocker)
}

func (s *Server) getAttackSurfaceSettings(c *gin.Context) {
	user, _ := currentUser(c)
	rec, err := s.Store.GetAttackSurfaceSettings(c.Request.Context(), user.OrgID)
	if err != nil {
		s.internalError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"settings": rec, "modules": attacksurface.AllModules()})
}

type updateAttackSurfaceSettingsRequest struct {
	Enabled    bool   `json:"enabled"`
	KillSwitch bool   `json:"kill_switch"`
	UserAgent  string `json:"user_agent"`
}

func (s *Server) updateAttackSurfaceSettings(c *gin.Context) {
	user, _ := currentUser(c)
	var req updateAttackSurfaceSettingsRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		fail(c, http.StatusBadRequest, "invalid_body", "invalid attack-surface settings payload")
		return
	}
	rec, err := s.Store.UpsertAttackSurfaceSettings(c.Request.Context(), store.AttackSurfaceSettingsRecord{
		OrgID:      user.OrgID,
		Enabled:    req.Enabled,
		KillSwitch: req.KillSwitch,
		UserAgent:  req.UserAgent,
	})
	if err != nil {
		s.internalError(c, err)
		return
	}
	s.Store.AuditWithMeta(c.Request.Context(), user.OrgID, &user.ID, "attack_surface.settings.update", user.OrgID.String(), map[string]any{
		"enabled":     rec.Enabled,
		"kill_switch": rec.KillSwitch,
	})
	c.JSON(http.StatusOK, gin.H{"settings": rec, "modules": attacksurface.AllModules()})
}

func (s *Server) listAttackSurfaceScopes(c *gin.Context) {
	user, _ := currentUser(c)
	rows, err := s.Store.ListAttackSurfaceScopes(c.Request.Context(), user.OrgID)
	if err != nil {
		s.internalError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"scopes": rows})
}

type createAttackSurfaceScopeRequest struct {
	Target       string     `json:"target"`
	TargetType   string     `json:"target_type"`
	ExpiresAt    *time.Time `json:"expires_at,omitempty"`
	RateLimitRPM int        `json:"rate_limit_rpm"`
}

func (s *Server) createAttackSurfaceScope(c *gin.Context) {
	user, _ := currentUser(c)
	var req createAttackSurfaceScopeRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		fail(c, http.StatusBadRequest, "invalid_body", "invalid scope payload")
		return
	}
	target := strings.TrimSpace(req.Target)
	tt := strings.ToLower(strings.TrimSpace(req.TargetType))
	if target == "" || (tt != "domain" && tt != "url") {
		fail(c, http.StatusBadRequest, "invalid_scope", "target and target_type (domain or url) are required")
		return
	}
	if tt == "url" {
		u, err := url.Parse(target)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			fail(c, http.StatusBadRequest, "invalid_url", "url target must include http or https scheme and host")
			return
		}
	}
	exp := time.Now().UTC().Add(30 * 24 * time.Hour)
	if req.ExpiresAt != nil && !req.ExpiresAt.IsZero() {
		exp = req.ExpiresAt.UTC()
	}
	rpm := req.RateLimitRPM
	if rpm <= 0 {
		rpm = 30
	}
	if rpm > 600 {
		rpm = 600
	}
	tokenBytes := make([]byte, 16)
	_, _ = rand.Read(tokenBytes)
	token := "parcelot-verify=" + hex.EncodeToString(tokenBytes)

	rec, err := s.Store.CreateAttackSurfaceScope(c.Request.Context(), store.AttackSurfaceScopeRecord{
		OrgID:             user.OrgID,
		Target:            target,
		TargetType:        tt,
		Verified:          false,
		VerificationToken: token,
		ExpiresAt:         exp,
		RateLimitRPM:      rpm,
		CreatedBy:         &user.ID,
	})
	if err != nil {
		s.internalError(c, err)
		return
	}
	s.Store.AuditWithMeta(c.Request.Context(), user.OrgID, &user.ID, "attack_surface.scope.create", rec.ID.String(), map[string]any{
		"target":      rec.Target,
		"target_type": rec.TargetType,
		"expires_at":  rec.ExpiresAt,
	})
	c.JSON(http.StatusCreated, gin.H{"scope": rec})
}

type verifyAttackSurfaceScopeRequest struct {
	ExpiresAt *time.Time `json:"expires_at,omitempty"`
}

func (s *Server) verifyAttackSurfaceScope(c *gin.Context) {
	user, _ := currentUser(c)
	id, err := uuid.Parse(c.Param("id"))
	if err != nil {
		fail(c, http.StatusBadRequest, "invalid_id", "scope id must be a uuid")
		return
	}
	var req verifyAttackSurfaceScopeRequest
	_ = c.ShouldBindJSON(&req)
	rec, err := s.Store.VerifyAttackSurfaceScope(c.Request.Context(), user.OrgID, id, req.ExpiresAt)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			fail(c, http.StatusNotFound, "not_found", "scope not found")
			return
		}
		s.internalError(c, err)
		return
	}
	s.Store.AuditWithMeta(c.Request.Context(), user.OrgID, &user.ID, "attack_surface.scope.verify", rec.ID.String(), map[string]any{
		"target":     rec.Target,
		"expires_at": rec.ExpiresAt,
	})
	c.JSON(http.StatusOK, gin.H{"scope": rec})
}

func (s *Server) deleteAttackSurfaceScope(c *gin.Context) {
	user, _ := currentUser(c)
	id, err := uuid.Parse(c.Param("id"))
	if err != nil {
		fail(c, http.StatusBadRequest, "invalid_id", "scope id must be a uuid")
		return
	}
	if err := s.Store.DeleteAttackSurfaceScope(c.Request.Context(), user.OrgID, id); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			fail(c, http.StatusNotFound, "not_found", "scope not found")
			return
		}
		s.internalError(c, err)
		return
	}
	s.Store.Audit(c.Request.Context(), user.OrgID, &user.ID, "attack_surface.scope.delete", id.String())
	c.Status(http.StatusNoContent)
}

type runAttackSurfaceScanRequest struct {
	ScopeID string   `json:"scope_id"`
	Target  string   `json:"target"`
	Modules []string `json:"modules"`
}

func (s *Server) runAttackSurfaceScan(c *gin.Context) {
	user, _ := currentUser(c)
	var req runAttackSurfaceScanRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		fail(c, http.StatusBadRequest, "invalid_body", "invalid scan request payload")
		return
	}
	scopeID, err := uuid.Parse(strings.TrimSpace(req.ScopeID))
	if err != nil {
		fail(c, http.StatusBadRequest, "invalid_scope_id", "scope_id must be a uuid")
		return
	}
	ctx := c.Request.Context()
	settingsRec, err := s.Store.GetAttackSurfaceSettings(ctx, user.OrgID)
	if err != nil {
		s.internalError(c, err)
		return
	}
	scopeRec, err := s.Store.GetAttackSurfaceScope(ctx, user.OrgID, scopeID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			fail(c, http.StatusNotFound, "not_found", "scope not found")
			return
		}
		s.internalError(c, err)
		return
	}
	target := strings.TrimSpace(req.Target)
	if target == "" {
		target = scopeRec.Target
	}
	now := time.Now().UTC()
	settings := attacksurface.Settings{
		Enabled:    settingsRec.Enabled,
		KillSwitch: settingsRec.KillSwitch,
		UserAgent:  settingsRec.UserAgent,
	}
	scope := attacksurface.Scope{
		ID:         scopeRec.ID.String(),
		Target:     scopeRec.Target,
		TargetType: scopeRec.TargetType,
		Verified:   scopeRec.Verified,
		ExpiresAt:  scopeRec.ExpiresAt,
		RateRPM:    scopeRec.RateLimitRPM,
	}
	if err := attacksurface.VerifyScope(target, scope, settings, now); err != nil {
		s.Store.AuditWithMeta(ctx, user.OrgID, &user.ID, "attack_surface.scan.denied", scopeRec.ID.String(), map[string]any{
			"target": target,
			"reason": err.Error(),
		})
		switch {
		case errors.Is(err, attacksurface.ErrKillSwitchActive):
			fail(c, http.StatusConflict, "attack_surface_kill_switch", err.Error())
		case errors.Is(err, attacksurface.ErrDisabled):
			fail(c, http.StatusForbidden, "attack_surface_disabled", err.Error())
		case errors.Is(err, attacksurface.ErrScopeUnverified):
			fail(c, http.StatusForbidden, "scope_unverified", err.Error())
		case errors.Is(err, attacksurface.ErrScopeExpired):
			fail(c, http.StatusForbidden, "scope_expired", err.Error())
		default:
			fail(c, http.StatusForbidden, "out_of_scope", err.Error())
		}
		return
	}

	release, err := lockerForOrg(user.OrgID).Acquire(target, scopeRec.RateLimitRPM, now)
	if err != nil {
		s.Store.AuditWithMeta(ctx, user.OrgID, &user.ID, "attack_surface.scan.throttled", scopeRec.ID.String(), map[string]any{
			"target": target,
			"reason": err.Error(),
		})
		if errors.Is(err, attacksurface.ErrTargetLocked) {
			fail(c, http.StatusConflict, "target_locked", err.Error())
			return
		}
		fail(c, http.StatusTooManyRequests, "rate_limited", err.Error())
		return
	}
	defer release()

	allowedMods := map[string]bool{}
	for _, m := range attacksurface.AllModules() {
		allowedMods[m] = true
	}
	mods := make([]string, 0, len(req.Modules))
	for _, m := range req.Modules {
		clean := strings.TrimSpace(m)
		if clean == "" {
			continue
		}
		if !allowedMods[clean] {
			fail(c, http.StatusBadRequest, "invalid_module", fmt.Sprintf("unknown attack-surface module %q", clean))
			return
		}
		mods = append(mods, clean)
	}

	wantHost := targetHostname(scopeRec.Target)
	client := &http.Client{
		Timeout:   5 * time.Second,
		Transport: egress.WrapTransport(&http.Transport{}),
		CheckRedirect: func(r *http.Request, via []*http.Request) error {
			if len(via) >= 3 {
				return errors.New("too many redirects")
			}
			if !strings.EqualFold(r.URL.Hostname(), wantHost) {
				return fmt.Errorf("redirect to out-of-scope host %q blocked", r.URL.Hostname())
			}
			return nil
		},
	}

	res := attacksurface.RunChecks(ctx, target, mods, attacksurface.RunOptions{
		Client:    client,
		UserAgent: settingsRec.UserAgent,
		Now:       now,
	})
	findingsJSON, err := json.Marshal(res.Findings)
	if err != nil {
		s.internalError(c, err)
		return
	}
	saved, err := s.Store.CreateAttackSurfaceScan(ctx, store.AttackSurfaceScanRecord{
		OrgID:          user.OrgID,
		ScopeID:        scopeRec.ID,
		Target:         res.Target,
		Modules:        res.Modules,
		Status:         "succeeded",
		Findings:       findingsJSON,
		ReportMarkdown: res.ReportMarkdown,
		FindingCount:   len(res.Findings),
		StartedAt:      res.StartedAt,
		FinishedAt:     res.FinishedAt,
		CreatedBy:      &user.ID,
	})
	if err != nil {
		s.internalError(c, err)
		return
	}
	s.Store.AuditWithMeta(ctx, user.OrgID, &user.ID, "attack_surface.scan.complete", saved.ID.String(), map[string]any{
		"scope_id":      scopeRec.ID.String(),
		"target":        saved.Target,
		"finding_count": saved.FindingCount,
	})
	c.JSON(http.StatusCreated, gin.H{"scan": saved})
}

func targetHostname(raw string) string {
	t := strings.TrimSpace(raw)
	if u, err := url.Parse(t); err == nil && u.Hostname() != "" {
		return strings.ToLower(u.Hostname())
	}
	return strings.ToLower(strings.TrimSuffix(t, "."))
}

func (s *Server) listAttackSurfaceScans(c *gin.Context) {
	user, _ := currentUser(c)
	limit := 50
	if raw := strings.TrimSpace(c.Query("limit")); raw != "" {
		if n, err := strconv.Atoi(raw); err == nil && n > 0 && n <= 200 {
			limit = n
		}
	}
	rows, err := s.Store.ListAttackSurfaceScans(c.Request.Context(), user.OrgID, limit)
	if err != nil {
		s.internalError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"scans": rows})
}

func (s *Server) getAttackSurfaceScan(c *gin.Context) {
	user, _ := currentUser(c)
	id, err := uuid.Parse(c.Param("id"))
	if err != nil {
		fail(c, http.StatusBadRequest, "invalid_id", "scan id must be a uuid")
		return
	}
	rec, err := s.Store.GetAttackSurfaceScan(c.Request.Context(), user.OrgID, id)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			fail(c, http.StatusNotFound, "not_found", "scan not found")
			return
		}
		s.internalError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"scan": rec})
}
