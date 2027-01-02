package api

import (
	"errors"
	"net/http"
	"net/netip"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"

	"github.com/dvorinka/parcelot/internal/reports"
	"github.com/dvorinka/parcelot/internal/store"
)

func (s *Server) securityTxt(c *gin.Context) {
	contact := "https://github.com/Dvorinka/parcelot/security/advisories/new"
	if s.Cfg != nil && strings.TrimSpace(s.Cfg.SecurityContact) != "" {
		contact = strings.TrimSpace(s.Cfg.SecurityContact)
	}
	expires := time.Now().UTC().AddDate(1, 0, 0).Format(time.RFC3339)
	body := "Contact: " + contact + "\nExpires: " + expires + "\nPreferred-Languages: en\nPolicy: https://github.com/Dvorinka/parcelot/blob/main/SECURITY.md\n"
	c.Data(http.StatusOK, "text/plain; charset=utf-8", []byte(body))
}

func (s *Server) enforceOrgAccessPolicy() gin.HandlerFunc {
	return func(c *gin.Context) {
		user, ok := currentUser(c)
		if !ok || user.OrgID == uuid.Nil {
			c.Next()
			return
		}
		pol, err := s.Store.GetOrgAccessPolicy(c.Request.Context(), user.OrgID)
		if err != nil || len(pol.AllowedCIDRs) == 0 {
			c.Next()
			return
		}
		addr, parseErr := netip.ParseAddr(strings.TrimSpace(c.ClientIP()))
		if parseErr == nil {
			for _, raw := range pol.AllowedCIDRs {
				if pfx, err := netip.ParsePrefix(strings.TrimSpace(raw)); err == nil && pfx.Contains(addr) {
					c.Next()
					return
				}
			}
		}
		s.Store.AuditWithMeta(c.Request.Context(), user.OrgID, &user.ID, "iam.ip_denied", c.ClientIP(), map[string]any{"path": c.FullPath()})
		fail(c, http.StatusForbidden, "ip_not_allowed", "client IP is outside organization allowed_cidrs")
		c.Abort()
	}
}

func (s *Server) listLegalHolds(c *gin.Context) {
	user, _ := currentUser(c)
	holds, err := s.Store.ListLegalHolds(c.Request.Context(), user.OrgID)
	if err != nil {
		s.internalError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"legal_holds": holds})
}

func (s *Server) createLegalHold(c *gin.Context) {
	user, _ := currentUser(c)
	var req struct {
		Name   string `json:"name"`
		Reason string `json:"reason"`
		Scope  string `json:"scope"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		fail(c, http.StatusBadRequest, "invalid_json", "invalid legal hold payload")
		return
	}
	name := strings.TrimSpace(req.Name)
	if name == "" || len(name) > 120 {
		fail(c, http.StatusBadRequest, "invalid_name", "name must be 1..120 characters")
		return
	}
	scope := strings.ToLower(strings.TrimSpace(req.Scope))
	if scope == "" {
		scope = "all"
	}
	switch scope {
	case "all", "audit", "scans", "evidence":
	default:
		fail(c, http.StatusBadRequest, "invalid_scope", "scope must be all, audit, scans, or evidence")
		return
	}
	hold, err := s.Store.CreateLegalHold(c.Request.Context(), user.OrgID, &user.ID, name, strings.TrimSpace(req.Reason), scope)
	if err != nil {
		s.internalError(c, err)
		return
	}
	s.Store.AuditWithMeta(c.Request.Context(), user.OrgID, &user.ID, "retention.legal_hold_created", hold.ID.String(), map[string]any{"scope": hold.Scope, "name": hold.Name})
	c.JSON(http.StatusCreated, gin.H{"legal_hold": hold})
}

func (s *Server) releaseLegalHold(c *gin.Context) {
	user, _ := currentUser(c)
	id, err := uuid.Parse(c.Param("id"))
	if err != nil {
		fail(c, http.StatusBadRequest, "invalid_id", "legal hold id must be a uuid")
		return
	}
	hold, err := s.Store.ReleaseLegalHold(c.Request.Context(), user.OrgID, id, &user.ID)
	if errors.Is(err, store.ErrNotFound) {
		fail(c, http.StatusNotFound, "not_found", "active legal hold not found")
		return
	}
	if err != nil {
		s.internalError(c, err)
		return
	}
	s.Store.AuditWithMeta(c.Request.Context(), user.OrgID, &user.ID, "retention.legal_hold_released", hold.ID.String(), map[string]any{"scope": hold.Scope})
	c.JSON(http.StatusOK, gin.H{"legal_hold": hold})
}

func (s *Server) runRetentionPrune(c *gin.Context) {
	user, _ := currentUser(c)
	var req struct {
		RetentionDays int   `json:"retention_days"`
		DryRun        *bool `json:"dry_run"`
	}
	_ = c.ShouldBindJSON(&req)
	days := req.RetentionDays
	if days == 0 && s.Cfg != nil {
		days = s.Cfg.RetentionDays
	}
	if days <= 0 {
		days = 365
	}
	dryRun := true
	if req.DryRun != nil {
		dryRun = *req.DryRun
	}
	run, err := s.Store.PruneExpiredHistory(c.Request.Context(), user.OrgID, &user.ID, days, dryRun)
	if err != nil {
		s.internalError(c, err)
		return
	}
	s.Store.AuditWithMeta(c.Request.Context(), user.OrgID, &user.ID, "retention.prune", run.ID.String(), map[string]any{
		"dry_run": run.DryRun, "retention_days": run.RetentionDays, "skipped_legal_hold": run.SkippedDueToLegalHold,
	})
	c.JSON(http.StatusOK, gin.H{"run": run})
}

func (s *Server) listCustomRoles(c *gin.Context) {
	user, _ := currentUser(c)
	roles, err := s.Store.ListCustomRoles(c.Request.Context(), user.OrgID)
	if err != nil {
		s.internalError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"roles": roles})
}

func (s *Server) upsertCustomRole(c *gin.Context) {
	user, _ := currentUser(c)
	var req struct {
		Name        string   `json:"name"`
		Description string   `json:"description"`
		Permissions []string `json:"permissions"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		fail(c, http.StatusBadRequest, "invalid_json", "invalid role payload")
		return
	}
	name := strings.TrimSpace(req.Name)
	if name == "" || len(name) > 80 {
		fail(c, http.StatusBadRequest, "invalid_name", "role name must be 1..80 characters")
		return
	}
	for _, perm := range req.Permissions {
		if !store.AllowedCustomRolePermissions[perm] {
			fail(c, http.StatusBadRequest, "invalid_permission", "unsupported permission: "+perm)
			return
		}
	}
	role, err := s.Store.UpsertCustomRole(c.Request.Context(), user.OrgID, &user.ID, name, strings.TrimSpace(req.Description), req.Permissions)
	if err != nil {
		s.internalError(c, err)
		return
	}
	s.Store.AuditWithMeta(c.Request.Context(), user.OrgID, &user.ID, "iam.custom_role_upserted", role.ID.String(), map[string]any{"name": role.Name, "permissions": role.Permissions})
	c.JSON(http.StatusOK, gin.H{"role": role})
}

func (s *Server) deleteCustomRole(c *gin.Context) {
	user, _ := currentUser(c)
	id, err := uuid.Parse(c.Param("id"))
	if err != nil {
		fail(c, http.StatusBadRequest, "invalid_id", "role id must be a uuid")
		return
	}
	if err := s.Store.DeleteCustomRole(c.Request.Context(), user.OrgID, id); errors.Is(err, store.ErrNotFound) {
		fail(c, http.StatusNotFound, "not_found", "custom role not found")
		return
	} else if err != nil {
		s.internalError(c, err)
		return
	}
	s.Store.AuditWithMeta(c.Request.Context(), user.OrgID, &user.ID, "iam.custom_role_deleted", id.String(), map[string]any{})
	c.JSON(http.StatusOK, gin.H{"deleted": true})
}

func (s *Server) getOrgAccessPolicy(c *gin.Context) {
	user, _ := currentUser(c)
	pol, err := s.Store.GetOrgAccessPolicy(c.Request.Context(), user.OrgID)
	if err != nil {
		s.internalError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"policy": pol})
}

func (s *Server) putOrgAccessPolicy(c *gin.Context) {
	user, _ := currentUser(c)
	var req store.OrgAccessPolicy
	if err := c.ShouldBindJSON(&req); err != nil {
		fail(c, http.StatusBadRequest, "invalid_json", "invalid access policy payload")
		return
	}
	for _, raw := range req.AllowedCIDRs {
		if _, err := netip.ParsePrefix(strings.TrimSpace(raw)); err != nil {
			fail(c, http.StatusBadRequest, "invalid_cidr", "invalid CIDR prefix: "+raw)
			return
		}
	}
	if req.MaxSessionHours < 1 || req.MaxSessionHours > 720 {
		fail(c, http.StatusBadRequest, "invalid_session_hours", "max_session_hours must be 1..720")
		return
	}
	if req.APIRateLimitRPM < 0 || req.APIRateLimitRPM > 100000 {
		fail(c, http.StatusBadRequest, "invalid_rate_limit", "api_rate_limit_rpm must be 0..100000")
		return
	}
	pol, err := s.Store.UpsertOrgAccessPolicy(c.Request.Context(), user.OrgID, &user.ID, req)
	if err != nil {
		s.internalError(c, err)
		return
	}
	s.Store.AuditWithMeta(c.Request.Context(), user.OrgID, &user.ID, "iam.access_policy_updated", user.OrgID.String(), map[string]any{
		"allowed_cidrs": len(pol.AllowedCIDRs), "max_session_hours": pol.MaxSessionHours, "api_rate_limit_rpm": pol.APIRateLimitRPM,
	})
	c.JSON(http.StatusOK, gin.H{"policy": pol})
}

func (s *Server) generateEvidencePack(c *gin.Context) {
	user, _ := currentUser(c)
	var req struct {
		Profile string `json:"profile"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		fail(c, http.StatusBadRequest, "invalid_json", "invalid evidence pack payload")
		return
	}
	ctx := c.Request.Context()
	counts, err := s.Store.Counts(ctx, user.OrgID)
	if err != nil {
		s.internalError(c, err)
		return
	}
	port, err := s.Store.PortfolioReport(ctx, user.OrgID)
	if err != nil {
		s.internalError(c, err)
		return
	}
	_, auditTotal, err := s.Store.AuditEvents(ctx, user.OrgID, store.AuditFilter{Limit: 1})
	if err != nil {
		s.internalError(c, err)
		return
	}
	holds, err := s.Store.ListLegalHolds(ctx, user.OrgID)
	if err != nil {
		s.internalError(c, err)
		return
	}
	activeHolds := 0
	for _, h := range holds {
		if h.Active {
			activeHolds++
		}
	}
	_, cbomErr := s.Store.LatestCryptoSnapshot(ctx, user.OrgID, nil)
	facts := reports.EvidencePackFacts{
		OrgID:                 user.OrgID.String(),
		ProjectsCount:         counts["projects"],
		ScanRunsCount:         counts["scan_requests"],
		SBOMsCount:            counts["sbom_exports"],
		FindingsTotal:         port.Summary.TotalFindings,
		FindingsCritical:      port.Summary.CriticalFindings,
		AssessmentsCount:      port.Summary.ActiveAssessments,
		AuditEventsCount:      auditTotal,
		ActiveLegalHolds:      activeHolds,
		HasCBOMSnapshot:       cbomErr == nil,
		IntelligenceSnapshots: []string{},
	}
	pack, err := reports.BuildEvidencePack(req.Profile, facts, time.Now().UTC(), nil)
	if err != nil {
		fail(c, http.StatusBadRequest, "invalid_profile", err.Error())
		return
	}
	s.Store.AuditWithMeta(ctx, user.OrgID, &user.ID, "compliance.evidence_pack_generated", pack.DigestSHA256[:16], map[string]any{"profile": pack.Profile})
	c.JSON(http.StatusOK, gin.H{"evidence_pack": pack})
}
