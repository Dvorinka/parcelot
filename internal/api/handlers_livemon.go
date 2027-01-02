package api

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"

	"github.com/dvorinka/parcelot/internal/livemon"
	"github.com/dvorinka/parcelot/internal/store"
)

func randomHex(n int) string {
	b := make([]byte, n)
	_, _ = io.ReadFull(rand.Reader, b)
	return hex.EncodeToString(b)
}

func (s *Server) listLiveAssets(c *gin.Context) {
	user, _ := currentUser(c)
	assets, err := s.Store.ListMonitoredAssets(c.Request.Context(), user.OrgID)
	if err != nil {
		s.internalError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"assets": assets})
}

func (s *Server) createLiveAsset(c *gin.Context) {
	user, _ := currentUser(c)
	var req struct {
		ProjectID string `json:"project_id,omitempty"`
		Kind      string `json:"kind"`
		Value     string `json:"value"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		fail(c, http.StatusBadRequest, "invalid_json", "invalid asset payload")
		return
	}
	kind := strings.ToLower(strings.TrimSpace(req.Kind))
	switch kind {
	case "domain", "mail_domain", "endpoint", "ip", "certificate", "deployment", "sensor":
	default:
		fail(c, http.StatusBadRequest, "invalid_kind", "unsupported asset kind")
		return
	}
	val := strings.TrimSpace(req.Value)
	if val == "" || len(val) > 255 {
		fail(c, http.StatusBadRequest, "invalid_value", "asset value must be 1..255 characters")
		return
	}
	var projID *uuid.UUID
	if raw := strings.TrimSpace(req.ProjectID); raw != "" {
		id, err := uuid.Parse(raw)
		if err != nil {
			fail(c, http.StatusBadRequest, "invalid_project_id", "project_id must be a uuid")
			return
		}
		projID = &id
	}
	token := "parcelot-verify=" + randomHex(12)
	asset, err := s.Store.UpsertMonitoredAsset(c.Request.Context(), user.OrgID, projID, kind, val, "dns_txt", token)
	if err != nil {
		s.internalError(c, err)
		return
	}
	s.Store.AuditWithMeta(c.Request.Context(), user.OrgID, &user.ID, "live.asset_created", asset.ID.String(), map[string]any{"kind": asset.Kind, "value": asset.Value})
	c.JSON(http.StatusCreated, gin.H{"asset": asset})
}

func (s *Server) verifyLiveAsset(c *gin.Context) {
	user, _ := currentUser(c)
	id, err := uuid.Parse(c.Param("id"))
	if err != nil {
		fail(c, http.StatusBadRequest, "invalid_id", "asset id must be a uuid")
		return
	}
	var req struct {
		Method string `json:"method"`
	}
	_ = c.ShouldBindJSON(&req)
	method := strings.TrimSpace(req.Method)
	if method == "" {
		method = "signed_allowlist"
	}
	asset, err := s.Store.VerifyMonitoredAsset(c.Request.Context(), user.OrgID, id, user.ID, method, time.Now().UTC().Add(90*24*time.Hour))
	if errors.Is(err, store.ErrNotFound) {
		fail(c, http.StatusNotFound, "not_found", "asset not found")
		return
	}
	if err != nil {
		s.internalError(c, err)
		return
	}
	s.Store.AuditWithMeta(c.Request.Context(), user.OrgID, &user.ID, "live.asset_verified", asset.ID.String(), map[string]any{"method": method, "value": asset.Value})
	c.JSON(http.StatusOK, gin.H{"asset": asset})
}

// checkLiveAsset refuses unverified or expired assets fail-closed (P29-10).
func (s *Server) checkLiveAsset(c *gin.Context) {
	user, _ := currentUser(c)
	id, err := uuid.Parse(c.Param("id"))
	if err != nil {
		fail(c, http.StatusBadRequest, "invalid_id", "asset id must be a uuid")
		return
	}
	asset, err := s.Store.GetMonitoredAsset(c.Request.Context(), user.OrgID, id)
	if errors.Is(err, store.ErrNotFound) {
		fail(c, http.StatusNotFound, "not_found", "asset not found")
		return
	}
	if err != nil {
		s.internalError(c, err)
		return
	}
	if !asset.Verified || (asset.ExpiresAt != nil && asset.ExpiresAt.Before(time.Now().UTC())) {
		s.Store.AuditWithMeta(c.Request.Context(), user.OrgID, &user.ID, "live.check_refused_unverified", asset.ID.String(), map[string]any{"value": asset.Value})
		fail(c, http.StatusForbidden, "asset_unverified", "ownership verification is required and non-expired before live checks run")
		return
	}
	var req struct {
		CheckKind string                `json:"check_kind"` // email | dns | live_app
		Email     *livemon.EmailRecords `json:"email,omitempty"`
		DNS       map[string]string     `json:"dns,omitempty"`
		PrevDNS   map[string]string     `json:"prev_dns,omitempty"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		fail(c, http.StatusBadRequest, "invalid_json", "invalid check payload")
		return
	}
	kind := strings.ToLower(strings.TrimSpace(req.CheckKind))
	var findings []livemon.Finding
	var drift any
	snap := map[string]any{"asset": asset.Value}
	switch kind {
	case "email":
		rec := livemon.EmailRecords{Domain: asset.Value}
		if req.Email != nil {
			rec = *req.Email
			if rec.Domain == "" {
				rec.Domain = asset.Value
			}
		}
		findings = livemon.EvaluateEmail(rec)
		snap["spf"] = rec.SPF
		snap["dmarc"] = rec.DMARC
	case "dns":
		var changes []livemon.DNSChange
		findings, changes = livemon.EvaluateDNS(asset.Value, req.DNS, req.PrevDNS)
		drift = changes
		snap["records"] = req.DNS
	case "live_app":
		target := asset.Value
		if !strings.HasPrefix(target, "http://") && !strings.HasPrefix(target, "https://") {
			target = "https://" + target
		}
		res, err := livemon.CheckLiveApp(c.Request.Context(), target, time.Now().UTC())
		if err != nil {
			fail(c, http.StatusBadGateway, "check_failed", err.Error())
			return
		}
		findings = res.Findings
		snap["tls_version"] = res.TLSVersion
		snap["hybrid_pqc_tls"] = res.HybridPQCTLS
		snap["status_code"] = res.StatusCode
	default:
		fail(c, http.StatusBadRequest, "invalid_check_kind", "check_kind must be email, dns, or live_app")
		return
	}
	status := "ok"
	if len(findings) > 0 {
		status = "drift"
	}
	obs, err := s.Store.RecordAssetObservation(c.Request.Context(), user.OrgID, asset.ID, kind, status, "check completed", findings, snap, drift)
	if err != nil {
		s.internalError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"observation": obs, "findings": findings})
}

func (s *Server) listAssetObservations(c *gin.Context) {
	user, _ := currentUser(c)
	id, err := uuid.Parse(c.Param("id"))
	if err != nil {
		fail(c, http.StatusBadRequest, "invalid_id", "asset id must be a uuid")
		return
	}
	rows, err := s.Store.ListAssetObservations(c.Request.Context(), user.OrgID, id, parseBoundedLimit(c.Query("limit"), 25, 1, 100))
	if err != nil {
		s.internalError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"observations": rows})
}

func (s *Server) ingestDMARCReportHandler(c *gin.Context) {
	sum, err := livemon.ParseDMARCReport(c.Request.Body)
	if err != nil {
		fail(c, http.StatusBadRequest, "invalid_dmarc", err.Error())
		return
	}
	c.JSON(http.StatusOK, gin.H{"summary": sum})
}

func (s *Server) ingestSecurityLogsHandler(c *gin.Context) {
	var req struct {
		Lines []string `json:"lines"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		fail(c, http.StatusBadRequest, "invalid_json", "invalid log ingest payload")
		return
	}
	events := livemon.NormalizeLogs(req.Lines)
	c.JSON(http.StatusOK, gin.H{"events": events, "count": len(events)})
}

func (s *Server) listSensors(c *gin.Context) {
	user, _ := currentUser(c)
	rows, err := s.Store.ListSensors(c.Request.Context(), user.OrgID)
	if err != nil {
		s.internalError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"sensors": rows})
}

func (s *Server) createSensor(c *gin.Context) {
	user, _ := currentUser(c)
	var req struct {
		Name string `json:"name"`
	}
	if err := c.ShouldBindJSON(&req); err != nil || strings.TrimSpace(req.Name) == "" {
		fail(c, http.StatusBadRequest, "invalid_name", "sensor name is required")
		return
	}
	token := "parcelot_sensor_" + randomHex(24)
	sum := sha256.Sum256([]byte(token))
	reg, err := s.Store.RegisterSensor(c.Request.Context(), user.OrgID, &user.ID, strings.TrimSpace(req.Name), hex.EncodeToString(sum[:]))
	if err != nil {
		s.internalError(c, err)
		return
	}
	s.Store.AuditWithMeta(c.Request.Context(), user.OrgID, &user.ID, "live.sensor_created", reg.ID.String(), map[string]any{"name": reg.Name})
	c.JSON(http.StatusCreated, gin.H{"sensor": reg, "token": token})
}

func (s *Server) sensorIngest(c *gin.Context) {
	auth := strings.TrimPrefix(strings.TrimSpace(c.GetHeader("Authorization")), "Bearer ")
	if auth == "" {
		fail(c, http.StatusUnauthorized, "missing_sensor_token", "sensor bearer token required")
		return
	}
	sum := sha256.Sum256([]byte(auth))
	reg, err := s.Store.LookupSensorByTokenHash(c.Request.Context(), hex.EncodeToString(sum[:]))
	if err != nil {
		fail(c, http.StatusUnauthorized, "invalid_sensor_token", "sensor token invalid or disabled")
		return
	}
	var req struct {
		Alerts []map[string]any `json:"alerts"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		fail(c, http.StatusBadRequest, "invalid_json", "invalid sensor batch payload")
		return
	}
	created := 0
	for _, item := range req.Alerts {
		title, _ := item["title"].(string)
		sev, _ := item["severity"].(string)
		if title == "" {
			continue
		}
		if sev == "" {
			sev = "MEDIUM"
		}
		_, err := s.Store.CreateLiveAlert(c.Request.Context(), reg.OrgID, nil, nil, livemon.ExposedAlert{
			Severity:           sev,
			Title:              title,
			Confidence:         "medium",
			CorrelationChain:   map[string]any{"sensor_id": reg.ID.String(), "sensor_name": reg.Name, "passive_only": true},
			ExpectedChangeNote: "Passive L2/DNS sensor observation; verify whether benign failover or authorized device.",
		})
		if err == nil {
			created++
		}
	}
	c.JSON(http.StatusOK, gin.H{"ingested": created, "sensor_id": reg.ID})
}

func (s *Server) listLiveAlerts(c *gin.Context) {
	user, _ := currentUser(c)
	rows, err := s.Store.ListLiveAlerts(c.Request.Context(), user.OrgID, parseBoundedLimit(c.Query("limit"), 50, 1, 200))
	if err != nil {
		s.internalError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"alerts": rows})
}

func (s *Server) runLiveCorrelation(c *gin.Context) {
	user, _ := currentUser(c)
	var req struct {
		AssetID      string   `json:"asset_id"`
		KEVVulnIDs   []string `json:"kev_vuln_ids"`
		DriftCount   int      `json:"drift_count"`
		SensorAlerts int      `json:"sensor_alerts"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		fail(c, http.StatusBadRequest, "invalid_json", "invalid correlation payload")
		return
	}
	id, err := uuid.Parse(strings.TrimSpace(req.AssetID))
	if err != nil {
		fail(c, http.StatusBadRequest, "invalid_id", "asset_id must be a uuid")
		return
	}
	asset, err := s.Store.GetMonitoredAsset(c.Request.Context(), user.OrgID, id)
	if errors.Is(err, store.ErrNotFound) {
		fail(c, http.StatusNotFound, "not_found", "asset not found")
		return
	}
	if err != nil {
		s.internalError(c, err)
		return
	}
	alert := livemon.CorrelateExposedNow(livemon.CorrelationInput{
		AssetID: asset.ID.String(), AssetValue: asset.Value,
		KEVVulnIDs: req.KEVVulnIDs, DriftCount: req.DriftCount, SensorAlerts: req.SensorAlerts,
	})
	if alert == nil {
		c.JSON(http.StatusOK, gin.H{"alert": nil})
		return
	}
	stored, err := s.Store.CreateLiveAlert(c.Request.Context(), user.OrgID, asset.ProjectID, &asset.ID, *alert)
	if err != nil {
		s.internalError(c, err)
		return
	}
	c.JSON(http.StatusCreated, gin.H{"alert": stored})
}
