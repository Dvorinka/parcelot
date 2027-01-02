package api

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/gin-gonic/gin"

	"github.com/dvorinka/parcelot/internal/aarts"
	"github.com/dvorinka/parcelot/internal/aibom"
	"github.com/dvorinka/parcelot/internal/auth"
	"github.com/dvorinka/parcelot/internal/mcp"
	"github.com/dvorinka/parcelot/internal/pac"
)

func (s *Server) listPolicyBundles(c *gin.Context) {
	user, _ := currentUser(c)
	rows, err := s.Store.Pool().Query(c.Request.Context(), `
		SELECT id, name, version, format, fail_mode, enabled, spec_json, updated_at
		FROM policy_bundles WHERE org_id = $1 ORDER BY name ASC`, user.OrgID)
	if err != nil {
		s.internalError(c, err)
		return
	}
	defer rows.Close()
	bundles := []map[string]any{}
	for rows.Next() {
		var id, name, ver, fmtStr, failMode string
		var enabled bool
		var spec []byte
		var updated time.Time
		if err := rows.Scan(&id, &name, &ver, &fmtStr, &failMode, &enabled, &spec, &updated); err != nil {
			s.internalError(c, err)
			return
		}
		var parsed any
		_ = json.Unmarshal(spec, &parsed)
		bundles = append(bundles, map[string]any{"id": id, "name": name, "version": ver, "format": fmtStr, "fail_mode": failMode, "enabled": enabled, "spec": parsed, "updated_at": updated})
	}
	c.JSON(http.StatusOK, gin.H{"bundles": bundles})
}

func (s *Server) upsertPolicyBundle(c *gin.Context) {
	user, _ := currentUser(c)
	var req struct {
		Name   string `json:"name"`
		Format string `json:"format"`
		Raw    string `json:"raw"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		fail(c, http.StatusBadRequest, "invalid_json", "invalid policy bundle payload")
		return
	}
	b, err := pac.ParseBundle(req.Format, []byte(req.Raw))
	if err != nil {
		fail(c, http.StatusBadRequest, "invalid_policy", err.Error())
		return
	}
	name := strings.TrimSpace(req.Name)
	if name == "" {
		name = b.Name
	}
	if name == "" {
		fail(c, http.StatusBadRequest, "invalid_name", "policy bundle name is required")
		return
	}
	specBytes, _ := json.Marshal(b)
	fmtStr := strings.ToLower(strings.TrimSpace(req.Format))
	if fmtStr != "yaml" && fmtStr != "yml" {
		fmtStr = "json"
	} else {
		fmtStr = "yaml"
	}
	var id string
	err = s.Store.Pool().QueryRow(c.Request.Context(), `
		INSERT INTO policy_bundles (org_id, name, format, spec_json, fail_mode, enabled, created_by)
		VALUES ($1,$2,$3,$4::jsonb,$5,true,$6)
		ON CONFLICT (org_id, name) DO UPDATE SET
			format = EXCLUDED.format, spec_json = EXCLUDED.spec_json, fail_mode = EXCLUDED.fail_mode, updated_at = now()
		RETURNING id`, user.OrgID, name, fmtStr, string(specBytes), b.FailMode, user.ID).Scan(&id)
	if err != nil {
		s.internalError(c, err)
		return
	}
	s.Store.AuditWithMeta(c.Request.Context(), user.OrgID, &user.ID, "pac.bundle_upserted", id, map[string]any{"name": name, "fail_mode": b.FailMode})
	c.JSON(http.StatusOK, gin.H{"id": id, "bundle": b})
}

func (s *Server) simulatePolicyBundle(c *gin.Context) {
	var req struct {
		Format string            `json:"format"`
		Raw    string            `json:"raw"`
		Facts  pac.WorkloadFacts `json:"facts"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		fail(c, http.StatusBadRequest, "invalid_json", "invalid simulation payload")
		return
	}
	b, err := pac.ParseBundle(req.Format, []byte(req.Raw))
	if err != nil {
		fail(c, http.StatusBadRequest, "invalid_policy", err.Error())
		return
	}
	c.JSON(http.StatusOK, gin.H{"decision": pac.Evaluate(b, req.Facts, time.Now().UTC()), "dry_run": true})
}

func (s *Server) evaluateAdmissionHandler(c *gin.Context) {
	user, _ := currentUser(c)
	var req struct {
		BundleName string            `json:"bundle_name"`
		Facts      pac.WorkloadFacts `json:"facts"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		fail(c, http.StatusBadRequest, "invalid_json", "invalid admission payload")
		return
	}
	var spec []byte
	err := s.Store.Pool().QueryRow(c.Request.Context(), `
		SELECT spec_json FROM policy_bundles WHERE org_id = $1 AND name = $2 AND enabled = true`,
		user.OrgID, strings.TrimSpace(req.BundleName)).Scan(&spec)
	if err != nil {
		fail(c, http.StatusNotFound, "bundle_not_found", "enabled policy bundle not found")
		return
	}
	b, err := pac.ParseBundle("json", spec)
	if err != nil {
		s.internalError(c, err)
		return
	}
	dec := pac.Evaluate(b, req.Facts, time.Now().UTC())
	reasonsJSON, _ := json.Marshal(dec.Reasons)
	_, _ = s.Store.Pool().Exec(c.Request.Context(), `
		INSERT INTO admission_evaluations (org_id, cluster_name, namespace, workload_name, image_digests, allowed, fail_mode, reasons, exemption_id)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8::jsonb,$9)`,
		user.OrgID, req.Facts.ClusterName, req.Facts.Namespace, req.Facts.WorkloadName,
		req.Facts.ImageDigests, dec.Allowed, dec.FailMode, string(reasonsJSON), dec.ExemptionID)
	s.Store.AuditWithMeta(c.Request.Context(), user.OrgID, &user.ID, "admission.evaluated", req.Facts.Namespace+"/"+req.Facts.WorkloadName, map[string]any{"allowed": dec.Allowed, "exemption_id": dec.ExemptionID})
	c.JSON(http.StatusOK, gin.H{"apiVersion": "admission.k8s.io/v1", "kind": "AdmissionReview", "decision": dec})
}

func (s *Server) scanModelArtifactHandler(c *gin.Context) {
	var req struct {
		Filename     string `json:"filename"`
		ContentB64   string `json:"content_b64"`
		HasSignature bool   `json:"has_signature"`
	}
	if err := c.ShouldBindJSON(&req); err != nil || strings.TrimSpace(req.Filename) == "" {
		fail(c, http.StatusBadRequest, "invalid_json", "filename and content_b64 are required")
		return
	}
	data, err := base64.StdEncoding.DecodeString(req.ContentB64)
	if err != nil || len(data) > 4<<20 {
		fail(c, http.StatusBadRequest, "invalid_content", "content_b64 must be valid base64 <= 4 MiB")
		return
	}
	c.JSON(http.StatusOK, gin.H{"filename": req.Filename, "findings": aibom.ScanModelArtifact(req.Filename, data, req.HasSignature)})
}

func (s *Server) upsertMCPGatewayPolicy(c *gin.Context) {
	user, _ := currentUser(c)
	var pol mcp.GatewayPolicy
	if err := c.ShouldBindJSON(&pol); err != nil || strings.TrimSpace(pol.ServerName) == "" {
		fail(c, http.StatusBadRequest, "invalid_json", "server_name is required")
		return
	}
	_, err := s.Store.Pool().Exec(c.Request.Context(), `
		INSERT INTO mcp_gateway_policies (org_id, server_name, allowed_tools, denied_tools, max_rpm, require_aarts, enabled, updated_by, updated_at)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,now())
		ON CONFLICT (org_id, server_name) DO UPDATE SET
			allowed_tools = EXCLUDED.allowed_tools, denied_tools = EXCLUDED.denied_tools,
			max_rpm = EXCLUDED.max_rpm, require_aarts = EXCLUDED.require_aarts,
			enabled = EXCLUDED.enabled, updated_by = EXCLUDED.updated_by, updated_at = now()`,
		user.OrgID, pol.ServerName, pol.AllowedTools, pol.DeniedTools, pol.MaxRPM, pol.RequireAARTS, pol.Enabled, user.ID)
	if err != nil {
		s.internalError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"policy": pol})
}

func (s *Server) evaluateMCPGatewayHandler(c *gin.Context) {
	user, _ := currentUser(c)
	var req struct {
		ServerName string `json:"server_name"`
		ToolName   string `json:"tool_name"`
		Payload    string `json:"payload"`
		CurrentRPM int    `json:"current_rpm"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		fail(c, http.StatusBadRequest, "invalid_json", "invalid gateway evaluate payload")
		return
	}
	var pol mcp.GatewayPolicy
	pol.ServerName = req.ServerName
	err := s.Store.Pool().QueryRow(c.Request.Context(), `
		SELECT allowed_tools, denied_tools, max_rpm, require_aarts, enabled
		FROM mcp_gateway_policies WHERE org_id = $1 AND server_name = $2`, user.OrgID, req.ServerName).Scan(
		&pol.AllowedTools, &pol.DeniedTools, &pol.MaxRPM, &pol.RequireAARTS, &pol.Enabled)
	if err != nil {
		fail(c, http.StatusNotFound, "policy_not_found", "MCP gateway policy not found for server")
		return
	}
	aartsPol, _ := s.Store.GetAARTSPolicy(c.Request.Context(), user.OrgID)
	dec := mcp.EvaluateGatewayCall(pol, req.ToolName, req.Payload, req.CurrentRPM, aarts.Policy{
		Profile: aartsPol.Profile, FailMode: aartsPol.FailMode, BlockedPatterns: aartsPol.BlockedPatterns, AllowedHosts: aartsPol.AllowedHosts,
	})
	s.Store.AuditWithMeta(c.Request.Context(), user.OrgID, &user.ID, "mcp_gateway.evaluate", req.ServerName+":"+req.ToolName, map[string]any{"allowed": dec.Allowed})
	c.JSON(http.StatusOK, gin.H{"decision": dec})
}

func (s *Server) verifyAuditChainHandler(c *gin.Context) {
	user, _ := currentUser(c)
	res, err := s.Store.VerifyAuditChain(c.Request.Context(), user.OrgID)
	if err != nil {
		s.internalError(c, err)
		return
	}
	c.JSON(http.StatusOK, res)
}

func (s *Server) getMFAStatusHandler(c *gin.Context) {
	user, _ := currentUser(c)
	var totpEnabled, passkeyCount int
	_ = s.Store.Pool().QueryRow(c.Request.Context(), `SELECT COUNT(*)::int FROM user_mfa_methods WHERE user_id = $1 AND kind = 'totp' AND enabled = true`, user.ID).Scan(&totpEnabled)
	_ = s.Store.Pool().QueryRow(c.Request.Context(), `SELECT COUNT(*)::int FROM user_mfa_methods WHERE user_id = $1 AND kind = 'passkey' AND enabled = true`, user.ID).Scan(&passkeyCount)
	c.JSON(http.StatusOK, gin.H{"totp_enabled": totpEnabled > 0, "passkey_count": passkeyCount})
}

func (s *Server) enrollTOTPHandler(c *gin.Context) {
	user, _ := currentUser(c)
	if s.Cipher == nil {
		fail(c, http.StatusServiceUnavailable, "secret_store_unavailable", "secret store unavailable")
		return
	}
	secret, err := auth.GenerateTOTPSecret()
	if err != nil {
		s.internalError(c, err)
		return
	}
	plainCodes, hashes, err := auth.GenerateRecoveryCodes(6)
	if err != nil {
		s.internalError(c, err)
		return
	}
	ct, nonce, err := s.Cipher.Encrypt(secret)
	if err != nil {
		s.internalError(c, err)
		return
	}
	_, _ = s.Store.Pool().Exec(c.Request.Context(), `DELETE FROM user_mfa_methods WHERE user_id = $1 AND kind = 'totp' AND enabled = false`, user.ID)
	var id string
	err = s.Store.Pool().QueryRow(c.Request.Context(), `
		INSERT INTO user_mfa_methods (user_id, org_id, kind, label, secret_ciphertext, secret_nonce, recovery_code_hashes, enabled)
		VALUES ($1,$2,'totp','authenticator',$3,$4,$5,false) RETURNING id`, user.ID, user.OrgID, ct, nonce, hashes).Scan(&id)
	if err != nil {
		s.internalError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"method_id": id, "secret": secret, "recovery_codes": plainCodes})
}

func (s *Server) verifyTOTPHandler(c *gin.Context) {
	user, _ := currentUser(c)
	if s.Cipher == nil {
		fail(c, http.StatusServiceUnavailable, "secret_store_unavailable", "secret store unavailable")
		return
	}
	var req struct {
		Code string `json:"code"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		fail(c, http.StatusBadRequest, "invalid_json", "code is required")
		return
	}
	var id string
	var ct, nonce []byte
	err := s.Store.Pool().QueryRow(c.Request.Context(), `
		SELECT id, secret_ciphertext, secret_nonce FROM user_mfa_methods
		WHERE user_id = $1 AND kind = 'totp' ORDER BY created_at DESC LIMIT 1`, user.ID).Scan(&id, &ct, &nonce)
	if err != nil {
		fail(c, http.StatusNotFound, "mfa_not_enrolled", "no TOTP enrollment found")
		return
	}
	secret, err := s.Cipher.Decrypt(ct, nonce)
	if err != nil {
		s.internalError(c, err)
		return
	}
	if !auth.VerifyTOTP(secret, req.Code, time.Now().UTC()) {
		fail(c, http.StatusUnauthorized, "invalid_totp", "TOTP code invalid or expired")
		return
	}
	_, _ = s.Store.Pool().Exec(c.Request.Context(), `UPDATE user_mfa_methods SET enabled = true, last_used_at = now() WHERE id = $1`, id)
	s.Store.AuditWithMeta(c.Request.Context(), user.OrgID, &user.ID, "auth.totp_verified", id, map[string]any{})
	c.JSON(http.StatusOK, gin.H{"verified": true})
}

func (s *Server) beginPasskeyHandler(c *gin.Context) {
	ch, err := auth.NewPasskeyChallenge("parcelot.local")
	if err != nil {
		s.internalError(c, err)
		return
	}
	c.JSON(http.StatusOK, ch)
}

func (s *Server) stepUpHandler(c *gin.Context) {
	user, _ := currentUser(c)
	var req struct {
		Purpose string `json:"purpose"`
	}
	_ = c.ShouldBindJSON(&req)
	raw := make([]byte, 24)
	_, _ = io.ReadFull(rand.Reader, raw)
	tok := hex.EncodeToString(raw)
	sum := sha256.Sum256([]byte(tok))
	expires := time.Now().UTC().Add(10 * time.Minute)
	_, err := s.Store.Pool().Exec(c.Request.Context(), `
		INSERT INTO user_stepup_tokens (user_id, token_sha256, purpose, expires_at)
		VALUES ($1,$2,$3,$4)`, user.ID, hex.EncodeToString(sum[:]), strings.TrimSpace(req.Purpose), expires)
	if err != nil {
		s.internalError(c, err)
		return
	}
	s.Store.AuditWithMeta(c.Request.Context(), user.OrgID, &user.ID, "auth.stepup_issued", user.ID.String(), map[string]any{"purpose": req.Purpose})
	c.JSON(http.StatusOK, gin.H{"stepup_token": tok, "expires_at": expires})
}
