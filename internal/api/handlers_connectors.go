package api

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"

	"github.com/dvorinka/parcelot/internal/connectors"
	"github.com/dvorinka/parcelot/internal/store"
)

func (s *Server) listBYOConnectors(c *gin.Context) {
	user, _ := currentUser(c)
	list, err := s.Store.ListConnectorConnections(c.Request.Context(), user.OrgID)
	if err != nil {
		s.internalError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"connectors": list, "providers": connectors.Providers()})
}

func (s *Server) getBYOConnector(c *gin.Context) {
	user, _ := currentUser(c)
	id, err := uuid.Parse(c.Param("id"))
	if err != nil {
		fail(c, http.StatusBadRequest, "invalid_id", "connector id must be a uuid")
		return
	}
	conn, err := s.Store.GetConnectorConnection(c.Request.Context(), user.OrgID, id)
	if errors.Is(err, store.ErrNotFound) {
		fail(c, http.StatusNotFound, "not_found", "connector not found")
		return
	}
	if err != nil {
		s.internalError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"connector": conn})
}

func (s *Server) createBYOConnector(c *gin.Context) {
	user, _ := currentUser(c)
	body, err := io.ReadAll(io.LimitReader(c.Request.Body, (64<<10)+1))
	if err != nil || len(body) > 64<<10 {
		fail(c, http.StatusRequestEntityTooLarge, "body_too_large", "request body exceeds 64 KiB or could not be read")
		return
	}
	var req struct {
		Provider string `json:"provider"`
		Name     string `json:"name"`
		APIKey   string `json:"api_key"`
		BaseURL  string `json:"base_url"`
	}
	dec := json.NewDecoder(strings.NewReader(string(body)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		fail(c, http.StatusBadRequest, "invalid_json", "request body must be JSON with provider and api_key")
		return
	}
	provider, ok := connectors.Lookup(req.Provider)
	if !ok {
		fail(c, http.StatusBadRequest, "invalid_provider", "provider must be patchstack, snyk, socket, or gen")
		return
	}
	apiKey := strings.TrimSpace(req.APIKey)
	if apiKey == "" || len(apiKey) > 4096 || strings.ContainsAny(apiKey, "\x00\r\n") {
		fail(c, http.StatusBadRequest, "invalid_api_key", "api_key is required, single-line and at most 4096 chars")
		return
	}
	baseURL := provider.BaseURL
	if trimmed := strings.TrimSpace(req.BaseURL); trimmed != "" {
		validated, err := connectors.ValidateBaseURL(trimmed)
		if err != nil {
			fail(c, http.StatusBadRequest, "invalid_base_url", err.Error())
			return
		}
		baseURL = validated
	}
	name := strings.TrimSpace(req.Name)
	if name == "" {
		name = provider.Name
	}
	if len(name) > 120 || strings.ContainsAny(name, "\x00\r\n") {
		fail(c, http.StatusBadRequest, "invalid_name", "name must be at most 120 chars")
		return
	}
	if s.Cipher == nil {
		fail(c, http.StatusServiceUnavailable, "cipher_unavailable", "server secret key is not configured")
		return
	}
	ciphertext, nonce, err := s.Cipher.Encrypt(apiKey)
	if err != nil {
		s.internalError(c, err)
		return
	}
	conn, err := s.Store.CreateConnectorConnection(c.Request.Context(), store.ConnectorConnection{
		OrgID: user.OrgID, Provider: provider.Key, Name: name, BaseURL: baseURL,
		APIKeyCiphertext: ciphertext, APIKeyNonce: nonce, Status: "connected", CreatedBy: &user.ID,
	})
	if errors.Is(err, store.ErrExists) {
		fail(c, http.StatusConflict, "connector_exists", "a connector for this provider already exists in the organization")
		return
	}
	if err != nil {
		s.internalError(c, err)
		return
	}
	s.Store.AuditWithMeta(c.Request.Context(), user.OrgID, &user.ID, "connector.create", conn.ID.String(), map[string]any{
		"provider": conn.Provider, "name": conn.Name, "base_url": conn.BaseURL,
	})
	c.JSON(http.StatusCreated, gin.H{"connector": conn})
}

func (s *Server) syncBYOConnector(c *gin.Context) {
	user, _ := currentUser(c)
	id, err := uuid.Parse(c.Param("id"))
	if err != nil {
		fail(c, http.StatusBadRequest, "invalid_id", "connector id must be a uuid")
		return
	}
	ctx := c.Request.Context()
	conn, err := s.Store.GetConnectorConnection(ctx, user.OrgID, id)
	if errors.Is(err, store.ErrNotFound) {
		fail(c, http.StatusNotFound, "not_found", "connector not found")
		return
	}
	if err != nil {
		s.internalError(c, err)
		return
	}
	provider, ok := connectors.Lookup(conn.Provider)
	if !ok {
		fail(c, http.StatusBadRequest, "invalid_provider", "connector has an unsupported provider")
		return
	}
	if s.Cipher == nil {
		fail(c, http.StatusServiceUnavailable, "cipher_unavailable", "server secret key is not configured")
		return
	}
	apiKey, err := s.Cipher.Decrypt(conn.APIKeyCiphertext, conn.APIKeyNonce)
	if err != nil {
		s.internalError(c, err)
		return
	}
	result, err := connectors.Fetch(ctx, provider, connectors.Config{BaseURL: conn.BaseURL, APIKey: apiKey}, s.httpClient, time.Now().UTC())
	if err != nil {
		_ = s.Store.UpdateConnectorSyncResult(ctx, user.OrgID, id, "error", truncateString(err.Error(), 1000), nil)
		s.Store.Audit(c.Request.Context(), user.OrgID, &user.ID, "connector.sync_failed", conn.ID.String())
		fail(c, http.StatusBadGateway, "connector_sync_failed", err.Error())
		return
	}
	stored, err := s.Store.ReplaceConnectorItems(ctx, user.OrgID, id, result.Items, result.FetchedAt, result.License, connectors.RedistributionTenantLocal)
	if err != nil {
		s.internalError(c, err)
		return
	}
	syncedAt := result.FetchedAt
	if err := s.Store.UpdateConnectorSyncResult(ctx, user.OrgID, id, "connected", "", &syncedAt); err != nil {
		s.internalError(c, err)
		return
	}
	updated, err := s.Store.GetConnectorConnection(ctx, user.OrgID, id)
	if err != nil {
		s.internalError(c, err)
		return
	}
	s.Store.AuditWithMeta(c.Request.Context(), user.OrgID, &user.ID, "connector.sync", conn.ID.String(), map[string]any{
		"provider": conn.Provider, "items": stored,
	})
	c.JSON(http.StatusOK, gin.H{"connector": updated, "items": stored, "license": result.License, "redistribution_class": connectors.RedistributionTenantLocal})
}

func (s *Server) listBYOConnectorItems(c *gin.Context) {
	user, _ := currentUser(c)
	id, err := uuid.Parse(c.Param("id"))
	if err != nil {
		fail(c, http.StatusBadRequest, "invalid_id", "connector id must be a uuid")
		return
	}
	limit := 100
	if raw := c.Query("limit"); raw != "" {
		if parsed, err := strconv.Atoi(raw); err == nil {
			limit = parsed
		}
	}
	if limit <= 0 || limit > 200 {
		fail(c, http.StatusBadRequest, "invalid_limit", "limit must be between 1 and 200")
		return
	}
	offset := 0
	if raw := c.Query("offset"); raw != "" {
		if parsed, err := strconv.Atoi(raw); err == nil && parsed >= 0 {
			offset = parsed
		}
	}
	items, total, err := s.Store.ListConnectorItems(c.Request.Context(), user.OrgID, id, limit, offset)
	if errors.Is(err, store.ErrNotFound) {
		fail(c, http.StatusNotFound, "not_found", "connector not found")
		return
	}
	if err != nil {
		s.internalError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"items": items, "page": gin.H{"limit": limit, "offset": offset, "total": total}})
}

func (s *Server) deleteBYOConnector(c *gin.Context) {
	user, _ := currentUser(c)
	id, err := uuid.Parse(c.Param("id"))
	if err != nil {
		fail(c, http.StatusBadRequest, "invalid_id", "connector id must be a uuid")
		return
	}
	deleted, err := s.Store.DeleteConnectorConnection(c.Request.Context(), user.OrgID, id)
	if errors.Is(err, store.ErrNotFound) {
		fail(c, http.StatusNotFound, "not_found", "connector not found")
		return
	}
	if err != nil {
		s.internalError(c, err)
		return
	}
	s.Store.AuditWithMeta(c.Request.Context(), user.OrgID, &user.ID, "connector.delete", id.String(), map[string]any{
		"deleted_items": deleted, "retention": "immediate_cascade_delete",
	})
	c.JSON(http.StatusOK, gin.H{"status": "disconnected", "deleted_items": deleted})
}

func truncateString(s string, max int) string {
	if len(s) <= max {
		return s
	}
	return s[:max]
}
