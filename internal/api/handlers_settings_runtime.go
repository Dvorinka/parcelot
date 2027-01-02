package api

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"sort"
	"strconv"
	"strings"

	"github.com/gin-gonic/gin"

	"github.com/dvorinka/parcelot/internal/egress"
	"github.com/dvorinka/parcelot/internal/settings"
	"github.com/dvorinka/parcelot/internal/store"
)

type runtimeSnapshot struct {
	rows             []store.InstanceSetting
	env              map[string]string
	overridesResolve map[string]string
	overridesPlain   map[string]string
}

func (s *Server) loadRuntimeSnapshot(ctx context.Context) (runtimeSnapshot, error) {
	snap := runtimeSnapshot{
		env: map[string]string{}, overridesResolve: map[string]string{}, overridesPlain: map[string]string{},
	}
	rows, err := s.Store.ListInstanceSettings(ctx)
	if err != nil {
		return snap, err
	}
	snap.rows = rows
	for _, row := range rows {
		entry, ok := settings.Lookup(row.Key)
		if !ok || entry.BootstrapOnly {
			continue
		}
		if row.IsSecret {
			if s.Cipher == nil {
				return snap, errors.New("secret setting override present but server cipher is not configured")
			}
			plain, err := s.Cipher.Decrypt(row.EncryptedValue, row.Nonce)
			if err != nil {
				return snap, err
			}
			snap.overridesResolve[row.Key] = "[set]"
			snap.overridesPlain[row.Key] = plain
		} else {
			snap.overridesResolve[row.Key] = row.Value
			snap.overridesPlain[row.Key] = row.Value
		}
	}
	for _, entry := range settings.Entries() {
		if v, ok := os.LookupEnv(entry.Env); ok && v != "" {
			snap.env[entry.Env] = v
		}
	}
	return snap, nil
}

func (s *Server) runtimeEnvSync(overridesPlain map[string]string) (settings.EnvSyncStatus, *settings.EnvSyncStatus, error) {
	path := ""
	if s.Cfg != nil {
		path = s.Cfg.EnvFile
	}
	status, err := settings.SyncManagedEnv(path, overridesPlain)
	var workers *settings.EnvSyncStatus
	if s.Cfg != nil && strings.TrimSpace(s.Cfg.WorkersEnvFile) != "" {
		st, werr := settings.SyncManagedEnv(s.Cfg.WorkersEnvFile, overridesPlain)
		workers = &st
		if err == nil {
			err = werr
		}
	}
	return status, workers, err
}

func (s *Server) runtimeEnvStatus(overridesPlain map[string]string) (settings.EnvSyncStatus, *settings.EnvSyncStatus) {
	path := ""
	if s.Cfg != nil {
		path = s.Cfg.EnvFile
	}
	status := settings.ManagedEnvStatus(path, overridesPlain)
	var workers *settings.EnvSyncStatus
	if s.Cfg != nil && strings.TrimSpace(s.Cfg.WorkersEnvFile) != "" {
		st := settings.ManagedEnvStatus(s.Cfg.WorkersEnvFile, overridesPlain)
		workers = &st
	}
	return status, workers
}

func (s *Server) applyHotRuntimeSetting(key, value string) bool {
	entry, ok := settings.Lookup(key)
	if !ok || !entry.HotReloadable || s.Cfg == nil {
		return false
	}
	switch key {
	case "offline.mode":
		b, err := strconv.ParseBool(strings.TrimSpace(value))
		if err != nil {
			return false
		}
		s.Cfg.OfflineMode = b
		egress.Install(b)
		return true
	case "auto.sync.intelligence":
		b, err := strconv.ParseBool(strings.TrimSpace(value))
		if err != nil {
			return false
		}
		s.Cfg.AutoSyncIntelligence = b
		return true
	}
	return false
}

func (s *Server) getRuntimeSettingsSchema(c *gin.Context) {
	c.JSON(http.StatusOK, gin.H{"schema": settings.Entries()})
}

func (s *Server) getRuntimeSettings(c *gin.Context) {
	snap, err := s.loadRuntimeSnapshot(c.Request.Context())
	if err != nil {
		s.internalError(c, err)
		return
	}
	envStatus, workersStatus := s.runtimeEnvStatus(snap.overridesPlain)
	resp := gin.H{
		"settings":   settings.Resolve(snap.env, snap.overridesResolve),
		"env_sync":   envStatus,
		"precedence": []string{"app_override", "environment", "default"},
	}
	if s.Cfg != nil && strings.TrimSpace(s.Cfg.WorkersEnvFile) != "" {
		resp["workers_env_sync"] = workersStatus
	}
	c.JSON(http.StatusOK, resp)
}

func (s *Server) getRuntimeSetting(c *gin.Context) {
	key := strings.TrimSpace(c.Query("key"))
	entry, ok := settings.Lookup(key)
	if !ok {
		fail(c, http.StatusBadRequest, "unknown_setting", "unknown setting key")
		return
	}
	snap, err := s.loadRuntimeSnapshot(c.Request.Context())
	if err != nil {
		s.internalError(c, err)
		return
	}
	resolved := settings.Resolve(snap.env, snap.overridesResolve)
	for _, item := range resolved {
		if item.Key == entry.Key {
			c.JSON(http.StatusOK, gin.H{"setting": item})
			return
		}
	}
	fail(c, http.StatusNotFound, "setting_not_found", "setting not found")
}

func (s *Server) diffRuntimeEnv(c *gin.Context) {
	snap, err := s.loadRuntimeSnapshot(c.Request.Context())
	if err != nil {
		s.internalError(c, err)
		return
	}
	status, workersStatus := s.runtimeEnvStatus(snap.overridesPlain)
	resp := gin.H{"env_sync": status}
	if s.Cfg != nil && strings.TrimSpace(s.Cfg.WorkersEnvFile) != "" {
		resp["workers_env_sync"] = workersStatus
	}
	c.JSON(http.StatusOK, resp)
}

type runtimeSettingsUpdateRequest struct {
	Values map[string]string `json:"values"`
	DryRun bool              `json:"dry_run"`
}

func (s *Server) putRuntimeSettings(c *gin.Context) {
	user, _ := currentUser(c)
	body, err := io.ReadAll(io.LimitReader(c.Request.Body, (1<<20)+1))
	if err != nil || len(body) > 1<<20 {
		fail(c, http.StatusRequestEntityTooLarge, "body_too_large", "request body exceeds 1 MiB or could not be read")
		return
	}
	var req runtimeSettingsUpdateRequest
	dec := json.NewDecoder(strings.NewReader(string(body)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil || len(req.Values) == 0 {
		fail(c, http.StatusBadRequest, "invalid_json", "request body must be JSON with a non-empty values object")
		return
	}
	if len(req.Values) > 100 {
		fail(c, http.StatusBadRequest, "too_many_values", "at most 100 settings can be updated at once")
		return
	}
	ctx := c.Request.Context()
	snap, err := s.loadRuntimeSnapshot(ctx)
	if err != nil {
		s.internalError(c, err)
		return
	}
	keys := make([]string, 0, len(req.Values))
	for key := range req.Values {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	entries := make(map[string]settings.Entry, len(keys))
	for _, key := range keys {
		entry, ok := settings.Lookup(key)
		if !ok {
			fail(c, http.StatusBadRequest, "unknown_setting", "unknown setting key: "+key)
			return
		}
		if entry.BootstrapOnly {
			fail(c, http.StatusBadRequest, "bootstrap_only_setting", key+" is bootstrap-only and cannot be written")
			return
		}
		value := req.Values[key]
		if value == "" {
			fail(c, http.StatusBadRequest, "empty_value", key+" must be non-empty; use reset to remove an override")
			return
		}
		if err := settings.Validate(entry, value); err != nil {
			fail(c, http.StatusBadRequest, "invalid_setting_value", err.Error())
			return
		}
		entries[key] = entry
	}
	if req.DryRun {
		changed := []string{}
		restart := []string{}
		for _, key := range keys {
			entry := entries[key]
			current := snap.overridesPlain[key]
			if current != req.Values[key] {
				changed = append(changed, key)
				if entry.RestartRequired {
					restart = append(restart, key)
				}
			}
		}
		c.JSON(http.StatusOK, gin.H{
			"dry_run": req.DryRun, "changed_keys": changed, "restart_required": restart,
			"updated_keys": []string{},
		})
		return
	}
	if s.Cipher == nil {
		fail(c, http.StatusServiceUnavailable, "cipher_unavailable", "server secret key is not configured")
		return
	}
	updated := []string{}
	restartRequired := []string{}
	for _, key := range keys {
		entry := entries[key]
		value := req.Values[key]
		row := store.InstanceSetting{Key: key, IsSecret: entry.Secret, UpdatedBy: &user.ID}
		if entry.Secret {
			ct, nonce, err := s.Cipher.Encrypt(value)
			if err != nil {
				s.internalError(c, err)
				return
			}
			row.EncryptedValue = ct
			row.Nonce = nonce
		} else {
			row.Value = value
		}
		stored, err := s.Store.UpsertInstanceSetting(ctx, row)
		if err != nil {
			s.internalError(c, err)
			return
		}
		updated = append(updated, key)
		if entry.RestartRequired {
			restartRequired = append(restartRequired, key)
		} else {
			s.applyHotRuntimeSetting(key, value)
		}
		s.Store.AuditWithMeta(ctx, user.OrgID, &user.ID, "settings.update", key, map[string]any{
			"key": key, "secret": entry.Secret, "hot_reloadable": entry.HotReloadable, "revision": stored.Revision,
		})
	}
	after, err := s.loadRuntimeSnapshot(ctx)
	if err != nil {
		s.internalError(c, err)
		return
	}
	envStatus, workersStatus, syncErr := s.runtimeEnvSync(after.overridesPlain)
	resp := gin.H{
		"updated_keys": updated, "restart_required": restartRequired,
		"env_sync": envStatus,
	}
	if s.Cfg != nil && strings.TrimSpace(s.Cfg.WorkersEnvFile) != "" {
		resp["workers_env_sync"] = workersStatus
	}
	if syncErr != nil {
		resp["env_sync_error"] = syncErr.Error()
	}
	c.JSON(http.StatusOK, resp)
}

func (s *Server) deleteRuntimeSetting(c *gin.Context) {
	user, _ := currentUser(c)
	key := strings.TrimSpace(c.Param("key"))
	entry, ok := settings.Lookup(key)
	if !ok {
		fail(c, http.StatusBadRequest, "unknown_setting", "unknown setting key")
		return
	}
	if entry.BootstrapOnly {
		fail(c, http.StatusBadRequest, "bootstrap_only_setting", key+" is bootstrap-only and cannot be reset")
		return
	}
	ctx := c.Request.Context()
	reset, err := s.Store.DeleteInstanceSetting(ctx, key)
	if err != nil {
		s.internalError(c, err)
		return
	}
	if reset {
		s.Store.Audit(ctx, user.OrgID, &user.ID, "settings.reset", key)
	}
	after, err := s.loadRuntimeSnapshot(ctx)
	if err != nil {
		s.internalError(c, err)
		return
	}
	// Apply hot fallback value after reset (ENV > default).
	resolved := settings.Resolve(after.env, after.overridesResolve)
	for _, item := range resolved {
		if item.Key == key && entry.HotReloadable {
			s.applyHotRuntimeSetting(key, item.Value)
		}
	}
	envStatus, workersStatus, syncErr := s.runtimeEnvSync(after.overridesPlain)
	resp := gin.H{"reset": reset, "key": key, "env_sync": envStatus}
	if s.Cfg != nil && strings.TrimSpace(s.Cfg.WorkersEnvFile) != "" {
		resp["workers_env_sync"] = workersStatus
	}
	if syncErr != nil {
		resp["env_sync_error"] = syncErr.Error()
	}
	c.JSON(http.StatusOK, resp)
}

func (s *Server) syncRuntimeEnv(c *gin.Context) {
	user, _ := currentUser(c)
	ctx := c.Request.Context()
	snap, err := s.loadRuntimeSnapshot(ctx)
	if err != nil {
		s.internalError(c, err)
		return
	}
	envStatus, workersStatus, syncErr := s.runtimeEnvSync(snap.overridesPlain)
	s.Store.AuditWithMeta(ctx, user.OrgID, &user.ID, "settings.sync", "managed_env", map[string]any{
		"path": envStatus.Path, "status": envStatus.Status, "drift": len(envStatus.Drift),
	})
	resp := gin.H{"env_sync": envStatus}
	if s.Cfg != nil && strings.TrimSpace(s.Cfg.WorkersEnvFile) != "" {
		resp["workers_env_sync"] = workersStatus
	}
	if syncErr != nil {
		c.JSON(http.StatusInternalServerError, gin.H{
			"error":    gin.H{"code": "env_sync_failed", "message": syncErr.Error()},
			"env_sync": envStatus,
		})
		return
	}
	c.JSON(http.StatusOK, resp)
}
