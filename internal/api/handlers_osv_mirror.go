package api

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/gin-gonic/gin"

	"github.com/dvorinka/parcelot/internal/config"
	"github.com/dvorinka/parcelot/internal/egress"
	"github.com/dvorinka/parcelot/internal/osvmirror"
	"github.com/dvorinka/parcelot/internal/store"
)

type osvMirrorEcosystemStatus struct {
	store.OSVMirrorEcosystem
	Configured bool `json:"configured"`
}

// getOSVMirrorStatus reports the local OSV mirror's settings and the sync
// state of each ecosystem: the configured ones in configured order, then any
// mirrored earlier and no longer configured. The mirror holds public advisory
// data shared by every organisation, so any signed-in user may read it.
func osvMirrorStatusPayload(cfg *config.Config, rows []store.OSVMirrorEcosystem) gin.H {
	if cfg == nil {
		cfg = &config.Config{}
	}
	byName := make(map[string]store.OSVMirrorEcosystem, len(rows))
	for _, r := range rows {
		byName[r.Ecosystem] = r
	}
	out := make([]osvMirrorEcosystemStatus, 0, len(rows)+len(cfg.OSVMirrorEcosystems))
	configured := map[string]bool{}
	for _, eco := range cfg.OSVMirrorEcosystems {
		configured[eco] = true
		row, ok := byName[eco]
		if !ok {
			row = store.OSVMirrorEcosystem{Ecosystem: eco, Status: "pending"}
		}
		out = append(out, osvMirrorEcosystemStatus{OSVMirrorEcosystem: row, Configured: true})
	}
	// Runtime-mirrored ecosystems (one-click bootstrap or earlier config) are
	// reported even when they are not in PARCELOT_OSV_MIRROR_ECOSYSTEMS.
	for _, r := range rows {
		if !configured[r.Ecosystem] {
			out = append(out, osvMirrorEcosystemStatus{OSVMirrorEcosystem: r})
		}
	}
	enabled := len(cfg.OSVMirrorEcosystems) > 0
	source := ""
	if strings.TrimSpace(cfg.OSVMirrorURL) != "" {
		source = osvmirror.Describe(cfg.OSVMirrorURL)
	}
	interval := int64(cfg.OSVMirrorInterval.Seconds())
	full := int64(cfg.OSVMirrorFullRefresh.Seconds())
	offline := cfg.OfflineMode || egress.Offline()
	return gin.H{
		"enabled":              enabled,
		"source":               source,
		"interval_seconds":     interval,
		"full_refresh_seconds": full,
		"ecosystems":           out,
		"offline_mode":         offline,
		"sync_allowed":         cfg.OSVMirrorSyncAllowed(),
	}
}

func (s *Server) getOSVMirrorStatus(c *gin.Context) {
	cfg := s.Cfg
	if cfg == nil {
		cfg = &config.Config{}
	}
	rows, err := s.Store.ListOSVMirrorEcosystems(c.Request.Context())
	if err != nil {
		s.internalError(c, err)
		return
	}
	c.JSON(http.StatusOK, osvMirrorStatusPayload(cfg, rows))
}

type osvMirrorBootstrapRequest struct {
	Ecosystems []string `json:"ecosystems"`
}

// bootstrapOSVMirror starts a one-shot local OSV mirror sync for the selected
// ecosystems. It is admin-only, bounded by the shared advisory lock, and
// rejects concurrent or offline-disallowed starts instead of racing.
func (s *Server) bootstrapOSVMirror(c *gin.Context) {
	cfg := s.Cfg
	if cfg == nil {
		cfg = &config.Config{}
	}
	body, err := io.ReadAll(io.LimitReader(c.Request.Body, (1<<20)+1))
	if err != nil {
		fail(c, http.StatusBadRequest, "invalid_body", "request body could not be read")
		return
	}
	if len(body) > 1<<20 {
		fail(c, http.StatusRequestEntityTooLarge, "body_too_large", "request body exceeds 1 MiB")
		return
	}
	var req osvMirrorBootstrapRequest
	trimmedBody := strings.TrimSpace(string(body))
	if trimmedBody != "" {
		if err := json.Unmarshal(body, &req); err != nil {
			fail(c, http.StatusBadRequest, "invalid_json", "request body must be JSON with an optional ecosystems array")
			return
		}
		if req.Ecosystems != nil && len(req.Ecosystems) == 0 {
			fail(c, http.StatusBadRequest, "invalid_ecosystems", "ecosystems must not be empty when provided")
			return
		}
	}
	selected := append([]string(nil), cfg.OSVMirrorEcosystems...)
	if len(req.Ecosystems) > 0 {
		parsed, err := osvmirror.ParseEcosystems(strings.Join(req.Ecosystems, ","))
		if err != nil {
			fail(c, http.StatusBadRequest, "invalid_ecosystems", err.Error())
			return
		}
		if len(parsed) == 0 {
			fail(c, http.StatusBadRequest, "invalid_ecosystems", "ecosystems must name at least one supported OSV ecosystem")
			return
		}
		selected = parsed
	}
	if len(selected) == 0 {
		fail(c, http.StatusConflict, "osv_mirror_disabled", "OSV mirror has no configured ecosystems; set PARCELOT_OSV_MIRROR_ECOSYSTEMS or pass ecosystems")
		return
	}
	offline := cfg.OfflineMode || egress.Offline()
	if offline {
		u, parseErr := url.Parse(strings.TrimSpace(cfg.OSVMirrorURL))
		allowed := parseErr == nil && strings.EqualFold(u.Scheme, "file")
		if !allowed {
			fail(c, http.StatusConflict, "offline_mode", "PARCELOT_OFFLINE_MODE blocks external OSV mirror downloads; configure a file:// mirror URL or import a signed air-gap bundle")
			return
		}
	}
	if !s.osvBootstrapRunning.CompareAndSwap(false, true) {
		fail(c, http.StatusConflict, "osv_mirror_bootstrap_running", "an OSV mirror bootstrap is already running")
		return
	}
	runner := s.osvBootstrap
	if runner == nil {
		runner = s.runOSVBootstrap
	}
	ecosystems := append([]string(nil), selected...)
	go func() {
		defer s.osvBootstrapRunning.Store(false)
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Minute)
		defer cancel()
		if err := runner(ctx, ecosystems); err != nil && s.Log != nil {
			s.Log.Warn("osv mirror bootstrap finished with error")
		}
	}()
	if user, ok := currentUser(c); ok && s.Store != nil {
		s.Store.Audit(c.Request.Context(), user.OrgID, &user.ID, "osv_mirror.bootstrap", strings.Join(ecosystems, ","))
	}
	c.JSON(http.StatusAccepted, gin.H{
		"status":       "started",
		"ecosystems":   ecosystems,
		"offline_mode": offline,
	})
}

func (s *Server) runOSVBootstrap(ctx context.Context, ecosystems []string) error {
	cfg := s.Cfg
	if cfg == nil {
		return nil
	}
	syncCfg := osvmirror.Config{
		BaseURL:     cfg.OSVMirrorURL,
		Ecosystems:  ecosystems,
		Interval:    cfg.OSVMirrorInterval,
		FullRefresh: cfg.OSVMirrorFullRefresh,
	}
	if strings.TrimSpace(syncCfg.BaseURL) == "" {
		syncCfg.BaseURL = osvmirror.DefaultURL
	}
	if syncCfg.Interval <= 0 {
		syncCfg.Interval = time.Hour
	}
	if syncCfg.FullRefresh <= 0 {
		syncCfg.FullRefresh = 7 * 24 * time.Hour
	}
	syncer, err := osvmirror.New(syncCfg, s.Store, s.Log)
	if err != nil {
		return err
	}
	return syncer.RunOnce(ctx)
}
