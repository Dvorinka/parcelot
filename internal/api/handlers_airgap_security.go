package api

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/gin-gonic/gin"

	"github.com/dvorinka/parcelot/internal/airgap"
	"github.com/dvorinka/parcelot/internal/module"
	"github.com/dvorinka/parcelot/internal/scancontract"
	"github.com/dvorinka/parcelot/internal/store"
)

const maxSecurityBundleBodyBytes = 16 << 20

type airgapSecurityExportRequest struct {
	PrivateKeyPEM  string `json:"private_key_pem"`
	IncludeModules bool   `json:"include_modules,omitempty"`
}

func (s *Server) exportAirgapSecurityBundle(c *gin.Context) {
	user, _ := currentUser(c)
	body, err := io.ReadAll(io.LimitReader(c.Request.Body, maxAirgapRequestBytes+1))
	if err != nil || len(body) > maxAirgapRequestBytes {
		fail(c, http.StatusBadRequest, "invalid_body", "request body could not be read or exceeds 1 MiB")
		return
	}
	var req airgapSecurityExportRequest
	if err := json.Unmarshal(body, &req); err != nil {
		fail(c, http.StatusBadRequest, "invalid_json", "request body must be JSON with private_key_pem")
		return
	}
	if err := airgap.ValidatePrivateKeyPEM(req.PrivateKeyPEM); err != nil {
		fail(c, http.StatusBadRequest, "invalid_private_key", "private_key_pem must be a valid Ed25519 private key")
		return
	}

	ctx := c.Request.Context()
	rules, err := s.Store.ListMalwareRuleSets(ctx, user.OrgID)
	if err != nil {
		s.internalError(c, err)
		return
	}
	in := airgap.SecurityBundleInput{
		PrivateKeyPEM: req.PrivateKeyPEM,
		CreatedAt:     time.Now().UTC(),
	}
	for _, r := range rules {
		item := airgap.SecurityRuleItem{
			Name: r.Name, Kind: r.Kind, Version: r.Version, License: r.License,
			Attribution: r.Attribution, Content: r.Content, ExpiresAt: r.ExpiresAt,
		}
		if r.Kind == "clamav" {
			in.ClamAVMetadata = append(in.ClamAVMetadata, item)
		} else {
			in.YARARuleSets = append(in.YARARuleSets, item)
		}
	}

	feeds, err := s.Store.ListThreatIndicatorFeeds(ctx, user.OrgID)
	if err != nil {
		s.internalError(c, err)
		return
	}
	for _, f := range feeds {
		inds, err := s.Store.ListThreatIndicators(ctx, user.OrgID, &f.ID, "", 5000)
		if err != nil {
			s.internalError(c, err)
			return
		}
		entries := make([]airgap.SecurityThreatEntryInput, 0, len(inds))
		for _, ind := range inds {
			var prov map[string]any
			if len(ind.Provenance) > 0 {
				_ = json.Unmarshal(ind.Provenance, &prov)
			}
			entries = append(entries, airgap.SecurityThreatEntryInput{
				IndicatorType: ind.IndicatorType,
				Value:         ind.Value,
				Confidence:    ind.Confidence,
				Severity:      ind.Severity,
				Description:   ind.Description,
				ExpiresAt:     ind.ExpiresAt,
				Provenance:    prov,
			})
		}
		in.ThreatFeeds = append(in.ThreatFeeds, airgap.SecurityThreatFeedItem{
			Name: f.Name, SourceURL: f.SourceURL, License: f.License,
			Attribution: f.Attribution, FreshnessSLOHours: f.FreshnessSLOHours,
			Entries: entries,
		})
	}

	if req.IncludeModules && s.Artifacts != nil {
		mods, err := s.Store.ListModules(ctx, user.OrgID, 100)
		if err != nil {
			s.internalError(c, err)
			return
		}
		for _, m := range mods {
			rc, err := s.Artifacts.Open(ctx, scancontract.ArtifactRef{
				Kind: scancontract.ArtifactModule, Storage: m.ArchiveStorage, Key: m.ArchiveKey,
				SHA256: m.ArchiveSHA256, SizeBytes: m.ArchiveSizeBytes,
			})
			if err != nil {
				continue
			}
			var buf bytes.Buffer
			_, copyErr := io.Copy(&buf, io.LimitReader(rc, maxModuleUploadBytes+1))
			_ = rc.Close()
			if copyErr != nil || buf.Len() > maxModuleUploadBytes {
				continue
			}
			in.Modules = append(in.Modules, airgap.SecurityModuleItem{
				ID: m.ModuleID, Version: m.Version, License: m.License, Archive: buf.Bytes(),
			})
		}
	}

	raw, outer, sm, err := airgap.ExportSecurityBundle(in)
	if err != nil {
		fail(c, http.StatusBadRequest, "export_failed", err.Error())
		return
	}
	s.Store.AuditWithMeta(ctx, user.OrgID, &user.ID, "airgap.security_bundle.export", user.OrgID.String(), map[string]any{
		"yara_count":   len(sm.YARARuleSets),
		"clamav_count": len(sm.ClamAVMetadata),
		"feed_count":   len(sm.ThreatFeeds),
		"module_count": len(sm.Modules),
		"size_bytes":   len(raw),
	})
	c.JSON(http.StatusOK, gin.H{
		"manifest":          outer,
		"security_manifest": sm,
		"bundle_base64":     base64.StdEncoding.EncodeToString(raw),
		"size_bytes":        len(raw),
	})
}

type airgapSecurityImportRequest struct {
	PublicKeyPEM string `json:"public_key_pem"`
	BundleBase64 string `json:"bundle_base64"`
}

func (s *Server) importAirgapSecurityBundle(c *gin.Context) {
	user, _ := currentUser(c)
	body, err := io.ReadAll(io.LimitReader(c.Request.Body, maxSecurityBundleBodyBytes+1))
	if err != nil || len(body) > maxSecurityBundleBodyBytes {
		fail(c, http.StatusRequestEntityTooLarge, "body_too_large", "request body exceeds 16 MiB")
		return
	}
	var req airgapSecurityImportRequest
	if err := json.Unmarshal(body, &req); err != nil {
		fail(c, http.StatusBadRequest, "invalid_json", "request body must be JSON with public_key_pem and bundle_base64")
		return
	}
	if err := airgap.ValidatePublicKeyPEM(req.PublicKeyPEM); err != nil {
		fail(c, http.StatusBadRequest, "invalid_public_key", "public_key_pem must be a valid Ed25519 public key")
		return
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(req.BundleBase64))
	if err != nil || len(raw) == 0 {
		fail(c, http.StatusBadRequest, "invalid_bundle_base64", "bundle_base64 must be non-empty base64 archive bytes")
		return
	}

	trustedKeys, _ := module.ParseTrustedKeys("")
	if s.Cfg != nil && strings.TrimSpace(s.Cfg.ModuleTrustedKeys) != "" {
		parsedKeys, err := module.ParseTrustedKeys(s.Cfg.ModuleTrustedKeys)
		if err != nil {
			fail(c, http.StatusBadRequest, "invalid_module_keys", err.Error())
			return
		}
		trustedKeys = parsedKeys
	}

	// Verify outer signature, payload SHA-256 digests, license metadata, and
	// inner module signatures before writing a single row to PostgreSQL.
	parsed, err := airgap.VerifyAndReadSecurityBundle(raw, req.PublicKeyPEM, trustedKeys, airgapImportLimits)
	if err != nil {
		fail(c, http.StatusBadRequest, "invalid_security_bundle", err.Error())
		return
	}

	ctx := c.Request.Context()
	for _, r := range parsed.YARARuleSets {
		if _, err := s.Store.UpsertMalwareRuleSet(ctx, store.MalwareRuleSetRecord{
			OrgID: user.OrgID, Name: r.Name, Kind: "yara", Version: r.Version,
			License: r.License, Attribution: r.Attribution, Content: r.Content, ExpiresAt: r.ExpiresAt,
		}); err != nil {
			s.internalError(c, err)
			return
		}
	}
	for _, r := range parsed.ClamAVMetadata {
		if _, err := s.Store.UpsertMalwareRuleSet(ctx, store.MalwareRuleSetRecord{
			OrgID: user.OrgID, Name: r.Name, Kind: "clamav", Version: r.Version,
			License: r.License, Attribution: r.Attribution, Content: r.Content, ExpiresAt: r.ExpiresAt,
		}); err != nil {
			s.internalError(c, err)
			return
		}
	}
	importedIndicators := 0
	for _, f := range parsed.ThreatFeeds {
		feed, err := s.Store.UpsertThreatIndicatorFeed(ctx, store.ThreatIndicatorFeedRecord{
			OrgID: user.OrgID, Name: f.Name, SourceURL: f.SourceURL,
			License: f.License, Attribution: f.Attribution, FreshnessSLOHours: f.FreshnessSLOHours,
		})
		if err != nil {
			s.internalError(c, err)
			return
		}
		if len(f.Entries) > 0 {
			recs := make([]store.ThreatIndicatorRecord, 0, len(f.Entries))
			for _, e := range f.Entries {
				prov, _ := json.Marshal(e.Provenance)
				recs = append(recs, store.ThreatIndicatorRecord{
					IndicatorType: e.IndicatorType, Value: e.Value, Confidence: e.Confidence,
					Severity: e.Severity, Description: e.Description, ExpiresAt: e.ExpiresAt, Provenance: prov,
				})
			}
			n, err := s.Store.UpsertThreatIndicators(ctx, user.OrgID, feed.ID, recs)
			if err != nil {
				s.internalError(c, err)
				return
			}
			importedIndicators += n
		}
	}
	s.Store.AuditWithMeta(ctx, user.OrgID, &user.ID, "airgap.security_bundle.import", user.OrgID.String(), map[string]any{
		"yara_count":      len(parsed.YARARuleSets),
		"clamav_count":    len(parsed.ClamAVMetadata),
		"feed_count":      len(parsed.ThreatFeeds),
		"indicator_count": importedIndicators,
		"module_count":    len(parsed.Modules),
	})
	c.JSON(http.StatusOK, gin.H{
		"imported": gin.H{
			"yara_rule_sets":    len(parsed.YARARuleSets),
			"clamav_metadata":   len(parsed.ClamAVMetadata),
			"threat_feeds":      len(parsed.ThreatFeeds),
			"threat_indicators": importedIndicators,
			"modules":           len(parsed.Modules),
		},
		"security_manifest": parsed.Manifest,
	})
}

func (s *Server) getAirgapSecurityBundleFreshness(c *gin.Context) {
	user, _ := currentUser(c)
	ctx := c.Request.Context()
	now := time.Now().UTC()

	rules, err := s.Store.ListMalwareRuleSets(ctx, user.OrgID)
	if err != nil {
		s.internalError(c, err)
		return
	}
	yaraTotal, yaraStale, clamTotal, clamStale := 0, 0, 0, 0
	for _, r := range rules {
		if r.Kind == "clamav" {
			clamTotal++
			if r.Stale {
				clamStale++
			}
		} else {
			yaraTotal++
			if r.Stale {
				yaraStale++
			}
		}
	}

	feeds, err := s.Store.ListThreatIndicatorFeeds(ctx, user.OrgID)
	if err != nil {
		s.internalError(c, err)
		return
	}
	staleFeeds := 0
	feedStatuses := make([]gin.H, 0, len(feeds))
	for _, f := range feeds {
		slo := time.Duration(f.FreshnessSLOHours) * time.Hour
		if slo <= 0 {
			slo = 24 * time.Hour
		}
		isStale := f.LastSyncedAt == nil || now.Sub(*f.LastSyncedAt) > slo
		if isStale {
			staleFeeds++
		}
		feedStatuses = append(feedStatuses, gin.H{
			"id":                  f.ID,
			"name":                f.Name,
			"license":             f.License,
			"freshness_slo_hours": f.FreshnessSLOHours,
			"last_synced_at":      f.LastSyncedAt,
			"stale":               isStale,
		})
	}

	mods, err := s.Store.ListModules(ctx, user.OrgID, 200)
	if err != nil {
		s.internalError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{
		"checked_at": now,
		"yara_rule_sets": gin.H{
			"total": yaraTotal,
			"stale": yaraStale,
		},
		"clamav_metadata": gin.H{
			"total": clamTotal,
			"stale": clamStale,
		},
		"threat_feeds": gin.H{
			"total": len(feeds),
			"stale": staleFeeds,
			"feeds": feedStatuses,
		},
		"modules": gin.H{
			"total": len(mods),
		},
	})
}
