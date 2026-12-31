package api

import (
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"strings"

	"github.com/gin-gonic/gin"

	"github.com/dvorinka/parcelot/internal/config"
	"github.com/dvorinka/parcelot/internal/egress"
	"github.com/dvorinka/parcelot/internal/upgradeconfidence"
)

type autonomyComponent struct {
	ID              string `json:"id"`
	Name            string `json:"name"`
	Layer           string `json:"layer"`
	Control         string `json:"control"` // self_hosted | hybrid_cached | external_default | external_opt_in
	Active          bool   `json:"active"`
	Target          string `json:"target,omitempty"`
	Detail          string `json:"detail"`
	OfflineFallback string `json:"offline_fallback"`
	RemediationHint string `json:"remediation_hint,omitempty"`
}

type autonomySummary struct {
	SelfHostedCount               int    `json:"self_hosted_count"`
	HybridCachedCount             int    `json:"hybrid_cached_count"`
	ExternalActiveCount           int    `json:"external_active_count"`
	ExternalOptionalInactiveCount int    `json:"external_optional_inactive_count"`
	AirgapReadyPct                int    `json:"airgap_ready_pct"`
	OfflineMode                   bool   `json:"offline_mode"`
	NextAction                    string `json:"next_action"`
}

// sanitizeHostTarget strips credentials, paths, and queries so DSNs, API keys,
// and signed webhook URLs never leak through /system/autonomy.
func sanitizeHostTarget(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return ""
	}
	u, err := url.Parse(trimmed)
	if err != nil || u.Host == "" {
		return "configured"
	}
	return u.Scheme + "://" + u.Host
}

// isLoopbackOrInternal classifies a URL or host by its parsed hostname: IP
// literals are checked with netip (loopback, private, link-local, CGNAT), and
// hostnames must be exactly localhost or end with .localhost/.local/.internal.
// Substring matches such as "evil-localhost.example" are external.
func isLoopbackOrInternal(raw string) bool {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return false
	}
	host := raw
	if strings.Contains(raw, "://") {
		u, err := url.Parse(raw)
		if err != nil {
			return false
		}
		host = u.Hostname()
	} else if h, _, err := net.SplitHostPort(raw); err == nil {
		host = h
	}
	host = strings.TrimSuffix(strings.ToLower(strings.Trim(host, "[]")), ".")
	if host == "" {
		return false
	}
	if addr, err := netip.ParseAddr(host); err == nil {
		return egress.AllowedIP(addr)
	}
	return host == "localhost" ||
		strings.HasSuffix(host, ".localhost") ||
		strings.HasSuffix(host, ".local") ||
		strings.HasSuffix(host, ".internal")
}

// registryMirrorTarget returns a credential-free description of the
// configured upgrade-confidence registries for autonomy output.
func registryMirrorTarget(cfg *config.Config) string {
	if cfg == nil {
		return "9 public package registries"
	}
	defaults := upgradeconfidence.DefaultRegistryURLs()
	urls := []struct {
		value, def string
	}{
		{cfg.NPMRegistryURL, defaults.NPM},
		{cfg.PyPIURL, defaults.PyPI},
		{cfg.GoProxyURL, defaults.Go},
		{cfg.CratesIOURL, defaults.CratesIO},
		{cfg.RubyGemsURL, defaults.RubyGems},
		{cfg.PackagistURL, defaults.Packagist},
		{cfg.NuGetURL, defaults.NuGet},
		{cfg.PubURL, defaults.Pub},
		{cfg.MavenURL, defaults.Maven},
	}
	hosts := map[string]bool{}
	custom := false
	for _, item := range urls {
		value := strings.TrimSpace(item.value)
		if value == "" {
			value = item.def
		}
		if value != item.def {
			custom = true
		}
		if target := sanitizeHostTarget(value); target != "" {
			hosts[target] = true
		}
	}
	if !custom {
		return "9 public package registries"
	}
	unique := make([]string, 0, len(hosts))
	for h := range hosts {
		unique = append(unique, h)
	}
	sortStrings(unique)
	return "custom registry mirrors: " + strings.Join(unique, ", ")
}

func (s *Server) systemAutonomy(c *gin.Context) {
	user, _ := currentUser(c)
	snap, err := s.Store.AutonomySnapshot(c.Request.Context(), user.OrgID)
	if err != nil {
		s.internalError(c, err)
		return
	}
	freshnessSignals, err := s.Store.FreshnessSignals(c.Request.Context(), user.OrgID)
	if err != nil {
		s.internalError(c, err)
		return
	}

	dbTarget := sanitizeHostTarget(s.Cfg.DatabaseURL)
	dbControl := "self_hosted"
	if dbTarget != "" && !isLoopbackOrInternal(dbTarget) {
		dbControl = "external_opt_in"
	}

	artifactStatus := s.Artifacts.Status()
	artifactControl := "self_hosted"
	artifactTarget := "local filesystem"
	artifactDetail := "Storing scan and SBOM artifacts directly on the control-plane disk."
	if artifactStatus.DefaultBackend == "object-store" {
		artifactTarget = sanitizeHostTarget(artifactStatus.ObjectStoreEndpoint)
		if isLoopbackOrInternal(artifactTarget) {
			artifactControl = "self_hosted"
			artifactDetail = fmt.Sprintf("Using internal S3-compatible bucket %s.", artifactStatus.ObjectStoreBucket)
		} else {
			artifactControl = "external_opt_in"
			artifactDetail = fmt.Sprintf("Using external S3-compatible bucket %s.", artifactStatus.ObjectStoreBucket)
		}
	}

	offlineMode := s.Cfg.OfflineMode || egress.Offline()
	osvBaseRaw := strings.TrimSpace(s.Cfg.OSVBaseURL)
	if osvBaseRaw == "" {
		osvBaseRaw = "https://api.osv.dev"
	}
	osvTarget := sanitizeHostTarget(osvBaseRaw)
	osvMirrored := snap.OSVMirrorSyncedEcosystems > 0
	osvControl := "external_default"
	osvDetail := fmt.Sprintf("Quick OSV scans and online CLI runs query %s unless --offline is passed.", osvTarget)
	osvHint := "Set PARCELOT_OSV_MIRROR_ECOSYSTEMS (for example npm,Go,PyPI) to mirror advisories into PostgreSQL."
	if osvMirrored {
		osvControl = "hybrid_cached"
		osvDetail = fmt.Sprintf("Local OSV mirror holds %d records across %d ecosystems.", snap.OSVMirrorRecords, snap.OSVMirrorSyncedEcosystems)
		osvHint = ""
	}
	if offlineMode {
		osvControl = "external_opt_in"
		if osvMirrored {
			osvControl = "hybrid_cached"
			osvDetail += " PARCELOT_OFFLINE_MODE blocks public outbound HTTP(S); live lookups to " + osvTarget + " are blocked."
		} else {
			osvDetail = "PARCELOT_OFFLINE_MODE blocks live OSV API lookups to " + osvTarget + "; no local OSV mirror records are ready."
			osvHint = "Populate the local OSV mirror from a file:// mirror or import a signed air-gap bundle."
		}
	}

	intelControl := "external_default"
	intelDetail := "No threat-intelligence feeds synced yet; defaults pull from CISA KEV, EPSS, OSV, GitHub Advisories, and NVD."
	intelHint := "Sync feeds in Intelligence or import an Ed25519-signed bundle with `parcelot airgap import`."
	if snap.IntelSourcesSynced > 0 {
		intelControl = "hybrid_cached"
		intelDetail = fmt.Sprintf("%d of %d feeds cached locally in PostgreSQL (%d items).", snap.IntelSourcesSynced, snap.IntelSourcesTotal, snap.IntelItemsTotal)
		intelHint = ""
	}

	regAgeControl := "hybrid_cached"
	if snap.ReleaseMetaCached == 0 {
		regAgeControl = "external_default"
	}

	components := []autonomyComponent{
		{
			ID:              "web-console",
			Name:            "React console, fonts & docs",
			Layer:           "frontend",
			Control:         "self_hosted",
			Active:          true,
			Target:          "parcelot-api",
			Detail:          "SPA assets, Instrument Sans/IBM Plex Mono WOFF2 fonts, and offline /docs are served locally. CSP excludes Google Fonts CDNs.",
			OfflineFallback: "Works fully offline with zero third-party runtime fetches.",
		},
		{
			ID:              "control-plane",
			Name:            "Go/Gin API & policy engine",
			Layer:           "control_plane",
			Control:         "self_hosted",
			Active:          true,
			Target:          "parcelot-api",
			Detail:          "Auth, RBAC, OIDC/SAML/SCIM protocol engines, VEX, SBOM, reachability, CODEOWNERS, and deployment parsing run in-process.",
			OfflineFallback: "100% self-contained with zero outbound dependency.",
		},
		{
			ID:              "postgres",
			Name:            "PostgreSQL 16 state & job queue",
			Layer:           "database",
			Control:         dbControl,
			Active:          true,
			Target:          dbTarget,
			Detail:          "Holds relational state, transactional SKIP LOCKED + LISTEN/NOTIFY job queue, HA leases, mirrors, and posture snapshots. Zero Redis/Kafka needed.",
			OfflineFallback: "Runs fully inside your Compose or cluster network.",
		},
		{
			ID:              "artifact-store",
			Name:            "Artifact byte plane",
			Layer:           "control_plane",
			Control:         artifactControl,
			Active:          true,
			Target:          artifactTarget,
			Detail:          artifactDetail,
			OfflineFallback: "Keep PARCELOT_ARTIFACT_STORAGE=control-plane or use a self-hosted S3 store.",
		},
		{
			ID:              "osv-api",
			Name:            "OSV vulnerability lookup",
			Layer:           "intelligence",
			Control:         osvControl,
			Active:          true,
			Target:          osvTarget,
			Detail:          osvDetail,
			OfflineFallback: "Local PostgreSQL OSV mirror, Grype/Trivy offline DBs, or `parcelot ci scan --offline`.",
			RemediationHint: osvHint,
		},
		{
			ID:              "intel-feeds",
			Name:            "Threat-intelligence feeds",
			Layer:           "intelligence",
			Control:         intelControl,
			Active:          true,
			Target:          "cisa.gov / epss / ghsa / nvd / osv",
			Detail:          intelDetail,
			OfflineFallback: "Cached in PostgreSQL and replaceable via `parcelot airgap export|import`.",
			RemediationHint: intelHint,
		},
		{
			ID:              "registry-release-age",
			Name:            "Upgrade-confidence release age",
			Layer:           "registries",
			Control:         regAgeControl,
			Active:          true,
			Target:          registryMirrorTarget(s.Cfg),
			Detail:          fmt.Sprintf("%d package release timestamps cached in PostgreSQL (fetched once per version on miss).", snap.ReleaseMetaCached),
			OfflineFallback: "Returns explicit unknown release date when offline or uncached; never blocks upgrades.",
			RemediationHint: "Configure PARCELOT_*_URL private mirrors or leave uncached in air-gapped networks; semver distance and cross-repo PR history stay local.",
		},
		{
			ID:              "supply-chain-apis",
			Name:            "EOL & OpenSSF Scorecard APIs",
			Layer:           "intelligence",
			Control:         "hybrid_cached",
			Active:          true,
			Target:          firstNonEmpty(sanitizeHostTarget(s.Cfg.EOLAPIURL), "https://endoflife.date") + " / securityscorecards.dev",
			Detail:          "EOL evaluation reads the configured EOL source with a bounded request and never fabricates a date; OpenSSF Scorecard lookups run only when explicitly requested.",
			OfflineFallback: "Built-in EOL fallback table works offline; Scorecard stays skipped.",
		},
		{
			ID:              "git-forges",
			Name:            "External Git forge connections",
			Layer:           "forges",
			Control:         "external_opt_in",
			Active:          snap.GitHubConnections > 0 || snap.GitLabConnections > 0 || snap.BitbucketAzureConnections > 0,
			Target:          "github.com / gitlab / bitbucket / azuredevops",
			Detail:          fmt.Sprintf("%d GitHub, %d GitLab, %d Bitbucket/Azure DevOps connections active.", snap.GitHubConnections, snap.GitLabConnections, snap.BitbucketAzureConnections),
			OfflineFallback: "Use `parcelot ci scan --upload` or self-hosted Gitea/Forgejo/generic Git.",
		},
		{
			ID:              "self-hosted-git",
			Name:            "Self-hosted Git connections",
			Layer:           "forges",
			Control:         "self_hosted",
			Active:          snap.SelfHostedGitConnections > 0,
			Target:          "gitea / forgejo / git",
			Detail:          fmt.Sprintf("%d self-hosted Gitea, Forgejo, or generic Git connections active.", snap.SelfHostedGitConnections),
			OfflineFallback: "Runs fully inside private infrastructure.",
		},
		{
			ID:              "oci-registries",
			Name:            "OCI v2 container registries",
			Layer:           "registries",
			Control:         "external_opt_in",
			Active:          snap.RegistryConnections > 0,
			Detail:          fmt.Sprintf("%d OCI container registry connections configured.", snap.RegistryConnections),
			OfflineFallback: "Scan offline `oci-archive:` tarballs with `parcelot-scan-worker`.",
		},
		{
			ID:              "identity-providers",
			Name:            "OIDC, SAML 2.0 & SCIM IdPs",
			Layer:           "control_plane",
			Control:         "external_opt_in",
			Active:          snap.OIDCProvidersEnabled > 0 || snap.SAMLProvidersEnabled > 0 || snap.SCIMTokensActive > 0,
			Detail:          fmt.Sprintf("%d OIDC, %d SAML enabled, %d active SCIM tokens.", snap.OIDCProvidersEnabled, snap.SAMLProvidersEnabled, snap.SCIMTokensActive),
			OfflineFallback: "Built-in password and cookie/API-token auth works without any external IdP.",
		},
		{
			ID:              "scan-workers",
			Name:            "Scan workers & pinned engines",
			Layer:           "workers",
			Control:         "hybrid_cached",
			Active:          snap.ScanWorkersTotal > 0,
			Target:          "bwrap + osv-scanner / syft / grype / trivy",
			Detail:          fmt.Sprintf("%d enabled (%d online). Syft, Grype, and Trivy run offline with read-only DBs; OSV-Scanner needs api.osv.dev unless offline.", snap.ScanWorkersTotal, snap.ScanWorkersOnline),
			OfflineFallback: "Pre-provision Grype/Trivy DBs with ensure-grype-db and ensure-trivy-db; keep bwrap local.",
			RemediationHint: "Register an external parcelot-scan-worker only when running full repo/container scans.",
		},
		{
			ID:              "update-workers",
			Name:            "Update workers (Renovate / lockfile-regen)",
			Layer:           "workers",
			Control:         "external_opt_in",
			Active:          snap.UpdateWorkersTotal > 0,
			Target:          "renovate:39 + package managers",
			Detail:          fmt.Sprintf("%d enabled (%d online). Queries package registries and GitHub when planning or opening draft PRs.", snap.UpdateWorkersTotal, snap.UpdateWorkersOnline),
			OfflineFallback: "Point package managers at internal registry mirrors when operating on restricted networks.",
		},
		{
			ID:              "agent-workers",
			Name:            "Remediation agent workers",
			Layer:           "workers",
			Control:         "external_opt_in",
			Active:          snap.AgentWorkersTotal > 0,
			Target:          "claude / codex / custom command",
			Detail:          fmt.Sprintf("%d enabled (%d online). Propose-first unless AllowApply=true with operator-supplied CLI credentials.", snap.AgentWorkersTotal, snap.AgentWorkersOnline),
			OfflineFallback: "Leave disabled or wire a local self-hosted model command adapter.",
		},
		{
			ID:              "notifications-siem",
			Name:            "Notifications & SIEM audit streams",
			Layer:           "observability",
			Control:         "external_opt_in",
			Active:          snap.NotificationDestinations > 0 || snap.SIEMSinksEnabled > 0,
			Detail:          fmt.Sprintf("%d enabled notification destinations, %d enabled SIEM sinks.", snap.NotificationDestinations, snap.SIEMSinksEnabled),
			OfflineFallback: "Audit logs and alert state remain persisted locally in PostgreSQL.",
		},
		{
			ID:              "telemetry",
			Name:            "OTLP traces & Sentry error reporting",
			Layer:           "observability",
			Control:         "external_opt_in",
			Active:          s.Cfg.OTELEndpoint != "" || s.Cfg.OTELTracesEndpoint != "" || s.Cfg.SentryDSN != "",
			Target:          sanitizeHostTarget(firstNonEmpty(s.Cfg.OTELTracesEndpoint, s.Cfg.OTELEndpoint, s.Cfg.SentryDSN)),
			Detail:          "Optional OTLP/HTTP trace exporter and Sentry-protocol error client; Prometheus /metrics is always served locally.",
			OfflineFallback: "Leave OTEL_* and SENTRY_DSN unset, or point them at self-hosted Maple and Rustrak.",
		},
	}

	var sum autonomySummary
	sum.OfflineMode = offlineMode
	for _, item := range components {
		switch item.Control {
		case "self_hosted":
			if item.Active {
				sum.SelfHostedCount++
			}
		case "hybrid_cached":
			if item.Active {
				sum.HybridCachedCount++
			}
		case "external_default", "external_opt_in":
			if item.Active {
				sum.ExternalActiveCount++
			} else {
				sum.ExternalOptionalInactiveCount++
			}
		}
	}
	totalActive := sum.SelfHostedCount + sum.HybridCachedCount + sum.ExternalActiveCount
	if totalActive > 0 {
		sum.AirgapReadyPct = ((sum.SelfHostedCount + sum.HybridCachedCount) * 100) / totalActive
	}
	switch {
	case offlineMode && !osvMirrored:
		sum.NextAction = "PARCELOT_OFFLINE_MODE is enabled without a ready OSV mirror: populate a local file:// mirror or import a signed air-gap bundle."
	case !osvMirrored:
		sum.NextAction = fmt.Sprintf("Enable PARCELOT_OSV_MIRROR_ECOSYSTEMS to mirror OSV advisories into PostgreSQL and remove live %s lookups.", osvTarget)
	case offlineMode:
		sum.NextAction = "PARCELOT_OFFLINE_MODE is enabled; public outbound HTTP(S) is blocked and cached/mirrored intelligence is served locally."
	case snap.IntelSourcesSynced == 0:
		sum.NextAction = "Sync threat-intelligence feeds in Intelligence or import an Ed25519-signed air-gap bundle."
	case snap.ReleaseMetaCached == 0:
		sum.NextAction = "Upgrade-confidence release dates populate lazily on inspection and cache locally in PostgreSQL."
	default:
		sum.NextAction = "Core control plane, storage, and local mirrors are self-sufficient; remaining external links are opt-in."
	}

	freshness := s.buildExternalFreshness(freshnessSignals)
	staleCount := 0
	for _, entry := range freshness {
		if entry.Stale {
			staleCount++
		}
	}
	writeJSONETag(c, gin.H{
		"components":    components,
		"freshness":     freshness,
		"freshness_slo": map[string]any{"every_source_has_owner_and_slo": true, "stale_count": staleCount, "alerts": freshnessAlerts(freshness)},
		"summary":       sum,
		"offline_mode":  offlineMode,
	})
}

func sortStrings(values []string) {
	for i := 1; i < len(values); i++ {
		for j := i; j > 0 && values[j] < values[j-1]; j-- {
			values[j], values[j-1] = values[j-1], values[j]
		}
	}
}

func firstNonEmpty(values ...string) string {
	for _, v := range values {
		if strings.TrimSpace(v) != "" {
			return v
		}
	}
	return ""
}
