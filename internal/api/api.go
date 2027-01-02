// Package api is Parcelot's control-plane HTTP surface.
package api

import (
	"context"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"go.uber.org/zap"

	"github.com/dvorinka/parcelot/internal/artifacts"
	"github.com/dvorinka/parcelot/internal/buildinfo"
	"github.com/dvorinka/parcelot/internal/config"
	"github.com/dvorinka/parcelot/internal/egress"
	"github.com/dvorinka/parcelot/internal/github"
	"github.com/dvorinka/parcelot/internal/secrets"
	"github.com/dvorinka/parcelot/internal/store"
	"github.com/dvorinka/parcelot/internal/telemetry"
)

// Server owns API dependencies and routing.
type Server struct {
	Cfg                    *config.Config
	Store                  *store.Store
	Cipher                 *secrets.Cipher
	Log                    *zap.Logger
	Started                time.Time
	Engine                 *gin.Engine
	Artifacts              *artifacts.Store
	Metrics                *telemetry.Metrics
	sentry                 *telemetry.SentryClient
	tracer                 atomic.Pointer[telemetry.Tracer]
	lastAutomationSync     atomic.Int64
	lastIntelligenceSeed   atomic.Int64
	lastMaintenanceCleanup atomic.Int64
	nextSIEMFlushUnixNano  atomic.Int64
	limiter                *loginLimiter
	deviceLimiter          *loginLimiter
	extSevMu               sync.Mutex
	extSevCache            map[string]extSevEntry
	ghAppMu                sync.Mutex
	ghAppCache             map[uuid.UUID]cachedGitHubApp
	httpClient             *http.Client
	intelImportOnce        sync.Once
	intelImportSem         chan struct{}
	intelETagMu            sync.Mutex
	intelETags             map[string]string
	webhookSecretMu        sync.Mutex
	webhookSecretCache     []webhookSecret
	webhookSecretCachedAt  time.Time
	osvBootstrapRunning    atomic.Bool
	osvBootstrap           func(context.Context, []string) error
	mcpSessionsMu          sync.Mutex
	mcpSessions            map[string]*mcpHTTPSession
}

var sharedOSVHTTPClient = &http.Client{
	Timeout: 30 * time.Second,
	Transport: egress.WrapTransport(&http.Transport{
		MaxIdleConns:        64,
		MaxIdleConnsPerHost: 16,
		IdleConnTimeout:     90 * time.Second,
	}),
}

type extSevEntry struct {
	severity  string
	expiresAt time.Time
}

type cachedGitHubApp struct {
	appID   int64
	keyHash [32]byte
	apiBase string
	app     *github.App
}

// New constructs the API server and its Gin router.
func New(cfg *config.Config, st *store.Store, cipher *secrets.Cipher, log *zap.Logger, artifactStore *artifacts.Store) *Server {
	s := &Server{
		Cfg:           cfg,
		Store:         st,
		Cipher:        cipher,
		Log:           log,
		Started:       time.Now(),
		Artifacts:     artifactStore,
		Metrics:       telemetry.NewMetrics(),
		limiter:       newLoginLimiter(8, time.Minute),
		deviceLimiter: newLoginLimiter(20, time.Minute),
		ghAppCache:    make(map[uuid.UUID]cachedGitHubApp),
		httpClient:    sharedOSVHTTPClient,
		intelETags:    make(map[string]string),
	}
	if cfg != nil && cfg.SentryDSN != "" {
		if client, err := telemetry.NewSentryClient(cfg.SentryDSN, cfg.Env); err == nil {
			s.sentry = client
		}
	}
	serviceName := "parcelot-api"
	environment := "development"
	if cfg != nil {
		if cfg.OTELServiceName != "" {
			serviceName = cfg.OTELServiceName
		}
		environment = cfg.Env
	}
	s.tracer.Store(telemetry.NewDisabled(serviceName, buildinfo.Current().Version, environment))
	if artifactStore != nil {
		status := artifactStore.Status()
		s.Metrics.SetArtifactStorageInfo(status.DefaultBackend, status.ControlPlaneEnabled, status.ObjectStoreEnabled)
	}
	s.Engine = s.buildRouter()
	return s
}

// SetSentryClient installs the opt-in Sentry client (nil-safe).
func (s *Server) SetSentryClient(c *telemetry.SentryClient) { s.sentry = c }

// SentryClient returns the active Sentry client, if any.
func (s *Server) SentryClient() *telemetry.SentryClient { return s.sentry }

// FlushSentry drains queued Sentry events up to timeout.
func (s *Server) FlushSentry(timeout time.Duration) {
	if s.sentry != nil {
		s.sentry.Flush(timeout)
	}
}

// SetTracer replaces the server's active OpenTelemetry tracer atomically.
func (s *Server) SetTracer(tracer *telemetry.Tracer) {
	if tracer == nil {
		return
	}
	s.tracer.Store(tracer)
}

// osvHTTPClient returns the shared pooled HTTP client used by OSV lookups.
func (s *Server) osvHTTPClient() *http.Client {
	if s != nil && s.httpClient != nil {
		return s.httpClient
	}
	return sharedOSVHTTPClient
}

func (s *Server) activeTracer() *telemetry.Tracer {
	if tracer := s.tracer.Load(); tracer != nil {
		return tracer
	}
	return telemetry.NewDisabled("parcelot-api", buildinfo.Current().Version, "development")
}

func (s *Server) buildRouter() *gin.Engine {
	if s.Cfg != nil && s.Cfg.Env == "production" {
		gin.SetMode(gin.ReleaseMode)
	}
	router := gin.New()
	_ = router.SetTrustedProxies(nil)
	router.Use(
		s.sentryRecovery(),
		s.observabilityMiddleware(),
		s.securityHeaders(),
		s.cors(),
		s.gzipMiddleware(),
		s.staticCacheHeaders(),
	)

	s.registerProbes(router)
	s.registerPublicAuthRoutes(router)
	s.registerSCIMRoutes(router)
	s.registerPublicWebhookRoutes(router)
	s.registerPublicViewRoutes(router)
	s.registerWorkerRoutes(router)
	s.registerAuthenticatedRoutes(router)
	s.registerStaticRoutes(router)
	return router
}

func (s *Server) registerProbes(router *gin.Engine) {
	router.GET("/healthz", s.health)
	router.GET("/readyz", s.ready)
	router.GET("/metrics", s.prometheusMetrics)
	router.GET("/api/v1/meta", s.meta)
	router.GET("/llms.txt", s.llmsText)
	router.GET("/.well-known/agents.json", s.agentsDiscovery)
	router.GET("/.well-known/security.txt", s.securityTxt)
}

func (s *Server) registerPublicAuthRoutes(router *gin.Engine) {
	router.POST("/api/v1/live/sensors/ingest", s.sensorIngest)
	router.GET("/api/v1/auth/oidc/providers", s.listPublicOIDCProviders)
	router.GET("/api/v1/auth/oidc/:slug/start", s.startOIDC)
	router.GET("/api/v1/auth/oidc/:slug/callback", s.oidcCallback)

	router.GET("/api/v1/auth/saml/providers", s.listPublicSAMLProviders)
	router.GET("/api/v1/auth/saml/:slug/metadata", s.samlMetadata)
	router.GET("/api/v1/auth/saml/:slug/start", s.startSAML)
	router.POST("/api/v1/auth/saml/:slug/acs", s.samlACS)

	router.POST("/api/v1/auth/login", s.login)
	router.POST("/api/v1/auth/token", s.cliToken)
	router.POST("/api/v1/auth/device", s.startCLIDeviceAuth)
	router.POST("/api/v1/auth/device/poll", s.pollCLIDeviceAuth)
}

func (s *Server) registerPublicViewRoutes(router *gin.Engine) {
	router.GET("/api/v1/public/views/:public_id", s.getPublicView)
	router.GET("/api/v1/public/gates/:id", s.getPublicGate)
}

func (s *Server) registerSCIMRoutes(router *gin.Engine) {
	scim := router.Group("/api/v1/scim/v2", s.requireSCIMToken())
	scim.GET("/ServiceProviderConfig", s.scimServiceProviderConfig)
	scim.GET("/Users", s.scimListUsers)
	scim.POST("/Users", s.scimCreateUser)
	scim.GET("/Users/:id", s.scimGetUser)
	scim.PUT("/Users/:id", s.scimPutUser)
	scim.PATCH("/Users/:id", s.scimPatchUser)
	scim.DELETE("/Users/:id", s.scimDeleteUser)
	scim.GET("/Groups", s.scimListGroups)
	scim.POST("/Groups", s.scimCreateGroup)
	scim.GET("/Groups/:id", s.scimGetGroup)
	scim.PUT("/Groups/:id", s.scimPutGroup)
	scim.PATCH("/Groups/:id", s.scimPatchGroup)
	scim.DELETE("/Groups/:id", s.scimDeleteGroup)
}

func (s *Server) registerPublicWebhookRoutes(router *gin.Engine) {
	router.POST("/api/v1/webhooks/github", s.githubWebhook)
	router.POST("/api/v1/webhooks/github-pat", s.githubPATWebhook)
	router.POST("/api/v1/webhooks/gitlab", s.gitlabWebhook)
	router.POST("/api/v1/webhooks/gitea", s.giteaWebhook)
	router.POST("/api/v1/webhooks/forgejo", s.forgejoWebhook)
	router.POST("/api/v1/webhooks/bitbucket", s.bitbucketWebhook)
	router.POST("/api/v1/webhooks/azuredevops", s.azureDevOpsWebhook)
}

func (s *Server) registerWorkerRoutes(router *gin.Engine) {
	scanWorker := router.Group("/api/v1/scan-worker", s.requireScanWorker())
	scanWorker.POST("/claim", s.claimScanWork)
	scanWorker.POST("/runs/:id/heartbeat", s.heartbeatScanRun)
	scanWorker.POST("/runs/:id/artifacts", s.uploadScanArtifact)
	scanWorker.GET("/runs/:id/artifacts/input", s.downloadScanInputArtifact)
	scanWorker.GET("/runs/:id/materialize", s.materializeScanSnapshot)
	scanWorker.POST("/runs/:id/credentials", s.issueScanRunCredential)
	scanWorker.POST("/runs/:id/credentials/revoke", s.revokeScanRunCredential)
	scanWorker.POST("/runs/:id/registry-credential", s.issueRegistryCredential)
	scanWorker.POST("/runs/:id/registry-credential/revoke", s.revokeRegistryCredential)
	scanWorker.POST("/runs/:id/result", s.completeScanRun)

	updateWorker := router.Group("/api/v1/update-worker", s.requireUpdateWorker())
	updateWorker.POST("/claim", s.claimUpdateWork)
	updateWorker.POST("/runs/:id/heartbeat", s.heartbeatUpdateRun)
	updateWorker.GET("/runs/:id/materialize", s.materializeUpdateSnapshot)
	updateWorker.POST("/runs/:id/credentials", s.issueUpdateRunCredential)
	updateWorker.POST("/runs/:id/credentials/revoke", s.revokeUpdateRunCredential)
	updateWorker.POST("/runs/:id/result", s.completeUpdateRun)

	agentWorker := router.Group("/api/v1/agent-worker", s.requireAgentWorker())
	agentWorker.POST("/claim", s.claimAgentWork)
	agentWorker.POST("/runs/:id/heartbeat", s.heartbeatAgentRun)
	agentWorker.GET("/runs/:id/materialize", s.materializeAgentSnapshot)
	agentWorker.POST("/runs/:id/credentials", s.issueAgentRunCredential)
	agentWorker.POST("/runs/:id/credentials/revoke", s.revokeAgentRunCredential)
	agentWorker.POST("/runs/:id/result", s.completeAgentRun)
}

func (s *Server) registerAuthenticatedRoutes(router *gin.Engine) {
	authed := router.Group("/api/v1", s.requireAuth(), s.enforceOrgAccessPolicy(), s.auditTokenWrites())
	admin := router.Group("/api/v1", s.requireAuth(), s.enforceOrgAccessPolicy(), s.auditTokenWrites(), s.requireRole("admin"))

	authed.POST("/mcp", s.mcpPOST)
	authed.GET("/mcp", s.mcpGET)
	authed.DELETE("/mcp", s.mcpDELETE)

	authed.POST("/auth/logout", s.logout)
	authed.GET("/auth/me", s.me)
	authed.GET("/auth/sessions", s.listSessions)
	authed.DELETE("/auth/sessions/:id", s.revokeSession)
	authed.DELETE("/auth/sessions", s.revokeAllSessions)
	authed.GET("/org/policy", s.getOrgPolicy)
	authed.GET("/ai/providers", s.listAIProviders)
	authed.GET("/ai/providers/presets", s.listAIProviderPresets)
	authed.GET("/ai/policy", s.getAIPolicy)
	authed.GET("/ai/usage/summary", s.getAIUsageSummary)
	authed.GET("/projects/:id/ai-policy", s.requireProjectPermission("read"), s.getProjectAIPolicy)
	authed.PUT("/projects/:id/ai-policy", s.requireScope("write"), s.requireProjectPermission("maintain"), s.putProjectAIPolicy)
	authed.GET("/projects/:id/policy/evaluations", s.requireProjectPermission("read"), s.listProjectPolicyEvaluations)
	authed.GET("/gates/:id", s.getGateDetail)
	authed.GET("/projects/:id/supply-chain-signals", s.requireProjectPermission("read"), s.getProjectSupplyChainSignals)
	authed.POST("/projects/:id/supply-chain-signals/refresh", s.requireScope("write"), s.requireProjectPermission("maintain"), s.refreshProjectSupplyChainSignals)
	authed.POST("/projects/:id/policy/publish-gate", s.requireScope("write"), s.requireProjectPermission("maintain"), s.publishProjectGate)
	authed.GET("/auth/device/info", s.cliDeviceInfo)
	authed.POST("/auth/device/approve", s.approveCLIDeviceAuth)
	authed.GET("/auth/tokens", s.listTokens)
	authed.POST("/auth/tokens", s.requireScope("write"), s.createToken)
	authed.DELETE("/auth/tokens/:id", s.requireScope("write"), s.revokeToken)
	authed.POST("/ci/ingest", s.requireScope("write"), s.ingestCIScan)

	authed.GET("/overview", s.overview)
	authed.GET("/board/bootstrap", s.boardBootstrap)
	authed.GET("/board/fix-this-week", s.fixThisWeek)
	authed.GET("/board/plan", s.getBoardPlan)
	authed.PUT("/board/plan", s.requireScope("write"), s.putBoardPlan)
	authed.DELETE("/board/plan", s.requireScope("write"), s.deleteBoardPlan)
	authed.GET("/system/autonomy", s.systemAutonomy)
	authed.GET("/observability/status", s.observabilityStatus)
	authed.GET("/fleet/status", s.getFleetStatus)
	authed.GET("/org/members", s.listOrgMembers)
	authed.GET("/teams", s.listTeams)
	authed.GET("/teams/:id", s.getTeam)
	authed.GET("/projects", s.listProjects)
	authed.GET("/projects/:id", s.requireProjectPermission("read"), s.getProject)
	authed.PATCH("/projects/:id", s.requireScope("write"), s.requireProjectPermission("maintain"), s.updateProject)
	authed.GET("/project-exclusions", s.listProjectSyncExclusions)
	authed.GET("/dependency-index", s.dependencyIndex)
	authed.GET("/dependency-packages", s.dependencyPackages)
	authed.GET("/projects/:id/inventory", s.requireProjectPermission("read"), s.projectInventory)
	authed.GET("/projects/:id/inventory/snapshots", s.requireProjectPermission("read"), s.projectInventorySnapshots)
	authed.GET("/projects/:id/dependency-diff", s.requireProjectPermission("read"), s.projectDependencyDiff)
	authed.GET("/projects/:id/dependency-graph", s.requireProjectPermission("read"), s.projectDependencyGraph)
	authed.GET("/projects/:id/scan-schedules", s.requireProjectPermission("read"), s.listScanSchedules)
	authed.GET("/projects/:id/update-schedule", s.requireProjectPermission("read"), s.getUpdateSchedule)
	authed.GET("/projects/:id/workspaces", s.requireProjectPermission("read"), s.getProjectWorkspaces)
	authed.GET("/updates/portfolio/campaigns", s.listPortfolioUpdateCampaigns)
	authed.POST("/updates/portfolio/consolidate", s.requireScope("write"), s.consolidatePortfolioSprawl)
	authed.GET("/jobs", s.listJobs)
	authed.GET("/jobs/:id", s.getJob)
	authed.GET("/intelligence/sources", s.listIntelligenceSources)
	authed.GET("/taxonomy/cwe", s.lookupCWETaxonomy)
	authed.GET("/intelligence/feeds", s.listIntelligenceNewsFeeds)
	authed.GET("/intelligence/feeds/presets", s.listIntelligenceNewsFeedPresets)
	authed.GET("/intelligence/osv-mirror", s.getOSVMirrorStatus)
	authed.GET("/intelligence/items", s.listIntelligenceItems)
	authed.GET("/intelligence/policy", s.getSeverityPolicy)
	authed.GET("/intelligence/matches", s.listIntelligenceMatches)
	authed.GET("/intelligence/delta", s.listIntelligenceDelta)
	authed.POST("/intelligence/ssvc/evaluate", s.evaluateSSVC)
	authed.GET("/watchtower", s.getWatchtower)
	authed.GET("/scan-workers", s.listScanWorkers)
	authed.GET("/scan-requests", s.listScanRequests)
	authed.GET("/update-workers", s.listUpdateWorkers)
	authed.GET("/update-requests", s.listUpdateRequests)
	authed.GET("/update-requests/:id", s.getUpdateRequest)
	authed.GET("/upgrade-confidence", s.getUpgradeConfidence)
	authed.GET("/agent-workers", s.listAgentWorkers)
	authed.GET("/agent-tasks", s.listAgentTasks)
	authed.GET("/agent-tasks/:id", s.getAgentTask)
	authed.GET("/credential-grants", s.listCredentialGrants)
	authed.GET("/remediation-plans", s.listRemediationPlans)
	authed.GET("/remediation-plans/:id", s.getRemediationPlan)
	authed.GET("/scan-requests/:id", s.getScanRequest)
	authed.GET("/scan-requests/:id/artifacts/:artifact_id/content", s.downloadScanArtifact)
	authed.GET("/scan-requests/:id/diff", s.scanRequestDiff)
	authed.GET("/scan-requests/:id/sbom", s.downloadScanSBOM)
	authed.GET("/scan-requests/:id/sbom/diff", s.scanRequestSBOMDiff)
	authed.GET("/scan-requests/:id/sarif", s.downloadScanSARIF)
	authed.GET("/sboms", s.listSBOMs)
	authed.GET("/scan-requests/:id/findings", s.scanRequestEvidence(false))
	authed.GET("/scan-requests/:id/observations", s.scanRequestObservations)
	authed.GET("/scan-requests/:id/packages", s.scanRequestEvidence(true))
	authed.GET("/projects/:id/findings", s.requireProjectPermission("read"), s.projectFindings)
	authed.GET("/findings", s.listPortfolioFindings)
	authed.GET("/findings/packages", s.listPortfolioPackages)
	authed.GET("/findings/advisories", s.listPortfolioAdvisories)
	authed.GET("/projects/:id/ingested-findings", s.requireProjectPermission("read"), s.listProjectIngestedFindings)
	authed.GET("/risk-signals", s.listRiskSignals)
	authed.GET("/risk-signals/legend", s.riskSignalMetadataLegend)
	authed.GET("/risk-signals/registry", s.listRiskSignalRegistry)
	authed.GET("/packages/risk", s.getPackageRisk)
	authed.GET("/packages/risky", s.listRiskyPackages)
	authed.GET("/modules", s.listModules)
	authed.GET("/modules/adapters", s.listEngineAdapters)
	authed.GET("/attestations", s.listOrgAttestations)
	authed.GET("/projects/:id/attestations", s.requireProjectPermission("read"), s.listProjectAttestations)
	authed.POST("/projects/:id/attestations/verify", s.requireScope("write"), s.requireProjectPermission("maintain"), s.verifyProjectAttestation)
	authed.GET("/security-graph", s.getSecurityGraph)
	authed.GET("/projects/:id/security-graph", s.requireProjectPermission("read"), s.getProjectSecurityGraph)
	authed.GET("/security/taxonomy", s.getSecurityTaxonomy)
	authed.GET("/security/policy-rules", s.listSecurityPolicyRules)
	authed.POST("/security/policy-rules/evaluate", s.evaluateSecurityPolicy)
	authed.GET("/security/quarantines", s.listFindingQuarantines)
	authed.POST("/security/quarantines", s.requireScope("write"), s.createFindingQuarantine)
	authed.POST("/security/quarantines/:id/release", s.requireScope("write"), s.releaseFindingQuarantine)
	authed.GET("/malware/rule-sets", s.listMalwareRuleSets)
	authed.GET("/malware/findings", s.listOrgMalwareFindings)
	authed.GET("/projects/:id/malware-findings", s.requireProjectPermission("read"), s.listProjectMalwareFindings)
	authed.POST("/projects/:id/malware-scans", s.requireScope("write"), s.requireProjectPermission("maintain"), s.createProjectMalwareScan)
	authed.POST("/projects/:id/malware-findings/ingest", s.requireScope("write"), s.requireProjectPermission("maintain"), s.ingestProjectMalwareFindings)
	authed.GET("/threat-indicators/feeds", s.listThreatIndicatorFeeds)
	authed.GET("/threat-indicators", s.listThreatIndicators)
	authed.GET("/threat-indicators/matches", s.listThreatIndicatorMatches)
	authed.POST("/projects/:id/threat-indicators/scan", s.requireScope("write"), s.requireProjectPermission("maintain"), s.scanProjectThreatIndicators)
	authed.GET("/attack-surface/settings", s.getAttackSurfaceSettings)
	authed.GET("/attack-surface/scopes", s.listAttackSurfaceScopes)
	authed.GET("/attack-surface/scans", s.listAttackSurfaceScans)
	authed.GET("/attack-surface/scans/:id", s.getAttackSurfaceScan)
	authed.GET("/airgap/security-bundles/freshness", s.getAirgapSecurityBundleFreshness)
	authed.GET("/pqc/status", s.getPQCStatus)
	authed.GET("/pqc/cbom/latest", s.getLatestPQCCBOM)
	authed.POST("/pqc/cbom/scan", s.requireScope("write"), s.scanPQCCBOM)
	authed.POST("/pqc/hndl", s.evaluatePQCHNDL)
	authed.GET("/pqc/migration-plan", s.getPQCMigrationPlan)
	authed.GET("/pqc/probes/tls", s.listPQCTLSProbes)
	authed.POST("/pqc/probes/tls", s.requireScope("write"), s.runPQCTLSProbe)
	authed.GET("/pqc/compliance-profiles", s.getPQCComplianceProfiles)
	authed.GET("/pqc/watch", s.getPQCWatch)
	authed.GET("/pqc/custody", s.getPQCCustody)
	authed.GET("/ai/preferences", s.getAIPreferences)
	authed.PUT("/ai/preferences", s.requireScope("write"), s.putAIPreferences)
	authed.GET("/ai/usage/reconcile", s.reconcileAIUsage)
	authed.POST("/repo-posture/cicd/scan", s.requireScope("write"), s.scanCICDWorkflows)
	authed.GET("/repo-posture/cicd/findings", s.listCICDFindings)
	authed.GET("/repo-posture/audits", s.listRepoPostureAudits)
	authed.POST("/repo-posture/audit", s.requireScope("write"), s.auditRepoPosture)
	authed.POST("/aibom/scan", s.requireScope("write"), s.scanAIBOM)
	authed.GET("/aibom/components", s.listAIBOMComponents)
	authed.GET("/aibom/findings", s.listAIBOMFindings)
	authed.GET("/aarts/policy", s.getAARTSPolicy)
	authed.POST("/aarts/evaluate", s.requireScope("write"), s.evaluateAARTSEvent)
	authed.GET("/aarts/verdicts", s.listAARTSVerdicts)
	authed.POST("/aarts/pr-guard/evaluate", s.requireScope("write"), s.evaluateAgentPRGuard)
	authed.GET("/aarts/pr-guard/evaluations", s.listAgentPRGuards)
	authed.POST("/ai/query", s.groundedAIQuery)
	authed.GET("/detonations", s.listDetonations)
	authed.GET("/detonations/:id", s.getDetonation)
	authed.GET("/shield/events", s.listShieldEvents)
	authed.POST("/shield/events", s.requireScope("write"), s.recordShieldEvent)
	authed.GET("/shield/policy", s.getShieldPolicy)
	authed.GET("/shield/exceptions", s.listShieldExceptions)
	authed.GET("/shield/exceptions/:id", s.getShieldException)
	authed.POST("/shield/evaluate", s.requireScope("write"), s.evaluateShieldPolicy)
	authed.GET("/mitigation-rules", s.listMitigationRules)
	authed.GET("/mitigation-rules/:id", s.getMitigationRule)
	authed.POST("/projects/:id/mitigation-rules", s.requireScope("write"), s.requireProjectPermission("maintain"), s.createMitigationRule)
	authed.GET("/automation/items", s.listAutomationItems)
	authed.GET("/automation/policies", s.listAutomationPolicies)
	authed.POST("/automation/sync", s.requireScope("write"), s.syncAutomationItems)
	authed.GET("/projects/:id/automation/policy", s.requireProjectPermission("read"), s.getProjectAutomationPolicy)
	authed.PUT("/projects/:id/automation/policy", s.requireScope("write"), s.requireProjectPermission("maintain"), s.upsertProjectAutomationPolicy)
	authed.POST("/projects/:id/automation/open-pr", s.requireScope("write"), s.requireProjectPermission("maintain"), s.openSecurityPR)
	authed.POST("/projects/:id/automation/open-issue", s.requireScope("write"), s.requireProjectPermission("maintain"), s.openSecurityIssue)
	authed.POST("/projects/:id/automation/reconcile", s.requireScope("write"), s.requireProjectPermission("maintain"), s.reconcileProjectAutomation)
	authed.POST("/projects/:id/automation/commit-status", s.requireScope("write"), s.requireProjectPermission("maintain"), s.publishCommitStatus)
	authed.GET("/projects/:id/finding-assessments", s.requireProjectPermission("read"), s.listFindingAssessments)
	authed.PUT("/projects/:id/finding-assessments", s.requireScope("write"), s.requireProjectPermission("maintain"), s.upsertFindingAssessment)
	authed.POST("/projects/:id/scans", s.requireScope("write"), s.requireProjectPermission("maintain"), s.startProjectScan)
	authed.POST("/projects/:id/scans/quick", s.requireScope("write"), s.requireProjectPermission("maintain"), s.startProjectQuickScan)
	authed.POST("/projects/:id/scans/archive", s.requireScope("write"), s.requireProjectPermission("maintain"), s.startProjectArchiveScan)
	authed.POST("/projects/:id/updates/plan", s.requireScope("write"), s.requireProjectPermission("maintain"), s.queueUpdatePlan)
	authed.POST("/projects/:id/updates/security-fix", s.requireScope("write"), s.requireProjectPermission("maintain"), s.queueSecurityFix)
	authed.POST("/projects/:id/agent-tasks", s.requireScope("agent:write"), s.requireProjectPermission("maintain"), s.queueAgentTask)
	authed.POST("/agent-tasks/:id/cancel", s.requireScope("agent:write"), s.cancelAgentTask)
	authed.POST("/projects/:id/remediation-plans", s.requireScope("write"), s.requireProjectPermission("maintain"), s.createRemediationPlan)
	authed.POST("/projects/:id/risk-acceptances", s.requireScope("write"), s.requireProjectPermission("triage"), s.createRiskAcceptance)
	authed.POST("/projects/:id/imports/vex", s.requireScope("write"), s.requireProjectPermission("triage"), s.importProjectOpenVEX)
	authed.GET("/risk-acceptances", s.listRiskAcceptances)
	authed.GET("/risk-acceptances/:id", s.getRiskAcceptance)
	authed.POST("/risk-acceptances/:id/cancel", s.requireScope("write"), s.cancelRiskAcceptance)
	authed.GET("/projects/:id/vex", s.requireProjectPermission("read"), s.downloadProjectVEX)
	authed.GET("/projects/:id/report", s.requireProjectPermission("read"), s.projectReport)
	authed.GET("/reports/portfolio", s.portfolioReport)
	authed.GET("/reports/compliance", s.complianceReport)
	authed.GET("/reports/trends", s.postureTrends)
	authed.GET("/reports/executive", s.executiveReportHandler)
	authed.GET("/reports/remediation-effectiveness", s.remediationEffectivenessReport)
	authed.POST("/reports/evidence-pack", s.generateEvidencePack)
	authed.GET("/retention/legal-holds", s.listLegalHolds)
	authed.GET("/iam/roles", s.listCustomRoles)
	authed.GET("/iam/access-policy", s.getOrgAccessPolicy)
	authed.GET("/live/assets", s.listLiveAssets)
	authed.POST("/live/assets", s.requireScope("write"), s.createLiveAsset)
	authed.POST("/live/assets/:id/verify", s.requireScope("write"), s.verifyLiveAsset)
	authed.POST("/live/assets/:id/check", s.requireScope("write"), s.checkLiveAsset)
	authed.GET("/live/assets/:id/observations", s.listAssetObservations)
	authed.POST("/live/dmarc-reports", s.requireScope("write"), s.ingestDMARCReportHandler)
	authed.POST("/live/logs/ingest", s.requireScope("write"), s.ingestSecurityLogsHandler)
	authed.GET("/live/sensors", s.listSensors)
	authed.POST("/live/sensors", s.requireScope("write"), s.createSensor)
	authed.GET("/live/alerts", s.listLiveAlerts)
	authed.POST("/live/correlate", s.requireScope("write"), s.runLiveCorrelation)
	authed.GET("/policy-as-code/bundles", s.listPolicyBundles)
	authed.POST("/policy-as-code/simulate", s.simulatePolicyBundle)
	authed.POST("/admission/evaluate", s.requireScope("write"), s.evaluateAdmissionHandler)
	authed.POST("/aibom/scan-model", s.requireScope("write"), s.scanModelArtifactHandler)
	authed.POST("/mcp-gateway/evaluate", s.requireScope("write"), s.evaluateMCPGatewayHandler)
	authed.GET("/cases", s.listSecurityCases)
	authed.POST("/cases", s.requireScope("write"), s.createSecurityCase)
	authed.GET("/cases/:id", s.getSecurityCase)
	authed.PATCH("/cases/:id", s.requireScope("write"), s.updateSecurityCase)
	authed.POST("/cases/:id/comments", s.requireScope("write"), s.addSecurityCaseComment)
	authed.POST("/cases/:id/ticket-payload", s.buildCaseTicketPayload)
	authed.GET("/auth/mfa/status", s.getMFAStatusHandler)
	authed.POST("/auth/mfa/totp/enroll", s.requireScope("write"), s.enrollTOTPHandler)
	authed.POST("/auth/mfa/totp/verify", s.requireScope("write"), s.verifyTOTPHandler)
	authed.POST("/auth/mfa/passkey/begin", s.beginPasskeyHandler)
	authed.POST("/auth/step-up", s.requireScope("write"), s.stepUpHandler)
	authed.GET("/updates/portfolio/campaigns/:id", s.getStagedCampaign)
	authed.POST("/updates/portfolio/campaigns/:id/advance", s.requireScope("write"), s.advanceStagedCampaign)
	authed.POST("/updates/portfolio/campaigns/:id/verify", s.requireScope("write"), s.verifyStagedCampaign)
	authed.POST("/updates/portfolio/campaigns/:id/rollback", s.requireScope("write"), s.rollbackStagedCampaign)
	authed.POST("/updates/portfolio/campaigns/:id/link-mitigation", s.requireScope("write"), s.linkMitigationToCampaign)
	authed.POST("/upgrade-confidence/release-notes", s.analyzeReleaseNotesHandler)
	authed.POST("/updates/auto-merge/evaluate", s.evaluateAutoMergeHandler)
	authed.POST("/reports/trends/snapshot", s.requireScope("write"), s.capturePostureSnapshot)
	authed.GET("/webhook-deliveries", s.listWebhookDeliveries)
	authed.GET("/notifications/destinations", s.listNotificationDestinations)
	authed.GET("/notifications/rules", s.listNotificationRules)
	authed.GET("/notifications/deliveries", s.listNotificationDeliveries)
	authed.GET("/connections", s.listConnections)
	authed.GET("/connectors", s.listBYOConnectors)
	authed.GET("/connectors/:id", s.getBYOConnector)
	authed.GET("/connectors/:id/items", s.listBYOConnectorItems)
	authed.GET("/connections/registries", s.listRegistryConnections)
	authed.GET("/connections/registries/:id/images", s.listRegistryImages)
	authed.GET("/deployments", s.listDeployments)
	authed.POST("/deployments/cluster-sync", s.requireScope("write"), s.syncClusterWorkloads)
	authed.GET("/deployments/cluster-workloads", s.listClusterWorkloads)
	authed.GET("/oauth/providers", s.listOAuthProviders)
	authed.GET("/github-app/status", s.githubAppStatus)

	admin.GET("/github-app/manifest", s.requireScope("admin"), s.githubAppManifest)
	admin.GET("/github-app/callback", s.requireScope("admin"), s.githubAppCallback)
	admin.GET("/github-app/install", s.requireScope("write"), s.startGitHubAppInstall)
	admin.GET("/github-app/install/callback", s.requireScope("write"), s.githubAppInstallCallback)
	admin.POST("/github-app/register", s.requireScope("admin"), s.registerGitHubApp)
	admin.PATCH("/github-app/:id", s.requireScope("admin"), s.updateGitHubApp)
	admin.DELETE("/github-app/:id", s.requireScope("admin"), s.deleteGitHubApp)
	admin.POST("/github-app/reconcile", s.requireScope("write"), s.reconcileGitHubApp)
	admin.GET("/oauth/:provider/start", s.requireScope("admin"), s.startProviderOAuth)
	admin.GET("/oauth/:provider/callback", s.requireScope("admin"), s.callbackProviderOAuth)
	admin.POST("/connections/provider", s.requireScope("admin"), s.connectProvider)
	admin.GET("/auth/sso/providers", s.listSSOProvidersAdmin)
	admin.POST("/auth/sso/providers", s.requireScope("write"), s.createSSOProvider)
	admin.DELETE("/auth/sso/providers/:id", s.requireScope("write"), s.deleteSSOProvider)
	admin.GET("/auth/sso/saml/providers", s.listSAMLProvidersAdmin)
	admin.POST("/auth/sso/saml/providers", s.requireScope("write"), s.createSAMLProvider)
	admin.DELETE("/auth/sso/saml/providers/:id", s.requireScope("write"), s.deleteSAMLProvider)
	admin.GET("/public-views", s.listPublicViews)
	admin.POST("/public-views", s.requireScope("write"), s.upsertPublicView)
	admin.PUT("/public-views/:id", s.requireScope("write"), s.updatePublicView)
	admin.DELETE("/public-views/:id", s.requireScope("write"), s.deletePublicView)
	admin.GET("/settings/runtime/schema", s.getRuntimeSettingsSchema)
	admin.GET("/settings/runtime", s.getRuntimeSettings)
	admin.GET("/settings/runtime/value", s.getRuntimeSetting)
	admin.GET("/settings/runtime/env-diff", s.diffRuntimeEnv)
	admin.PUT("/settings/runtime", s.requireScope("write"), s.putRuntimeSettings)
	admin.DELETE("/settings/runtime/reset/:key", s.requireScope("write"), s.deleteRuntimeSetting)
	admin.POST("/settings/runtime/sync", s.requireScope("write"), s.syncRuntimeEnv)

	admin.GET("/scim/tokens", s.listSCIMTokenAdmin)
	admin.POST("/scim/tokens", s.requireScope("write"), s.createSCIMTokenAdmin)
	admin.DELETE("/scim/tokens/:id", s.requireScope("write"), s.deleteSCIMTokenAdmin)
	admin.GET("/siem/sinks", s.listSIEMSinks)
	admin.POST("/siem/sinks", s.requireScope("write"), s.createSIEMSink)
	admin.DELETE("/siem/sinks/:id", s.requireScope("write"), s.deleteSIEMSink)
	admin.POST("/siem/sinks/:id/flush", s.requireScope("write"), s.flushSIEMSink)
	admin.PUT("/org/policy", s.requireScope("write"), s.upsertOrgPolicy)
	admin.POST("/security/policy-rules", s.requireScope("write"), s.upsertSecurityPolicyRule)
	admin.DELETE("/security/policy-rules/:id", s.requireScope("write"), s.deleteSecurityPolicyRule)
	admin.POST("/malware/rule-sets", s.requireScope("write"), s.upsertMalwareRuleSet)
	admin.POST("/threat-indicators/feeds", s.requireScope("write"), s.upsertThreatIndicatorFeed)
	admin.DELETE("/threat-indicators/feeds/:id", s.requireScope("write"), s.deleteThreatIndicatorFeed)
	admin.POST("/threat-indicators", s.requireScope("write"), s.upsertThreatIndicators)
	admin.PUT("/attack-surface/settings", s.requireScope("write"), s.updateAttackSurfaceSettings)
	admin.POST("/attack-surface/scopes", s.requireScope("write"), s.createAttackSurfaceScope)
	admin.POST("/attack-surface/scopes/:id/verify", s.requireScope("write"), s.verifyAttackSurfaceScope)
	admin.DELETE("/attack-surface/scopes/:id", s.requireScope("write"), s.deleteAttackSurfaceScope)
	admin.POST("/attack-surface/scans", s.requireScope("write"), s.runAttackSurfaceScan)
	admin.POST("/connections/registries", s.requireScope("write"), s.createRegistryConnection)
	admin.DELETE("/connections/registries/:id", s.requireScope("write"), s.deleteRegistryConnection)
	admin.POST("/connectors", s.requireScope("write"), s.createBYOConnector)
	admin.POST("/connectors/:id/sync", s.requireScope("write"), s.syncBYOConnector)
	admin.DELETE("/connectors/:id", s.requireScope("write"), s.deleteBYOConnector)
	admin.POST("/connections/registries/:id/resolve", s.requireScope("write"), s.resolveRegistryImage)
	admin.POST("/connections/registries/:id/scan", s.requireScope("write"), s.scanRegistryImage)
	admin.POST("/org/members", s.requireScope("admin"), s.createOrgMember)
	admin.PATCH("/org/members/:user_id", s.requireScope("admin"), s.updateOrgMemberRole)
	admin.POST("/teams", s.requireScope("admin"), s.createTeam)
	admin.DELETE("/teams/:id", s.requireScope("admin"), s.deleteTeam)
	admin.PUT("/teams/:id/members/:user_id", s.requireScope("admin"), s.upsertTeamMember)
	admin.DELETE("/teams/:id/members/:user_id", s.requireScope("admin"), s.removeTeamMember)
	admin.PUT("/teams/:id/projects/:project_id", s.requireScope("admin"), s.upsertTeamProjectGrant)
	admin.DELETE("/teams/:id/projects/:project_id", s.requireScope("admin"), s.deleteTeamProjectGrant)
	admin.POST("/intelligence/sources/:key/sync", s.requireScope("write"), s.syncIntelligenceSource)
	admin.POST("/intelligence/feeds/discover", s.requireScope("write"), s.discoverIntelligenceNewsFeed)
	admin.POST("/intelligence/feeds", s.requireScope("admin"), s.createIntelligenceNewsFeed)
	admin.POST("/intelligence/feeds/apply-presets", s.requireScope("admin"), s.applyIntelligenceNewsFeedPresets)
	admin.PATCH("/intelligence/feeds/:id", s.requireScope("admin"), s.updateIntelligenceNewsFeed)
	admin.DELETE("/intelligence/feeds/:id", s.requireScope("admin"), s.deleteIntelligenceNewsFeed)
	admin.POST("/intelligence/osv-mirror/bootstrap", s.requireScope("write"), s.bootstrapOSVMirror)
	admin.POST("/airgap/export", s.requireScope("write"), s.exportAirgapBundle)
	admin.POST("/airgap/import", s.requireScope("write"), s.importAirgapBundle)
	admin.POST("/airgap/security-bundles/export", s.requireScope("write"), s.exportAirgapSecurityBundle)
	admin.POST("/airgap/security-bundles/import", s.requireScope("write"), s.importAirgapSecurityBundle)
	admin.PUT("/intelligence/policy", s.requireScope("admin"), s.upsertSeverityPolicy)
	admin.DELETE("/intelligence/policy", s.requireScope("admin"), s.resetSeverityPolicy)
	admin.POST("/ai/providers", s.requireScope("write"), s.createAIProvider)
	admin.PUT("/ai/providers/:id", s.requireScope("write"), s.updateAIProvider)
	admin.DELETE("/ai/providers/:id", s.requireScope("write"), s.deleteAIProvider)
	admin.POST("/ai/providers/:id/test", s.requireScope("write"), s.testAIProvider)
	admin.GET("/ai/providers/:id/models", s.discoverAIProviderModels)
	admin.POST("/pqc/watch", s.requireScope("write"), s.upsertPQCWatch)
	admin.POST("/projects/:id/ai-analyses", s.requireScope("write"), s.queueAIAnalysis)
	authed.GET("/projects/:id/ai-analyses/:job_id", s.requireProjectPermission("read"), s.getAIAnalysis)
	admin.PUT("/ai/policy", s.requireScope("write"), s.putAIPolicy)
	admin.PUT("/aarts/policy", s.requireScope("write"), s.putAARTSPolicy)
	admin.POST("/retention/legal-holds", s.requireScope("write"), s.createLegalHold)
	admin.POST("/retention/legal-holds/:id/release", s.requireScope("write"), s.releaseLegalHold)
	admin.POST("/retention/prune", s.requireScope("write"), s.runRetentionPrune)
	admin.POST("/iam/roles", s.requireScope("write"), s.upsertCustomRole)
	admin.DELETE("/iam/roles/:id", s.requireScope("write"), s.deleteCustomRole)
	admin.PUT("/iam/access-policy", s.requireScope("write"), s.putOrgAccessPolicy)
	admin.POST("/scan-workers", s.requireScope("admin"), s.createScanWorker)
	admin.POST("/scan-workers/:id/drain", s.requireScope("admin"), s.drainScanWorker)
	admin.POST("/scan-workers/:id/enable", s.requireScope("admin"), s.enableScanWorker)
	admin.POST("/scan-workers/:id/disable", s.requireScope("admin"), s.disableScanWorker)
	admin.POST("/update-workers", s.requireScope("admin"), s.createUpdateWorker)
	admin.POST("/update-workers/:id/disable", s.requireScope("admin"), s.disableUpdateWorker)
	admin.POST("/agent-workers", s.requireScope("admin"), s.createAgentWorker)
	admin.POST("/agent-workers/:id/disable", s.requireScope("admin"), s.disableAgentWorker)
	admin.POST("/agent-tasks/:id/approve", s.requireScope("admin"), s.approveAgentTask)
	admin.POST("/agent-tasks/:id/reject", s.requireScope("write"), s.rejectAgentTask)
	admin.POST("/update-requests/:id/approve", s.requireScope("write"), s.approveUpdateRequest)
	admin.POST("/update-requests/:id/reject", s.requireScope("write"), s.rejectUpdateRequest)
	admin.POST("/update-requests/:id/cancel", s.requireScope("write"), s.cancelUpdateRequest)
	admin.POST("/modules", s.requireScope("write"), s.installModule)
	admin.DELETE("/modules/:id", s.requireScope("write"), s.removeModule)
	admin.POST("/projects/:id/module-scans", s.requireScope("write"), s.createModuleScan)
	admin.POST("/projects/:id/detonations", s.requireScope("write"), s.createDetonation)
	admin.PUT("/shield/policy", s.requireScope("write"), s.putShieldPolicy)
	admin.POST("/shield/exceptions", s.requireScope("write"), s.createShieldException)
	admin.POST("/shield/exceptions/:id/approve", s.requireScope("write"), s.approveShieldException)
	admin.POST("/shield/exceptions/:id/reject", s.requireScope("write"), s.rejectOrRevokeShieldException("reject"))
	admin.POST("/shield/exceptions/:id/revoke", s.requireScope("write"), s.rejectOrRevokeShieldException("revoke"))
	admin.POST("/mitigation-rules/:id/approve", s.requireScope("write"), s.approveMitigationRule)
	admin.POST("/mitigation-rules/:id/revoke", s.requireScope("write"), s.revokeMitigationRule)
	admin.POST("/risk-signals", s.requireScope("write"), s.createRiskSignal)
	admin.POST("/scan-requests", s.requireScope("write"), s.createScanRequest)
	admin.POST("/scans/quick-all", s.requireScope("write"), s.startPortfolioQuickScan)
	admin.PUT("/automation/policies/apply-all", s.requireScope("write"), s.applyAllAutomationPolicies)
	admin.POST("/automation/reconcile-all", s.requireScope("write"), s.reconcileAllAutomation)
	admin.POST("/projects/:id/sboms/import", s.requireScope("write"), s.importProjectSBOM)
	admin.POST("/projects/:id/imports/sarif", s.requireScope("write"), s.importProjectSARIF)
	admin.POST("/projects/:id/imports/findings", s.requireScope("write"), s.importProjectFindings)
	admin.POST("/projects/:id/imports/csaf", s.requireScope("write"), s.importProjectCSAF)
	admin.PUT("/projects/:id/scan-schedules/:scan_type", s.requireScope("write"), s.upsertScanSchedule)
	admin.PUT("/projects/:id/update-schedule", s.requireScope("write"), s.upsertUpdateSchedule)
	admin.POST("/updates/portfolio/plan", s.requireScope("write"), s.createPortfolioUpdateCampaign)
	admin.POST("/risk-acceptances/:id/approve", s.requireScope("write"), s.approveRiskAcceptance)
	admin.POST("/risk-acceptances/:id/reject", s.requireScope("write"), s.rejectRiskAcceptance)
	admin.POST("/risk-acceptances/:id/revoke", s.requireScope("write"), s.revokeRiskAcceptance)
	admin.POST("/remediation-plans/:id/queue-update", s.requireScope("write"), s.queueRemediationUpdate)
	admin.POST("/remediation-plans/:id/verify", s.requireScope("write"), s.verifyRemediationPlan)
	admin.POST("/remediation-plans/:id/cancel", s.requireScope("write"), s.cancelRemediationPlan)
	admin.POST("/scan-requests/:id/cancel", s.requireScope("write"), s.cancelScanRequest)
	admin.POST("/notifications/destinations", s.requireScope("admin"), s.createNotificationDestination)
	admin.PUT("/notifications/destinations/:id", s.requireScope("admin"), s.updateNotificationDestination)
	admin.DELETE("/notifications/destinations/:id", s.requireScope("admin"), s.deleteNotificationDestination)
	admin.POST("/notifications/destinations/:id/test", s.requireScope("admin"), s.testNotificationDestination)
	admin.POST("/notifications/evaluate-alerts", s.requireScope("write"), s.evaluateNotificationAlerts)
	admin.POST("/notifications/digest", s.requireScope("write"), s.sendNotificationDigest)
	admin.POST("/notifications/rules", s.requireScope("admin"), s.createNotificationRule)
	admin.PUT("/notifications/rules/:id", s.requireScope("admin"), s.updateNotificationRule)
	admin.DELETE("/notifications/rules/:id", s.requireScope("admin"), s.deleteNotificationRule)
	admin.DELETE("/projects/:id", s.requireScope("write"), s.deleteProject)
	admin.POST("/project-actions/bulk", s.requireScope("write"), s.bulkManageProjects)
	admin.POST("/project-exclusions", s.requireScope("write"), s.createProjectSyncExclusion)
	admin.DELETE("/project-exclusions/:id", s.requireScope("write"), s.deleteProjectSyncExclusion)
	admin.PATCH("/connections/:id", s.requireScope("write"), s.updateConnection)
	admin.POST("/connections/:id/sync", s.requireScope("write"), s.syncConnection)
	admin.DELETE("/connections/:id", s.requireScope("admin"), s.disconnectConnection)
	admin.POST("/jobs/cleanup", s.requireScope("write"), s.cleanupCompletedQueue)
	admin.GET("/audit-events", s.listAuditEvents)
	admin.GET("/audit-events/verify", s.verifyAuditChainHandler)
	admin.POST("/policy-as-code/bundles", s.requireScope("write"), s.upsertPolicyBundle)
	admin.PUT("/mcp-gateway/policies", s.requireScope("write"), s.upsertMCPGatewayPolicy)
	admin.GET("/webhook-deliveries/:id", s.getWebhookDelivery)
	admin.POST("/webhook-deliveries/:id/replay", s.requireScope("write"), s.replayWebhookDelivery)
}

func (s *Server) registerStaticRoutes(router *gin.Engine) {
	if s.Cfg == nil || s.Cfg.WebDir == "" {
		return
	}
	webDir := s.Cfg.WebDir
	router.Static("/assets", webDir+"/assets")
	router.StaticFile("/favicon.svg", webDir+"/favicon.svg")
	router.StaticFile("/theme.js", webDir+"/theme.js")
	router.StaticFile("/welcome", webDir+"/welcome.html")
	router.StaticFile("/welcome.js", webDir+"/welcome.js")
	router.Static("/screens", webDir+"/screens")
	router.Static("/showcase", webDir+"/showcase")
	landingHost := hostnameOf(s.Cfg.LandingURL)
	appBase := strings.TrimRight(s.Cfg.PublicBaseURL, "/")
	router.NoRoute(func(c *gin.Context) {
		if landingHost != "" && requestHostname(c.Request.Host) == landingHost {
			if c.Request.Method != http.MethodGet && c.Request.Method != http.MethodHead {
				fail(c, http.StatusNotFound, "not_found", "There is no such route.")
				return
			}
			switch {
			case c.Request.URL.Path == "/" || c.Request.URL.Path == "/welcome":
				c.File(webDir + "/welcome.html")
				return
			case c.Request.URL.Path == "/docs" || strings.HasPrefix(c.Request.URL.Path, "/docs/"):
				c.File(webDir + "/index.html")
				return
			default:
				if appBase != "" {
					c.Redirect(http.StatusPermanentRedirect, appBase+c.Request.URL.RequestURI())
					return
				}
				fail(c, http.StatusNotFound, "not_found", "There is no such route.")
				return
			}
		}
		c.File(webDir + "/index.html")
	})
}

func hostnameOf(raw string) string {
	if raw == "" {
		return ""
	}
	u, err := url.Parse(raw)
	if err != nil {
		return ""
	}
	return strings.ToLower(u.Hostname())
}

func requestHostname(host string) string {
	h := strings.TrimSpace(host)
	if h == "" {
		return ""
	}
	if parsed, _, err := net.SplitHostPort(h); err == nil {
		return strings.ToLower(parsed)
	}
	return strings.ToLower(strings.TrimSuffix(h, "."))
}

func (s *Server) internalError(c *gin.Context, err error) {
	s.sentryCapture(c, err)
	s.Log.Error("internal error",
		zap.String("path", c.Request.URL.Path),
		zap.String("trace_id", telemetry.TraceIDFromContext(c.Request.Context())),
		zap.Error(err),
	)
	fail(c, http.StatusInternalServerError, "internal_error", "internal server error")
}

// health is the liveness probe: it does not touch PostgreSQL.
func (s *Server) health(c *gin.Context) {
	c.JSON(http.StatusOK, gin.H{"ok": true, "service": "parcelot", "started_at": s.Started})
}

// ready is the readiness probe: it succeeds only when PostgreSQL is reachable.
func (s *Server) ready(c *gin.Context) {
	if s.Store == nil || s.Store.Pool() == nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"ok": false, "database": "unavailable"})
		return
	}
	if err := s.Store.Pool().Ping(c.Request.Context()); err != nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"ok": false, "database": "unavailable"})
		return
	}
	c.JSON(http.StatusOK, gin.H{"ok": true, "database": "ok"})
}

func (s *Server) meta(c *gin.Context) {
	info := buildinfo.Current()
	offline := s.Cfg != nil && s.Cfg.OfflineMode
	c.JSON(http.StatusOK, gin.H{
		"name":         "Parcelot",
		"version":      info.Version,
		"commit":       info.ShortCommit,
		"built_at":     info.BuildTime,
		"api":          "v1",
		"offline_mode": offline,
	})
}
