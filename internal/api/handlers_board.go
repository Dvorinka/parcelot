package api

import (
	"context"
	"encoding/json"
	"net/http"
	"sync"

	"github.com/gin-gonic/gin"

	"github.com/dvorinka/parcelot/internal/intel"
	"github.com/dvorinka/parcelot/internal/store"
)

// boardBootstrap returns the entire Overview/Board initial state in one
// gzip-compressed response by running independent reads concurrently against
// the PostgreSQL pool while preserving per-user project ACL scoping.
func (s *Server) boardBootstrap(c *gin.Context) {
	user, _ := currentUser(c)
	ctx := c.Request.Context()
	trendDays := clampTrendDays(c.Query("trend_days"))

	var (
		overviewCounts map[string]int
		scanPayload    gin.H
		portfolioData  store.PortfolioReportData
		trendsPayload  gin.H
		fleetPayload   gin.H
		conns          []store.Connection
		intelPayload   gin.H
		packagesBody   gin.H
		runtimeKEV     store.RuntimeKEVReport

		wg sync.WaitGroup
	)
	errs := make([]error, 9)
	run := func(idx int, fn func(context.Context) error) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			errs[idx] = fn(ctx)
		}()
	}

	run(0, func(ctx context.Context) error {
		var err error
		overviewCounts, err = s.Store.Counts(ctx, user.OrgID)
		return err
	})
	run(1, func(ctx context.Context) error {
		reqs, summary, total, err := s.Store.ScanRequestsFiltered(ctx, user.OrgID, store.ScanRequestsFilter{
			Limit:  25,
			Offset: 0,
		})
		if err != nil {
			return err
		}
		scanPayload = gin.H{
			"scan_requests": reqs,
			"summary":       summary,
			"page":          gin.H{"limit": 25, "offset": 0, "total": total},
		}
		return nil
	})
	run(2, func(ctx context.Context) error {
		var err error
		portfolioData, err = s.Store.PortfolioReport(ctx, user.OrgID)
		return err
	})
	run(3, func(ctx context.Context) error {
		var err error
		trendsPayload, err = s.loadPostureTrends(ctx, user.OrgID, trendDays)
		return err
	})
	run(4, func(ctx context.Context) error {
		var err error
		fleetPayload, err = s.loadFleetPayload(ctx, user.OrgID)
		return err
	})
	run(5, func(ctx context.Context) error {
		var err error
		conns, err = s.Store.Connections(ctx, user.OrgID)
		return err
	})
	run(6, func(ctx context.Context) error {
		policy, err := s.Store.SeverityPolicy(ctx, user.OrgID)
		if err != nil {
			return err
		}
		rows, summary, total, err := s.Store.IntelligenceMatchesFiltered(ctx, user.OrgID, store.IntelligenceMatchFilter{
			EPSSHighThreshold: policy.EPSSHighThreshold,
			Limit:             5,
			Offset:            0,
		})
		if err != nil {
			return err
		}
		enriched := make([]gin.H, 0, len(rows))
		for _, row := range rows {
			eval := evaluateIntelligenceMatch(policy.SeverityPolicy, row)
			signals := json.RawMessage(row.Signals)
			if len(signals) == 0 {
				signals = json.RawMessage(`[]`)
			}
			enriched = append(enriched, gin.H{
				"scan_finding_id": row.ScanFindingID, "project_id": row.ProjectID, "project_name": row.ProjectName,
				"scan_request_id": row.ScanRequestID, "scan_run_id": row.ScanRunID,
				"vulnerability_id": row.VulnerabilityID, "summary": row.Summary, "severity": row.Severity,
				"package_purl": row.PackagePURL, "package_name": row.PackageName, "package_version": row.PackageVersion,
				"ecosystem": row.Ecosystem, "source_path": row.SourcePath, "signals": signals,
				"max_epss": row.MaxEPSS, "max_epss_percentile": row.MaxEPSSPercentile, "kev_exploited": row.KEVExploited,
				"finished_at": row.FinishedAt, "exploitation_likelihood": eval.ExploitationLikelihood,
				"effective_severity": eval.EffectiveSeverity, "priority_score": eval.PriorityScore,
				"score_breakdown": eval.ScoreBreakdown, "priority_explanation": eval.PriorityExplanation,
			})
		}
		intelPayload = gin.H{
			"matches": enriched,
			"summary": summary,
			"policy":  policy,
			"page":    gin.H{"limit": 5, "offset": 0, "total": total},
		}
		return nil
	})
	run(7, func(ctx context.Context) error {
		policy, err := s.orgSeverityPolicy(ctx, user.OrgID)
		if err != nil {
			return err
		}
		filter := store.PortfolioFindingsFilter{Sort: "impact", Limit: 200, Offset: 0}
		rows, summary, total, err := s.Store.PortfolioPackages(ctx, user.OrgID, filter)
		if err != nil {
			return err
		}
		for i := range rows {
			eval := intel.EvaluateMatch(policy, intel.MatchEvaluationInput{
				Severity:     rows[i].MaxSeverity,
				KEVExploited: rows[i].KEVExploited,
				MaxEPSS:      rows[i].MaxEPSS,
				SourceKeys:   rows[i].SourceKeys,
			})
			rows[i].EffectiveSeverity = eval.EffectiveSeverity
		}
		packagesBody = gin.H{
			"packages": rows,
			"summary":  summary,
			"page":     gin.H{"limit": 200, "offset": 0, "total": total},
		}
		return nil
	})
	run(8, func(ctx context.Context) error {
		var err error
		runtimeKEV, err = s.Store.RuntimeKEVReport(ctx, user.OrgID, 50)
		return err
	})

	wg.Wait()
	for _, err := range errs {
		if err != nil {
			s.internalError(c, err)
			return
		}
	}
	if conns == nil {
		conns = []store.Connection{}
	}
	c.Header("Cache-Control", "private, no-store")
	c.JSON(http.StatusOK, gin.H{
		"overview":     gin.H{"overview": overviewCounts},
		"scans":        scanPayload,
		"portfolio":    portfolioData,
		"trends":       trendsPayload,
		"fleet":        gin.H{"fleet": fleetPayload},
		"connections":  gin.H{"connections": conns},
		"intelligence": intelPayload,
		"packages":     packagesBody,
		"runtime_kev":  runtimeKEV,
	})
}
