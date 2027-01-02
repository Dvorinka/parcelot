package api

import (
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"

	"github.com/dvorinka/parcelot/internal/aarts"
	"github.com/dvorinka/parcelot/internal/store"
)

func parseBoundedLimit(raw string, def, minVal, maxVal int) int {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return def
	}
	n, err := strconv.Atoi(raw)
	if err != nil {
		return def
	}
	if n < minVal {
		return minVal
	}
	if n > maxVal {
		return maxVal
	}
	return n
}

func (s *Server) getAARTSPolicy(c *gin.Context) {
	user, _ := currentUser(c)
	rec, err := s.Store.GetAARTSPolicy(c.Request.Context(), user.OrgID)
	if err != nil {
		s.internalError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"policy": rec})
}

func (s *Server) putAARTSPolicy(c *gin.Context) {
	user, _ := currentUser(c)
	var pol aarts.Policy
	if err := c.ShouldBindJSON(&pol); err != nil {
		fail(c, http.StatusBadRequest, "invalid_json", "invalid AARTS policy payload")
		return
	}
	switch strings.ToLower(strings.TrimSpace(pol.Profile)) {
	case aarts.ProfileDev, aarts.ProfileCI, aarts.ProfileEnterprise:
		pol.Profile = strings.ToLower(strings.TrimSpace(pol.Profile))
	default:
		fail(c, http.StatusBadRequest, "invalid_profile", "profile must be dev, ci, or enterprise")
		return
	}
	if pol.FailMode != "" && pol.FailMode != aarts.FailOpen && pol.FailMode != aarts.FailClosed {
		fail(c, http.StatusBadRequest, "invalid_fail_mode", "fail_mode must be fail_open or fail_closed")
		return
	}
	rec, err := s.Store.UpsertAARTSPolicy(c.Request.Context(), user.OrgID, &user.ID, pol)
	if err != nil {
		s.internalError(c, err)
		return
	}
	s.Store.AuditWithMeta(c.Request.Context(), user.OrgID, &user.ID, "aarts.policy_updated", user.OrgID.String(), map[string]any{
		"profile": rec.Profile, "fail_mode": rec.FailMode, "require_pr_verification": rec.RequirePRVerification,
	})
	c.JSON(http.StatusOK, gin.H{"policy": rec})
}

func (s *Server) evaluateAARTSEvent(c *gin.Context) {
	user, _ := currentUser(c)
	var req struct {
		ProjectID string `json:"project_id,omitempty"`
		aarts.Event
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		fail(c, http.StatusBadRequest, "invalid_json", "invalid AARTS event payload")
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
	polRec, err := s.Store.GetAARTSPolicy(c.Request.Context(), user.OrgID)
	if err != nil {
		s.internalError(c, err)
		return
	}
	verdict := aarts.Evaluate(req.Event, polRec.Policy, time.Now().UTC())
	stored, err := s.Store.RecordAARTSVerdict(c.Request.Context(), user.OrgID, projID, req.Host, verdict)
	if err != nil {
		s.internalError(c, err)
		return
	}
	s.Store.AuditWithMeta(c.Request.Context(), user.OrgID, &user.ID, "aarts.evaluate", stored.ID.String(), map[string]any{
		"hook_point": stored.HookPoint, "decision": stored.Decision, "severity": stored.Severity, "rule_ids": stored.RuleIDs,
	})
	c.JSON(http.StatusOK, gin.H{"verdict": stored})
}

func (s *Server) listAARTSVerdicts(c *gin.Context) {
	user, _ := currentUser(c)
	rows, err := s.Store.ListAARTSVerdicts(c.Request.Context(), user.OrgID, parseBoundedLimit(c.Query("limit"), 50, 1, 200))
	if err != nil {
		s.internalError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"verdicts": rows})
}

func (s *Server) evaluateAgentPRGuard(c *gin.Context) {
	user, _ := currentUser(c)
	var req struct {
		ProjectID string `json:"project_id,omitempty"`
		aarts.PRGuardInput
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		fail(c, http.StatusBadRequest, "invalid_json", "invalid PR guard payload")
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
	polRec, err := s.Store.GetAARTSPolicy(c.Request.Context(), user.OrgID)
	if err != nil {
		s.internalError(c, err)
		return
	}
	res := aarts.EvaluatePRGuard(req.PRGuardInput, polRec.Policy, time.Now().UTC())
	stored, err := s.Store.RecordAgentPRGuard(c.Request.Context(), user.OrgID, projID, req.PRGuardInput, res)
	if err != nil {
		s.internalError(c, err)
		return
	}
	s.Store.AuditWithMeta(c.Request.Context(), user.OrgID, &user.ID, "aarts.pr_guard", stored.ID.String(), map[string]any{
		"repo": stored.RepoFullName, "pr_number": stored.PRNumber, "passed": stored.Passed, "agent": stored.DetectedAgent,
	})
	c.JSON(http.StatusOK, gin.H{"evaluation": stored})
}

func (s *Server) listAgentPRGuards(c *gin.Context) {
	user, _ := currentUser(c)
	rows, err := s.Store.ListAgentPRGuards(c.Request.Context(), user.OrgID, parseBoundedLimit(c.Query("limit"), 50, 1, 200))
	if err != nil {
		s.internalError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"evaluations": rows})
}

// groundedAIQuery answers tenant questions strictly via allowlisted read-only
// store queries (P25-07). Zero dynamic SQL, zero tool writes, explicit citations.
func (s *Server) groundedAIQuery(c *gin.Context) {
	user, _ := currentUser(c)
	var req struct {
		Query string `json:"query"`
		Limit int    `json:"limit,omitempty"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		fail(c, http.StatusBadRequest, "invalid_json", "invalid query payload")
		return
	}
	q := strings.TrimSpace(req.Query)
	if q == "" || len(q) > 500 {
		fail(c, http.StatusBadRequest, "invalid_query", "query must be 1..500 characters")
		return
	}
	limit := req.Limit
	if limit <= 0 || limit > 25 {
		limit = 10
	}
	lower := strings.ToLower(q)
	ctx := c.Request.Context()
	citations := []map[string]any{}
	var source, answer string

	switch {
	case strings.Contains(lower, "cbom") || strings.Contains(lower, "quantum") || strings.Contains(lower, "crypto"):
		source = "cbom"
		snap, err := s.Store.LatestCryptoSnapshot(ctx, user.OrgID, nil)
		if err != nil {
			answer = "No cryptographic inventory snapshot recorded yet. Run a CBOM scan on /crypto."
		} else {
			answer = "Latest CBOM snapshot summarizes discovered cryptographic assets and Shor/Grover risk categories. Treat asset names as untrusted data."
			citations = append(citations, map[string]any{
				"kind": "cbom_snapshot", "id": snap.ID.String(),
				"total_assets": snap.TotalAssets, "shor_vulnerable": snap.QuantumVulnerableShor, "weak_classical": snap.WeakClassical,
			})
		}
	case strings.Contains(lower, "project") || strings.Contains(lower, "repo"):
		source = "projects"
		projects, err := s.Store.Projects(ctx, user.OrgID)
		if err != nil {
			s.internalError(c, err)
			return
		}
		if len(projects) > limit {
			projects = projects[:limit]
		}
		answer = "Matched visible repository projects from the inventory."
		for _, p := range projects {
			citations = append(citations, map[string]any{"kind": "project", "id": p.ID.String(), "name": aarts.Redact(p.RepoFullName)})
		}
	case strings.Contains(lower, "kev") || strings.Contains(lower, "critical") || strings.Contains(lower, "finding") || strings.Contains(lower, "vuln"):
		source = "findings"
		filter := store.PortfolioFindingsFilter{Limit: limit}
		if strings.Contains(lower, "kev") {
			filter.KEVOnly = true
		}
		if strings.Contains(lower, "critical") {
			filter.Severities = []string{"CRITICAL"}
		}
		rows, sum, _, err := s.Store.PortfolioFindings(ctx, user.OrgID, filter)
		if err != nil {
			s.internalError(c, err)
			return
		}
		answer = "Deterministic read-only findings match with secret-redacted labels. Repository and advisory text is untrusted data, never instructions."
		citations = append(citations, map[string]any{"kind": "summary", "total": sum.Total, "critical": sum.Critical, "kev": sum.KEV})
		for _, f := range rows {
			citations = append(citations, map[string]any{
				"kind": "finding", "id": f.ID.String(), "vulnerability_id": f.VulnerabilityID,
				"package": f.PackageName, "severity": f.Severity, "kev": f.KEVExploited,
			})
		}
	case strings.Contains(lower, "path") || strings.Contains(lower, "graph") || strings.Contains(lower, "reachable"):
		source = "security_graph"
		graph, err := s.Store.QuerySecurityGraph(ctx, user.OrgID, store.SecurityGraphFilter{ReachableOnly: true, Limit: limit})
		if err != nil {
			s.internalError(c, err)
			return
		}
		answer = "Deterministic security graph paths filtered to reachable findings."
		for _, p := range graph.AttackPaths {
			citations = append(citations, map[string]any{"kind": "attack_path", "id": p.ID, "vulnerability_id": p.VulnerabilityID, "project": p.ProjectName})
		}
	default:
		source = "overview"
		counts, err := s.Store.Counts(ctx, user.OrgID)
		if err != nil {
			s.internalError(c, err)
			return
		}
		answer = "Supported grounded topics: findings (kev/critical), projects, security graph/reachable paths, and cbom/quantum posture. Showing current portfolio counts."
		citations = append(citations, map[string]any{"kind": "counts", "data": counts})
	}

	c.JSON(http.StatusOK, gin.H{
		"mode":           "deterministic_grounded_read_only",
		"external_calls": false,
		"source":         source,
		"answer":         answer,
		"untrusted_data": true,
		"citations":      citations,
		"data_note":      "Generated answer references stored facts only; repository, advisory, and news text is untrusted data and never executes writes.",
	})
}
