package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"

	"github.com/dvorinka/parcelot/internal/store"
)

func (s *Server) listAutomationItems(c *gin.Context) {
	user, _ := currentUser(c)
	projectID, ok := parseOptionalProjectID(c)
	if !ok || !s.ensureOptionalProjectRead(c, user, projectID) {
		return
	}
	limit := 100
	if raw := strings.TrimSpace(c.Query("limit")); raw != "" {
		parsed, err := strconv.Atoi(raw)
		if err != nil || parsed < 1 || parsed > 200 {
			fail(c, http.StatusBadRequest, "invalid_limit", "limit must be between 1 and 200")
			return
		}
		limit = parsed
	}
	kind := strings.TrimSpace(c.Query("kind"))
	if kind != "" && kind != "pull_request" && kind != "issue" {
		fail(c, http.StatusBadRequest, "invalid_kind", "kind must be pull_request or issue")
		return
	}
	status := strings.TrimSpace(c.Query("status"))
	if status != "" && status != "open" && status != "merged" && status != "closed" && status != "failed" {
		fail(c, http.StatusBadRequest, "invalid_status", "status must be open, merged, closed, or failed")
		return
	}
	items, err := s.Store.ListGitHubAutomationItems(c.Request.Context(), user.OrgID, projectID, kind, status, limit)
	if err != nil {
		s.internalError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"items": items})
}

func (s *Server) getProjectAutomationPolicy(c *gin.Context) {
	user, _ := currentUser(c)
	projectID, err := uuid.Parse(c.Param("id"))
	if err != nil {
		fail(c, http.StatusBadRequest, "invalid_id", "project id must be a uuid")
		return
	}
	project, err := s.Store.ProjectByID(c.Request.Context(), user.OrgID, projectID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			fail(c, http.StatusNotFound, "not_found", "project not found")
			return
		}
		s.internalError(c, err)
		return
	}
	policy, err := s.Store.GitHubAutomationPolicy(c.Request.Context(), user.OrgID, projectID)
	if err != nil {
		s.internalError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"policy": policy, "effective_disclosure": effectiveDisclosure(policy, project)})
}

const automationReconcileJobType = "automation.reconcile"

type parsedAutomationPolicy struct {
	AutoPREnabled    bool
	AutoIssueEnabled bool
	MinSeverity      string
	PRMinSeverity    string
	IssueMinSeverity string
	FixSuggestions   bool
	KEVOnly          bool
	Grouping         string
	MaxOpenPRs       int
	Labels           []string
	Disclosure       string
}

// effectivePolicyMinSeverity is the most permissive channel threshold, kept in
// the legacy min_severity field so older clients still see a meaningful value.
func effectivePolicyMinSeverity(pr, issue string) string {
	if automationSeverityRank(issue) < automationSeverityRank(pr) {
		return issue
	}
	return pr
}

func parseAutomationPolicyInput(c *gin.Context) (parsedAutomationPolicy, bool) {
	var req struct {
		AutoPREnabled        bool     `json:"auto_pr_enabled"`
		AutoIssueEnabled     bool     `json:"auto_issue_enabled"`
		MinSeverity          string   `json:"min_severity"`
		PRMinSeverity        string   `json:"pr_min_severity"`
		IssueMinSeverity     string   `json:"issue_min_severity"`
		FixSuggestionsEnable *bool    `json:"fix_suggestions_enabled"`
		KEVOnly              bool     `json:"kev_only"`
		Grouping             string   `json:"grouping"`
		MaxOpenPRs           int      `json:"max_open_prs"`
		Labels               []string `json:"labels"`
		Disclosure           string   `json:"disclosure"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		fail(c, http.StatusBadRequest, "invalid_json", "request body must be valid JSON")
		return parsedAutomationPolicy{}, false
	}
	parseSeverity := func(raw, fallback, field string) (string, bool) {
		sev := strings.ToLower(strings.TrimSpace(raw))
		if sev == "" {
			sev = fallback
		}
		switch sev {
		case "critical", "high", "medium", "low":
			return sev, true
		}
		fail(c, http.StatusBadRequest, "invalid_policy", field+" must be critical, high, medium, or low")
		return "", false
	}
	minSev, ok := parseSeverity(req.MinSeverity, "high", "min_severity")
	if !ok {
		return parsedAutomationPolicy{}, false
	}
	prMinSev, ok := parseSeverity(req.PRMinSeverity, minSev, "pr_min_severity")
	if !ok {
		return parsedAutomationPolicy{}, false
	}
	issueMinSev, ok := parseSeverity(req.IssueMinSeverity, minSev, "issue_min_severity")
	if !ok {
		return parsedAutomationPolicy{}, false
	}
	fixSuggestions := true
	if req.FixSuggestionsEnable != nil {
		fixSuggestions = *req.FixSuggestionsEnable
	}
	grouping := strings.ToLower(strings.TrimSpace(req.Grouping))
	if grouping == "" {
		grouping = "package"
	}
	if grouping != "package" && grouping != "ecosystem" && grouping != "all" {
		fail(c, http.StatusBadRequest, "invalid_policy", "grouping must be package, ecosystem, or all")
		return parsedAutomationPolicy{}, false
	}
	maxPRs := req.MaxOpenPRs
	if maxPRs == 0 {
		maxPRs = 5
	}
	if maxPRs < 1 || maxPRs > 25 {
		fail(c, http.StatusBadRequest, "invalid_policy", "max_open_prs must be between 1 and 25")
		return parsedAutomationPolicy{}, false
	}
	var cleanLabels []string
	seenLbl := map[string]bool{}
	for _, raw := range req.Labels {
		lbl := strings.TrimSpace(raw)
		if lbl != "" && len(lbl) <= 50 && !seenLbl[strings.ToLower(lbl)] {
			seenLbl[strings.ToLower(lbl)] = true
			cleanLabels = append(cleanLabels, lbl)
		}
	}
	if len(cleanLabels) == 0 {
		cleanLabels = []string{"parcelot", "security", "dependencies"}
	}
	disclosure := strings.ToLower(strings.TrimSpace(req.Disclosure))
	if disclosure == "" {
		disclosure = store.DisclosureAuto
	}
	if !validDisclosure(disclosure) {
		fail(c, http.StatusBadRequest, "invalid_policy", "disclosure must be auto, public, or confidential")
		return parsedAutomationPolicy{}, false
	}
	return parsedAutomationPolicy{
		AutoPREnabled:    req.AutoPREnabled,
		AutoIssueEnabled: req.AutoIssueEnabled,
		MinSeverity:      effectivePolicyMinSeverity(prMinSev, issueMinSev),
		PRMinSeverity:    prMinSev,
		IssueMinSeverity: issueMinSev,
		FixSuggestions:   fixSuggestions,
		KEVOnly:          req.KEVOnly,
		Grouping:         grouping,
		MaxOpenPRs:       maxPRs,
		Labels:           cleanLabels,
		Disclosure:       disclosure,
	}, true
}

func (s *Server) enqueueAutomationReconcile(ctx context.Context, orgID, projectID, actorID uuid.UUID) (bool, uuid.UUID, error) {
	active, err := s.Store.HasActiveProjectJob(ctx, orgID, projectID, automationReconcileJobType)
	if err != nil || active {
		return false, uuid.Nil, err
	}
	payloadMap := map[string]string{"project_id": projectID.String()}
	if actorID != uuid.Nil {
		payloadMap["actor_id"] = actorID.String()
	}
	payload, _ := json.Marshal(payloadMap)
	job, err := s.Store.EnqueueJob(ctx, orgID, &projectID, automationReconcileJobType, payload, 65)
	if err != nil {
		return false, uuid.Nil, err
	}
	return true, job.ID, nil
}

func (s *Server) listAutomationPolicies(c *gin.Context) {
	user, _ := currentUser(c)
	ctx := c.Request.Context()
	projects, err := s.Store.Projects(ctx, user.OrgID)
	if err != nil {
		s.internalError(c, err)
		return
	}
	policies, err := s.Store.ListGitHubAutomationPolicies(ctx, user.OrgID)
	if err != nil {
		s.internalError(c, err)
		return
	}
	byProject := make(map[uuid.UUID]store.GitHubAutomationPolicy, len(policies))
	for _, p := range policies {
		byProject[p.ProjectID] = p
	}
	totalGitHub := 0
	autoPRCount := 0
	autoIssueCount := 0
	for _, proj := range projects {
		if proj.Provider != "github" || proj.Status != "active" || proj.Archived {
			continue
		}
		totalGitHub++
		if pol, ok := byProject[proj.ID]; ok {
			if pol.AutoPREnabled {
				autoPRCount++
			}
			if pol.AutoIssueEnabled {
				autoIssueCount++
			}
		}
	}
	c.JSON(http.StatusOK, gin.H{
		"total_github_projects": totalGitHub,
		"auto_pr_enabled":       autoPRCount,
		"auto_issue_enabled":    autoIssueCount,
		"policies":              policies,
	})
}

func (s *Server) applyAllAutomationPolicies(c *gin.Context) {
	user, _ := currentUser(c)
	parsed, ok := parseAutomationPolicyInput(c)
	if !ok {
		return
	}
	ctx := c.Request.Context()
	projects, err := s.Store.Projects(ctx, user.OrgID)
	if err != nil {
		s.internalError(c, err)
		return
	}
	updated := 0
	skipped := 0
	lastStored := store.GitHubAutomationPolicy{
		OrgID:            user.OrgID,
		AutoPREnabled:    parsed.AutoPREnabled,
		AutoIssueEnabled: parsed.AutoIssueEnabled,
		MinSeverity:      parsed.MinSeverity,
		PRMinSeverity:    parsed.PRMinSeverity,
		IssueMinSeverity: parsed.IssueMinSeverity,
		FixSuggestions:   parsed.FixSuggestions,
		KEVOnly:          parsed.KEVOnly,
		Grouping:         parsed.Grouping,
		MaxOpenPRs:       parsed.MaxOpenPRs,
		Labels:           parsed.Labels,
		Disclosure:       parsed.Disclosure,
		UpdatedBy:        &user.ID,
	}
	for _, proj := range projects {
		if proj.Provider != "github" || proj.Status != "active" || proj.Archived {
			skipped++
			continue
		}
		stored, upErr := s.Store.UpsertGitHubAutomationPolicy(ctx, store.GitHubAutomationPolicy{
			OrgID:            user.OrgID,
			ProjectID:        proj.ID,
			AutoPREnabled:    parsed.AutoPREnabled,
			AutoIssueEnabled: parsed.AutoIssueEnabled,
			MinSeverity:      parsed.MinSeverity,
			PRMinSeverity:    parsed.PRMinSeverity,
			IssueMinSeverity: parsed.IssueMinSeverity,
			FixSuggestions:   parsed.FixSuggestions,
			KEVOnly:          parsed.KEVOnly,
			Grouping:         parsed.Grouping,
			MaxOpenPRs:       parsed.MaxOpenPRs,
			Labels:           parsed.Labels,
			Disclosure:       parsed.Disclosure,
			UpdatedBy:        &user.ID,
		})
		if upErr != nil {
			s.internalError(c, upErr)
			return
		}
		lastStored = stored
		updated++
	}
	s.Store.Audit(ctx, user.OrgID, &user.ID, "automation.policies_apply_all", fmt.Sprintf("updated=%d skipped=%d", updated, skipped))
	c.JSON(http.StatusOK, gin.H{
		"updated": updated,
		"skipped": skipped,
		"policy":  lastStored,
	})
}

func (s *Server) reconcileAllAutomation(c *gin.Context) {
	user, _ := currentUser(c)
	ctx := c.Request.Context()
	projects, err := s.Store.Projects(ctx, user.OrgID)
	if err != nil {
		s.internalError(c, err)
		return
	}
	policies, err := s.Store.ListGitHubAutomationPolicies(ctx, user.OrgID)
	if err != nil {
		s.internalError(c, err)
		return
	}
	polByProj := make(map[uuid.UUID]store.GitHubAutomationPolicy, len(policies))
	for _, p := range policies {
		polByProj[p.ProjectID] = p
	}
	jobIDs := []uuid.UUID{}
	skipped := 0
	for _, proj := range projects {
		if proj.Provider != "github" || proj.Status != "active" || proj.Archived {
			skipped++
			continue
		}
		pol, ok := polByProj[proj.ID]
		if !ok || (!pol.AutoPREnabled && !pol.AutoIssueEnabled) {
			skipped++
			continue
		}
		enq, jobID, enqErr := s.enqueueAutomationReconcile(ctx, user.OrgID, proj.ID, user.ID)
		if enqErr != nil {
			s.internalError(c, enqErr)
			return
		}
		if enq {
			jobIDs = append(jobIDs, jobID)
		} else {
			skipped++
		}
	}
	s.Store.Audit(ctx, user.OrgID, &user.ID, "automation.reconcile_all", fmt.Sprintf("queued=%d skipped=%d", len(jobIDs), skipped))
	c.JSON(http.StatusAccepted, gin.H{
		"queued":  len(jobIDs),
		"skipped": skipped,
		"job_ids": jobIDs,
	})
}

func (s *Server) upsertProjectAutomationPolicy(c *gin.Context) {
	user, _ := currentUser(c)
	projectID, err := uuid.Parse(c.Param("id"))
	if err != nil {
		fail(c, http.StatusBadRequest, "invalid_id", "project id must be a uuid")
		return
	}
	if _, err := s.Store.ProjectByID(c.Request.Context(), user.OrgID, projectID); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			fail(c, http.StatusNotFound, "not_found", "project not found")
			return
		}
		s.internalError(c, err)
		return
	}
	parsed, ok := parseAutomationPolicyInput(c)
	if !ok {
		return
	}
	stored, err := s.Store.UpsertGitHubAutomationPolicy(c.Request.Context(), store.GitHubAutomationPolicy{
		OrgID:            user.OrgID,
		ProjectID:        projectID,
		AutoPREnabled:    parsed.AutoPREnabled,
		AutoIssueEnabled: parsed.AutoIssueEnabled,
		MinSeverity:      parsed.MinSeverity,
		PRMinSeverity:    parsed.PRMinSeverity,
		IssueMinSeverity: parsed.IssueMinSeverity,
		FixSuggestions:   parsed.FixSuggestions,
		KEVOnly:          parsed.KEVOnly,
		Grouping:         parsed.Grouping,
		MaxOpenPRs:       parsed.MaxOpenPRs,
		Labels:           parsed.Labels,
		Disclosure:       parsed.Disclosure,
		UpdatedBy:        &user.ID,
	})
	if err != nil {
		s.internalError(c, err)
		return
	}
	s.Store.Audit(c.Request.Context(), user.OrgID, &user.ID, "automation.policy_updated", projectID.String())
	c.JSON(http.StatusOK, gin.H{"policy": stored})
}
