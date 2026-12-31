package api

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"

	"github.com/dvorinka/parcelot/internal/store"
)

type publicViewAdmin struct {
	store.PublicView
	PublicURL string `json:"public_url"`
}

type publicViewInfo struct {
	PublicID   string     `json:"public_id"`
	Scope      string     `json:"scope"`
	Title      string     `json:"title"`
	Subtitle   string     `json:"subtitle"`
	Sections   []string   `json:"sections"`
	ExpiresAt  *time.Time `json:"expires_at,omitempty"`
	Repository string     `json:"repository,omitempty"`
	Account    string     `json:"account_login,omitempty"`
}

type publicPRRef struct {
	Number  int    `json:"number"`
	URL     string `json:"url"`
	Title   string `json:"title"`
	State   string `json:"state"`
	Author  string `json:"author"`
	BaseRef string `json:"base_ref"`
	HeadRef string `json:"head_ref"`
	Merged  bool   `json:"merged"`
}

type publicGate struct {
	ID               uuid.UUID       `json:"id"`
	Verdict          string          `json:"verdict"`
	PolicyRevision   int             `json:"policy_revision"`
	ViolationCount   int             `json:"violation_count"`
	WarningCount     int             `json:"warning_count"`
	CommitSHA        string          `json:"commit_sha"`
	Violations       json.RawMessage `json:"violations"`
	EvidenceRedacted bool            `json:"evidence_redacted"`
	EvidenceReason   string          `json:"evidence_reason,omitempty"`
	PR               *publicPRRef    `json:"pr,omitempty"`
	EvaluatedAt      time.Time       `json:"evaluated_at"`
}

type publicProject struct {
	Name          string       `json:"name"`
	RepoFullName  string       `json:"repo_full_name"`
	RepoURL       string       `json:"repo_url"`
	Provider      string       `json:"provider"`
	DefaultBranch string       `json:"default_branch"`
	LatestGate    *publicGate  `json:"latest_gate,omitempty"`
	Gates         []publicGate `json:"gates"`
}

type publicViewSummary struct {
	Projects      int    `json:"projects"`
	Gates         int    `json:"gates"`
	Passing       int    `json:"passing"`
	Warning       int    `json:"warning"`
	Failing       int    `json:"failing"`
	LatestVerdict string `json:"latest_verdict"`
	LatestAt      string `json:"latest_at,omitempty"`
}

type publicViewPayload struct {
	View        publicViewInfo    `json:"view"`
	Summary     publicViewSummary `json:"summary"`
	Projects    []publicProject   `json:"projects"`
	GeneratedAt time.Time         `json:"generated_at"`
}

type publicGatePayload struct {
	View    *publicViewInfo `json:"view,omitempty"`
	Gate    publicGate      `json:"gate"`
	Project publicProject   `json:"project"`
}

func (s *Server) publicViewURL(publicID string) string {
	base := strings.TrimRight(s.Cfg.PublicBaseURL, "/")
	if base == "" {
		return "/public/" + publicID
	}
	return base + "/public/" + publicID
}

func (s *Server) publicViewAdmin(v store.PublicView) publicViewAdmin {
	return publicViewAdmin{PublicView: v, PublicURL: s.publicViewURL(v.PublicID)}
}

func (s *Server) listPublicViews(c *gin.Context) {
	user, _ := currentUser(c)
	views, err := s.Store.ListPublicViews(c.Request.Context(), user.OrgID)
	if err != nil {
		s.internalError(c, err)
		return
	}
	out := make([]publicViewAdmin, 0, len(views))
	for _, v := range views {
		out = append(out, s.publicViewAdmin(v))
	}
	c.JSON(http.StatusOK, gin.H{"views": out})
}

type publicViewRequest struct {
	Scope        string    `json:"scope"`
	ProjectID    string    `json:"project_id"`
	RepoFullName string    `json:"repo_full_name"`
	AccountLogin string    `json:"account_login"`
	Enabled      *bool     `json:"enabled"`
	Title        *string   `json:"title"`
	Subtitle     *string   `json:"subtitle"`
	Sections     *[]string `json:"sections"`
	ExpiresAt    *string   `json:"expires_at"`
}

func validatePublicViewTitle(raw string) (string, error) {
	v := strings.TrimSpace(raw)
	if len([]rune(v)) > 120 {
		return "", errors.New("title must be at most 120 characters")
	}
	return v, nil
}

func validatePublicViewSubtitle(raw string) (string, error) {
	v := strings.TrimSpace(raw)
	if len([]rune(v)) > 400 {
		return "", errors.New("subtitle must be at most 400 characters")
	}
	return v, nil
}

func parsePublicViewExpiry(raw string) (*time.Time, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil, nil
	}
	for _, layout := range []string{time.RFC3339, "2006-01-02T15:04", "2006-01-02"} {
		if t, err := time.Parse(layout, trimmed); err == nil {
			utc := t.UTC()
			if !utc.After(time.Now().UTC()) {
				return nil, errors.New("expires_at must be in the future")
			}
			return &utc, nil
		}
	}
	return nil, errors.New("expires_at must be an RFC3339 timestamp")
}

// resolvePublicViewTarget validates the requested scope and target against
// org-owned projects and connections, returning the normalized fields.
func (s *Server) resolvePublicViewTarget(ctx context.Context, orgID uuid.UUID, req publicViewRequest) (scope, scopeKey string, projectID *uuid.UUID, repoFullName, accountLogin string, err error) {
	scope = strings.ToLower(strings.TrimSpace(req.Scope))
	switch scope {
	case store.PublicScopeProject:
		id, perr := uuid.Parse(strings.TrimSpace(req.ProjectID))
		if perr != nil {
			return "", "", nil, "", "", errors.New("project_id must be a uuid for project views")
		}
		proj, perr := s.Store.ProjectByID(ctx, orgID, id)
		if perr != nil || proj.Status != "active" {
			return "", "", nil, "", "", errors.New("project not found")
		}
		return scope, proj.ID.String(), &proj.ID, proj.RepoFullName, "", nil
	case store.PublicScopeRepository:
		repo := strings.TrimSpace(req.RepoFullName)
		if repo == "" || !strings.Contains(repo, "/") {
			return "", "", nil, "", "", errors.New("repo_full_name must be owner/repository for repository views")
		}
		projs, perr := s.Store.ProjectsByRepoName(ctx, orgID, repo)
		if perr != nil {
			return "", "", nil, "", "", perr
		}
		if len(projs) == 0 {
			return "", "", nil, "", "", errors.New("no active project matches this repository")
		}
		return scope, strings.ToLower(repo), nil, repo, "", nil
	case store.PublicScopeGitHubAccount:
		login := strings.TrimSpace(req.AccountLogin)
		if login == "" {
			return "", "", nil, "", "", errors.New("account_login is required for GitHub account views")
		}
		conns, cerr := s.Store.Connections(ctx, orgID)
		if cerr != nil {
			return "", "", nil, "", "", cerr
		}
		found := false
		for _, conn := range conns {
			if strings.EqualFold(strings.TrimSpace(conn.Provider), "github") && strings.EqualFold(strings.TrimSpace(conn.AccountLogin), login) {
				found = true
				login = conn.AccountLogin
				break
			}
		}
		if !found {
			return "", "", nil, "", "", errors.New("no GitHub connection matches this account")
		}
		return scope, strings.ToLower(login), nil, "", login, nil
	default:
		return "", "", nil, "", "", errors.New("scope must be project, repository, or github_account")
	}
}

func (s *Server) upsertPublicView(c *gin.Context) {
	user, _ := currentUser(c)
	c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, maxAuthBodyBytes*4)
	var req publicViewRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		fail(c, http.StatusBadRequest, "invalid_body", "invalid public view payload")
		return
	}
	scope, scopeKey, projectID, repoFullName, accountLogin, err := s.resolvePublicViewTarget(c.Request.Context(), user.OrgID, req)
	if err != nil {
		fail(c, http.StatusBadRequest, "unknown_scope_target", err.Error())
		return
	}
	existing, err := s.Store.PublicViewByScope(c.Request.Context(), user.OrgID, scope, scopeKey)
	isExisting := err == nil
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		s.internalError(c, err)
		return
	}
	title := "Parcelot public gate view"
	subtitle := "Policy gate results shared from Parcelot."
	enabled := false
	sections := append([]string(nil), store.PublicViewSections...)
	var expiresAt *time.Time
	if isExisting {
		title, subtitle, enabled, sections, expiresAt = existing.Title, existing.Subtitle, existing.Enabled, existing.Sections, existing.ExpiresAt
	}
	if req.Title != nil {
		title, err = validatePublicViewTitle(*req.Title)
		if err != nil {
			fail(c, http.StatusBadRequest, "invalid_title", "title must be at most 120 characters")
			return
		}
	}
	if req.Subtitle != nil {
		subtitle, err = validatePublicViewSubtitle(*req.Subtitle)
		if err != nil {
			fail(c, http.StatusBadRequest, "invalid_subtitle", "subtitle must be at most 400 characters")
			return
		}
	}
	if req.Enabled != nil {
		enabled = *req.Enabled
	}
	if req.Sections != nil {
		if len(*req.Sections) == 0 {
			fail(c, http.StatusBadRequest, "invalid_sections", "select at least one visible section")
			return
		}
		normalized, ok := store.NormalizePublicViewSections(*req.Sections)
		if !ok {
			fail(c, http.StatusBadRequest, "invalid_sections", "sections may only contain verdict, pull_request, evidence, repository, and history")
			return
		}
		sections = normalized
	}
	if req.ExpiresAt != nil {
		expiresAt, err = parsePublicViewExpiry(*req.ExpiresAt)
		if err != nil {
			fail(c, http.StatusBadRequest, "invalid_expires_at", err.Error())
			return
		}
	}
	if isExisting {
		updated, uerr := s.Store.UpdatePublicView(c.Request.Context(), user.OrgID, existing.ID, enabled, title, subtitle, sections, expiresAt)
		if uerr != nil {
			s.internalError(c, uerr)
			return
		}
		s.Store.Audit(c.Request.Context(), user.OrgID, &user.ID, "public_view.update", scope+":"+scopeKey)
		c.JSON(http.StatusOK, gin.H{"view": s.publicViewAdmin(updated)})
		return
	}
	created, cerr := s.Store.CreatePublicView(c.Request.Context(), store.PublicView{
		OrgID: user.OrgID, Scope: scope, ScopeKey: scopeKey, ProjectID: projectID,
		RepoFullName: repoFullName, AccountLogin: accountLogin, Enabled: enabled,
		Title: title, Subtitle: subtitle, Sections: sections, ExpiresAt: expiresAt, CreatedBy: &user.ID,
	})
	if cerr != nil {
		s.internalError(c, cerr)
		return
	}
	s.Store.Audit(c.Request.Context(), user.OrgID, &user.ID, "public_view.create", scope+":"+scopeKey)
	c.JSON(http.StatusCreated, gin.H{"view": s.publicViewAdmin(created)})
}

func (s *Server) updatePublicView(c *gin.Context) {
	user, _ := currentUser(c)
	id, err := uuid.Parse(c.Param("id"))
	if err != nil {
		fail(c, http.StatusBadRequest, "invalid_id", "public view id must be a uuid")
		return
	}
	c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, maxAuthBodyBytes*4)
	var req publicViewRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		fail(c, http.StatusBadRequest, "invalid_body", "invalid public view payload")
		return
	}
	existing, err := s.Store.PublicViewByID(c.Request.Context(), user.OrgID, id)
	if errors.Is(err, store.ErrNotFound) {
		fail(c, http.StatusNotFound, "not_found", "public view not found")
		return
	}
	if err != nil {
		s.internalError(c, err)
		return
	}
	enabled, title, subtitle, sections, expiresAt := existing.Enabled, existing.Title, existing.Subtitle, existing.Sections, existing.ExpiresAt
	if req.Enabled != nil {
		enabled = *req.Enabled
	}
	if req.Title != nil {
		title, err = validatePublicViewTitle(*req.Title)
		if err != nil {
			fail(c, http.StatusBadRequest, "invalid_title", "title must be at most 120 characters")
			return
		}
	}
	if req.Subtitle != nil {
		subtitle, err = validatePublicViewSubtitle(*req.Subtitle)
		if err != nil {
			fail(c, http.StatusBadRequest, "invalid_subtitle", "subtitle must be at most 400 characters")
			return
		}
	}
	if req.Sections != nil {
		if len(*req.Sections) == 0 {
			fail(c, http.StatusBadRequest, "invalid_sections", "select at least one visible section")
			return
		}
		normalized, ok := store.NormalizePublicViewSections(*req.Sections)
		if !ok {
			fail(c, http.StatusBadRequest, "invalid_sections", "sections may only contain verdict, pull_request, evidence, repository, and history")
			return
		}
		sections = normalized
	}
	if req.ExpiresAt != nil {
		expiresAt, err = parsePublicViewExpiry(*req.ExpiresAt)
		if err != nil {
			fail(c, http.StatusBadRequest, "invalid_expires_at", err.Error())
			return
		}
	}
	updated, err := s.Store.UpdatePublicView(c.Request.Context(), user.OrgID, id, enabled, title, subtitle, sections, expiresAt)
	if err != nil {
		s.internalError(c, err)
		return
	}
	s.Store.Audit(c.Request.Context(), user.OrgID, &user.ID, "public_view.update", updated.Scope+":"+updated.ScopeKey)
	c.JSON(http.StatusOK, gin.H{"view": s.publicViewAdmin(updated)})
}

func (s *Server) deletePublicView(c *gin.Context) {
	user, _ := currentUser(c)
	id, err := uuid.Parse(c.Param("id"))
	if err != nil {
		fail(c, http.StatusBadRequest, "invalid_id", "public view id must be a uuid")
		return
	}
	existing, err := s.Store.PublicViewByID(c.Request.Context(), user.OrgID, id)
	if errors.Is(err, store.ErrNotFound) {
		fail(c, http.StatusNotFound, "not_found", "public view not found")
		return
	}
	if err != nil {
		s.internalError(c, err)
		return
	}
	if err := s.Store.DeletePublicView(c.Request.Context(), user.OrgID, id); err != nil {
		s.internalError(c, err)
		return
	}
	s.Store.Audit(c.Request.Context(), user.OrgID, &user.ID, "public_view.delete", existing.Scope+":"+existing.ScopeKey)
	c.Status(http.StatusNoContent)
}

func publicViewInfoFrom(v store.PublicView) publicViewInfo {
	return publicViewInfo{
		PublicID: v.PublicID, Scope: v.Scope, Title: v.Title, Subtitle: v.Subtitle,
		Sections: v.Sections, ExpiresAt: v.ExpiresAt, Repository: v.RepoFullName, Account: v.AccountLogin,
	}
}

func (s *Server) projectDisclosure(ctx context.Context, orgID uuid.UUID, project store.Project) string {
	pol, err := s.Store.GitHubAutomationPolicy(ctx, orgID, project.ID)
	if err != nil {
		pol = store.DefaultGitHubAutomationPolicy(orgID, project.ID)
	}
	return effectiveDisclosure(pol, project)
}

// buildPublicGate filters one evaluation for a public view. Evidence is never
// returned when the policy is confidential or the evidence section is hidden.
func buildPublicGate(view *store.PublicView, ev store.PolicyEvaluation, confidential bool, full bool) publicGate {
	g := publicGate{
		ID: ev.ID, Verdict: ev.Verdict, PolicyRevision: ev.PolicyRevision,
		ViolationCount: ev.ViolationCount, WarningCount: ev.WarningCount,
		CommitSHA: ev.CommitSHA, Violations: json.RawMessage(`[]`), EvaluatedAt: ev.EvaluatedAt,
	}
	showEvidence := full || (view != nil && view.HasSection("evidence"))
	if !showEvidence {
		g.EvidenceRedacted = true
		g.EvidenceReason = "section_hidden"
	} else if confidential && !full {
		g.EvidenceRedacted = true
		g.EvidenceReason = "confidential"
	} else if len(ev.Violations) > 0 {
		g.Violations = ev.Violations
	}
	if ev.PRNumber > 0 && (full || (view != nil && view.HasSection("pull_request"))) {
		g.PR = &publicPRRef{
			Number: ev.PRNumber, URL: ev.PRURL, Title: ev.PRTitle, State: ev.PRState,
			Author: ev.PRAuthor, BaseRef: ev.PRBaseRef, HeadRef: ev.PRHeadRef, Merged: ev.PRMerged,
		}
	}
	return g
}

func publicProjectFrom(project store.Project, view *store.PublicView, gates []publicGate, showRepo bool) publicProject {
	if gates == nil {
		gates = []publicGate{}
	}
	p := publicProject{
		Name: project.Name, RepoFullName: project.RepoFullName, Gates: gates,
	}
	if showRepo {
		p.RepoURL = project.RepoURL
		p.Provider = project.Provider
		p.DefaultBranch = project.DefaultBranch
	}
	if len(gates) > 0 {
		latest := gates[0]
		p.LatestGate = &latest
	}
	return p
}

func (s *Server) buildPublicViewPayload(ctx context.Context, view store.PublicView) (publicViewPayload, error) {
	projects, err := s.Store.ProjectsForPublicView(ctx, view.OrgID, view)
	if err != nil {
		return publicViewPayload{}, err
	}
	out := publicViewPayload{
		View:        publicViewInfoFrom(view),
		Projects:    make([]publicProject, 0, len(projects)),
		GeneratedAt: time.Now().UTC(),
	}
	out.Summary.Projects = len(projects)
	showHistory := view.HasSection("history")
	showRepo := view.HasSection("repository")
	var latestTime time.Time
	for _, project := range projects {
		limit := 1
		if showHistory {
			limit = 20
		}
		evals, err := s.Store.ListPolicyEvaluations(ctx, view.OrgID, project.ID, limit)
		if err != nil {
			return publicViewPayload{}, err
		}
		confidential := (s.projectDisclosure(ctx, view.OrgID, project) == store.DisclosureConfidential)
		gates := make([]publicGate, 0, len(evals))
		for _, ev := range evals {
			gates = append(gates, buildPublicGate(&view, ev, confidential, false))
			out.Summary.Gates++
			switch strings.ToLower(ev.Verdict) {
			case "pass":
				out.Summary.Passing++
			case "warn":
				out.Summary.Warning++
			default:
				out.Summary.Failing++
			}
			if latestTime.IsZero() || ev.EvaluatedAt.After(latestTime) {
				latestTime = ev.EvaluatedAt
				out.Summary.LatestAt = ev.EvaluatedAt.UTC().Format(time.RFC3339)
				out.Summary.LatestVerdict = strings.ToLower(ev.Verdict)
			}
		}
		out.Projects = append(out.Projects, publicProjectFrom(project, &view, gates, showRepo))
	}
	return out, nil
}

func (s *Server) getPublicView(c *gin.Context) {
	c.Header("Cache-Control", "no-store")
	publicID := strings.TrimSpace(c.Param("public_id"))
	if publicID == "" || len(publicID) > 128 {
		fail(c, http.StatusNotFound, "not_found", "public view not found")
		return
	}
	ctx := c.Request.Context()
	view, err := s.Store.PublicViewByPublicID(ctx, publicID)
	if errors.Is(err, store.ErrNotFound) || (err == nil && !view.Active(time.Now().UTC())) {
		fail(c, http.StatusNotFound, "not_found", "public view not found or disabled")
		return
	}
	if err != nil {
		s.internalError(c, err)
		return
	}
	payload, err := s.buildPublicViewPayload(ctx, view)
	if err != nil {
		s.internalError(c, err)
		return
	}
	c.JSON(http.StatusOK, payload)
}

func (s *Server) getPublicGate(c *gin.Context) {
	c.Header("Cache-Control", "no-store")
	id, err := uuid.Parse(c.Param("id"))
	if err != nil {
		fail(c, http.StatusNotFound, "not_found", "gate not found")
		return
	}
	ctx := c.Request.Context()
	ev, err := s.Store.PublicPolicyEvaluationByID(ctx, id)
	if errors.Is(err, store.ErrNotFound) {
		fail(c, http.StatusNotFound, "not_found", "gate not found")
		return
	}
	if err != nil {
		s.internalError(c, err)
		return
	}
	project, err := s.Store.ProjectByID(ctx, ev.OrgID, ev.ProjectID)
	if errors.Is(err, store.ErrNotFound) || (err == nil && project.Status != "active") {
		fail(c, http.StatusNotFound, "not_found", "gate not found")
		return
	}
	if err != nil {
		s.internalError(c, err)
		return
	}
	view, err := s.Store.EnabledPublicViewForProject(ctx, ev.OrgID, project)
	if errors.Is(err, store.ErrNotFound) || (err == nil && !view.Active(time.Now().UTC())) {
		fail(c, http.StatusNotFound, "gate_not_public", "this gate is not publicly shared; sign in to Parcelot to view it")
		return
	}
	if err != nil {
		s.internalError(c, err)
		return
	}
	confidential := (s.projectDisclosure(ctx, ev.OrgID, project) == store.DisclosureConfidential)
	showRepo := view.HasSection("repository")
	info := publicViewInfoFrom(view)
	payload := publicGatePayload{
		View:    &info,
		Gate:    buildPublicGate(&view, ev, confidential, false),
		Project: publicProjectFrom(project, &view, nil, showRepo),
	}
	c.JSON(http.StatusOK, payload)
}

func (s *Server) getGateDetail(c *gin.Context) {
	user, _ := currentUser(c)
	id, err := uuid.Parse(c.Param("id"))
	if err != nil {
		fail(c, http.StatusBadRequest, "invalid_id", "gate id must be a uuid")
		return
	}
	ctx := c.Request.Context()
	ev, err := s.Store.PolicyEvaluationByID(ctx, user.OrgID, id)
	if errors.Is(err, store.ErrNotFound) {
		fail(c, http.StatusNotFound, "not_found", "gate not found")
		return
	}
	if err != nil {
		s.internalError(c, err)
		return
	}
	if !s.ensureProjectPermission(c, user, ev.ProjectID, "read") {
		return
	}
	project, err := s.Store.ProjectByID(ctx, user.OrgID, ev.ProjectID)
	if err != nil {
		s.internalError(c, err)
		return
	}
	pol, err := s.Store.GitHubAutomationPolicy(ctx, user.OrgID, project.ID)
	if err != nil {
		s.internalError(c, err)
		return
	}
	confidential := effectiveDisclosure(pol, project) == store.DisclosureConfidential
	c.JSON(http.StatusOK, publicGatePayload{
		Gate:    buildPublicGate(nil, ev, confidential, true),
		Project: publicProjectFrom(project, nil, nil, true),
	})
}
