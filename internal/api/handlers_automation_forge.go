package api

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"

	"github.com/dvorinka/parcelot/internal/github"
	"github.com/dvorinka/parcelot/internal/provider"
	"github.com/dvorinka/parcelot/internal/store"
)

func (s *Server) projectGitHubClient(ctx context.Context, orgID uuid.UUID, project store.Project) (*github.Client, string, string, error) {
	owner, repo, ok := strings.Cut(project.RepoFullName, "/")
	if !ok || strings.TrimSpace(owner) == "" || strings.TrimSpace(repo) == "" {
		return nil, "", "", fmt.Errorf("project %s has invalid repo_full_name %q", project.ID, project.RepoFullName)
	}
	var conn store.Connection
	var err error
	if project.ConnectionID != nil {
		conn, err = s.Store.ConnectionByID(ctx, orgID, *project.ConnectionID)
	} else {
		conns, listErr := s.Store.Connections(ctx, orgID)
		if listErr != nil {
			return nil, "", "", listErr
		}
		var ghConnected []store.Connection
		for _, cand := range conns {
			if cand.Provider == "github" && cand.Status == "connected" && cand.GitHubAppID != nil && cand.InstallationID != nil {
				ghConnected = append(ghConnected, cand)
				if strings.EqualFold(cand.AccountLogin, owner) {
					conn = cand
					err = nil
					break
				}
			}
		}
		if conn.ID == uuid.Nil {
			if len(ghConnected) == 1 {
				conn = ghConnected[0]
			} else {
				err = store.ErrNotFound
			}
		}
	}
	if err != nil {
		return nil, "", "", err
	}
	ghClient, err := s.installationClient(ctx, orgID, conn)
	if err != nil {
		return nil, "", "", err
	}
	return ghClient, owner, repo, nil
}

// forgeAutomationClient unifies GitHub App, GitHub PAT, GitLab, Gitea,
// Forgejo, Bitbucket, and Azure DevOps behind the provider write interfaces.
// Generic git and unsupported per-host operations (Bitbucket Data Center and
// Azure DevOps issues) resolve to ErrWriteUnsupported.
type forgeAutomationClient struct {
	gh           *github.Client
	client       provider.RepoClient
	providerName string
	owner        string
	repo         string
}

func (s *Server) projectForgeAutomation(ctx context.Context, orgID uuid.UUID, project store.Project) (*forgeAutomationClient, error) {
	providerName := strings.ToLower(strings.TrimSpace(project.Provider))
	if providerName == "" {
		providerName = provider.ProviderGitHub
	}
	if !provider.WriteSupportedProvider(providerName) {
		return nil, fmt.Errorf("%w: %s connections cannot receive automated writes yet", provider.ErrWriteUnsupported, providerName)
	}
	owner, repo, ok := provider.SplitRepoFullName(project.RepoFullName)
	if !ok || strings.TrimSpace(owner) == "" || strings.TrimSpace(repo) == "" {
		return nil, fmt.Errorf("project %s has invalid repo_full_name %q", project.ID, project.RepoFullName)
	}
	if providerName == provider.ProviderGitHub {
		ghClient, ghOwner, ghRepo, err := s.projectGitHubClient(ctx, orgID, project)
		if err != nil {
			return nil, err
		}
		return &forgeAutomationClient{gh: ghClient, providerName: providerName, owner: ghOwner, repo: ghRepo}, nil
	}
	var conn store.Connection
	var err error
	if project.ConnectionID != nil {
		conn, err = s.Store.ConnectionByID(ctx, orgID, *project.ConnectionID)
		if err != nil {
			return nil, err
		}
	} else {
		conns, listErr := s.Store.Connections(ctx, orgID)
		if listErr != nil {
			return nil, listErr
		}
		var candidates []store.Connection
		for _, cand := range conns {
			if cand.Provider == providerName && cand.Status == "connected" {
				candidates = append(candidates, cand)
				if strings.EqualFold(cand.AccountLogin, owner) {
					conn = cand
					break
				}
			}
		}
		if conn.ID == uuid.Nil {
			if len(candidates) == 1 {
				conn = candidates[0]
			} else {
				return nil, store.ErrNotFound
			}
		}
	}
	client, err := s.providerClient(ctx, orgID, conn)
	if err != nil {
		return nil, err
	}
	return &forgeAutomationClient{client: client, providerName: providerName, owner: owner, repo: repo}, nil
}

func (f *forgeAutomationClient) isNotFound(err error) bool {
	return github.IsHTTPStatus(err, http.StatusNotFound) || provider.IsHTTPStatus(err, http.StatusNotFound)
}

func (f *forgeAutomationClient) getRepository(ctx context.Context) (github.Repository, error) {
	if f.gh != nil {
		return f.gh.GetRepository(ctx, f.owner, f.repo)
	}
	return f.client.GetRepository(ctx, f.owner, f.repo)
}

func (f *forgeAutomationClient) getFileText(ctx context.Context, path, ref string) (string, error) {
	if f.gh != nil {
		fc, err := f.gh.GetFileContent(ctx, f.owner, f.repo, path, ref)
		if err != nil {
			return "", err
		}
		return fc.DecodedText, nil
	}
	reader, ok := f.client.(provider.FileContentReader)
	if !ok {
		return "", provider.ErrWriteUnsupported
	}
	return reader.GetFileContent(ctx, f.owner, f.repo, path, ref)
}

// commitAndOpen mirrors commitAndOpenGitHubPR's result shape for every forge.
func (f *forgeAutomationClient) commitAndOpen(
	ctx context.Context,
	s *Server,
	baseBranch, branchName, commitMsg, prTitle, prBody string,
	fileUpdates map[string]string,
	labels []string,
) (provider.ChangeRequest, bool, string, int, string, error) {
	if f.gh != nil {
		pr, updated, sha, status, code, err := s.commitAndOpenGitHubPR(ctx, f.gh, f.owner, f.repo, baseBranch, branchName, commitMsg, prTitle, prBody, fileUpdates, labels)
		return changeRequestFromGitHub(pr), updated, sha, status, code, err
	}
	writer, ok := f.client.(provider.ChangeRequestWriter)
	if !ok {
		return provider.ChangeRequest{}, false, "", http.StatusConflict, "provider_write_unsupported", provider.ErrWriteUnsupported
	}
	cr, updated, err := writer.CreateOrUpdateChangeRequest(ctx, provider.ChangeRequestInput{
		Owner: f.owner, Repo: f.repo, BaseBranch: baseBranch, Branch: branchName,
		Title: prTitle, Body: prBody, CommitMessage: commitMsg, Files: fileUpdates, Labels: labels,
	})
	if err != nil {
		if provider.IsWriteUnsupported(err) {
			return provider.ChangeRequest{}, false, "", http.StatusConflict, "provider_write_unsupported", err
		}
		return provider.ChangeRequest{}, false, "", http.StatusBadGateway, "provider_write_failed", err
	}
	return cr, updated, "", 0, "", nil
}

func (f *forgeAutomationClient) ensureLabels(ctx context.Context, labels []string) {
	if f.gh != nil {
		ensureRepositoryLabels(ctx, f.gh, f.owner, f.repo, labels)
	}
	// GitLab/Gitea writers accept labels at create time; no pre-creation step.
}

func (f *forgeAutomationClient) listIssues(ctx context.Context, label, state string) ([]provider.Issue, error) {
	if f.gh != nil {
		raw, err := f.gh.ListIssues(ctx, f.owner, f.repo, label, state)
		if err != nil {
			return nil, err
		}
		out := make([]provider.Issue, 0, len(raw))
		for _, it := range raw {
			out = append(out, provider.Issue{Number: it.Number, Title: it.Title, Body: it.Body, State: it.State, HTMLURL: it.HTMLURL})
		}
		return out, nil
	}
	w, ok := f.client.(provider.IssueWriter)
	if !ok {
		return nil, provider.ErrWriteUnsupported
	}
	return w.ListIssues(ctx, f.owner, f.repo, label, state)
}

func (f *forgeAutomationClient) getIssue(ctx context.Context, number int) (provider.Issue, error) {
	if f.gh != nil {
		it, err := f.gh.GetIssue(ctx, f.owner, f.repo, number)
		return provider.Issue{Number: it.Number, Title: it.Title, Body: it.Body, State: it.State, HTMLURL: it.HTMLURL}, err
	}
	w, ok := f.client.(provider.IssueWriter)
	if !ok {
		return provider.Issue{}, provider.ErrWriteUnsupported
	}
	return w.GetIssue(ctx, f.owner, f.repo, number)
}

func (f *forgeAutomationClient) createIssue(ctx context.Context, title, body string, labels []string) (provider.Issue, error) {
	if f.gh != nil {
		it, err := f.gh.CreateIssue(ctx, f.owner, f.repo, title, body, labels)
		return provider.Issue{Number: it.Number, Title: it.Title, Body: it.Body, State: it.State, HTMLURL: it.HTMLURL}, err
	}
	w, ok := f.client.(provider.IssueWriter)
	if !ok {
		return provider.Issue{}, provider.ErrWriteUnsupported
	}
	return w.CreateIssue(ctx, provider.IssueInput{Owner: f.owner, Repo: f.repo, Title: title, Body: body, Labels: labels})
}

func (f *forgeAutomationClient) updateIssue(ctx context.Context, number int, title, body, state string, labels []string) (provider.Issue, error) {
	if f.gh != nil {
		it, err := f.gh.UpdateIssue(ctx, f.owner, f.repo, number, title, body, state)
		return provider.Issue{Number: it.Number, Title: it.Title, Body: it.Body, State: it.State, HTMLURL: it.HTMLURL}, err
	}
	w, ok := f.client.(provider.IssueWriter)
	if !ok {
		return provider.Issue{}, provider.ErrWriteUnsupported
	}
	return w.UpdateIssue(ctx, provider.IssueUpdateInput{Owner: f.owner, Repo: f.repo, Number: number, Title: title, Body: body, State: state, Labels: labels})
}

func (f *forgeAutomationClient) addLabels(ctx context.Context, number int, labels []string) {
	if f.gh != nil {
		_ = f.gh.AddLabels(ctx, f.owner, f.repo, number, labels)
	}
}

func changeRequestFromGitHub(pr github.PullRequest) provider.ChangeRequest {
	return provider.ChangeRequest{
		Number: pr.Number, Title: pr.Title, HTMLURL: pr.HTMLURL, State: pr.State,
		Merged: pr.Merged, HeadRef: pr.Head.Ref, BaseRef: pr.Base.Ref, HeadSHA: pr.Head.SHA, Author: pr.User.Login,
	}
}

// findChangeRequestForCommit resolves a PR/MR from a commit SHA when the
// caller did not provide a PR number, avoiding a manual PR number on CI uploads.
func (f *forgeAutomationClient) findChangeRequestForCommit(ctx context.Context, sha string) (provider.ChangeRequest, bool) {
	if f.gh == nil || strings.TrimSpace(sha) == "" {
		return provider.ChangeRequest{}, false
	}
	prs, err := f.gh.ListPullRequestsForCommit(ctx, f.owner, f.repo, sha)
	if err != nil || len(prs) == 0 {
		return provider.ChangeRequest{}, false
	}
	return changeRequestFromGitHub(prs[0]), true
}

func (f *forgeAutomationClient) getChangeRequest(ctx context.Context, number int) (provider.ChangeRequest, error) {
	if f.gh != nil {
		pr, err := f.gh.GetPullRequest(ctx, f.owner, f.repo, number)
		return changeRequestFromGitHub(pr), err
	}
	r, ok := f.client.(provider.ChangeRequestReader)
	if !ok {
		return provider.ChangeRequest{}, provider.ErrWriteUnsupported
	}
	return r.GetChangeRequest(ctx, f.owner, f.repo, number)
}

func (f *forgeAutomationClient) closeChangeRequest(ctx context.Context, number int) (provider.ChangeRequest, error) {
	if f.gh != nil {
		pr, err := f.gh.ClosePullRequest(ctx, f.owner, f.repo, number)
		return changeRequestFromGitHub(pr), err
	}
	r, ok := f.client.(provider.ChangeRequestReader)
	if !ok {
		return provider.ChangeRequest{}, provider.ErrWriteUnsupported
	}
	return r.CloseChangeRequest(ctx, f.owner, f.repo, number)
}

func (f *forgeAutomationClient) createIssueComment(ctx context.Context, number int, body string) error {
	if f.gh != nil {
		return f.gh.CreateIssueComment(ctx, f.owner, f.repo, number, body)
	}
	r, ok := f.client.(provider.ChangeRequestReader)
	if !ok {
		return provider.ErrWriteUnsupported
	}
	return r.CreateIssueComment(ctx, f.owner, f.repo, number, body)
}

func (f *forgeAutomationClient) createChangeRequestComment(ctx context.Context, number int, body string) error {
	if f.gh != nil {
		return f.gh.CreateIssueComment(ctx, f.owner, f.repo, number, body)
	}
	r, ok := f.client.(provider.ChangeRequestReader)
	if !ok {
		return provider.ErrWriteUnsupported
	}
	return r.CreateChangeRequestComment(ctx, f.owner, f.repo, number, body)
}

func (f *forgeAutomationClient) deleteBranch(ctx context.Context, branch string) {
	if branch == "" {
		return
	}
	if f.gh != nil {
		bestEffortDeleteSecurityBranch(ctx, f.gh, f.owner, f.repo, branch)
		return
	}
	if r, ok := f.client.(provider.ChangeRequestReader); ok {
		_ = r.DeleteBranch(ctx, f.owner, f.repo, branch)
	}
}

// PublishCommitStatusForScan publishes an external commit status for a
// project's commit through whichever forge connection owns the project.
// Read-only providers return provider.ErrWriteUnsupported.
func (s *Server) PublishCommitStatusForScan(ctx context.Context, orgID, projectID uuid.UUID, commitSHA, state, description, targetURL string) error {
	project, err := s.Store.ProjectByID(ctx, orgID, projectID)
	if err != nil {
		return err
	}
	providerName := strings.ToLower(strings.TrimSpace(project.Provider))
	if providerName == "" {
		providerName = provider.ProviderGitHub
	}
	if !provider.WriteSupportedProvider(providerName) {
		return fmt.Errorf("%w: %s connections cannot receive commit statuses yet", provider.ErrWriteUnsupported, providerName)
	}
	normalized, err := provider.NormalizeCommitStatusState(state)
	if err != nil {
		return err
	}
	forge, err := s.projectForgeAutomation(ctx, orgID, project)
	if err != nil {
		return err
	}
	if forge.gh != nil {
		_, err := forge.gh.CreateCommitStatus(ctx, forge.owner, forge.repo, commitSHA, github.CommitStatusInput{
			State: normalized, TargetURL: targetURL, Description: description, Context: "parcelot/security-scan",
		})
		return err
	}
	writer, ok := forge.client.(provider.CommitStatusWriter)
	if !ok {
		return provider.ErrWriteUnsupported
	}
	return writer.CreateCommitStatus(ctx, provider.CommitStatusInput{
		Owner: forge.owner, Repo: forge.repo, SHA: commitSHA, State: normalized,
		TargetURL: targetURL, Description: description, Context: "parcelot/security-scan",
	})
}

func (s *Server) publishCommitStatus(c *gin.Context) {
	user, _ := currentUser(c)
	projectID, err := uuid.Parse(c.Param("id"))
	if err != nil {
		fail(c, http.StatusBadRequest, "invalid_id", "project id must be a uuid")
		return
	}
	var req struct {
		CommitSHA   string `json:"commit_sha"`
		State       string `json:"state"`
		Description string `json:"description"`
		TargetURL   string `json:"target_url"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		fail(c, http.StatusBadRequest, "invalid_json", "request body must be valid JSON")
		return
	}
	if !validGitCommitSHA(strings.ToLower(strings.TrimSpace(req.CommitSHA))) {
		fail(c, http.StatusBadRequest, "invalid_commit_sha", "commit_sha must be a 40-character lowercase hex SHA")
		return
	}
	ctx := c.Request.Context()
	err = s.PublishCommitStatusForScan(ctx, user.OrgID, projectID, strings.ToLower(strings.TrimSpace(req.CommitSHA)), req.State, strings.TrimSpace(req.Description), strings.TrimSpace(req.TargetURL))
	if err != nil {
		if provider.IsWriteUnsupported(err) {
			fail(c, http.StatusConflict, "provider_write_unsupported", err.Error())
			return
		}
		if _, verr := provider.NormalizeCommitStatusState(req.State); verr != nil {
			fail(c, http.StatusBadRequest, "invalid_state", verr.Error())
			return
		}
		if errors.Is(err, store.ErrNotFound) {
			fail(c, http.StatusNotFound, "not_found", "project not found")
			return
		}
		s.internalError(c, err)
		return
	}
	c.Status(http.StatusNoContent)
}

func optionalActorPtr(id uuid.UUID) *uuid.UUID {
	if id == uuid.Nil {
		return nil
	}
	v := id
	return &v
}

// GroupedPRPackageInput identifies one dependency target inside a grouped security PR request.
type GroupedPRPackageInput struct {
	PackageName      string   `json:"package_name"`
	Ecosystem        string   `json:"ecosystem"`
	SourcePath       string   `json:"source_path"`
	TargetVersion    string   `json:"target_version"`
	VulnerabilityIDs []string `json:"vulnerability_ids"`
}

// GroupedPRPatchResult records one dependency updated inside a grouped security PR.
type GroupedPRPatchResult struct {
	PackageName    string `json:"package_name"`
	Ecosystem      string `json:"ecosystem"`
	SourcePath     string `json:"source_path"`
	ManifestPath   string `json:"manifest_path"`
	CurrentVersion string `json:"current_version"`
	TargetVersion  string `json:"target_version"`
	Note           string `json:"note"`
}

// GroupedPRSkipResult records a dependency skipped during grouped PR creation.
type GroupedPRSkipResult struct {
	PackageName string `json:"package_name"`
	Ecosystem   string `json:"ecosystem"`
	SourcePath  string `json:"source_path"`
	Reason      string `json:"reason"`
}

// ReconcileAutomationSummary reports the outcome of running project security automation policies.
type ReconcileAutomationSummary struct {
	Synced        int      `json:"synced"`
	Merged        int      `json:"merged"`
	Closed        int      `json:"closed"`
	OpenedPRs     int      `json:"opened_prs"`
	UpdatedPRs    int      `json:"updated_prs"`
	OpenedIssues  int      `json:"opened_issues"`
	UpdatedIssues int      `json:"updated_issues"`
	Skipped       int      `json:"skipped"`
	Redacted      int      `json:"redacted"`
	Errors        []string `json:"errors"`
}

func normalizeAutomationEcosystem(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "go", "golang":
		return "golang"
	case "rubygems", "gem":
		return "gem"
	default:
		return strings.ToLower(strings.TrimSpace(raw))
	}
}

func validGroupEcosystem(raw string) bool {
	switch normalizeAutomationEcosystem(raw) {
	case "npm", "golang", "cargo", "pypi", "maven", "gem", "composer", "all":
		return true
	default:
		return false
	}
}
