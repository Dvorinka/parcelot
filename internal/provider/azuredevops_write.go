package provider

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
)

var azureZeroObjectID = strings.Repeat("0", 40)

// sendJSON performs an authenticated Azure DevOps Git API request.
func (c *AzureDevOpsClient) sendJSON(ctx context.Context, method, rawURL string, body, out any) error {
	var reader io.Reader
	if body != nil {
		data, err := json.Marshal(body)
		if err != nil {
			return err
		}
		reader = bytes.NewReader(data)
	}
	req, err := http.NewRequestWithContext(ctx, method, rawURL, reader)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Authorization", c.authHeader())
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 16<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode >= 300 {
		return &httpStatusError{
			Provider: ProviderAzureDevOps, Method: method, Path: redactedPath(rawURL),
			Status: resp.StatusCode, Body: strings.TrimSpace(string(data)),
		}
	}
	if out != nil && len(data) > 0 {
		if err := json.Unmarshal(data, out); err != nil {
			return fmt.Errorf("decode azuredevops %s %s: %w", method, redactedPath(rawURL), err)
		}
	}
	return nil
}

// GetFileContent loads one file's text at ref through the items API.
func (c *AzureDevOpsClient) GetFileContent(ctx context.Context, owner, repo, path, ref string) (string, error) {
	versionType := "branch"
	if isLowerHexSHA(ref) {
		versionType = "commit"
	}
	u := c.repoURL(owner, repo) + "/items?path=" + url.QueryEscape("/"+strings.TrimPrefix(path, "/")) +
		"&includeContent=true&download=false&versionDescriptor.version=" + url.QueryEscape(ref) +
		"&versionDescriptor.versionType=" + versionType
	var item struct {
		Content string `json:"content"`
	}
	if err := c.get(ctx, c.withVersion(u), &item); err != nil {
		return "", err
	}
	return item.Content, nil
}

func (c *AzureDevOpsClient) branchTip(ctx context.Context, owner, repo, branch string) (string, bool, error) {
	u := c.repoURL(owner, repo) + "/refs?filter=" + url.QueryEscape("heads/"+branch)
	var res struct {
		Value []struct {
			Name     string `json:"name"`
			ObjectID string `json:"objectId"`
		} `json:"value"`
	}
	if err := c.get(ctx, c.withVersion(u), &res); err != nil {
		if IsHTTPStatus(err, http.StatusNotFound) {
			return "", false, nil
		}
		return "", false, err
	}
	for _, v := range res.Value {
		if v.ObjectID == "" {
			continue
		}
		if v.Name == "" || v.Name == "refs/heads/"+branch {
			return v.ObjectID, true, nil
		}
	}
	return "", false, nil
}

type azurePullRequest struct {
	ID            int    `json:"pullRequestId"`
	Title         string `json:"title"`
	Description   string `json:"description"`
	Status        string `json:"status"`
	SourceRefName string `json:"sourceRefName"`
	TargetRefName string `json:"targetRefName"`
	URL           string `json:"url"`
	Links         struct {
		Web struct {
			Href string `json:"href"`
		} `json:"web"`
	} `json:"_links"`
	LastMergeSourceCommit struct {
		CommitID string `json:"commitId"`
	} `json:"lastMergeSourceCommit"`
}

func azurePullState(status string) (string, bool) {
	switch strings.ToLower(strings.TrimSpace(status)) {
	case "completed", "merged":
		return "merged", true
	case "abandoned", "closed":
		return "closed", false
	case "active", "open", "":
		return "open", false
	default:
		return strings.ToLower(strings.TrimSpace(status)), false
	}
}

func (c *AzureDevOpsClient) toAzureChangeRequest(owner, repo string, pr azurePullRequest) ChangeRequest {
	state, merged := azurePullState(pr.Status)
	htmlURL := pr.Links.Web.Href
	if htmlURL == "" {
		htmlURL = c.orgBase() + "/" + url.PathEscape(owner) + "/_git/" + url.PathEscape(repo) +
			"/pullrequest/" + strconv.Itoa(pr.ID)
	}
	head := strings.TrimPrefix(pr.SourceRefName, "refs/heads/")
	return ChangeRequest{
		Number: pr.ID, Title: pr.Title, HTMLURL: htmlURL,
		State: state, Merged: merged, HeadRef: head,
	}
}

// CreateOrUpdateChangeRequest ensures the branch ref, pushes one commit with
// all file changes, then opens or updates the pull request.
func (c *AzureDevOpsClient) CreateOrUpdateChangeRequest(ctx context.Context, in ChangeRequestInput) (ChangeRequest, bool, error) {
	baseTip, found, err := c.branchTip(ctx, in.Owner, in.Repo, in.BaseBranch)
	if err != nil {
		return ChangeRequest{}, false, err
	}
	if !found {
		return ChangeRequest{}, false, fmt.Errorf("azuredevops base branch %q not found", in.BaseBranch)
	}
	tip, exists, err := c.branchTip(ctx, in.Owner, in.Repo, in.Branch)
	if err != nil {
		return ChangeRequest{}, false, err
	}
	if !exists {
		updates := []map[string]any{{
			"name": "refs/heads/" + in.Branch, "oldObjectId": azureZeroObjectID, "newObjectId": baseTip,
		}}
		if err := c.sendJSON(ctx, http.MethodPost, c.withVersion(c.repoURL(in.Owner, in.Repo)+"/refs"), updates, nil); err != nil {
			return ChangeRequest{}, false, err
		}
		tip = baseTip
	}
	paths := make([]string, 0, len(in.Files))
	for p := range in.Files {
		paths = append(paths, p)
	}
	sort.Strings(paths)
	if len(paths) > 0 {
		changes := make([]map[string]any, 0, len(paths))
		for _, p := range paths {
			changeType := "edit"
			if _, gerr := c.GetFileContent(ctx, in.Owner, in.Repo, p, in.Branch); gerr != nil {
				if IsHTTPStatus(gerr, http.StatusNotFound) {
					changeType = "add"
				} else {
					return ChangeRequest{}, false, gerr
				}
			}
			changes = append(changes, map[string]any{
				"changeType": changeType,
				"item":       map[string]any{"path": "/" + strings.TrimPrefix(p, "/")},
				"newContent": map[string]any{"content": in.Files[p], "contentType": "rawtext"},
			})
		}
		msg := in.CommitMessage
		if strings.TrimSpace(msg) == "" {
			msg = in.Title
		}
		push := map[string]any{
			"refUpdates": []map[string]any{{"name": "refs/heads/" + in.Branch, "oldObjectId": tip}},
			"commits":    []map[string]any{{"comment": msg, "changes": changes}},
		}
		if err := c.sendJSON(ctx, http.MethodPost, c.withVersion(c.repoURL(in.Owner, in.Repo)+"/pushes"), push, nil); err != nil {
			return ChangeRequest{}, false, err
		}
	}
	q := url.Values{}
	q.Set("searchCriteria.status", "active")
	q.Set("searchCriteria.sourceRefName", "refs/heads/"+in.Branch)
	var list struct {
		Value []azurePullRequest `json:"value"`
	}
	if err := c.get(ctx, c.withVersion(c.repoURL(in.Owner, in.Repo)+"/pullrequests?"+q.Encode()), &list); err != nil {
		return ChangeRequest{}, false, err
	}
	var existing *azurePullRequest
	for i := range list.Value {
		if list.Value[i].SourceRefName == "refs/heads/"+in.Branch {
			existing = &list.Value[i]
			break
		}
	}
	var pr azurePullRequest
	updated := false
	if existing != nil {
		if err := c.sendJSON(ctx, http.MethodPatch, c.withVersion(c.repoURL(in.Owner, in.Repo)+"/pullrequests/"+strconv.Itoa(existing.ID)), map[string]any{
			"title": in.Title, "description": in.Body,
		}, &pr); err != nil {
			return ChangeRequest{}, false, err
		}
		updated = true
	} else {
		if err := c.sendJSON(ctx, http.MethodPost, c.withVersion(c.repoURL(in.Owner, in.Repo)+"/pullrequests"), map[string]any{
			"sourceRefName": "refs/heads/" + in.Branch,
			"targetRefName": "refs/heads/" + in.BaseBranch,
			"title":         in.Title,
			"description":   in.Body,
		}, &pr); err != nil {
			return ChangeRequest{}, false, err
		}
	}
	return c.toAzureChangeRequest(in.Owner, in.Repo, pr), updated, nil
}

// GetChangeRequest loads one pull request.
func (c *AzureDevOpsClient) GetChangeRequest(ctx context.Context, owner, repo string, number int) (ChangeRequest, error) {
	var pr azurePullRequest
	u := c.repoURL(owner, repo) + "/pullrequests/" + strconv.Itoa(number)
	if err := c.get(ctx, c.withVersion(u), &pr); err != nil {
		return ChangeRequest{}, err
	}
	return c.toAzureChangeRequest(owner, repo, pr), nil
}

// CloseChangeRequest abandons a pull request.
func (c *AzureDevOpsClient) CloseChangeRequest(ctx context.Context, owner, repo string, number int) (ChangeRequest, error) {
	var pr azurePullRequest
	u := c.repoURL(owner, repo) + "/pullrequests/" + strconv.Itoa(number)
	if err := c.sendJSON(ctx, http.MethodPatch, c.withVersion(u), map[string]any{"status": "abandoned"}, &pr); err != nil {
		return ChangeRequest{}, err
	}
	if pr.ID == 0 {
		pr.ID = number
		pr.Status = "abandoned"
	}
	return c.toAzureChangeRequest(owner, repo, pr), nil
}

// CreateChangeRequestComment starts a comment thread on a pull request.
func (c *AzureDevOpsClient) CreateChangeRequestComment(ctx context.Context, owner, repo string, number int, body string) error {
	u := c.repoURL(owner, repo) + "/pullrequests/" + strconv.Itoa(number) + "/threads"
	return c.sendJSON(ctx, http.MethodPost, c.withVersion(u), map[string]any{
		"comments": []map[string]any{{"parentCommentId": 0, "content": body, "commentType": "text"}},
		"status":   "active",
	}, nil)
}

// CreateCommitStatus publishes an external commit status for a commit.
func (c *AzureDevOpsClient) CreateCommitStatus(ctx context.Context, in CommitStatusInput) error {
	state, err := NormalizeCommitStatusState(in.State)
	if err != nil {
		return err
	}
	azureState := "pending"
	switch state {
	case "success":
		azureState = "succeeded"
	case "failure":
		azureState = "failed"
	case "error":
		azureState = "error"
	}
	contextName := strings.TrimSpace(in.Context)
	if contextName == "" {
		contextName = "parcelot/security-scan"
	}
	payload := map[string]any{
		"state":       azureState,
		"description": in.Description,
		"context":     map[string]any{"name": contextName, "genre": "continuous-integration"},
	}
	if in.TargetURL != "" {
		payload["targetUrl"] = in.TargetURL
	}
	u := c.repoURL(in.Owner, in.Repo) + "/commits/" + url.PathEscape(in.SHA) + "/statuses"
	return c.sendJSON(ctx, http.MethodPost, c.withVersion(u), payload, nil)
}

// CreateOrUpdateCheckRun has no native Azure DevOps equivalent, so it
// publishes the gate as a commit status.
func (c *AzureDevOpsClient) CreateOrUpdateCheckRun(ctx context.Context, in CheckRunInput) (CheckRunResult, error) {
	state, err := CheckRunConclusionCommitStatus(in.Conclusion)
	if err != nil {
		return CheckRunResult{}, err
	}
	conclusion, _ := NormalizeCheckRunConclusion(in.Conclusion)
	description := in.Summary
	if description == "" {
		description = in.Title
	}
	if err := c.CreateCommitStatus(ctx, CommitStatusInput{
		Owner: in.Owner, Repo: in.Repo, SHA: in.SHA, State: state,
		TargetURL: in.TargetURL, Description: description, Context: in.Name,
	}); err != nil {
		return CheckRunResult{}, err
	}
	return CheckRunResult{Status: "completed", Conclusion: conclusion}, nil
}

// DeleteBranch deletes a branch ref idempotently by setting its new object id
// to all zeros.
func (c *AzureDevOpsClient) DeleteBranch(ctx context.Context, owner, repo, branch string) error {
	tip, found, err := c.branchTip(ctx, owner, repo, branch)
	if err != nil {
		if IsHTTPStatus(err, http.StatusNotFound) {
			return nil
		}
		return err
	}
	if !found {
		return nil
	}
	updates := []map[string]any{{
		"name": "refs/heads/" + branch, "oldObjectId": tip, "newObjectId": azureZeroObjectID,
	}}
	err = c.sendJSON(ctx, http.MethodPost, c.withVersion(c.repoURL(owner, repo)+"/refs"), updates, nil)
	if IsHTTPStatus(err, http.StatusNotFound) {
		return nil
	}
	return err
}

// Azure DevOps repositories have no built-in issue tracker (work items are a
// separate service and out of scope for forge issue writes), so issue writes
// return the typed unsupported error.
func (c *AzureDevOpsClient) ListIssues(ctx context.Context, owner, repo, label, state string) ([]Issue, error) {
	return nil, ErrWriteUnsupported
}

func (c *AzureDevOpsClient) GetIssue(ctx context.Context, owner, repo string, number int) (Issue, error) {
	return Issue{}, ErrWriteUnsupported
}

func (c *AzureDevOpsClient) CreateIssue(ctx context.Context, in IssueInput) (Issue, error) {
	return Issue{}, ErrWriteUnsupported
}

func (c *AzureDevOpsClient) UpdateIssue(ctx context.Context, in IssueUpdateInput) (Issue, error) {
	return Issue{}, ErrWriteUnsupported
}

func (c *AzureDevOpsClient) CreateIssueComment(ctx context.Context, owner, repo string, number int, body string) error {
	return ErrWriteUnsupported
}

var (
	_ ChangeRequestWriter = (*AzureDevOpsClient)(nil)
	_ IssueWriter         = (*AzureDevOpsClient)(nil)
	_ CommitStatusWriter  = (*AzureDevOpsClient)(nil)
	_ CheckRunWriter      = (*AzureDevOpsClient)(nil)
	_ ChangeRequestReader = (*AzureDevOpsClient)(nil)
	_ FileContentReader   = (*AzureDevOpsClient)(nil)
)
