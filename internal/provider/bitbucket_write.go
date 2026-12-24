package provider

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"mime/multipart"
	"net/http"
	"net/url"
	"path"
	"sort"
	"strconv"
	"strings"
)

// sendJSON performs an authenticated Bitbucket API request with a JSON body.
// It works for both Cloud (base .../2.0) and Data Center (dcPrefix .../rest/api/1.0).
func (c *BitbucketClient) sendJSON(ctx context.Context, method, rawURL string, body, out any) error {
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
			Provider: ProviderBitbucket, Method: method, Path: redactedPath(rawURL),
			Status: resp.StatusCode, Body: strings.TrimSpace(string(data)),
		}
	}
	if out != nil && len(data) > 0 {
		if err := json.Unmarshal(data, out); err != nil {
			return fmt.Errorf("decode bitbucket %s %s: %w", method, redactedPath(rawURL), err)
		}
	}
	return nil
}

type multipartField struct {
	Name  string
	Value string
}

type multipartFile struct {
	Field    string
	Filename string
	Content  string
}

// sendMultipart performs an authenticated multipart/form-data request. Fields
// keep their caller-supplied order; files use CreateFormFile so the API sees a
// regular file upload part.
func (c *BitbucketClient) sendMultipart(ctx context.Context, method, rawURL string, fields []multipartField, files []multipartFile, out any) error {
	var buf bytes.Buffer
	writer := multipart.NewWriter(&buf)
	for _, f := range fields {
		if err := writer.WriteField(f.Name, f.Value); err != nil {
			return err
		}
	}
	for _, f := range files {
		part, err := writer.CreateFormFile(f.Field, f.Filename)
		if err != nil {
			return err
		}
		if _, err := io.WriteString(part, f.Content); err != nil {
			return err
		}
	}
	if err := writer.Close(); err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, method, rawURL, &buf)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Authorization", c.authHeader())
	req.Header.Set("Content-Type", writer.FormDataContentType())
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
			Provider: ProviderBitbucket, Method: method, Path: redactedPath(rawURL),
			Status: resp.StatusCode, Body: strings.TrimSpace(string(data)),
		}
	}
	if out != nil && len(data) > 0 {
		if err := json.Unmarshal(data, out); err != nil {
			return fmt.Errorf("decode bitbucket %s %s: %w", method, redactedPath(rawURL), err)
		}
	}
	return nil
}

func (c *BitbucketClient) repoBase(owner, repo string) string {
	if c.isDC {
		return c.dcPrefix + "/projects/" + url.PathEscape(owner) + "/repos/" + url.PathEscape(repo)
	}
	return c.base + "/repositories/" + url.PathEscape(owner) + "/" + url.PathEscape(repo)
}

func (c *BitbucketClient) dcRoot() string {
	return strings.TrimSuffix(c.dcPrefix, "/rest/api/1.0")
}

func (c *BitbucketClient) dcPullURL(owner, repo string, id int) string {
	return c.dcRoot() + "/projects/" + url.PathEscape(owner) + "/repos/" + url.PathEscape(repo) + "/pull-requests/" + strconv.Itoa(id)
}

// GetFileContent loads one repository file as text at ref.
func (c *BitbucketClient) GetFileContent(ctx context.Context, owner, repo, path, ref string) (string, error) {
	data, err := c.fetchRaw(ctx, owner, repo, ref, path)
	if err != nil {
		return "", err
	}
	return string(data), nil
}

func bitbucketSortedPaths(files map[string]string) []string {
	paths := make([]string, 0, len(files))
	for p := range files {
		paths = append(paths, p)
	}
	sort.Strings(paths)
	return paths
}

func bitbucketCommitMessage(in ChangeRequestInput) string {
	if strings.TrimSpace(in.CommitMessage) != "" {
		return in.CommitMessage
	}
	return in.Title
}

// CreateOrUpdateChangeRequest creates the branch if needed, commits the file
// changes, then opens or updates the pull request. Cloud and Data Center use
// different commit APIs.
func (c *BitbucketClient) CreateOrUpdateChangeRequest(ctx context.Context, in ChangeRequestInput) (ChangeRequest, bool, error) {
	if c.isDC {
		return c.createOrUpdateDCChangeRequest(ctx, in)
	}
	return c.createOrUpdateCloudChangeRequest(ctx, in)
}

type bitbucketCloudPull struct {
	ID    int    `json:"id"`
	Title string `json:"title"`
	State string `json:"state"`
	Links struct {
		HTML struct {
			Href string `json:"href"`
		} `json:"html"`
	} `json:"links"`
	Source struct {
		Branch struct {
			Name string `json:"name"`
		} `json:"branch"`
	} `json:"source"`
	Destination struct {
		Branch struct {
			Name string `json:"name"`
		} `json:"branch"`
	} `json:"destination"`
}

type bitbucketDCPull struct {
	ID      int    `json:"id"`
	Version int    `json:"version"`
	Title   string `json:"title"`
	State   string `json:"state"`
	FromRef struct {
		ID        string `json:"id"`
		DisplayID string `json:"displayId"`
	} `json:"fromRef"`
	ToRef struct {
		ID        string `json:"id"`
		DisplayID string `json:"displayId"`
	} `json:"toRef"`
}

// normalizeBitbucketState maps Cloud/Data Center pull-request states onto the
// unified open/merged/closed states used by automation sync.
func normalizeBitbucketState(state string) (string, bool) {
	switch strings.ToLower(strings.TrimSpace(state)) {
	case "merged":
		return "merged", true
	case "declined", "superseded", "closed":
		return "closed", false
	case "open":
		return "open", false
	default:
		return strings.ToLower(strings.TrimSpace(state)), false
	}
}

func cloudChangeRequest(p bitbucketCloudPull) ChangeRequest {
	state, merged := normalizeBitbucketState(p.State)
	return ChangeRequest{
		Number: p.ID, Title: p.Title, HTMLURL: p.Links.HTML.Href,
		State: state, Merged: merged, HeadRef: p.Source.Branch.Name,
	}
}

func dcChangeRequest(p bitbucketDCPull, htmlURL string) ChangeRequest {
	state, merged := normalizeBitbucketState(p.State)
	head := p.FromRef.DisplayID
	if head == "" {
		head = strings.TrimPrefix(p.FromRef.ID, "refs/heads/")
	}
	return ChangeRequest{
		Number: p.ID, Title: p.Title, HTMLURL: htmlURL,
		State: state, Merged: merged, HeadRef: head,
	}
}

func (c *BitbucketClient) createOrUpdateCloudChangeRequest(ctx context.Context, in ChangeRequestInput) (ChangeRequest, bool, error) {
	base := c.repoBase(in.Owner, in.Repo)
	// Ensure the security branch exists on top of the base branch head.
	branchURL := base + "/refs/branches/" + url.PathEscape(in.Branch)
	var existing struct {
		Name string `json:"name"`
	}
	if err := c.get(ctx, branchURL, &existing); err != nil {
		if !IsHTTPStatus(err, http.StatusNotFound) {
			return ChangeRequest{}, false, err
		}
		baseBranch, err := c.GetBranch(ctx, in.Owner, in.Repo, in.BaseBranch)
		if err != nil {
			return ChangeRequest{}, false, err
		}
		var created struct {
			Name string `json:"name"`
		}
		if err := c.sendJSON(ctx, http.MethodPost, base+"/refs/branches", map[string]any{
			"name":   in.Branch,
			"target": map[string]any{"hash": baseBranch.Commit.SHA},
		}, &created); err != nil {
			return ChangeRequest{}, false, err
		}
	}
	// Commit all files in one multipart upload. Cloud names each file part by
	// its repository path.
	paths := bitbucketSortedPaths(in.Files)
	if len(paths) > 0 {
		files := make([]multipartFile, 0, len(paths))
		for _, p := range paths {
			files = append(files, multipartFile{Field: p, Filename: path.Base(p), Content: in.Files[p]})
		}
		fields := []multipartField{
			{Name: "message", Value: bitbucketCommitMessage(in)},
			{Name: "branch", Value: in.Branch},
		}
		if err := c.sendMultipart(ctx, http.MethodPost, base+"/src", fields, files, nil); err != nil {
			return ChangeRequest{}, false, err
		}
	}
	// Find an existing open PR from this head branch.
	var open bitbucketCloudPull
	found := false
	pageURL := base + "/pullrequests?state=OPEN&pagelen=50"
	for page := 0; pageURL != "" && page < 20; page++ {
		var res struct {
			Values []bitbucketCloudPull `json:"values"`
			Next   string               `json:"next"`
		}
		if err := c.get(ctx, pageURL, &res); err != nil {
			return ChangeRequest{}, false, err
		}
		for _, cand := range res.Values {
			if cand.Source.Branch.Name == in.Branch {
				open, found = cand, true
				break
			}
		}
		if found {
			break
		}
		pageURL = res.Next
	}
	var pr bitbucketCloudPull
	updated := false
	if found {
		if err := c.sendJSON(ctx, http.MethodPut, base+"/pullrequests/"+strconv.Itoa(open.ID), map[string]any{
			"title": in.Title, "description": in.Body,
		}, &pr); err != nil {
			return ChangeRequest{}, false, err
		}
		updated = true
	} else {
		if err := c.sendJSON(ctx, http.MethodPost, base+"/pullrequests", map[string]any{
			"title":       in.Title,
			"description": in.Body,
			"source":      map[string]any{"branch": map[string]any{"name": in.Branch}},
			"destination": map[string]any{"branch": map[string]any{"name": in.BaseBranch}},
		}, &pr); err != nil {
			return ChangeRequest{}, false, err
		}
	}
	if pr.ID == 0 && found {
		pr = open
	}
	cr := cloudChangeRequest(pr)
	cr.HeadRef = in.Branch
	return cr, updated, nil
}

func (c *BitbucketClient) createOrUpdateDCChangeRequest(ctx context.Context, in ChangeRequestInput) (ChangeRequest, bool, error) {
	base := c.repoBase(in.Owner, in.Repo)
	// Ensure the security branch exists.
	branchURL := base + "/branches/" + url.PathEscape(in.Branch)
	var existing struct {
		ID string `json:"id"`
	}
	if err := c.get(ctx, branchURL, &existing); err != nil {
		if !IsHTTPStatus(err, http.StatusNotFound) {
			return ChangeRequest{}, false, err
		}
		startPoint := in.BaseBranch
		if baseBranch, bErr := c.GetBranch(ctx, in.Owner, in.Repo, in.BaseBranch); bErr == nil && baseBranch.Commit.SHA != "" {
			startPoint = baseBranch.Commit.SHA
		}
		if err := c.sendJSON(ctx, http.MethodPost, base+"/branches", map[string]any{
			"name": in.Branch, "startPoint": startPoint,
		}, nil); err != nil {
			return ChangeRequest{}, false, err
		}
	}
	// Data Center edits one file per commit through the browse endpoint.
	paths := bitbucketSortedPaths(in.Files)
	msg := bitbucketCommitMessage(in)
	for _, p := range paths {
		u := base + "/browse/" + escapeTreePath(p)
		fields := []multipartField{
			{Name: "message", Value: msg},
			{Name: "branch", Value: in.Branch},
		}
		files := []multipartFile{{Field: "content", Filename: path.Base(p), Content: in.Files[p]}}
		if err := c.sendMultipart(ctx, http.MethodPut, u, fields, files, nil); err != nil {
			return ChangeRequest{}, false, err
		}
	}
	// Find an existing open PR from this head branch.
	var open bitbucketDCPull
	found := false
	var res struct {
		Values []bitbucketDCPull `json:"values"`
	}
	if err := c.get(ctx, base+"/pull-requests?state=OPEN&limit=50", &res); err != nil {
		return ChangeRequest{}, false, err
	}
	for _, cand := range res.Values {
		if cand.FromRef.ID == "refs/heads/"+in.Branch || cand.FromRef.DisplayID == in.Branch {
			open, found = cand, true
			break
		}
	}
	var pr bitbucketDCPull
	updated := false
	if found {
		if err := c.sendJSON(ctx, http.MethodPut, base+"/pull-requests/"+strconv.Itoa(open.ID), map[string]any{
			"version": open.Version, "title": in.Title, "description": in.Body,
		}, &pr); err != nil {
			return ChangeRequest{}, false, err
		}
		updated = true
	} else {
		repoRef := map[string]any{
			"slug":    in.Repo,
			"project": map[string]any{"key": in.Owner},
		}
		if err := c.sendJSON(ctx, http.MethodPost, base+"/pull-requests", map[string]any{
			"title":       in.Title,
			"description": in.Body,
			"fromRef":     map[string]any{"id": "refs/heads/" + in.Branch, "repository": repoRef},
			"toRef":       map[string]any{"id": "refs/heads/" + in.BaseBranch, "repository": repoRef},
		}, &pr); err != nil {
			return ChangeRequest{}, false, err
		}
	}
	if pr.ID == 0 && found {
		pr = open
	}
	cr := dcChangeRequest(pr, c.dcPullURL(in.Owner, in.Repo, pr.ID))
	cr.HeadRef = in.Branch
	return cr, updated, nil
}

// --- Issues (Bitbucket Cloud only; Data Center has no built-in issue tracker) ---

type bitbucketCloudIssue struct {
	ID      int    `json:"id"`
	Title   string `json:"title"`
	Content struct {
		Raw string `json:"raw"`
	} `json:"content"`
	State string `json:"state"`
	Links struct {
		HTML struct {
			Href string `json:"href"`
		} `json:"html"`
	} `json:"links"`
}

func bitbucketIssueState(state string) string {
	switch strings.ToLower(strings.TrimSpace(state)) {
	case "resolved", "wontfix", "won't fix", "invalid", "duplicate", "closed":
		return "closed"
	default:
		return "open"
	}
}

func toBitbucketIssue(i bitbucketCloudIssue) Issue {
	return Issue{
		Number: i.ID, Title: i.Title, Body: i.Content.Raw,
		State: bitbucketIssueState(i.State), HTMLURL: i.Links.HTML.Href,
	}
}

func (c *BitbucketClient) ListIssues(ctx context.Context, owner, repo, label, state string) ([]Issue, error) {
	if c.isDC {
		return nil, ErrWriteUnsupported
	}
	// Bitbucket Cloud issues use kind/priority rather than labels; label
	// filtering is skipped, matching the Gitea provider.
	wantState := strings.ToLower(strings.TrimSpace(state))
	pageURL := c.repoBase(owner, repo) + "/issues?pagelen=50"
	out := []Issue{}
	for page := 0; pageURL != "" && page < 20; page++ {
		var res struct {
			Values []bitbucketCloudIssue `json:"values"`
			Next   string                `json:"next"`
		}
		if err := c.get(ctx, pageURL, &res); err != nil {
			return nil, err
		}
		for _, row := range res.Values {
			iss := toBitbucketIssue(row)
			if wantState != "" && iss.State != wantState {
				continue
			}
			out = append(out, iss)
		}
		pageURL = res.Next
	}
	return out, nil
}

func (c *BitbucketClient) GetIssue(ctx context.Context, owner, repo string, number int) (Issue, error) {
	if c.isDC {
		return Issue{}, ErrWriteUnsupported
	}
	var it bitbucketCloudIssue
	if err := c.get(ctx, c.repoBase(owner, repo)+"/issues/"+strconv.Itoa(number), &it); err != nil {
		return Issue{}, err
	}
	return toBitbucketIssue(it), nil
}

func (c *BitbucketClient) CreateIssue(ctx context.Context, in IssueInput) (Issue, error) {
	if c.isDC {
		return Issue{}, ErrWriteUnsupported
	}
	var it bitbucketCloudIssue
	if err := c.sendJSON(ctx, http.MethodPost, c.repoBase(in.Owner, in.Repo)+"/issues", map[string]any{
		"title":   in.Title,
		"content": map[string]any{"raw": in.Body},
		"kind":    "bug",
	}, &it); err != nil {
		return Issue{}, err
	}
	return toBitbucketIssue(it), nil
}

func (c *BitbucketClient) UpdateIssue(ctx context.Context, in IssueUpdateInput) (Issue, error) {
	if c.isDC {
		return Issue{}, ErrWriteUnsupported
	}
	payload := map[string]any{}
	if in.Title != "" {
		payload["title"] = in.Title
	}
	if in.Body != "" {
		payload["content"] = map[string]any{"raw": in.Body}
	}
	switch strings.ToLower(strings.TrimSpace(in.State)) {
	case "closed":
		payload["state"] = "resolved"
	case "open":
		payload["state"] = "open"
	}
	var it bitbucketCloudIssue
	if err := c.sendJSON(ctx, http.MethodPut, c.repoBase(in.Owner, in.Repo)+"/issues/"+strconv.Itoa(in.Number), payload, &it); err != nil {
		return Issue{}, err
	}
	return toBitbucketIssue(it), nil
}

// --- Commit statuses and check-run fallback ---

func bitbucketBuildState(state string) string {
	switch state {
	case "pending":
		return "INPROGRESS"
	case "success":
		return "SUCCESSFUL"
	default:
		return "FAILED"
	}
}

// CreateCommitStatus publishes an external build status for a commit.
func (c *BitbucketClient) CreateCommitStatus(ctx context.Context, in CommitStatusInput) error {
	state, err := NormalizeCommitStatusState(in.State)
	if err != nil {
		return err
	}
	key := strings.TrimSpace(in.Context)
	if key == "" {
		key = "parcelot/security-scan"
	}
	payload := map[string]any{
		"key":   key,
		"name":  key,
		"state": bitbucketBuildState(state),
		"url":   in.TargetURL,
	}
	if in.Description != "" {
		payload["description"] = in.Description
	}
	base := c.repoBase(in.Owner, in.Repo)
	if c.isDC {
		return c.sendJSON(ctx, http.MethodPost, base+"/commits/"+url.PathEscape(in.SHA)+"/builds", payload, nil)
	}
	return c.sendJSON(ctx, http.MethodPost, base+"/commit/"+url.PathEscape(in.SHA)+"/statuses/build", payload, nil)
}

// CreateOrUpdateCheckRun has no native Bitbucket equivalent, so it publishes
// the gate as an external build status.
func (c *BitbucketClient) CreateOrUpdateCheckRun(ctx context.Context, in CheckRunInput) (CheckRunResult, error) {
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

// --- Pull request read/close/comment surface ---

func (c *BitbucketClient) GetChangeRequest(ctx context.Context, owner, repo string, number int) (ChangeRequest, error) {
	base := c.repoBase(owner, repo)
	if c.isDC {
		var pr bitbucketDCPull
		if err := c.get(ctx, base+"/pull-requests/"+strconv.Itoa(number), &pr); err != nil {
			return ChangeRequest{}, err
		}
		return dcChangeRequest(pr, c.dcPullURL(owner, repo, pr.ID)), nil
	}
	var pr bitbucketCloudPull
	if err := c.get(ctx, base+"/pullrequests/"+strconv.Itoa(number), &pr); err != nil {
		return ChangeRequest{}, err
	}
	return cloudChangeRequest(pr), nil
}

func (c *BitbucketClient) CloseChangeRequest(ctx context.Context, owner, repo string, number int) (ChangeRequest, error) {
	base := c.repoBase(owner, repo)
	if c.isDC {
		var current bitbucketDCPull
		if err := c.get(ctx, base+"/pull-requests/"+strconv.Itoa(number), &current); err != nil {
			return ChangeRequest{}, err
		}
		var pr bitbucketDCPull
		u := base + "/pull-requests/" + strconv.Itoa(number) + "/decline?version=" + strconv.Itoa(current.Version)
		if err := c.sendJSON(ctx, http.MethodPost, u, map[string]any{"version": current.Version}, &pr); err != nil {
			return ChangeRequest{}, err
		}
		if pr.ID == 0 {
			pr = current
			pr.State = "DECLINED"
		}
		return dcChangeRequest(pr, c.dcPullURL(owner, repo, pr.ID)), nil
	}
	var pr bitbucketCloudPull
	if err := c.sendJSON(ctx, http.MethodPost, base+"/pullrequests/"+strconv.Itoa(number)+"/decline", nil, &pr); err != nil {
		return ChangeRequest{}, err
	}
	if pr.ID == 0 {
		pr.ID = number
		pr.State = "DECLINED"
	}
	return cloudChangeRequest(pr), nil
}

func (c *BitbucketClient) CreateChangeRequestComment(ctx context.Context, owner, repo string, number int, body string) error {
	base := c.repoBase(owner, repo)
	if c.isDC {
		return c.sendJSON(ctx, http.MethodPost, base+"/pull-requests/"+strconv.Itoa(number)+"/comments", map[string]any{"text": body}, nil)
	}
	return c.sendJSON(ctx, http.MethodPost, base+"/pullrequests/"+strconv.Itoa(number)+"/comments", map[string]any{
		"content": map[string]any{"raw": body},
	}, nil)
}

func (c *BitbucketClient) CreateIssueComment(ctx context.Context, owner, repo string, number int, body string) error {
	if c.isDC {
		return ErrWriteUnsupported
	}
	return c.sendJSON(ctx, http.MethodPost, c.repoBase(owner, repo)+"/issues/"+strconv.Itoa(number)+"/comments", map[string]any{
		"content": map[string]any{"raw": body},
	}, nil)
}

func (c *BitbucketClient) DeleteBranch(ctx context.Context, owner, repo, branch string) error {
	base := c.repoBase(owner, repo)
	var err error
	if c.isDC {
		u := c.dcRoot() + "/rest/branch-utils/1.0/projects/" + url.PathEscape(owner) + "/repos/" + url.PathEscape(repo) + "/branches"
		err = c.sendJSON(ctx, http.MethodDelete, u, map[string]any{"name": branch, "dryRun": false}, nil)
	} else {
		err = c.sendJSON(ctx, http.MethodDelete, base+"/refs/branches/"+url.PathEscape(branch), nil, nil)
	}
	if IsHTTPStatus(err, http.StatusNotFound) {
		return nil
	}
	return err
}

var (
	_ ChangeRequestWriter = (*BitbucketClient)(nil)
	_ IssueWriter         = (*BitbucketClient)(nil)
	_ CommitStatusWriter  = (*BitbucketClient)(nil)
	_ CheckRunWriter      = (*BitbucketClient)(nil)
	_ ChangeRequestReader = (*BitbucketClient)(nil)
	_ FileContentReader   = (*BitbucketClient)(nil)
)
