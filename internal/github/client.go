// Package github implements the narrow GitHub API surface Parcelot needs.
package github

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/dvorinka/parcelot/internal/egress"
)

const (
	defaultAPIBaseURL     = "https://api.github.com"
	maxAPIResponseBytes   = 16 << 20
	defaultTarballMaxByte = 64 << 20
)

// ErrTarballTooLarge marks a downloaded repository tarball that exceeds the caller's byte bound.
var ErrTarballTooLarge = errors.New("github repository tarball exceeds maximum size")

// Client is a token-authenticated GitHub API client.
type Client struct {
	endpoint  string
	bearer    string
	http      *http.Client
	transport *http.Transport
}

var sharedHTTPTransport = egress.WrapTransport(newPooledTransport())

func newPooledTransport() *http.Transport {
	base, ok := http.DefaultTransport.(*http.Transport)
	if !ok {
		return &http.Transport{
			MaxIdleConns:        64,
			MaxIdleConnsPerHost: 16,
			IdleConnTimeout:     90 * time.Second,
		}
	}
	transport := base.Clone()
	transport.MaxIdleConns = 64
	transport.MaxIdleConnsPerHost = 16
	transport.IdleConnTimeout = 90 * time.Second
	return transport
}

func normalizeAPIBase(base string) string {
	trimmed := strings.TrimRight(base, "/")
	if trimmed == "" {
		return defaultAPIBaseURL
	}
	return trimmed
}

// New constructs a client. Empty base uses api.github.com.
func New(base, token string) *Client {
	return &Client{
		endpoint:  normalizeAPIBase(base),
		bearer:    token,
		http:      &http.Client{Timeout: 20 * time.Second, Transport: sharedHTTPTransport},
		transport: sharedHTTPTransport,
	}
}

// APIError captures a non-2xx HTTP response returned by the GitHub REST API.
type APIError struct {
	Method     string
	Path       string
	StatusCode int
	Body       string
}

func (e *APIError) Error() string {
	return fmt.Sprintf("github %s %s: %d %s", e.Method, e.Path, e.StatusCode, e.Body)
}

// IsHTTPStatus reports whether err represents a GitHub API response with code.
func IsHTTPStatus(err error, code int) bool {
	var apiErr *APIError
	return errors.As(err, &apiErr) && apiErr.StatusCode == code
}

func (c *Client) api(ctx context.Context, method, path string, body, out any) error {
	var payload io.Reader
	if body != nil {
		encoded, err := json.Marshal(body)
		if err != nil {
			return err
		}
		payload = bytes.NewReader(encoded)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.endpoint+path, payload)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("X-GitHub-Api-Version", "2022-11-28")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if c.bearer != "" {
		req.Header.Set("Authorization", "Bearer "+c.bearer)
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	raw, readErr := io.ReadAll(io.LimitReader(resp.Body, maxAPIResponseBytes))
	if readErr != nil {
		return readErr
	}
	if resp.StatusCode >= http.StatusMultipleChoices {
		return &APIError{
			Method:     method,
			Path:       path,
			StatusCode: resp.StatusCode,
			Body:       strings.TrimSpace(string(raw)),
		}
	}
	if out != nil && len(raw) > 0 {
		return json.Unmarshal(raw, out)
	}
	return nil
}

// Repository is the repository subset Parcelot stores.
type Repository struct {
	ID            int64  `json:"id"`
	Name          string `json:"name"`
	FullName      string `json:"full_name"`
	HTMLURL       string `json:"html_url"`
	DefaultBranch string `json:"default_branch"`
	Private       bool   `json:"private"`
	Archived      bool   `json:"archived"`
}

// ListInstallationRepositories lists every repository visible to an installation token.
func (c *Client) ListInstallationRepositories(ctx context.Context) ([]Repository, error) {
	repositories := make([]Repository, 0)
	for page := 1; page <= 20; page++ {
		var response struct {
			Repositories []Repository `json:"repositories"`
			TotalCount   int          `json:"total_count"`
		}
		path := fmt.Sprintf("/installation/repositories?per_page=100&page=%d", page)
		if err := c.api(ctx, http.MethodGet, path, nil, &response); err != nil {
			return nil, err
		}
		repositories = append(repositories, response.Repositories...)
		if len(repositories) >= response.TotalCount || len(response.Repositories) == 0 {
			return repositories, nil
		}
	}
	return repositories, fmt.Errorf("installation repository pagination exceeded 20 pages")
}

// GetRepository loads repository metadata needed for inventory resolution.
func (c *Client) GetRepository(ctx context.Context, owner, repo string) (Repository, error) {
	var repository Repository
	path := "/repos/" + url.PathEscape(owner) + "/" + url.PathEscape(repo)
	if err := c.api(ctx, http.MethodGet, path, nil, &repository); err != nil {
		return Repository{}, err
	}
	return repository, nil
}

// BranchCommit is the commit object subset exposed by GitHub's branch endpoint.
type BranchCommit struct {
	SHA    string `json:"sha"`
	Commit struct {
		Tree struct {
			SHA string `json:"sha"`
		} `json:"tree"`
	} `json:"commit"`
}

// Branch is the branch subset needed to resolve a commit and root tree.
type Branch struct {
	Name   string       `json:"name"`
	Commit BranchCommit `json:"commit"`
}

// GetBranch resolves a branch to its head commit and root tree.
func (c *Client) GetBranch(ctx context.Context, owner, repo, branch string) (Branch, error) {
	var resolved Branch
	path := "/repos/" + url.PathEscape(owner) + "/" + url.PathEscape(repo) + "/branches/" + url.PathEscape(branch)
	if err := c.api(ctx, http.MethodGet, path, nil, &resolved); err != nil {
		return Branch{}, err
	}
	return resolved, nil
}

// GitCommit is the commit object subset exposed by GitHub's git-commit endpoint.
type GitCommit struct {
	SHA  string `json:"sha"`
	Tree struct {
		SHA string `json:"sha"`
	} `json:"tree"`
}

// GetGitCommit resolves one immutable commit object and its root tree.
func (c *Client) GetGitCommit(ctx context.Context, owner, repo, commitSHA string) (GitCommit, error) {
	var commit GitCommit
	path := "/repos/" + url.PathEscape(owner) + "/" + url.PathEscape(repo) + "/git/commits/" + url.PathEscape(commitSHA)
	if err := c.api(ctx, http.MethodGet, path, nil, &commit); err != nil {
		return GitCommit{}, err
	}
	return commit, nil
}

// GitTreeEntry is one recursive git tree entry.
type GitTreeEntry struct {
	Path string `json:"path"`
	Mode string `json:"mode"`
	Type string `json:"type"`
	SHA  string `json:"sha"`
	Size *int64 `json:"size"`
}

// GitTree is GitHub's recursive tree response. Truncated means GitHub omitted
// entries and callers must not treat the inventory as complete.
type GitTree struct {
	SHA       string         `json:"sha"`
	Entries   []GitTreeEntry `json:"tree"`
	Truncated bool           `json:"truncated"`
}

// GetRecursiveTree fetches a recursive git tree by tree SHA.
func (c *Client) GetRecursiveTree(ctx context.Context, owner, repo, treeSHA string) (GitTree, error) {
	var tree GitTree
	path := "/repos/" + url.PathEscape(owner) + "/" + url.PathEscape(repo) + "/git/trees/" + url.PathEscape(treeSHA) + "?recursive=1"
	if err := c.api(ctx, http.MethodGet, path, nil, &tree); err != nil {
		return GitTree{}, err
	}
	return tree, nil
}

// GitBlob is one git blob payload. Content remains encoded exactly as returned
// by GitHub; inventory code validates and decodes it before persistence.
type GitBlob struct {
	SHA      string `json:"sha"`
	Size     int64  `json:"size"`
	Encoding string `json:"encoding"`
	Content  string `json:"content"`
}

// GetBlob fetches one git blob by SHA. Callers must apply their own size cap
// before trusting or storing the decoded content.
func (c *Client) GetBlob(ctx context.Context, owner, repo, blobSHA string) (GitBlob, error) {
	var blob GitBlob
	path := "/repos/" + url.PathEscape(owner) + "/" + url.PathEscape(repo) + "/git/blobs/" + url.PathEscape(blobSHA)
	if err := c.api(ctx, http.MethodGet, path, nil, &blob); err != nil {
		return GitBlob{}, err
	}
	return blob, nil
}

// DownloadTarball downloads an immutable commit archive via GitHub's tarball API,
// stripping Authorization headers across host redirects (e.g., to codeload) and
// failing closed if the compressed payload exceeds maxBytes.
func (c *Client) DownloadTarball(ctx context.Context, owner, repo, commitSHA string, maxBytes int64) ([]byte, error) {
	if strings.TrimSpace(owner) == "" || strings.TrimSpace(repo) == "" {
		return nil, fmt.Errorf("owner and repo are required")
	}
	if !isLowerHex40(commitSHA) {
		return nil, fmt.Errorf("commit sha must be 40 lowercase hex characters")
	}
	if maxBytes <= 0 {
		maxBytes = defaultTarballMaxByte
	}
	baseURL, err := url.Parse(c.endpoint)
	if err != nil {
		return nil, fmt.Errorf("invalid github base url: %w", err)
	}
	requestURL := c.endpoint + "/repos/" + url.PathEscape(owner) + "/" + url.PathEscape(repo) + "/tarball/" + url.PathEscape(commitSHA)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, requestURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("X-GitHub-Api-Version", "2022-11-28")
	if c.bearer != "" {
		req.Header.Set("Authorization", "Bearer "+c.bearer)
	}
	archiveClient := egress.WrapClient(&http.Client{
		Timeout:   60 * time.Second,
		Transport: c.transport,
		CheckRedirect: func(nextRequest *http.Request, chain []*http.Request) error {
			if len(chain) >= 3 {
				return fmt.Errorf("too many redirects downloading repository tarball")
			}
			if !strings.EqualFold(nextRequest.URL.Scheme, "https") && !strings.EqualFold(baseURL.Scheme, "http") {
				return fmt.Errorf("refusing non-https redirect to %q", nextRequest.URL.Redacted())
			}
			if !strings.EqualFold(nextRequest.URL.Host, baseURL.Host) {
				nextRequest.Header.Del("Authorization")
				nextRequest.Header.Del("Cookie")
			}
			return nil
		},
	})
	resp, err := archiveClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		snippet, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return nil, fmt.Errorf("github tarball %s/%s@%s: %d %s", owner, repo, commitSHA, resp.StatusCode, strings.TrimSpace(string(snippet)))
	}
	archive, err := io.ReadAll(io.LimitReader(resp.Body, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(archive)) > maxBytes {
		return nil, ErrTarballTooLarge
	}
	return archive, nil
}

func isLowerHex40(value string) bool {
	if len(value) != 40 {
		return false
	}
	for i := 0; i < len(value); i++ {
		c := value[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}
