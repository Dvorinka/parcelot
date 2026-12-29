package api

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"

	"github.com/dvorinka/parcelot/internal/github"
	"github.com/dvorinka/parcelot/internal/store"
)

const (
	ghAppStateDomain = "parcelot-gh-state-v1:"
	ghAppStateTTL    = 15 * time.Minute
)

type githubAppFlowState struct {
	Kind     string    `json:"k"`
	OrgID    uuid.UUID `json:"o"`
	UserID   uuid.UUID `json:"u"`
	AppID    uuid.UUID `json:"a,omitempty"`
	Shared   bool      `json:"s,omitempty"`
	Public   bool      `json:"p,omitempty"`
	IssuedAt int64     `json:"t"`
	Nonce    string    `json:"n"`
}

func signGitHubAppState(secret []byte, state githubAppFlowState) (string, error) {
	if len(secret) == 0 {
		return "", errors.New("state signing secret is not configured")
	}
	var nonce [12]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return "", err
	}
	state.Nonce = hex.EncodeToString(nonce[:])
	if state.IssuedAt == 0 {
		state.IssuedAt = time.Now().Unix()
	}
	raw, err := json.Marshal(state)
	if err != nil {
		return "", err
	}
	payload := base64.RawURLEncoding.EncodeToString(raw)
	mac := hmac.New(sha256.New, secret)
	_, _ = mac.Write([]byte(ghAppStateDomain))
	_, _ = mac.Write([]byte(payload))
	signature := base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
	return payload + "." + signature, nil
}

func verifyGitHubAppState(secret []byte, token, expectedKind string, orgID, userID uuid.UUID, now time.Time) (githubAppFlowState, error) {
	if len(secret) == 0 {
		return githubAppFlowState{}, errors.New("state signing secret is not configured")
	}
	payload, signatureText, ok := strings.Cut(strings.TrimSpace(token), ".")
	if !ok || payload == "" || signatureText == "" {
		return githubAppFlowState{}, errors.New("malformed state token")
	}
	providedSignature, err := base64.RawURLEncoding.DecodeString(signatureText)
	if err != nil {
		return githubAppFlowState{}, errors.New("invalid state signature")
	}
	mac := hmac.New(sha256.New, secret)
	_, _ = mac.Write([]byte(ghAppStateDomain))
	_, _ = mac.Write([]byte(payload))
	if !hmac.Equal(providedSignature, mac.Sum(nil)) {
		return githubAppFlowState{}, errors.New("state signature mismatch")
	}
	raw, err := base64.RawURLEncoding.DecodeString(payload)
	if err != nil {
		return githubAppFlowState{}, errors.New("invalid state encoding")
	}
	var state githubAppFlowState
	if err := json.Unmarshal(raw, &state); err != nil {
		return githubAppFlowState{}, errors.New("invalid state payload")
	}
	if state.Kind != expectedKind || state.OrgID != orgID || state.UserID != userID {
		return githubAppFlowState{}, errors.New("state binding mismatch")
	}
	if state.IssuedAt <= 0 || now.Sub(time.Unix(state.IssuedAt, 0)) > ghAppStateTTL {
		return githubAppFlowState{}, errors.New("state expired")
	}
	return state, nil
}

// githubHTMLBase derives the browser-facing GitHub/GHES origin from the
// configured API URL so manifest and installation links land on the
// configured Enterprise host, not github.com.
func (s *Server) githubHTMLBase() string {
	raw := ""
	if s.Cfg != nil {
		raw = strings.TrimSpace(s.Cfg.GitHubAPIURL)
	}
	if raw == "" {
		return "https://github.com"
	}
	parsed, err := url.Parse(raw)
	if err != nil || parsed.Hostname() == "" {
		return "https://github.com"
	}
	host := parsed.Hostname()
	if strings.EqualFold(host, "api.github.com") {
		host = "github.com"
	}
	scheme := strings.ToLower(parsed.Scheme)
	if scheme == "" {
		scheme = "https"
	}
	if port := parsed.Port(); port != "" {
		return scheme + "://" + host + ":" + port
	}
	return scheme + "://" + host
}

func (s *Server) githubAppHTMLBase(app store.GitHubApp) string {
	raw := strings.TrimSpace(app.HTMLURL)
	if raw != "" {
		if parsed, err := url.Parse(raw); err == nil && parsed.Hostname() != "" {
			scheme := strings.ToLower(parsed.Scheme)
			if scheme == "" {
				scheme = "https"
			}
			if port := parsed.Port(); port != "" {
				return scheme + "://" + parsed.Hostname() + ":" + port
			}
			return scheme + "://" + parsed.Hostname()
		}
	}
	return s.githubHTMLBase()
}

func (s *Server) githubAppView(app store.GitHubApp, viewerOrgID uuid.UUID) gin.H {
	webhookBase := strings.TrimRight(s.Cfg.PublicBaseURL, "/")
	view := gin.H{
		"id":                 app.ID,
		"app_id":             app.AppID,
		"slug":               app.Slug,
		"name":               app.Name,
		"html_url":           app.HTMLURL,
		"connect_url":        "/api/v1/github-app/install?app_id=" + url.QueryEscape(app.ID.String()),
		"webhook_url":        webhookBase + "/api/v1/webhooks/github",
		"has_webhook_secret": len(app.SecretCiphertext) > 0,
		"has_oauth_client":   app.ClientID != "" && len(app.ClientSecretCiphertext) > 0,
		"is_shared":          app.IsShared,
		"public":             app.Public,
		"owned_by_org":       app.OrgID == viewerOrgID,
		"created_at":         app.CreatedAt,
	}
	if app.Slug != "" {
		htmlBase := s.githubAppHTMLBase(app)
		escapedSlug := url.PathEscape(app.Slug)
		view["install_url"] = htmlBase + "/apps/" + escapedSlug + "/installations/new"
		view["settings_url"] = htmlBase + "/settings/apps/" + escapedSlug
	}
	return view
}

func (s *Server) githubAppManifest(c *gin.Context) {
	user, _ := currentUser(c)
	base := strings.TrimRight(s.Cfg.PublicBaseURL, "/")
	existing, err := s.Store.GitHubApps(c.Request.Context(), user.OrgID)
	if err != nil {
		s.internalError(c, err)
		return
	}
	name := "parcelot-" + user.OrgID.String()[:8]
	if len(existing) > 0 {
		var suffix [2]byte
		_, _ = rand.Read(suffix[:])
		name = name + "-" + hex.EncodeToString(suffix[:])
	}
	isShared := strings.EqualFold(strings.TrimSpace(c.Query("shared")), "true")
	isPublic := isShared || strings.EqualFold(strings.TrimSpace(c.Query("public")), "true")
	installCallback := base + "/api/v1/github-app/install/callback"
	manifest := gin.H{
		"name":                     name,
		"description":              "Self-hosted dependency intelligence, SBOM, vulnerability triage, and approval-gated update control plane.",
		"url":                      base,
		"public":                   isPublic,
		"redirect_url":             base + "/api/v1/github-app/callback",
		"callback_urls":            []string{installCallback},
		"setup_url":                installCallback,
		"setup_on_update":          true,
		"request_oauth_on_install": true,
		"hook_attributes": gin.H{
			"url":    base + "/api/v1/webhooks/github",
			"active": true,
		},
		"default_permissions": gin.H{
			"actions":                     "read",
			"administration":              "read",
			"attestations":                "read",
			"checks":                      "write",
			"contents":                    "write",
			"deployments":                 "read",
			"environments":                "read",
			"issues":                      "write",
			"members":                     "read",
			"metadata":                    "read",
			"organization_administration": "read",
			"packages":                    "read",
			"pull_requests":               "write",
			"repository_advisories":       "read",
			"secret_scanning_alerts":      "read",
			"security_events":             "read",
			"statuses":                    "write",
			"vulnerability_alerts":        "read",
		},
		"default_events": []string{
			"push", "repository", "pull_request", "pull_request_review", "pull_request_review_comment",
			"issues", "issue_comment", "check_run", "workflow_run", "release", "deployment_status",
			"repository_advisory", "dependabot_alert", "code_scanning_alert", "secret_scanning_alert",
			"registry_package",
		},
	}
	createURL := s.githubHTMLBase() + "/settings/apps/new"
	if len(s.Cfg.SecretKey) > 0 {
		state, err := signGitHubAppState(s.Cfg.SecretKey, githubAppFlowState{
			Kind:   "manifest",
			OrgID:  user.OrgID,
			UserID: user.ID,
			Shared: isShared,
			Public: isPublic,
		})
		if err != nil {
			s.internalError(c, err)
			return
		}
		createURL += "?state=" + url.QueryEscape(state)
	}
	c.JSON(http.StatusOK, gin.H{"url": createURL, "manifest": manifest})
}

func (s *Server) githubAppStatus(c *gin.Context) {
	user, _ := currentUser(c)
	apps, err := s.Store.AvailableGitHubApps(c.Request.Context(), user.OrgID)
	if err != nil {
		s.internalError(c, err)
		return
	}
	views := make([]gin.H, 0, len(apps))
	for _, app := range apps {
		views = append(views, s.githubAppView(app, user.OrgID))
	}
	connections, err := s.Store.Connections(c.Request.Context(), user.OrgID)
	if err != nil {
		s.internalError(c, err)
		return
	}
	githubConnections := make([]store.Connection, 0, len(connections))
	for _, conn := range connections {
		if conn.Provider == "github" {
			githubConnections = append(githubConnections, conn)
		}
	}
	c.JSON(http.StatusOK, gin.H{"apps": views, "connections": githubConnections})
}

type githubAppRegisterRequest struct {
	AppID         int64  `json:"app_id"`
	PrivateKeyPEM string `json:"private_key_pem"`
	WebhookSecret string `json:"webhook_secret"`
	ClientID      string `json:"client_id"`
	ClientSecret  string `json:"client_secret"`
	IsShared      bool   `json:"is_shared"`
	Public        bool   `json:"public"`
	Slug          string `json:"slug"`
	Name          string `json:"name"`
	HTMLURL       string `json:"html_url"`
	Reconcile     *bool  `json:"reconcile"`
}

func (r *githubAppRegisterRequest) normalize() {
	r.PrivateKeyPEM = strings.TrimSpace(r.PrivateKeyPEM)
	r.ClientID = strings.TrimSpace(r.ClientID)
	r.ClientSecret = strings.TrimSpace(r.ClientSecret)
	r.Slug = strings.TrimSpace(r.Slug)
	r.Name = strings.TrimSpace(r.Name)
	r.HTMLURL = strings.TrimSpace(r.HTMLURL)
}

func (r githubAppRegisterRequest) metadataTooLong() bool {
	return len(r.Slug) > 160 || len(r.Name) > 160 || len(r.HTMLURL) > 512 ||
		len(r.ClientID) > 160 || len(r.ClientSecret) > 512
}

func (r githubAppRegisterRequest) htmlURLValid() bool {
	return r.HTMLURL == "" || strings.HasPrefix(r.HTMLURL, "https://") || strings.HasPrefix(r.HTMLURL, "http://")
}

func findOwnedGitHubApp(apps []store.GitHubApp, appID int64) *store.GitHubApp {
	for i := range apps {
		if apps[i].AppID == appID {
			found := apps[i]
			return &found
		}
	}
	return nil
}

func (s *Server) registerGitHubApp(c *gin.Context) {
	if s.Cipher == nil {
		fail(c, http.StatusServiceUnavailable, "cipher_unconfigured", "secret encryption cipher is not configured")
		return
	}
	user, _ := currentUser(c)
	c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, 64<<10)
	var req githubAppRegisterRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		fail(c, http.StatusBadRequest, "invalid_body", "app_id and private_key_pem are required")
		return
	}
	req.normalize()
	if req.AppID <= 0 || req.PrivateKeyPEM == "" {
		fail(c, http.StatusBadRequest, "invalid_body", "positive app_id and private_key_pem are required")
		return
	}
	if req.metadataTooLong() {
		fail(c, http.StatusBadRequest, "invalid_body", "app metadata fields exceed allowed length")
		return
	}
	if !req.htmlURLValid() {
		fail(c, http.StatusBadRequest, "invalid_body", "html_url must be an http or https URL")
		return
	}

	ghApp, err := github.NewApp(strconv.FormatInt(req.AppID, 10), req.PrivateKeyPEM, s.Cfg.GitHubAPIURL)
	if err != nil {
		fail(c, http.StatusBadRequest, "invalid_private_key", err.Error())
		return
	}
	meta, err := ghApp.GetMetadata(c.Request.Context())
	if err != nil {
		fail(c, http.StatusBadGateway, "github_app_verification_failed", "failed to verify GitHub App credentials against GitHub API: "+err.Error())
		return
	}
	if meta.ID != 0 && meta.ID != req.AppID {
		fail(c, http.StatusBadRequest, "app_id_mismatch", fmt.Sprintf("GitHub returned app_id %d which does not match requested app_id %d", meta.ID, req.AppID))
		return
	}
	slug := firstNonEmptyString(meta.Slug, req.Slug, fmt.Sprintf("github-app-%d", req.AppID))
	name := firstNonEmptyString(meta.Name, req.Name, slug)
	htmlURL := firstNonEmptyString(meta.HTMLURL, req.HTMLURL, s.githubHTMLBase()+"/apps/"+url.PathEscape(slug))

	pemCT, pemNonce, err := s.Cipher.Encrypt(req.PrivateKeyPEM)
	if err != nil {
		s.internalError(c, err)
		return
	}
	ownedApps, err := s.Store.GitHubApps(c.Request.Context(), user.OrgID)
	if err != nil {
		s.internalError(c, err)
		return
	}
	existing := findOwnedGitHubApp(ownedApps, req.AppID)

	var secretCT, secretNonce []byte
	switch {
	case req.WebhookSecret != "":
		secretCT, secretNonce, err = s.Cipher.Encrypt(req.WebhookSecret)
	case existing != nil && len(existing.SecretCiphertext) > 0:
		secretCT, secretNonce = existing.SecretCiphertext, existing.SecretNonce
	default:
		secretCT, secretNonce, err = s.Cipher.Encrypt("")
	}
	if err != nil {
		s.internalError(c, err)
		return
	}

	clientID := req.ClientID
	if clientID == "" && existing != nil {
		clientID = existing.ClientID
	}
	var clientSecretCT, clientSecretNonce []byte
	if req.ClientSecret != "" {
		clientSecretCT, clientSecretNonce, err = s.Cipher.Encrypt(req.ClientSecret)
		if err != nil {
			s.internalError(c, err)
			return
		}
	} else if existing != nil && len(existing.ClientSecretCiphertext) > 0 {
		clientSecretCT, clientSecretNonce = existing.ClientSecretCiphertext, existing.ClientSecretNonce
	}

	isShared := req.IsShared
	isPublic := req.Public || isShared
	if isShared && (clientID == "" || len(clientSecretCT) == 0) {
		fail(c, http.StatusBadRequest, "oauth_required_for_shared_app",
			"client_id and client_secret are required when sharing a GitHub App across organizations")
		return
	}

	stored, err := s.Store.PutGitHubApp(c.Request.Context(), store.GitHubApp{
		OrgID: user.OrgID, AppID: req.AppID, Slug: slug, Name: name,
		PEMCiphertext: pemCT, PEMNonce: pemNonce,
		SecretCiphertext: secretCT, SecretNonce: secretNonce,
		ClientID: clientID, ClientSecretCiphertext: clientSecretCT, ClientSecretNonce: clientSecretNonce,
		IsShared: isShared, Public: isPublic,
		HTMLURL: htmlURL, CreatedBy: user.ID,
	})
	if err != nil {
		s.internalError(c, err)
		return
	}
	if stored.ID != uuid.Nil {
		s.invalidateGitHubAppCache(stored.ID)
	}
	s.invalidateWebhookSecretCache()
	s.Store.Audit(c.Request.Context(), user.OrgID, &user.ID, "github_app.register", stored.Slug)

	shouldReconcile := (req.Reconcile == nil || *req.Reconcile) && !isShared
	connections := []store.Connection{}
	jobs := []store.Job{}
	if shouldReconcile {
		result, err := s.reconcileOneGitHubAppWithClient(c.Request.Context(), user.OrgID, stored, ghApp, meta, true)
		if err != nil {
			fail(c, http.StatusBadGateway, "github_app_reconcile_failed", err.Error())
			return
		}
		stored = result.App
		connections = result.Connections
		jobs = result.Jobs
	}
	if !isShared && len(connections) == 0 {
		pending, err := s.Store.PutPendingGitHubConnection(c.Request.Context(), user.OrgID, stored.ID)
		if err != nil {
			s.internalError(c, err)
			return
		}
		connections = []store.Connection{pending}
	}
	c.JSON(http.StatusCreated, gin.H{
		"app":         s.githubAppView(stored, user.OrgID),
		"metadata":    meta,
		"connections": connections,
		"jobs":        jobs,
	})
}

func (s *Server) updateGitHubApp(c *gin.Context) {
	if s.Cipher == nil {
		fail(c, http.StatusServiceUnavailable, "cipher_unconfigured", "secret encryption cipher is not configured")
		return
	}
	user, _ := currentUser(c)
	id, err := uuid.Parse(c.Param("id"))
	if err != nil {
		fail(c, http.StatusBadRequest, "invalid_id", "app id must be a uuid")
		return
	}
	existing, err := s.Store.GitHubAppByID(c.Request.Context(), user.OrgID, id)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			fail(c, http.StatusNotFound, "not_found", "GitHub App not found")
			return
		}
		s.internalError(c, err)
		return
	}
	c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, 16<<10)
	var req struct {
		ClientID     *string `json:"client_id"`
		ClientSecret *string `json:"client_secret"`
		IsShared     *bool   `json:"is_shared"`
		Public       *bool   `json:"public"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		fail(c, http.StatusBadRequest, "invalid_body", "invalid GitHub App update payload")
		return
	}
	clientID := existing.ClientID
	if req.ClientID != nil {
		clientID = strings.TrimSpace(*req.ClientID)
		if len(clientID) > 160 {
			fail(c, http.StatusBadRequest, "invalid_body", "client_id exceeds allowed length")
			return
		}
	}
	clientSecretCT, clientSecretNonce := existing.ClientSecretCiphertext, existing.ClientSecretNonce
	if req.ClientSecret != nil {
		secret := strings.TrimSpace(*req.ClientSecret)
		if len(secret) > 512 {
			fail(c, http.StatusBadRequest, "invalid_body", "client_secret exceeds allowed length")
			return
		}
		if secret == "" {
			clientSecretCT, clientSecretNonce = nil, nil
		} else {
			clientSecretCT, clientSecretNonce, err = s.Cipher.Encrypt(secret)
			if err != nil {
				s.internalError(c, err)
				return
			}
		}
	}
	isShared := existing.IsShared
	if req.IsShared != nil {
		isShared = *req.IsShared
	}
	isPublic := existing.Public
	if req.Public != nil {
		isPublic = *req.Public
	}
	if isShared {
		isPublic = true
		if clientID == "" || len(clientSecretCT) == 0 {
			fail(c, http.StatusBadRequest, "oauth_required_for_shared_app",
				"client_id and client_secret are required when sharing a GitHub App across organizations")
			return
		}
	}
	updated, err := s.Store.UpdateGitHubAppSettings(c.Request.Context(), user.OrgID, id, clientID, clientSecretCT, clientSecretNonce, isShared, isPublic)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			fail(c, http.StatusNotFound, "not_found", "GitHub App not found")
			return
		}
		s.internalError(c, err)
		return
	}
	s.invalidateGitHubAppCache(updated.ID)
	s.invalidateWebhookSecretCache()
	s.Store.Audit(c.Request.Context(), user.OrgID, &user.ID, "github_app.update", updated.Slug)
	c.JSON(http.StatusOK, gin.H{"app": s.githubAppView(updated, user.OrgID)})
}

func (s *Server) deleteGitHubApp(c *gin.Context) {
	user, _ := currentUser(c)
	id, err := uuid.Parse(c.Param("id"))
	if err != nil {
		fail(c, http.StatusBadRequest, "invalid_id", "app id must be a uuid")
		return
	}
	if err := s.Store.DeleteGitHubApp(c.Request.Context(), user.OrgID, id); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			fail(c, http.StatusNotFound, "not_found", "GitHub App not found")
			return
		}
		s.internalError(c, err)
		return
	}
	s.invalidateGitHubAppCache(id)
	s.invalidateWebhookSecretCache()
	s.Store.Audit(c.Request.Context(), user.OrgID, &user.ID, "github_app.delete", id.String())
	c.Status(http.StatusNoContent)
}

type githubAppReconcileResult struct {
	App         store.GitHubApp
	Metadata    github.AppMetadata
	Connections []store.Connection
	Jobs        []store.Job
}

func (s *Server) reconcileOneGitHubApp(ctx context.Context, orgID uuid.UUID, appRow store.GitHubApp, syncRepos bool) (githubAppReconcileResult, error) {
	ghApp, err := s.cachedGitHubApp(appRow)
	if err != nil {
		return githubAppReconcileResult{}, err
	}
	meta, err := ghApp.GetMetadata(ctx)
	if err != nil {
		return githubAppReconcileResult{}, fmt.Errorf("fetch GitHub App metadata: %w", err)
	}
	return s.reconcileOneGitHubAppWithClient(ctx, orgID, appRow, ghApp, meta, syncRepos)
}

func (s *Server) recordGitHubInstallation(ctx context.Context, orgID, appID uuid.UUID, installation github.AppInstallation, syncRepos bool) (store.Connection, *store.Job, error) {
	capabilities, _ := json.Marshal(map[string]any{
		"permissions": installation.Permissions,
		"events":      installation.Events,
	})
	conn, err := s.Store.UpsertInstallationConnection(ctx, orgID, appID, installation.ID,
		installation.Account.Login, installation.Account.Type, installation.RepositorySelection, capabilities)
	if err != nil {
		return store.Connection{}, nil, err
	}
	if !syncRepos {
		return conn, nil, nil
	}
	payload, _ := json.Marshal(map[string]string{"connection_id": conn.ID.String()})
	job, err := s.Store.EnqueueJob(ctx, orgID, nil, "connection.sync", payload, 50)
	if err != nil {
		return store.Connection{}, nil, fmt.Errorf("enqueue sync for installation %d: %w", installation.ID, err)
	}
	return conn, &job, nil
}

func (s *Server) refreshBoundAppConnections(ctx context.Context, orgID uuid.UUID, appRow store.GitHubApp, ghApp *github.App, syncRepos bool) ([]store.Connection, []store.Job, error) {
	existing, err := s.Store.Connections(ctx, orgID)
	if err != nil {
		return nil, nil, fmt.Errorf("list organization connections: %w", err)
	}
	connections := make([]store.Connection, 0)
	jobs := []store.Job{}
	for _, conn := range existing {
		if conn.Provider != "github" || conn.Status == "disconnected" ||
			conn.GitHubAppID == nil || *conn.GitHubAppID != appRow.ID ||
			conn.InstallationID == nil || *conn.InstallationID <= 0 {
			continue
		}
		installation, err := ghApp.GetInstallation(ctx, *conn.InstallationID)
		if err != nil {
			return nil, nil, fmt.Errorf("fetch installation %d: %w", *conn.InstallationID, err)
		}
		if installation.SuspendedAt != nil {
			_ = s.Store.SetConnectionState(ctx, conn.ID, "error", "GitHub App installation is suspended", false)
			continue
		}
		updated, job, err := s.recordGitHubInstallation(ctx, orgID, appRow.ID, installation, syncRepos)
		if err != nil {
			return nil, nil, fmt.Errorf("record installation %d: %w", installation.ID, err)
		}
		connections = append(connections, updated)
		if job != nil {
			jobs = append(jobs, *job)
		}
	}
	return connections, jobs, nil
}

func (s *Server) discoverAppInstallations(ctx context.Context, orgID uuid.UUID, appRow store.GitHubApp, ghApp *github.App, syncRepos bool) ([]store.Connection, []store.Job, error) {
	installations, err := ghApp.ListInstallations(ctx)
	if err != nil {
		return nil, nil, fmt.Errorf("list GitHub App installations: %w", err)
	}
	connections := make([]store.Connection, 0)
	jobs := []store.Job{}
	for _, installation := range installations {
		if installation.SuspendedAt != nil {
			continue
		}
		conn, job, err := s.recordGitHubInstallation(ctx, orgID, appRow.ID, installation, syncRepos)
		if err != nil {
			return nil, nil, fmt.Errorf("record installation %d: %w", installation.ID, err)
		}
		connections = append(connections, conn)
		if job != nil {
			jobs = append(jobs, *job)
		}
	}
	return connections, jobs, nil
}

func (s *Server) reconcileOneGitHubAppWithClient(ctx context.Context, orgID uuid.UUID, appRow store.GitHubApp, ghApp *github.App, meta github.AppMetadata, syncRepos bool) (githubAppReconcileResult, error) {
	if appRow.OrgID == orgID {
		slug := firstNonEmptyString(strings.TrimSpace(meta.Slug), appRow.Slug)
		name := firstNonEmptyString(strings.TrimSpace(meta.Name), appRow.Name)
		htmlURL := firstNonEmptyString(strings.TrimSpace(meta.HTMLURL), appRow.HTMLURL)
		if slug != appRow.Slug || name != appRow.Name || htmlURL != appRow.HTMLURL {
			updated, err := s.Store.UpdateGitHubAppMetadata(ctx, orgID, appRow.ID, slug, name, htmlURL)
			if err != nil {
				return githubAppReconcileResult{}, fmt.Errorf("update GitHub App metadata: %w", err)
			}
			appRow = updated
		}
	}

	var connections []store.Connection
	var jobs []store.Job
	var err error
	if appRow.IsShared || appRow.OrgID != orgID {
		// Shared or externally owned apps never scan global GET /app/installations;
		// only installations already bound to this organization are refreshed.
		connections, jobs, err = s.refreshBoundAppConnections(ctx, orgID, appRow, ghApp, syncRepos)
	} else {
		connections, jobs, err = s.discoverAppInstallations(ctx, orgID, appRow, ghApp, syncRepos)
	}
	if err != nil {
		return githubAppReconcileResult{}, err
	}
	return githubAppReconcileResult{
		App:         appRow,
		Metadata:    meta,
		Connections: connections,
		Jobs:        jobs,
	}, nil
}

func (s *Server) reconcileGitHubApp(c *gin.Context) {
	user, _ := currentUser(c)
	var req struct {
		AppID string `json:"app_id"`
		Sync  *bool  `json:"sync"`
	}
	if c.Request.Body != nil {
		c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, maxAuthBodyBytes)
		if err := c.ShouldBindJSON(&req); err != nil && !errors.Is(err, io.EOF) {
			fail(c, http.StatusBadRequest, "invalid_body", "invalid reconcile request payload")
			return
		}
	}
	var targetAppID *uuid.UUID
	if trimmed := strings.TrimSpace(req.AppID); trimmed != "" {
		parsed, err := uuid.Parse(trimmed)
		if err != nil {
			fail(c, http.StatusBadRequest, "invalid_id", "app_id must be a uuid")
			return
		}
		targetAppID = &parsed
	}
	syncRepos := req.Sync == nil || *req.Sync

	var apps []store.GitHubApp
	if targetAppID != nil {
		appRow, err := s.Store.GitHubAppForOrgAccess(c.Request.Context(), user.OrgID, *targetAppID)
		if err != nil {
			if errors.Is(err, store.ErrNotFound) {
				fail(c, http.StatusNotFound, "not_found", "GitHub App not found")
				return
			}
			s.internalError(c, err)
			return
		}
		apps = []store.GitHubApp{appRow}
	} else {
		var err error
		apps, err = s.Store.AvailableGitHubApps(c.Request.Context(), user.OrgID)
		if err != nil {
			s.internalError(c, err)
			return
		}
		if len(apps) == 0 {
			fail(c, http.StatusNotFound, "not_found", "no GitHub App registered for this organization")
			return
		}
	}

	appViews := make([]gin.H, 0, len(apps))
	liveMetadata := make([]github.AppMetadata, 0, len(apps))
	discovered := make([]store.Connection, 0)
	jobs := []store.Job{}
	for _, appRow := range apps {
		result, err := s.reconcileOneGitHubApp(c.Request.Context(), user.OrgID, appRow, syncRepos)
		if err != nil {
			fail(c, http.StatusBadGateway, "github_app_reconcile_failed", err.Error())
			return
		}
		appViews = append(appViews, s.githubAppView(result.App, user.OrgID))
		liveMetadata = append(liveMetadata, result.Metadata)
		discovered = append(discovered, result.Connections...)
		jobs = append(jobs, result.Jobs...)
		s.Store.Audit(c.Request.Context(), user.OrgID, &user.ID, "github_app.reconcile", result.App.Slug)
	}
	allConnections, err := s.Store.Connections(c.Request.Context(), user.OrgID)
	if err != nil {
		s.internalError(c, err)
		return
	}
	githubConnections := make([]store.Connection, 0, len(allConnections))
	for _, conn := range allConnections {
		if conn.Provider == "github" {
			githubConnections = append(githubConnections, conn)
		}
	}
	c.JSON(http.StatusOK, gin.H{
		"apps":                     appViews,
		"live_metadata":            liveMetadata,
		"installations_discovered": len(discovered),
		"connections":              githubConnections,
		"jobs":                     jobs,
	})
}

func (s *Server) githubAppCallback(c *gin.Context) {
	if s.Cipher == nil {
		fail(c, http.StatusServiceUnavailable, "cipher_unconfigured", "secret encryption cipher is not configured")
		return
	}
	user, _ := currentUser(c)
	code := c.Query("code")
	if code == "" {
		fail(c, http.StatusBadRequest, "missing_code", "GitHub returned no conversion code")
		return
	}
	var isShared, isPublic bool
	if len(s.Cfg.SecretKey) > 0 {
		state, err := verifyGitHubAppState(s.Cfg.SecretKey, strings.TrimSpace(c.Query("state")), "manifest", user.OrgID, user.ID, time.Now())
		if err != nil {
			fail(c, http.StatusBadRequest, "invalid_oauth_state", "manifest state verification failed")
			return
		}
		isShared = state.Shared
		isPublic = state.Public || state.Shared
	}
	conversion, err := github.New(s.Cfg.GitHubAPIURL, "").ConvertManifestCode(c.Request.Context(), code)
	if err != nil {
		fail(c, http.StatusBadGateway, "github_conversion_failed", err.Error())
		return
	}
	pemCT, pemNonce, err := s.Cipher.Encrypt(conversion.PEM)
	if err != nil {
		s.internalError(c, err)
		return
	}
	secretCT, secretNonce, err := s.Cipher.Encrypt(conversion.WebhookSecret)
	if err != nil {
		s.internalError(c, err)
		return
	}
	var clientSecretCT, clientSecretNonce []byte
	if conversion.ClientSecret != "" {
		clientSecretCT, clientSecretNonce, err = s.Cipher.Encrypt(conversion.ClientSecret)
		if err != nil {
			s.internalError(c, err)
			return
		}
	}
	stored, err := s.Store.PutGitHubApp(c.Request.Context(), store.GitHubApp{
		OrgID: user.OrgID, AppID: conversion.ID, Slug: conversion.Slug, Name: conversion.Name,
		PEMCiphertext: pemCT, PEMNonce: pemNonce,
		SecretCiphertext: secretCT, SecretNonce: secretNonce,
		ClientID: conversion.ClientID, ClientSecretCiphertext: clientSecretCT, ClientSecretNonce: clientSecretNonce,
		IsShared: isShared, Public: isPublic,
		HTMLURL: conversion.HTMLURL, CreatedBy: user.ID,
	})
	if err != nil {
		s.internalError(c, err)
		return
	}
	s.invalidateGitHubAppCache(stored.ID)
	s.invalidateWebhookSecretCache()
	if !isShared {
		if _, err := s.Store.PutPendingGitHubConnection(c.Request.Context(), user.OrgID, stored.ID); err != nil {
			s.internalError(c, err)
			return
		}
	}
	s.Store.Audit(c.Request.Context(), user.OrgID, &user.ID, "github_app.register", conversion.Slug)
	installURL := fmt.Sprintf("%s/apps/%s/installations/new", s.githubAppHTMLBase(stored), url.PathEscape(stored.Slug))
	if len(s.Cfg.SecretKey) > 0 {
		installState, err := signGitHubAppState(s.Cfg.SecretKey, githubAppFlowState{
			Kind:   "install",
			OrgID:  user.OrgID,
			UserID: user.ID,
			AppID:  stored.ID,
		})
		if err != nil {
			s.internalError(c, err)
			return
		}
		installURL += "?state=" + url.QueryEscape(installState)
	}
	c.Redirect(http.StatusFound, installURL)
}

func (s *Server) startGitHubAppInstall(c *gin.Context) {
	if len(s.Cfg.SecretKey) == 0 {
		s.internalError(c, errors.New("PARCELOT_SECRET_KEY is not configured"))
		return
	}
	user, _ := currentUser(c)
	ctx := c.Request.Context()
	var appRow store.GitHubApp
	if rawAppID := strings.TrimSpace(c.Query("app_id")); rawAppID != "" {
		appUUID, err := uuid.Parse(rawAppID)
		if err != nil {
			fail(c, http.StatusBadRequest, "invalid_id", "app_id must be a uuid")
			return
		}
		appRow, err = s.Store.GitHubAppForOrgAccess(ctx, user.OrgID, appUUID)
		if err != nil {
			if errors.Is(err, store.ErrNotFound) {
				fail(c, http.StatusNotFound, "not_found", "GitHub App not found")
				return
			}
			s.internalError(c, err)
			return
		}
	} else {
		apps, err := s.Store.AvailableGitHubApps(ctx, user.OrgID)
		if err != nil {
			s.internalError(c, err)
			return
		}
		if len(apps) == 0 {
			fail(c, http.StatusNotFound, "not_found", "no GitHub App available")
			return
		}
		appRow = apps[0]
	}
	if appRow.Slug == "" {
		fail(c, http.StatusBadRequest, "missing_slug", "GitHub App has no slug")
		return
	}
	state, err := signGitHubAppState(s.Cfg.SecretKey, githubAppFlowState{
		Kind:   "install",
		OrgID:  user.OrgID,
		UserID: user.ID,
		AppID:  appRow.ID,
	})
	if err != nil {
		s.internalError(c, err)
		return
	}
	installURL := fmt.Sprintf("%s/apps/%s/installations/new?state=%s",
		s.githubAppHTMLBase(appRow), url.PathEscape(appRow.Slug), url.QueryEscape(state))
	c.Redirect(http.StatusFound, installURL)
}

func (s *Server) githubAppInstallCallback(c *gin.Context) {
	if s.Cipher == nil {
		fail(c, http.StatusServiceUnavailable, "cipher_unconfigured", "secret encryption cipher is not configured")
		return
	}
	user, _ := currentUser(c)
	ctx := c.Request.Context()
	base := strings.TrimRight(s.Cfg.PublicBaseURL, "/")
	setupAction := strings.TrimSpace(c.Query("setup_action"))
	if setupAction == "request" {
		c.Redirect(http.StatusFound, base+"/integrations?github_install=requested")
		return
	}
	installationID, err := strconv.ParseInt(strings.TrimSpace(c.Query("installation_id")), 10, 64)
	if err != nil || installationID <= 0 {
		fail(c, http.StatusBadRequest, "invalid_installation_id", "positive installation_id query parameter is required")
		return
	}

	rawState := strings.TrimSpace(c.Query("state"))
	var appRow store.GitHubApp
	stateVerified := false
	if rawState != "" {
		state, err := verifyGitHubAppState(s.Cfg.SecretKey, rawState, "install", user.OrgID, user.ID, time.Now())
		if err != nil {
			fail(c, http.StatusBadRequest, "invalid_oauth_state", "installation state verification failed")
			return
		}
		appRow, err = s.Store.GitHubAppForOrgAccess(ctx, user.OrgID, state.AppID)
		if err != nil {
			if errors.Is(err, store.ErrNotFound) {
				fail(c, http.StatusNotFound, "not_found", "GitHub App not found")
				return
			}
			s.internalError(c, err)
			return
		}
		stateVerified = true
	} else if setupAction == "update" {
		connections, err := s.Store.Connections(ctx, user.OrgID)
		if err != nil {
			s.internalError(c, err)
			return
		}
		var bound *store.Connection
		for i := range connections {
			conn := &connections[i]
			if conn.Provider == "github" && conn.Status != "disconnected" &&
				conn.InstallationID != nil && *conn.InstallationID == installationID &&
				conn.GitHubAppID != nil {
				bound = conn
				break
			}
		}
		if bound == nil {
			fail(c, http.StatusBadRequest, "invalid_oauth_state", "installation state parameter is required for new bindings")
			return
		}
		appRow, err = s.Store.GitHubAppForOrgAccess(ctx, user.OrgID, *bound.GitHubAppID)
		if err != nil {
			if errors.Is(err, store.ErrNotFound) {
				fail(c, http.StatusNotFound, "not_found", "GitHub App not found")
				return
			}
			s.internalError(c, err)
			return
		}
	} else {
		fail(c, http.StatusBadRequest, "invalid_oauth_state", "installation state verification failed")
		return
	}

	hasOAuth := appRow.ClientID != "" && len(appRow.ClientSecretCiphertext) > 0
	code := strings.TrimSpace(c.Query("code"))
	if appRow.IsShared && !hasOAuth {
		s.internalError(c, errors.New("shared GitHub App is missing OAuth client credentials"))
		return
	}
	if hasOAuth && (code != "" || appRow.IsShared || (stateVerified && setupAction != "update")) {
		if code == "" {
			fail(c, http.StatusBadRequest, "missing_oauth_code", "GitHub OAuth authorization code is required to verify installation ownership")
			return
		}
		clientSecret, err := s.Cipher.Decrypt(appRow.ClientSecretCiphertext, appRow.ClientSecretNonce)
		if err != nil || clientSecret == "" {
			s.internalError(c, errors.New("failed to decrypt GitHub App OAuth client secret"))
			return
		}
		redirectURI := base + "/api/v1/github-app/install/callback"
		userToken, err := github.ExchangeUserOAuthCode(ctx, github.OAuthBaseURL(s.Cfg.GitHubAPIURL), appRow.ClientID, clientSecret, code, redirectURI)
		if err != nil {
			fail(c, http.StatusBadGateway, "oauth_exchange_failed", err.Error())
			return
		}
		allowed, err := github.UserCanAccessInstallation(ctx, s.Cfg.GitHubAPIURL, userToken, installationID)
		if err != nil {
			fail(c, http.StatusBadGateway, "installation_verification_failed", err.Error())
			return
		}
		if !allowed {
			fail(c, http.StatusForbidden, "installation_ownership_unverified", "GitHub account does not have access to this installation")
			return
		}
	}

	ghApp, err := s.cachedGitHubApp(appRow)
	if err != nil {
		s.internalError(c, err)
		return
	}
	installation, err := ghApp.GetInstallation(ctx, installationID)
	if err != nil {
		fail(c, http.StatusBadGateway, "github_installation_fetch_failed", err.Error())
		return
	}
	if installation.SuspendedAt != nil {
		fail(c, http.StatusBadRequest, "installation_suspended", "GitHub App installation is suspended")
		return
	}
	conn, _, err := s.recordGitHubInstallation(ctx, user.OrgID, appRow.ID, installation, true)
	if err != nil {
		if errors.Is(err, store.ErrConflict) {
			fail(c, http.StatusConflict, "installation_already_claimed", "this GitHub installation is already connected to another organization")
			return
		}
		s.internalError(c, err)
		return
	}
	s.Store.Audit(ctx, user.OrgID, &user.ID, "github_app.install_bind", strconv.FormatInt(installation.ID, 10))
	redirect := base + "/integrations?connected=github&connection_id=" + url.QueryEscape(conn.ID.String())
	if installation.Account.Login != "" {
		redirect += "&account=" + url.QueryEscape(installation.Account.Login)
	}
	c.Redirect(http.StatusFound, redirect)
}

func (s *Server) invalidateGitHubAppCache(id uuid.UUID) {
	if id == uuid.Nil {
		return
	}
	s.ghAppMu.Lock()
	delete(s.ghAppCache, id)
	s.ghAppMu.Unlock()
}

func appCredentialFingerprint(ciphertext, nonce []byte) [32]byte {
	digest := sha256.New()
	_, _ = digest.Write(ciphertext)
	_, _ = digest.Write([]byte{0})
	_, _ = digest.Write(nonce)
	var out [32]byte
	copy(out[:], digest.Sum(nil))
	return out
}

func (s *Server) cachedGitHubApp(appRow store.GitHubApp) (*github.App, error) {
	if s.Cipher == nil {
		return nil, errors.New("secret encryption cipher is not configured")
	}
	apiBase := ""
	if s.Cfg != nil {
		apiBase = s.Cfg.GitHubAPIURL
	}
	fingerprint := appCredentialFingerprint(appRow.PEMCiphertext, appRow.PEMNonce)

	s.ghAppMu.Lock()
	if entry, ok := s.ghAppCache[appRow.ID]; ok &&
		entry.appID == appRow.AppID &&
		entry.keyHash == fingerprint &&
		entry.apiBase == apiBase {
		app := entry.app
		s.ghAppMu.Unlock()
		return app, nil
	}
	s.ghAppMu.Unlock()

	pemText, err := s.Cipher.Decrypt(appRow.PEMCiphertext, appRow.PEMNonce)
	if err != nil {
		return nil, fmt.Errorf("decrypt GitHub App key: %w", err)
	}
	app, err := github.NewApp(strconv.FormatInt(appRow.AppID, 10), pemText, apiBase)
	if err != nil {
		return nil, fmt.Errorf("parse GitHub App key: %w", err)
	}

	s.ghAppMu.Lock()
	defer s.ghAppMu.Unlock()
	if s.ghAppCache == nil {
		s.ghAppCache = map[uuid.UUID]cachedGitHubApp{}
	}
	if entry, ok := s.ghAppCache[appRow.ID]; ok &&
		entry.appID == appRow.AppID &&
		entry.keyHash == fingerprint &&
		entry.apiBase == apiBase {
		return entry.app, nil
	}
	s.ghAppCache[appRow.ID] = cachedGitHubApp{
		appID:   appRow.AppID,
		keyHash: fingerprint,
		apiBase: apiBase,
		app:     app,
	}
	return app, nil
}

func (s *Server) githubAppForConnection(ctx context.Context, orgID uuid.UUID, conn store.Connection) (*github.App, int64, error) {
	if s.Cipher == nil {
		return nil, 0, errors.New("secret cipher is not configured")
	}
	if conn.GitHubAppID == nil || conn.InstallationID == nil {
		return nil, 0, errors.New("connection has no GitHub installation yet")
	}
	appRow, err := s.Store.GitHubAppForOrgAccess(ctx, orgID, *conn.GitHubAppID)
	if err != nil {
		return nil, 0, err
	}
	app, err := s.cachedGitHubApp(appRow)
	if err != nil {
		return nil, 0, err
	}
	return app, *conn.InstallationID, nil
}

func (s *Server) installationClient(ctx context.Context, orgID uuid.UUID, conn store.Connection) (*github.Client, error) {
	app, installationID, err := s.githubAppForConnection(ctx, orgID, conn)
	if err != nil {
		return nil, err
	}
	return app.InstallationClient(ctx, installationID)
}

func firstNonEmptyString(values ...string) string {
	for _, value := range values {
		if value != "" {
			return value
		}
	}
	return ""
}
