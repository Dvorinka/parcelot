package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// Connection is a provider installation or account connection.
type Connection struct {
	ID                  uuid.UUID       `json:"id"`
	OrgID               uuid.UUID       `json:"org_id"`
	Provider            string          `json:"provider"`
	Status              string          `json:"status"`
	GitHubAppID         *uuid.UUID      `json:"github_app_id"`
	InstallationID      *int64          `json:"installation_id"`
	AccountLogin        string          `json:"account_login"`
	AccountType         string          `json:"account_type"`
	RepositorySelection string          `json:"repository_selection"`
	Capabilities        json.RawMessage `json:"capabilities"`
	Error               string          `json:"error"`
	SkipArchivedRepos   bool            `json:"skip_archived_repos"`
	LastSyncAt          *time.Time      `json:"last_sync_at"`
	CreatedAt           time.Time       `json:"created_at"`
	UpdatedAt           time.Time       `json:"updated_at"`
	BaseURL             string          `json:"base_url"`
	ExternalNamespace   string          `json:"external_namespace"`
	HasWebhookSecret    bool            `json:"has_webhook_secret"`
	TokenCiphertext     []byte          `json:"-"`
	TokenNonce          []byte          `json:"-"`
	WebhookSecretCT     []byte          `json:"-"`
	WebhookSecretNonce  []byte          `json:"-"`
}

const connectionColumns = `id, org_id, provider, status, github_app_id, installation_id,
	account_login, account_type, repository_selection, capabilities, error, skip_archived_repos,
	last_sync_at, created_at, updated_at, base_url, external_namespace,
	token_ciphertext, token_nonce, webhook_secret_ciphertext, webhook_secret_nonce`

func scanConnection(row interface{ Scan(...any) error }) (Connection, error) {
	var c Connection
	err := row.Scan(&c.ID, &c.OrgID, &c.Provider, &c.Status, &c.GitHubAppID,
		&c.InstallationID, &c.AccountLogin, &c.AccountType, &c.RepositorySelection,
		&c.Capabilities, &c.Error, &c.SkipArchivedRepos, &c.LastSyncAt, &c.CreatedAt, &c.UpdatedAt,
		&c.BaseURL, &c.ExternalNamespace, &c.TokenCiphertext, &c.TokenNonce,
		&c.WebhookSecretCT, &c.WebhookSecretNonce)
	c.HasWebhookSecret = len(c.WebhookSecretCT) > 0
	return c, err
}

// UpsertConnection inserts or updates a provider connection keyed by its
// installation id.
func (s *Store) UpsertConnection(ctx context.Context, c Connection) (Connection, error) {
	return scanConnection(s.pool.QueryRow(ctx, `
		INSERT INTO connections (org_id, provider, status, github_app_id, installation_id,
			account_login, account_type, repository_selection, capabilities, error)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)
		ON CONFLICT (org_id, provider, installation_id) DO UPDATE SET
			status = EXCLUDED.status,
			github_app_id = EXCLUDED.github_app_id,
			account_login = EXCLUDED.account_login,
			account_type = EXCLUDED.account_type,
			repository_selection = EXCLUDED.repository_selection,
			capabilities = EXCLUDED.capabilities, error = EXCLUDED.error, updated_at = now()
		RETURNING `+connectionColumns,
		c.OrgID, c.Provider, c.Status, c.GitHubAppID, c.InstallationID,
		c.AccountLogin, c.AccountType, c.RepositorySelection, string(c.Capabilities), c.Error))
}

// Connections lists every provider connection belonging to an org.
func (s *Store) Connections(ctx context.Context, orgID uuid.UUID) ([]Connection, error) {
	rows, err := s.pool.Query(ctx, `SELECT `+connectionColumns+` FROM connections WHERE org_id = $1 ORDER BY created_at`, orgID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	connections := []Connection{}
	for rows.Next() {
		connection, err := scanConnection(rows)
		if err != nil {
			return nil, err
		}
		connections = append(connections, connection)
	}
	return connections, rows.Err()
}

// ConnectionByID loads one org-scoped provider connection.
func (s *Store) ConnectionByID(ctx context.Context, orgID, id uuid.UUID) (Connection, error) {
	c, err := scanConnection(s.pool.QueryRow(ctx, `SELECT `+connectionColumns+` FROM connections WHERE org_id = $1 AND id = $2`, orgID, id))
	if errors.Is(err, pgx.ErrNoRows) {
		return Connection{}, ErrNotFound
	}
	return c, err
}

// SetConnectionState updates status and error text, optionally refreshing
// last_sync_at for a completed synchronization attempt.
func (s *Store) SetConnectionState(ctx context.Context, id uuid.UUID, status, errText string, synced bool) error {
	if synced {
		_, err := s.pool.Exec(ctx, `
			UPDATE connections
			SET status=$2, error=$3, last_sync_at=now(), updated_at=now()
			WHERE id=$1`, id, status, errText)
		return err
	}
	_, err := s.pool.Exec(ctx, `
		UPDATE connections
		SET status=$2, error=$3, updated_at=now()
		WHERE id=$1`, id, status, errText)
	return err
}

// Project is a connected repository.
type Project struct {
	ID             uuid.UUID  `json:"id"`
	OrgID          uuid.UUID  `json:"org_id"`
	ConnectionID   *uuid.UUID `json:"connection_id"`
	Slug           string     `json:"slug"`
	Name           string     `json:"name"`
	Provider       string     `json:"provider"`
	InstanceKey    string     `json:"instance_key"`
	ExternalRepoID string     `json:"external_repo_id"`
	RepoFullName   string     `json:"repo_full_name"`
	RepoURL        string     `json:"repo_url"`
	DefaultBranch  string     `json:"default_branch"`
	Private        bool       `json:"private"`
	Archived       bool       `json:"archived"`
	Hidden         bool       `json:"hidden"`
	HiddenAt       *time.Time `json:"hidden_at,omitempty"`
	HiddenBy       *uuid.UUID `json:"hidden_by,omitempty"`
	DisabledAt     *time.Time `json:"disabled_at,omitempty"`
	DisabledBy     *uuid.UUID `json:"disabled_by,omitempty"`
	Status         string     `json:"status"`
	LastSeenAt     time.Time  `json:"last_seen_at"`
	CreatedAt      time.Time  `json:"created_at"`
	UpdatedAt      time.Time  `json:"updated_at"`
}

const projectCols = `id, org_id, connection_id, slug, name, provider, instance_key, external_repo_id, repo_full_name,
	repo_url, default_branch, private, archived, hidden, hidden_at, hidden_by, disabled_at, disabled_by, status, last_seen_at, created_at, updated_at`

func scanProject(row interface{ Scan(...any) error }) (Project, error) {
	var p Project
	err := row.Scan(&p.ID, &p.OrgID, &p.ConnectionID, &p.Slug, &p.Name, &p.Provider,
		&p.InstanceKey, &p.ExternalRepoID,
		&p.RepoFullName, &p.RepoURL, &p.DefaultBranch, &p.Private, &p.Archived,
		&p.Hidden, &p.HiddenAt, &p.HiddenBy, &p.DisabledAt, &p.DisabledBy,
		&p.Status, &p.LastSeenAt, &p.CreatedAt, &p.UpdatedAt)
	return p, err
}

// InstanceKeyForConnection derives the forge-instance identity from the
// connection base URL host, falling back to the provider's public host.
func InstanceKeyForConnection(provider, baseURL string) string {
	host := strings.TrimSpace(baseURL)
	if schemeAt := strings.Index(host, "://"); schemeAt >= 0 {
		host = host[schemeAt+3:]
	}
	if slashAt := strings.Index(host, "/"); slashAt >= 0 {
		host = host[:slashAt]
	}
	host = strings.ToLower(strings.TrimSpace(host))
	if host != "" {
		return host
	}
	switch strings.ToLower(strings.TrimSpace(provider)) {
	case "github", "":
		return "github.com"
	case "gitlab":
		return "gitlab.com"
	default:
		return strings.ToLower(strings.TrimSpace(provider))
	}
}

const projectRefreshSQL = `
	UPDATE projects SET
		connection_id=$3, name=$4, provider=$5, instance_key=$6,
		external_repo_id=CASE WHEN $7 <> '' THEN $7 ELSE external_repo_id END,
		repo_full_name=$8, repo_url=$9, default_branch=$10, private=$11,
		archived=$12,
		status=CASE WHEN status='disabled' THEN 'disabled' ELSE 'active' END,
		last_seen_at=now(), updated_at=now()
	WHERE id=$1 AND org_id=$2
	RETURNING ` + projectCols

func (s *Store) refreshProject(ctx context.Context, orgID uuid.UUID, projectID uuid.UUID, p Project) (Project, error) {
	return scanProject(s.pool.QueryRow(ctx, projectRefreshSQL,
		projectID, orgID, p.ConnectionID, p.Name, p.Provider, p.InstanceKey,
		p.ExternalRepoID, p.RepoFullName, p.RepoURL, p.DefaultBranch, p.Private, p.Archived))
}

func (s *Store) lookupProject(ctx context.Context, query string, args ...any) (Project, bool, error) {
	found, err := scanProject(s.pool.QueryRow(ctx, query, args...))
	if errors.Is(err, pgx.ErrNoRows) {
		return Project{}, false, nil
	}
	if err != nil {
		return Project{}, false, err
	}
	return found, true, nil
}

// UpsertProject inserts or refreshes repository metadata. Identity resolution
// prefers the stable external repository id (so renames preserve the project),
// then the instance-scoped full name, then a unique legacy name match.
func (s *Store) UpsertProject(ctx context.Context, p Project) (Project, error) {
	pinnedInstance := p.InstanceKey != ""
	if p.InstanceKey == "" && p.ConnectionID != nil {
		pinnedInstance = true
		if connection, err := s.ConnectionByID(ctx, p.OrgID, *p.ConnectionID); err == nil {
			p.InstanceKey = InstanceKeyForConnection(p.Provider, connection.BaseURL)
		}
	}
	if p.InstanceKey == "" {
		p.InstanceKey = InstanceKeyForConnection(p.Provider, "")
	}
	if p.Status == "" {
		p.Status = "active"
	}

	if p.ExternalRepoID != "" {
		found, ok, err := s.lookupProject(ctx,
			`SELECT `+projectCols+` FROM projects WHERE org_id=$1 AND provider=$2 AND instance_key=$3 AND external_repo_id=$4`,
			p.OrgID, p.Provider, p.InstanceKey, p.ExternalRepoID)
		if err != nil {
			return Project{}, err
		}
		if ok {
			return s.refreshProject(ctx, p.OrgID, found.ID, p)
		}
	}

	found, ok, err := s.lookupProject(ctx,
		`SELECT `+projectCols+` FROM projects WHERE org_id=$1 AND provider=$2 AND instance_key=$3 AND repo_full_name=$4`,
		p.OrgID, p.Provider, p.InstanceKey, p.RepoFullName)
	if err != nil {
		return Project{}, err
	}
	if !ok && !pinnedInstance {
		// Legacy adoption: without a pinned instance, a single same-named
		// repository from any instance key is treated as the same project.
		rows, queryErr := s.pool.Query(ctx,
			`SELECT `+projectCols+` FROM projects WHERE org_id=$1 AND provider=$2 AND repo_full_name=$3`,
			p.OrgID, p.Provider, p.RepoFullName)
		if queryErr != nil {
			return Project{}, queryErr
		}
		var matches []Project
		for rows.Next() {
			match, scanErr := scanProject(rows)
			if scanErr != nil {
				rows.Close()
				return Project{}, scanErr
			}
			matches = append(matches, match)
		}
		if err := rows.Err(); err != nil {
			rows.Close()
			return Project{}, err
		}
		rows.Close()
		switch {
		case len(matches) == 1:
			found, ok = matches[0], true
		case len(matches) > 1 && p.ExternalRepoID != "":
			return Project{}, fmt.Errorf("%w: multiple projects named %s", ErrAmbiguous, p.RepoFullName)
		}
	}
	if ok {
		return s.refreshProject(ctx, p.OrgID, found.ID, p)
	}

	inserted, err := scanProject(s.pool.QueryRow(ctx, `
		INSERT INTO projects (org_id, connection_id, slug, name, provider, instance_key, external_repo_id, repo_full_name,
			repo_url, default_branch, private, archived, status)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13)
		RETURNING `+projectCols,
		p.OrgID, p.ConnectionID, p.Slug, p.Name, p.Provider, p.InstanceKey, p.ExternalRepoID, p.RepoFullName,
		p.RepoURL, p.DefaultBranch, p.Private, p.Archived, p.Status))
	if err == nil {
		return inserted, nil
	}
	if !isUniqueViolation(err) {
		return Project{}, err
	}
	// A concurrent insert won the race; refresh the winning row.
	found, ok, lookupErr := s.lookupProject(ctx,
		`SELECT `+projectCols+` FROM projects WHERE org_id=$1 AND provider=$2 AND instance_key=$3 AND repo_full_name=$4`,
		p.OrgID, p.Provider, p.InstanceKey, p.RepoFullName)
	if lookupErr == nil && ok {
		return s.refreshProject(ctx, p.OrgID, found.ID, p)
	}
	return Project{}, err
}

// Projects lists an org's active, visible projects ordered by repository name.
func (s *Store) Projects(ctx context.Context, orgID uuid.UUID) ([]Project, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT `+projectCols+`
		FROM projects
		WHERE org_id = $1 AND status = 'active' AND NOT hidden
		ORDER BY repo_full_name`, orgID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	projects := []Project{}
	for rows.Next() {
		project, err := scanProject(rows)
		if err != nil {
			return nil, err
		}
		projects = append(projects, project)
	}
	return projects, rows.Err()
}

// Counts returns dashboard counts for one org in a single round-trip. A failed
// job is hidden once a later matching succeeded job superseded it.
func (s *Store) Counts(ctx context.Context, orgID uuid.UUID) (map[string]int, error) {
	var projects, connections, connectionsError, jobsQueued, jobsRunning, jobsFailed, jobsFailedTotal, webhookFailed24h int
	err := s.pool.QueryRow(ctx, `
		SELECT
			(SELECT count(*)::int FROM projects WHERE org_id=$1 AND status='active' AND NOT hidden),
			(SELECT count(*)::int FROM connections WHERE org_id=$1 AND status != 'disconnected'),
			(SELECT count(*)::int FROM connections WHERE org_id=$1 AND status = 'error'),
			(SELECT count(*)::int FROM jobs WHERE org_id=$1 AND status='queued'),
			(SELECT count(*)::int FROM jobs WHERE org_id=$1 AND status='running'),
			(SELECT count(*)::int
			 FROM jobs f
			 WHERE f.org_id=$1
				AND f.status='failed'
				AND COALESCE(f.completed_at, f.created_at) > now() - interval '24 hours'
				AND NOT EXISTS (
					SELECT 1
					FROM jobs s
					WHERE s.org_id = f.org_id
						AND s.status = 'succeeded'
						AND s.type = f.type
						AND s.project_id IS NOT DISTINCT FROM f.project_id
						AND COALESCE(s.payload->>'source_key', '') = COALESCE(f.payload->>'source_key', '')
						AND COALESCE(s.payload->>'connection_id', '') = COALESCE(f.payload->>'connection_id', '')
						AND COALESCE(s.completed_at, s.created_at) > COALESCE(f.completed_at, f.created_at)
						AND (
							f.type <> 'project.dependency.parse'
							OR COALESCE(s.payload->>'manifest_ingestion_id', '') = COALESCE(f.payload->>'manifest_ingestion_id', '')
							OR (
								COALESCE(s.payload->>'file_entry_id', '') <> ''
								AND COALESCE(s.payload->>'file_entry_id', '') = COALESCE(f.payload->>'file_entry_id', '')
							)
							OR EXISTS (
								SELECT 1
								FROM manifest_file_ingestions fi
								JOIN repository_file_entries fe ON fe.id = fi.file_entry_id
								JOIN manifest_file_ingestions si ON si.id::text = s.payload->>'manifest_ingestion_id'
								JOIN repository_file_entries se ON se.id = si.file_entry_id
								WHERE fi.id::text = f.payload->>'manifest_ingestion_id'
									AND se.path = fe.path
							)
						)
				)),
			(SELECT count(*)::int FROM jobs WHERE org_id=$1 AND status='failed'),
			(SELECT count(*)::int FROM webhook_deliveries WHERE org_id=$1 AND status='failed' AND received_at > now() - interval '24 hours')`,
		orgID,
	).Scan(&projects, &connections, &connectionsError, &jobsQueued, &jobsRunning, &jobsFailed, &jobsFailedTotal, &webhookFailed24h)
	if err != nil {
		return nil, fmt.Errorf("counts: %w", err)
	}
	return map[string]int{
		"projects":           projects,
		"connections":        connections,
		"connections_error":  connectionsError,
		"jobs_queued":        jobsQueued,
		"jobs_running":       jobsRunning,
		"jobs_failed":        jobsFailed,
		"jobs_failed_total":  jobsFailedTotal,
		"webhook_failed_24h": webhookFailed24h,
	}, nil
}

// PutPendingGitHubConnection records a converted app before installation. The
// github_app_id makes the operation idempotent while installation_id is unknown.
func (s *Store) PutPendingGitHubConnection(ctx context.Context, orgID, appID uuid.UUID) (Connection, error) {
	var existing Connection
	row := s.pool.QueryRow(ctx, `SELECT `+connectionColumns+` FROM connections WHERE org_id=$1 AND github_app_id=$2 AND installation_id IS NULL ORDER BY created_at LIMIT 1`, orgID, appID)
	existing, err := scanConnection(row)
	if err == nil {
		return existing, nil
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return Connection{}, err
	}
	return scanConnection(s.pool.QueryRow(ctx, `
		INSERT INTO connections (org_id, provider, status, github_app_id, capabilities)
		VALUES ($1,'github','setup_pending',$2,'{}'::jsonb) RETURNING `+connectionColumns, orgID, appID))
}

// UpsertInstallationConnection records a GitHub installation idempotently. A
// manifest-flow pending row is adopted instead of duplicated: the callback only
// knows the app, while the webhook is the first message carrying installation_id.
func (s *Store) UpsertInstallationConnection(ctx context.Context, orgID, appID uuid.UUID, installationID int64, login, accountType, selection string, capabilities json.RawMessage) (Connection, error) {
	if len(capabilities) == 0 {
		capabilities = json.RawMessage(`{}`)
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		if isUniqueViolation(err) {
			return Connection{}, ErrConflict
		}
		return Connection{}, err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	var claimedOrg uuid.UUID
	claimErr := tx.QueryRow(ctx, `
		SELECT org_id FROM connections
		WHERE provider = 'github' AND github_app_id = $1 AND installation_id = $2
			AND status <> 'disconnected' AND org_id <> $3
		LIMIT 1 FOR UPDATE`, appID, installationID, orgID).Scan(&claimedOrg)
	if claimErr == nil {
		return Connection{}, ErrConflict
	}
	if !errors.Is(claimErr, pgx.ErrNoRows) {
		return Connection{}, claimErr
	}

	var pendingID uuid.UUID
	err = tx.QueryRow(ctx, `
		SELECT id FROM connections
		WHERE org_id=$1 AND github_app_id=$2 AND installation_id IS NULL AND status='setup_pending'
		ORDER BY created_at LIMIT 1 FOR UPDATE`, orgID, appID).Scan(&pendingID)
	if err == nil {
		conn, err := scanConnection(tx.QueryRow(ctx, `
			UPDATE connections SET status='installed', installation_id=$2, account_login=$3,
				account_type=$4, repository_selection=$5, capabilities=$6::jsonb, error='', updated_at=now()
			WHERE id=$1 RETURNING `+connectionColumns,
			pendingID, installationID, login, accountType, selection, string(capabilities)))
		if err != nil {
			if isUniqueViolation(err) {
				return Connection{}, ErrConflict
			}
			return Connection{}, err
		}
		if err := tx.Commit(ctx); err != nil {
			return Connection{}, err
		}
		return conn, nil
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return Connection{}, err
	}
	conn, err := scanConnection(tx.QueryRow(ctx, `
		INSERT INTO connections (org_id, provider, status, github_app_id, installation_id,
			account_login, account_type, repository_selection, capabilities)
		VALUES ($1,'github','installed',$2,$3,$4,$5,$6,$7)
		ON CONFLICT (org_id, provider, installation_id) DO UPDATE SET
			github_app_id=EXCLUDED.github_app_id, account_login=EXCLUDED.account_login,
			account_type=EXCLUDED.account_type, repository_selection=EXCLUDED.repository_selection,
			capabilities=EXCLUDED.capabilities, status='installed', error='', updated_at=now()
		RETURNING `+connectionColumns,
		orgID, appID, installationID, login, accountType, selection, string(capabilities)))
	if err != nil {
		if isUniqueViolation(err) {
			return Connection{}, ErrConflict
		}
		return Connection{}, err
	}
	if err := tx.Commit(ctx); err != nil {
		return Connection{}, err
	}
	return conn, nil
}

// MarkMissingProjects marks active projects absent from the latest connection
// sync as removed. Callers must skip this for transient empty listings.
func (s *Store) MarkMissingProjects(ctx context.Context, orgID, connectionID uuid.UUID, seen []string) error {
	_, err := s.pool.Exec(ctx, `
		UPDATE projects SET status='removed', updated_at=now()
		WHERE org_id=$1
			AND connection_id=$2
			AND status IN ('active', 'disabled')
			AND NOT (repo_full_name = ANY($3))`,
		orgID, connectionID, seen)
	return err
}

// MarkProjectsRemovedByName marks explicitly un-installed repositories removed.
func (s *Store) MarkProjectsRemovedByName(ctx context.Context, orgID, connectionID uuid.UUID, names []string) error {
	if len(names) == 0 {
		return nil
	}
	_, err := s.pool.Exec(ctx, `
		UPDATE projects SET status='removed', updated_at=now()
		WHERE org_id=$1
			AND connection_id=$2
			AND status IN ('active', 'disabled')
			AND repo_full_name = ANY($3)`,
		orgID, connectionID, names)
	return err
}

// DisconnectConnection marks a connection disconnected and erases every stored
// provider token and webhook secret.
func (s *Store) DisconnectConnection(ctx context.Context, orgID, id uuid.UUID) error {
	tag, err := s.pool.Exec(ctx, `
		UPDATE connections
		SET status='disconnected',
			token_ciphertext=''::bytea,
			token_nonce=''::bytea,
			webhook_secret_ciphertext=''::bytea,
			webhook_secret_nonce=''::bytea,
			updated_at=now()
		WHERE org_id=$1 AND id=$2`, orgID, id)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

// UpsertProviderConnection stores or refreshes a verified non-GitHub provider
// connection for the same org, provider, base URL, account and namespace.
func (s *Store) UpsertProviderConnection(ctx context.Context, c Connection) (Connection, error) {
	if len(c.Capabilities) == 0 {
		c.Capabilities = json.RawMessage(`{}`)
	}
	if c.Status == "" {
		c.Status = "connected"
	}
	return scanConnection(s.pool.QueryRow(ctx, `
		INSERT INTO connections (org_id, provider, status, account_login, account_type,
			repository_selection, capabilities, base_url, external_namespace,
			token_ciphertext, token_nonce, webhook_secret_ciphertext, webhook_secret_nonce)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13)
		ON CONFLICT (org_id, provider, base_url, account_login, external_namespace)
		WHERE provider <> 'github' DO UPDATE SET
			status = EXCLUDED.status,
			account_type = EXCLUDED.account_type,
			repository_selection = EXCLUDED.repository_selection,
			capabilities = EXCLUDED.capabilities,
			token_ciphertext = EXCLUDED.token_ciphertext,
			token_nonce = EXCLUDED.token_nonce,
			webhook_secret_ciphertext = EXCLUDED.webhook_secret_ciphertext,
			webhook_secret_nonce = EXCLUDED.webhook_secret_nonce,
			error = '',
			updated_at = now()
		RETURNING `+connectionColumns,
		c.OrgID, c.Provider, c.Status, c.AccountLogin, c.AccountType,
		c.RepositorySelection, string(c.Capabilities), c.BaseURL, c.ExternalNamespace,
		c.TokenCiphertext, c.TokenNonce, c.WebhookSecretCT, c.WebhookSecretNonce))
}

// AllProviderConnections returns active webhook-enabled connections for a provider.
// Used solely for webhook authentication across tenants.
func (s *Store) AllProviderConnections(ctx context.Context, provider string) ([]Connection, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT `+connectionColumns+`
		FROM connections
		WHERE provider=$1 AND status <> 'disconnected' AND octet_length(webhook_secret_ciphertext) > 0
		ORDER BY created_at`, provider)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Connection{}
	for rows.Next() {
		conn, err := scanConnection(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, conn)
	}
	return out, rows.Err()
}

// ProjectByRepo loads one org-scoped project by provider repository path. When
// several forge instances carry the same path, the public instance wins;
// otherwise the lookup reports ambiguity instead of picking arbitrarily.
func (s *Store) ProjectByRepo(ctx context.Context, orgID uuid.UUID, provider, repoFullName string) (Project, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT `+projectCols+`
		FROM projects
		WHERE org_id=$1 AND provider=$2 AND repo_full_name=$3
		ORDER BY created_at`, orgID, provider, repoFullName)
	if err != nil {
		return Project{}, err
	}
	defer rows.Close()
	var matches []Project
	for rows.Next() {
		project, err := scanProject(rows)
		if err != nil {
			return Project{}, err
		}
		matches = append(matches, project)
	}
	if err := rows.Err(); err != nil {
		return Project{}, err
	}
	if len(matches) == 0 {
		return Project{}, ErrNotFound
	}
	if len(matches) == 1 {
		return matches[0], nil
	}
	publicInstance := InstanceKeyForConnection(provider, "")
	for _, match := range matches {
		if match.InstanceKey == publicInstance {
			return match, nil
		}
	}
	return Project{}, fmt.Errorf("%w: multiple projects named %s for provider %s", ErrAmbiguous, repoFullName, provider)
}

// ProjectByRepoInstance loads one project scoped to a forge instance.
func (s *Store) ProjectByRepoInstance(ctx context.Context, orgID uuid.UUID, provider, instanceKey, repoFullName string) (Project, error) {
	project, err := scanProject(s.pool.QueryRow(ctx, `
		SELECT `+projectCols+`
		FROM projects
		WHERE org_id=$1 AND provider=$2 AND instance_key=$3 AND repo_full_name=$4`,
		orgID, provider, instanceKey, repoFullName))
	if errors.Is(err, pgx.ErrNoRows) {
		return Project{}, ErrNotFound
	}
	return project, err
}

// ProjectsByRepoName returns every active project in the org with the given
// repository path, case-insensitively.
func (s *Store) ProjectsByRepoName(ctx context.Context, orgID uuid.UUID, repoFullName string) ([]Project, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT `+projectCols+`
		FROM projects
		WHERE org_id=$1 AND lower(repo_full_name)=lower($2) AND status='active'
		ORDER BY created_at`, orgID, repoFullName)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	projects := []Project{}
	for rows.Next() {
		project, err := scanProject(rows)
		if err != nil {
			return nil, err
		}
		projects = append(projects, project)
	}
	return projects, rows.Err()
}

// RegistryConnection is an org-scoped OCI registry credential. Secret bytes
// are sealed and never serialized.
type RegistryConnection struct {
	ID                 uuid.UUID  `json:"id"`
	OrgID              uuid.UUID  `json:"org_id"`
	Name               string     `json:"name"`
	RegistryURL        string     `json:"registry_url"`
	Username           string     `json:"username"`
	SecretCiphertext   []byte     `json:"-"`
	SecretNonce        []byte     `json:"-"`
	InsecureSkipVerify bool       `json:"insecure_skip_verify"`
	Status             string     `json:"status"`
	LastError          string     `json:"last_error,omitempty"`
	LastCheckedAt      *time.Time `json:"last_checked_at,omitempty"`
	CreatedAt          time.Time  `json:"created_at"`
	UpdatedAt          time.Time  `json:"updated_at"`
}

const registryConnectionCols = `id, org_id, name, registry_url, username, secret_ciphertext, secret_nonce,
	insecure_skip_verify, status, last_error, last_checked_at, created_at, updated_at`

func scanRegistryConnection(row interface{ Scan(...any) error }) (RegistryConnection, error) {
	var r RegistryConnection
	err := row.Scan(&r.ID, &r.OrgID, &r.Name, &r.RegistryURL, &r.Username,
		&r.SecretCiphertext, &r.SecretNonce, &r.InsecureSkipVerify, &r.Status,
		&r.LastError, &r.LastCheckedAt, &r.CreatedAt, &r.UpdatedAt)
	return r, err
}

// CreateRegistryConnection inserts a registry connection and returns the row.
func (s *Store) CreateRegistryConnection(ctx context.Context, r RegistryConnection) (RegistryConnection, error) {
	if r.Status == "" {
		r.Status = "connected"
	}
	return scanRegistryConnection(s.pool.QueryRow(ctx, `
		INSERT INTO registry_connections (org_id, name, registry_url, username,
			secret_ciphertext, secret_nonce, insecure_skip_verify, status, last_error, last_checked_at)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,'',now())
		RETURNING `+registryConnectionCols,
		r.OrgID, r.Name, r.RegistryURL, r.Username,
		nonNilBytes(r.SecretCiphertext), nonNilBytes(r.SecretNonce), r.InsecureSkipVerify, r.Status))
}

// RegistryConnections lists an org's registry connections.
func (s *Store) RegistryConnections(ctx context.Context, orgID uuid.UUID) ([]RegistryConnection, error) {
	rows, err := s.pool.Query(ctx, `SELECT `+registryConnectionCols+` FROM registry_connections WHERE org_id = $1 ORDER BY created_at`, orgID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []RegistryConnection{}
	for rows.Next() {
		r, err := scanRegistryConnection(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// RegistryConnectionByID loads one org-scoped registry connection.
func (s *Store) RegistryConnectionByID(ctx context.Context, orgID, id uuid.UUID) (RegistryConnection, error) {
	r, err := scanRegistryConnection(s.pool.QueryRow(ctx, `SELECT `+registryConnectionCols+` FROM registry_connections WHERE org_id = $1 AND id = $2`, orgID, id))
	if errors.Is(err, pgx.ErrNoRows) {
		return RegistryConnection{}, ErrNotFound
	}
	return r, err
}

// DeleteRegistryConnection removes one registry connection.
func (s *Store) DeleteRegistryConnection(ctx context.Context, orgID, id uuid.UUID) error {
	tag, err := s.pool.Exec(ctx, `DELETE FROM registry_connections WHERE org_id = $1 AND id = $2`, orgID, id)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

// SetRegistryConnectionStatus records a connectivity check outcome.
func (s *Store) SetRegistryConnectionStatus(ctx context.Context, id uuid.UUID, status, lastError string) error {
	_, err := s.pool.Exec(ctx, `
		UPDATE registry_connections SET status=$2, last_error=$3, last_checked_at=now(), updated_at=now() WHERE id=$1`,
		id, status, lastError)
	return err
}

// ProjectByID loads one org-scoped project, including removed projects for audit/history reads.
func (s *Store) ProjectByID(ctx context.Context, orgID, id uuid.UUID) (Project, error) {
	p, err := scanProject(s.pool.QueryRow(ctx, `SELECT `+projectCols+` FROM projects WHERE org_id = $1 AND id = $2`, orgID, id))
	if errors.Is(err, pgx.ErrNoRows) {
		return Project{}, ErrNotFound
	}
	return p, err
}
