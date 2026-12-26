package store

import (
	"context"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// GitHubApp is org-owned (or instance-shared) encrypted GitHub App credentials.
type GitHubApp struct {
	ID                     uuid.UUID `json:"id"`
	OrgID                  uuid.UUID `json:"org_id"`
	AppID                  int64     `json:"app_id"`
	Slug                   string    `json:"slug"`
	Name                   string    `json:"name"`
	PEMCiphertext          []byte    `json:"-"`
	PEMNonce               []byte    `json:"-"`
	SecretCiphertext       []byte    `json:"-"`
	SecretNonce            []byte    `json:"-"`
	ClientID               string    `json:"client_id"`
	ClientSecretCiphertext []byte    `json:"-"`
	ClientSecretNonce      []byte    `json:"-"`
	IsShared               bool      `json:"is_shared"`
	Public                 bool      `json:"public"`
	HTMLURL                string    `json:"html_url"`
	CreatedBy              uuid.UUID `json:"created_by"`
	CreatedAt              time.Time `json:"created_at"`
}

const githubAppColumns = `id, org_id, app_id, slug, name, pem_ciphertext, pem_nonce,
	secret_ciphertext, secret_nonce, client_id, client_secret_ciphertext, client_secret_nonce,
	is_shared, public, html_url, created_by, created_at`

func nonNilBytes(b []byte) []byte {
	if b == nil {
		return []byte{}
	}
	return b
}

func scanGitHubApp(row interface{ Scan(...any) error }) (GitHubApp, error) {
	var app GitHubApp
	var creator *uuid.UUID
	if err := row.Scan(
		&app.ID, &app.OrgID, &app.AppID, &app.Slug, &app.Name,
		&app.PEMCiphertext, &app.PEMNonce, &app.SecretCiphertext, &app.SecretNonce,
		&app.ClientID, &app.ClientSecretCiphertext, &app.ClientSecretNonce,
		&app.IsShared, &app.Public, &app.HTMLURL, &creator, &app.CreatedAt,
	); err != nil {
		return GitHubApp{}, err
	}
	if creator != nil {
		app.CreatedBy = *creator
	}
	return app, nil
}

func collectGitHubApps(rows pgx.Rows) ([]GitHubApp, error) {
	defer rows.Close()
	apps := []GitHubApp{}
	for rows.Next() {
		app, err := scanGitHubApp(rows)
		if err != nil {
			return nil, err
		}
		apps = append(apps, app)
	}
	return apps, rows.Err()
}

// PutGitHubApp inserts or refreshes a registered or manifest-created app.
func (s *Store) PutGitHubApp(ctx context.Context, app GitHubApp) (GitHubApp, error) {
	return scanGitHubApp(s.pool.QueryRow(ctx, `
		INSERT INTO github_apps (
			org_id, app_id, slug, name, pem_ciphertext, pem_nonce,
			secret_ciphertext, secret_nonce, client_id,
			client_secret_ciphertext, client_secret_nonce,
			is_shared, public, html_url, created_by
		)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,COALESCE($10,''::bytea),COALESCE($11,''::bytea),$12,$13,$14,$15)
		ON CONFLICT (org_id, app_id) DO UPDATE SET
			slug = EXCLUDED.slug,
			name = EXCLUDED.name,
			pem_ciphertext = EXCLUDED.pem_ciphertext,
			pem_nonce = EXCLUDED.pem_nonce,
			secret_ciphertext = EXCLUDED.secret_ciphertext,
			secret_nonce = EXCLUDED.secret_nonce,
			client_id = CASE WHEN EXCLUDED.client_id <> '' THEN EXCLUDED.client_id ELSE github_apps.client_id END,
			client_secret_ciphertext = CASE
				WHEN octet_length(EXCLUDED.client_secret_ciphertext) > 0 THEN EXCLUDED.client_secret_ciphertext
				ELSE github_apps.client_secret_ciphertext
			END,
			client_secret_nonce = CASE
				WHEN octet_length(EXCLUDED.client_secret_ciphertext) > 0 THEN EXCLUDED.client_secret_nonce
				ELSE github_apps.client_secret_nonce
			END,
			is_shared = EXCLUDED.is_shared,
			public = EXCLUDED.public,
			html_url = EXCLUDED.html_url
		RETURNING `+githubAppColumns,
		app.OrgID, app.AppID, app.Slug, app.Name,
		nonNilBytes(app.PEMCiphertext), nonNilBytes(app.PEMNonce),
		nonNilBytes(app.SecretCiphertext), nonNilBytes(app.SecretNonce),
		app.ClientID, nonNilBytes(app.ClientSecretCiphertext), nonNilBytes(app.ClientSecretNonce),
		app.IsShared, app.Public, app.HTMLURL, app.CreatedBy,
	))
}

// GitHubApps lists apps owned by an org.
func (s *Store) GitHubApps(ctx context.Context, orgID uuid.UUID) ([]GitHubApp, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT `+githubAppColumns+`
		FROM github_apps
		WHERE org_id = $1
		ORDER BY created_at`, orgID)
	if err != nil {
		return nil, err
	}
	return collectGitHubApps(rows)
}

// AllGitHubApps is used only for webhook-secret resolution.
func (s *Store) AllGitHubApps(ctx context.Context) ([]GitHubApp, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT `+githubAppColumns+`
		FROM github_apps
		ORDER BY created_at`)
	if err != nil {
		return nil, err
	}
	return collectGitHubApps(rows)
}

// GitHubAppByID loads one org-owned app.
func (s *Store) GitHubAppByID(ctx context.Context, orgID, id uuid.UUID) (GitHubApp, error) {
	app, err := scanGitHubApp(s.pool.QueryRow(ctx, `
		SELECT `+githubAppColumns+`
		FROM github_apps
		WHERE org_id = $1 AND id = $2`, orgID, id))
	if errors.Is(err, pgx.ErrNoRows) {
		return GitHubApp{}, ErrNotFound
	}
	return app, err
}

// AvailableGitHubApps lists apps owned by orgID as well as shared instance apps.
func (s *Store) AvailableGitHubApps(ctx context.Context, orgID uuid.UUID) ([]GitHubApp, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT `+githubAppColumns+`
		FROM github_apps
		WHERE org_id = $1 OR is_shared = true
		ORDER BY (org_id = $1) DESC, is_shared DESC, created_at`, orgID)
	if err != nil {
		return nil, err
	}
	return collectGitHubApps(rows)
}

// GitHubAppForOrgAccess loads a GitHub App owned by orgID or shared across the instance.
func (s *Store) GitHubAppForOrgAccess(ctx context.Context, orgID, id uuid.UUID) (GitHubApp, error) {
	app, err := scanGitHubApp(s.pool.QueryRow(ctx, `
		SELECT `+githubAppColumns+`
		FROM github_apps
		WHERE id = $2 AND (org_id = $1 OR is_shared = true)`, orgID, id))
	if errors.Is(err, pgx.ErrNoRows) {
		return GitHubApp{}, ErrNotFound
	}
	return app, err
}

// UpdateGitHubAppSettings updates OAuth credentials and sharing visibility for an org-owned app.
func (s *Store) UpdateGitHubAppSettings(ctx context.Context, orgID, id uuid.UUID, clientID string, clientSecretCT, clientSecretNonce []byte, isShared, public bool) (GitHubApp, error) {
	app, err := scanGitHubApp(s.pool.QueryRow(ctx, `
		UPDATE github_apps
		SET client_id = $3,
			client_secret_ciphertext = COALESCE($4,''::bytea),
			client_secret_nonce = COALESCE($5,''::bytea),
			is_shared = $6,
			public = $7
		WHERE org_id = $1 AND id = $2
		RETURNING `+githubAppColumns,
		orgID, id, clientID, nonNilBytes(clientSecretCT), nonNilBytes(clientSecretNonce), isShared, public))
	if errors.Is(err, pgx.ErrNoRows) {
		return GitHubApp{}, ErrNotFound
	}
	return app, err
}

// DeleteGitHubApp deletes an org-owned GitHub App registration.
func (s *Store) DeleteGitHubApp(ctx context.Context, orgID, id uuid.UUID) error {
	result, err := s.pool.Exec(ctx, `DELETE FROM github_apps WHERE org_id = $1 AND id = $2`, orgID, id)
	if err != nil {
		return err
	}
	if result.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

// ConnectionByAppInstallation resolves an active connection for one (github_app_id, installation_id).
func (s *Store) ConnectionByAppInstallation(ctx context.Context, githubAppID uuid.UUID, installationID int64) (Connection, error) {
	conn, err := scanConnection(s.pool.QueryRow(ctx, `
		SELECT `+connectionColumns+`
		FROM connections
		WHERE provider = 'github' AND github_app_id = $1 AND installation_id = $2 AND status <> 'disconnected'
		ORDER BY updated_at DESC
		LIMIT 1`, githubAppID, installationID))
	if errors.Is(err, pgx.ErrNoRows) {
		return Connection{}, ErrNotFound
	}
	return conn, err
}

// UpdateGitHubAppMetadata refreshes mutable display/slug metadata for one org-scoped app.
func (s *Store) UpdateGitHubAppMetadata(ctx context.Context, orgID, id uuid.UUID, slug, name, htmlURL string) (GitHubApp, error) {
	app, err := scanGitHubApp(s.pool.QueryRow(ctx, `
		UPDATE github_apps
		SET slug = $3, name = $4, html_url = $5
		WHERE org_id = $1 AND id = $2
		RETURNING `+githubAppColumns,
		orgID, id, slug, name, htmlURL))
	if errors.Is(err, pgx.ErrNoRows) {
		return GitHubApp{}, ErrNotFound
	}
	return app, err
}
