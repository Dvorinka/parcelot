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

// userIdentityColumns selects the account plus its primary org membership,
// with deterministic first-membership ordering by membership creation time.
const userIdentityColumns = `
	u.id, u.email, u.name, u.password_hash, u.created_at,
	COALESCE(m.org_id, '00000000-0000-0000-0000-000000000000'::uuid),
	COALESCE(m.role, 'member')`

const userIdentitySelect = `
	SELECT ` + userIdentityColumns + `
	FROM users u
	LEFT JOIN org_members m ON m.user_id = u.id`

const apiTokenColumns = `
	id, user_id, name, prefix, scopes, expires_at, last_used_at, created_at, revoked_at`

func scanUserIdentity(row interface{ Scan(...any) error }) (User, error) {
	var u User
	err := row.Scan(&u.ID, &u.Email, &u.Name, &u.PasswordHash, &u.CreatedAt, &u.OrgID, &u.Role)
	return u, err
}

func scanAPIToken(row interface{ Scan(...any) error }) (APIToken, error) {
	var token APIToken
	err := row.Scan(
		&token.ID,
		&token.UserID,
		&token.Name,
		&token.Prefix,
		&token.Scopes,
		&token.ExpiresAt,
		&token.LastUsedAt,
		&token.CreatedAt,
		&token.RevokedAt,
	)
	return token, err
}

// Bootstrap ensures the initial organisation, owner account, and membership
// exist. Existing rows keep their stored name so restarts are idempotent.
func (s *Store) Bootstrap(ctx context.Context, orgSlug, orgName, email, name, passwordHash string) (User, error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return User{}, fmt.Errorf("begin bootstrap transaction: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	var orgID uuid.UUID
	if err := tx.QueryRow(ctx, `
		INSERT INTO orgs (slug, name) VALUES ($1,$2)
		ON CONFLICT (slug) DO UPDATE SET name = orgs.name
		RETURNING id`, orgSlug, orgName).Scan(&orgID); err != nil {
		return User{}, fmt.Errorf("bootstrap org: %w", err)
	}

	normalizedEmail := strings.ToLower(email)
	var userID uuid.UUID
	if err := tx.QueryRow(ctx, `
		INSERT INTO users (email, name, password_hash) VALUES ($1,$2,$3)
		ON CONFLICT (email) DO UPDATE SET name = users.name
		RETURNING id`, normalizedEmail, name, passwordHash).Scan(&userID); err != nil {
		return User{}, fmt.Errorf("bootstrap user: %w", err)
	}

	if _, err := tx.Exec(ctx, `
		INSERT INTO org_members (org_id, user_id, role) VALUES ($1,$2,'owner')
		ON CONFLICT DO NOTHING`, orgID, userID); err != nil {
		return User{}, fmt.Errorf("bootstrap membership: %w", err)
	}
	if err := tx.Commit(ctx); err != nil {
		return User{}, fmt.Errorf("commit bootstrap transaction: %w", err)
	}
	return s.UserByEmail(ctx, normalizedEmail)
}

// UserDeactivated reports whether an account is deactivated (for example by SCIM).
func (s *Store) UserDeactivated(ctx context.Context, userID uuid.UUID) (bool, error) {
	var deactivated bool
	err := s.pool.QueryRow(ctx, `SELECT deactivated_at IS NOT NULL FROM users WHERE id=$1`, userID).Scan(&deactivated)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, ErrNotFound
	}
	return deactivated, err
}

// UserByEmail loads a user and its primary organisation membership.
func (s *Store) UserByEmail(ctx context.Context, email string) (User, error) {
	user, err := scanUserIdentity(s.pool.QueryRow(ctx, userIdentitySelect+`
		WHERE u.email = $1
		ORDER BY m.created_at
		LIMIT 1`, strings.ToLower(email)))
	if errors.Is(err, pgx.ErrNoRows) {
		return User{}, ErrNotFound
	}
	return user, err
}

// CreateSession stores only the hashed opaque session token.
func (s *Store) CreateSession(ctx context.Context, userID uuid.UUID, tokenHash string, expires time.Time) error {
	_, err := s.pool.Exec(ctx, `
		INSERT INTO sessions (token_hash, user_id, expires_at) VALUES ($1,$2,$3)`,
		tokenHash, userID, expires)
	return err
}

// UserBySession resolves a live session and touches its last-seen timestamp
// at most once per minute to avoid write-lock contention on parallel reads.
func (s *Store) UserBySession(ctx context.Context, tokenHash string) (User, error) {
	var user User
	var lastSeen *time.Time
	err := s.pool.QueryRow(ctx, `
		SELECT `+userIdentityColumns+`,
		       s.last_seen_at
		FROM sessions s
		JOIN users u ON u.id = s.user_id
		LEFT JOIN org_members m ON m.user_id = u.id
		WHERE s.token_hash = $1 AND s.expires_at > now() AND u.deactivated_at IS NULL
		ORDER BY m.created_at LIMIT 1`, tokenHash).
		Scan(&user.ID, &user.Email, &user.Name, &user.PasswordHash, &user.CreatedAt, &user.OrgID, &user.Role, &lastSeen)
	if errors.Is(err, pgx.ErrNoRows) {
		return User{}, ErrNotFound
	}
	if err != nil {
		return User{}, err
	}
	if lastSeen == nil || time.Since(*lastSeen) > time.Minute {
		_, _ = s.pool.Exec(ctx, `
			UPDATE sessions SET last_seen_at = now()
			WHERE token_hash = $1 AND (last_seen_at IS NULL OR last_seen_at < now() - interval '60 seconds')`,
			tokenHash)
	}
	return user, nil
}

// DeleteSession revokes one session by token hash.
func (s *Store) DeleteSession(ctx context.Context, tokenHash string) error {
	_, err := s.pool.Exec(ctx, `DELETE FROM sessions WHERE token_hash = $1`, tokenHash)
	return err
}

// CreateAPIToken stores token metadata and scopes. Plaintext remains only with
// the caller.
func (s *Store) CreateAPIToken(ctx context.Context, userID uuid.UUID, name, prefix, tokenHash string, scopes []string, expires *time.Time) (APIToken, error) {
	scopeJSON, err := json.Marshal(scopes)
	if err != nil {
		return APIToken{}, err
	}
	token, err := scanAPIToken(s.pool.QueryRow(ctx, `
		INSERT INTO api_tokens (user_id, name, prefix, token_hash, scopes, expires_at)
		VALUES ($1,$2,$3,$4,$5,$6)
		RETURNING `+apiTokenColumns,
		userID, name, prefix, tokenHash, string(scopeJSON), expires))
	return token, err
}

// UserAndTokenByAPIToken resolves a live API token and touches last_used_at
// when unset or stale (>60s) to eliminate per-request row write locks.
func (s *Store) UserAndTokenByAPIToken(ctx context.Context, tokenHash string) (User, APIToken, error) {
	var user User
	var token APIToken
	err := s.pool.QueryRow(ctx, `
		SELECT `+userIdentityColumns+`,
		       tok.id, tok.user_id, tok.name, tok.prefix, tok.scopes, tok.expires_at, tok.last_used_at, tok.created_at, tok.revoked_at
		FROM api_tokens tok
		JOIN users u ON u.id = tok.user_id
		LEFT JOIN org_members m ON m.user_id = u.id
		WHERE tok.token_hash = $1 AND tok.revoked_at IS NULL
		  AND (tok.expires_at IS NULL OR tok.expires_at > now()) AND u.deactivated_at IS NULL
		ORDER BY m.created_at LIMIT 1`, tokenHash).
		Scan(&user.ID, &user.Email, &user.Name, &user.PasswordHash, &user.CreatedAt, &user.OrgID, &user.Role,
			&token.ID, &token.UserID, &token.Name, &token.Prefix, &token.Scopes, &token.ExpiresAt,
			&token.LastUsedAt, &token.CreatedAt, &token.RevokedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return User{}, APIToken{}, ErrNotFound
	}
	if err != nil {
		return User{}, APIToken{}, err
	}
	if token.LastUsedAt == nil || time.Since(*token.LastUsedAt) > time.Minute {
		var updated time.Time
		if uErr := s.pool.QueryRow(ctx, `
			UPDATE api_tokens SET last_used_at = now()
			WHERE id = $1 AND (last_used_at IS NULL OR last_used_at < now() - interval '60 seconds')
			RETURNING last_used_at`, token.ID).Scan(&updated); uErr == nil {
			token.LastUsedAt = &updated
		}
	}
	return user, token, nil
}

// ListAPITokens lists token metadata for one user, newest first.
func (s *Store) ListAPITokens(ctx context.Context, userID uuid.UUID) ([]APIToken, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT `+apiTokenColumns+`
		FROM api_tokens
		WHERE user_id = $1
		ORDER BY created_at DESC`, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	tokens := []APIToken{}
	for rows.Next() {
		token, err := scanAPIToken(rows)
		if err != nil {
			return nil, err
		}
		tokens = append(tokens, token)
	}
	return tokens, rows.Err()
}

// RevokeAPIToken marks one user-owned token revoked.
func (s *Store) RevokeAPIToken(ctx context.Context, userID, id uuid.UUID) error {
	tag, err := s.pool.Exec(ctx, `
		UPDATE api_tokens SET revoked_at = now()
		WHERE id = $1 AND user_id = $2 AND revoked_at IS NULL`, id, userID)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}
