package store

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// ProjectListOptions controls whether hidden, disabled, or removed projects are
// included when listing an organization's repositories.
type ProjectListOptions struct {
	IncludeHidden   bool
	IncludeDisabled bool
	IncludeRemoved  bool
}

// ProjectPatch describes mutable lifecycle fields on a project.
type ProjectPatch struct {
	Hidden        *bool
	Status        *string
	DefaultBranch *string
}

// ProjectSyncExclusion blocks provider sync and push webhooks from re-importing
// a deleted or excluded repository, even when "All repositories" is selected on
// the provider installation.
type ProjectSyncExclusion struct {
	ID             uuid.UUID  `json:"id"`
	OrgID          uuid.UUID  `json:"org_id"`
	ConnectionID   *uuid.UUID `json:"connection_id,omitempty"`
	Provider       string     `json:"provider"`
	InstanceKey    string     `json:"instance_key"`
	ExternalRepoID string     `json:"external_repo_id"`
	RepoFullName   string     `json:"repo_full_name"`
	Reason         string     `json:"reason"`
	ExcludedBy     *uuid.UUID `json:"excluded_by,omitempty"`
	CreatedAt      time.Time  `json:"created_at"`
}

const projectSyncExclusionCols = `id, org_id, connection_id, provider, instance_key, external_repo_id, repo_full_name, reason, excluded_by, created_at`

func scanProjectSyncExclusion(row interface{ Scan(...any) error }) (ProjectSyncExclusion, error) {
	var e ProjectSyncExclusion
	err := row.Scan(&e.ID, &e.OrgID, &e.ConnectionID, &e.Provider, &e.InstanceKey, &e.ExternalRepoID, &e.RepoFullName, &e.Reason, &e.ExcludedBy, &e.CreatedAt)
	return e, err
}

// UpdateConnectionSettings updates mutable sync preferences on a connection.
func (s *Store) UpdateConnectionSettings(ctx context.Context, orgID, id uuid.UUID, skipArchived bool) (Connection, error) {
	c, err := scanConnection(s.pool.QueryRow(ctx, `
		UPDATE connections
		SET skip_archived_repos=$3, updated_at=now()
		WHERE org_id=$1 AND id=$2
		RETURNING `+connectionColumns, orgID, id, skipArchived))
	if errors.Is(err, pgx.ErrNoRows) {
		return Connection{}, ErrNotFound
	}
	return c, err
}

// ProjectsFiltered lists projects scoped to orgID and the viewer attached via
// WithProjectViewer, filtered by lifecycle visibility options.
func (s *Store) ProjectsFiltered(ctx context.Context, orgID uuid.UUID, opts ProjectListOptions) ([]Project, error) {
	statuses := []string{"active"}
	if opts.IncludeDisabled {
		statuses = append(statuses, "disabled")
	}
	if opts.IncludeRemoved {
		statuses = append(statuses, "removed")
	}
	args := []any{orgID, statuses}
	where := "projects.org_id = $1 AND projects.status = ANY($2)"
	if !opts.IncludeHidden {
		where += " AND NOT projects.hidden"
	}
	where, args = appendProjectVisibilityFilter(ctx, "$1", "projects.id", where, args)
	rows, err := s.pool.Query(ctx, `
		SELECT `+projectCols+`
		FROM projects
		WHERE `+where+`
		ORDER BY repo_full_name`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Project{}
	for rows.Next() {
		p, scanErr := scanProject(rows)
		if scanErr != nil {
			return nil, scanErr
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

// UpdateProject applies lifecycle updates (hide/unhide, disable/enable, or
// default_branch change) without altering provider sync metadata.
func (s *Store) UpdateProject(ctx context.Context, orgID, projectID, actorID uuid.UUID, patch ProjectPatch) (Project, error) {
	sets := []string{"updated_at = now()"}
	args := []any{orgID, projectID}
	var actor any
	if actorID != uuid.Nil {
		actor = actorID
	}

	if patch.Hidden != nil {
		args = append(args, *patch.Hidden)
		pos := len(args)
		sets = append(sets, fmt.Sprintf("hidden = $%d", pos))
		if *patch.Hidden {
			args = append(args, actor)
			sets = append(sets, fmt.Sprintf("hidden_at = now(), hidden_by = $%d", len(args)))
		} else {
			sets = append(sets, "hidden_at = NULL, hidden_by = NULL")
		}
	}

	if patch.Status != nil {
		st := strings.ToLower(strings.TrimSpace(*patch.Status))
		if st != "active" && st != "disabled" {
			return Project{}, fmt.Errorf("invalid project status %q: must be active or disabled", st)
		}
		args = append(args, st)
		pos := len(args)
		sets = append(sets, fmt.Sprintf("status = $%d", pos))
		if st == "disabled" {
			args = append(args, actor)
			sets = append(sets, fmt.Sprintf("disabled_at = now(), disabled_by = $%d", len(args)))
		} else {
			sets = append(sets, "disabled_at = NULL, disabled_by = NULL")
		}
	}

	if patch.DefaultBranch != nil {
		branch := strings.TrimSpace(*patch.DefaultBranch)
		if branch == "" {
			return Project{}, fmt.Errorf("default_branch cannot be empty")
		}
		args = append(args, branch)
		sets = append(sets, fmt.Sprintf("default_branch = $%d", len(args)))
	}

	p, err := scanProject(s.pool.QueryRow(ctx, `
		UPDATE projects
		SET `+strings.Join(sets, ", ")+`
		WHERE org_id = $1 AND id = $2
		RETURNING `+projectCols, args...))
	if errors.Is(err, pgx.ErrNoRows) {
		return Project{}, ErrNotFound
	}
	return p, err
}

func upsertProjectSyncExclusionTx(ctx context.Context, tx pgx.Tx, orgID, actorID uuid.UUID, input ProjectSyncExclusion) (ProjectSyncExclusion, error) {
	provider := strings.ToLower(strings.TrimSpace(input.Provider))
	if provider == "" {
		provider = "github"
	}
	instanceKey := strings.ToLower(strings.TrimSpace(input.InstanceKey))
	if instanceKey == "" {
		instanceKey = InstanceKeyForConnection(provider, "")
	}
	repoFullName := strings.TrimSpace(input.RepoFullName)
	externalRepoID := strings.TrimSpace(input.ExternalRepoID)
	reason := strings.TrimSpace(input.Reason)
	if len(reason) > 300 {
		reason = reason[:300]
	}
	var actor any
	if actorID != uuid.Nil {
		actor = actorID
	}

	// Match existing exclusion by external_repo_id or case-insensitive repo_full_name
	// so renames and duplicate exclusions collapse cleanly without unique-index errors.
	var existingID uuid.UUID
	var err error
	if externalRepoID != "" {
		err = tx.QueryRow(ctx, `
			SELECT id FROM project_sync_exclusions
			WHERE org_id = $1 AND provider = $2 AND instance_key = $3
				AND (external_repo_id = $4 OR lower(repo_full_name) = lower($5))
			ORDER BY (external_repo_id = $4) DESC
			LIMIT 1 FOR UPDATE`,
			orgID, provider, instanceKey, externalRepoID, repoFullName).Scan(&existingID)
	} else {
		err = tx.QueryRow(ctx, `
			SELECT id FROM project_sync_exclusions
			WHERE org_id = $1 AND provider = $2 AND instance_key = $3
				AND lower(repo_full_name) = lower($4)
			LIMIT 1 FOR UPDATE`,
			orgID, provider, instanceKey, repoFullName).Scan(&existingID)
	}
	if err == nil {
		return scanProjectSyncExclusion(tx.QueryRow(ctx, `
			UPDATE project_sync_exclusions
			SET connection_id = COALESCE($2, connection_id),
				external_repo_id = CASE WHEN $3 <> '' THEN $3 ELSE external_repo_id END,
				repo_full_name = $4,
				reason = CASE WHEN $5 <> '' THEN $5 ELSE reason END,
				excluded_by = COALESCE($6, excluded_by)
			WHERE id = $1
			RETURNING `+projectSyncExclusionCols,
			existingID, input.ConnectionID, externalRepoID, repoFullName, reason, actor))
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return ProjectSyncExclusion{}, err
	}

	return scanProjectSyncExclusion(tx.QueryRow(ctx, `
		INSERT INTO project_sync_exclusions (org_id, connection_id, provider, instance_key, external_repo_id, repo_full_name, reason, excluded_by)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
		RETURNING `+projectSyncExclusionCols,
		orgID, input.ConnectionID, provider, instanceKey, externalRepoID, repoFullName, reason, actor))
}

// DeleteProject removes a project permanently and optionally records a sync
// exclusion in the same transaction so provider sync won't re-import it.
func (s *Store) DeleteProject(ctx context.Context, orgID, projectID, actorID uuid.UUID, blockResync bool, reason string) (*ProjectSyncExclusion, error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	p, err := scanProject(tx.QueryRow(ctx, `
		SELECT `+projectCols+` FROM projects WHERE org_id = $1 AND id = $2 FOR UPDATE`, orgID, projectID))
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}

	var excl *ProjectSyncExclusion
	if blockResync && p.Provider != "" && p.RepoFullName != "" {
		created, exErr := upsertProjectSyncExclusionTx(ctx, tx, orgID, actorID, ProjectSyncExclusion{
			ConnectionID:   p.ConnectionID,
			Provider:       p.Provider,
			InstanceKey:    p.InstanceKey,
			ExternalRepoID: p.ExternalRepoID,
			RepoFullName:   p.RepoFullName,
			Reason:         reason,
		})
		if exErr != nil {
			return nil, exErr
		}
		excl = &created
	}

	if _, err := tx.Exec(ctx, `DELETE FROM projects WHERE org_id = $1 AND id = $2`, orgID, projectID); err != nil {
		return nil, err
	}
	if err := tx.Commit(ctx); err != nil {
		return nil, err
	}
	return excl, nil
}

// ProjectSyncExclusions lists all sync exclusions configured for an org.
func (s *Store) ProjectSyncExclusions(ctx context.Context, orgID uuid.UUID) ([]ProjectSyncExclusion, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT `+projectSyncExclusionCols+`
		FROM project_sync_exclusions
		WHERE org_id = $1
		ORDER BY created_at DESC, lower(repo_full_name) ASC`, orgID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []ProjectSyncExclusion{}
	for rows.Next() {
		e, scanErr := scanProjectSyncExclusion(rows)
		if scanErr != nil {
			return nil, scanErr
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

// CreateProjectSyncExclusion records or updates a sync exclusion and optionally
// deletes any matching tracked project in the same transaction.
func (s *Store) CreateProjectSyncExclusion(ctx context.Context, orgID, actorID uuid.UUID, input ProjectSyncExclusion, deleteExisting bool) (ProjectSyncExclusion, bool, error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return ProjectSyncExclusion{}, false, err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	provider := strings.ToLower(strings.TrimSpace(input.Provider))
	if provider == "" {
		provider = "github"
	}
	instanceKey := strings.ToLower(strings.TrimSpace(input.InstanceKey))
	if instanceKey == "" {
		instanceKey = InstanceKeyForConnection(provider, "")
	}
	input.Provider = provider
	input.InstanceKey = instanceKey

	deleted := false
	if deleteExisting {
		var proj Project
		pErr := tx.QueryRow(ctx, `
			SELECT id, connection_id, external_repo_id, repo_full_name
			FROM projects
			WHERE org_id = $1 AND provider = $2 AND (instance_key = $3 OR instance_key = '')
				AND (
					($4 <> '' AND external_repo_id = $4)
					OR lower(repo_full_name) = lower($5)
				)
			LIMIT 1 FOR UPDATE`,
			orgID, provider, instanceKey, strings.TrimSpace(input.ExternalRepoID), strings.TrimSpace(input.RepoFullName)).
			Scan(&proj.ID, &proj.ConnectionID, &proj.ExternalRepoID, &proj.RepoFullName)
		if pErr == nil {
			if input.ConnectionID == nil {
				input.ConnectionID = proj.ConnectionID
			}
			if input.ExternalRepoID == "" {
				input.ExternalRepoID = proj.ExternalRepoID
			}
			if _, err := tx.Exec(ctx, `DELETE FROM projects WHERE org_id = $1 AND id = $2`, orgID, proj.ID); err != nil {
				return ProjectSyncExclusion{}, false, err
			}
			deleted = true
		} else if !errors.Is(pErr, pgx.ErrNoRows) {
			return ProjectSyncExclusion{}, false, pErr
		}
	}

	excl, err := upsertProjectSyncExclusionTx(ctx, tx, orgID, actorID, input)
	if err != nil {
		return ProjectSyncExclusion{}, false, err
	}
	if err := tx.Commit(ctx); err != nil {
		return ProjectSyncExclusion{}, false, err
	}
	return excl, deleted, nil
}

// DeleteProjectSyncExclusion removes an exclusion and returns the deleted row.
func (s *Store) DeleteProjectSyncExclusion(ctx context.Context, orgID, id uuid.UUID) (ProjectSyncExclusion, error) {
	excl, err := scanProjectSyncExclusion(s.pool.QueryRow(ctx, `
		DELETE FROM project_sync_exclusions
		WHERE org_id = $1 AND id = $2
		RETURNING `+projectSyncExclusionCols, orgID, id))
	if errors.Is(err, pgx.ErrNoRows) {
		return ProjectSyncExclusion{}, ErrNotFound
	}
	return excl, err
}

// ExcludedProjectKeysForOrg returns external repo IDs and lowercased repo full
// names excluded from sync for the given org, provider, and instance key.
func (s *Store) ExcludedProjectKeysForOrg(ctx context.Context, orgID uuid.UUID, provider, instanceKey string) (map[string]bool, map[string]bool, error) {
	provider = strings.ToLower(strings.TrimSpace(provider))
	if provider == "" {
		provider = "github"
	}
	instanceKey = strings.ToLower(strings.TrimSpace(instanceKey))
	rows, err := s.pool.Query(ctx, `
		SELECT external_repo_id, repo_full_name
		FROM project_sync_exclusions
		WHERE org_id = $1 AND provider = $2 AND (instance_key = $3 OR instance_key = '')`,
		orgID, provider, instanceKey)
	if err != nil {
		return nil, nil, err
	}
	defer rows.Close()
	byExtID := map[string]bool{}
	byLowerName := map[string]bool{}
	for rows.Next() {
		var extID, name string
		if err := rows.Scan(&extID, &name); err != nil {
			return nil, nil, err
		}
		if extID = strings.TrimSpace(extID); extID != "" {
			byExtID[extID] = true
		}
		if name = strings.ToLower(strings.TrimSpace(name)); name != "" {
			byLowerName[name] = true
		}
	}
	return byExtID, byLowerName, rows.Err()
}

// IsProjectSyncExcluded reports whether a repository is blocked from sync.
func (s *Store) IsProjectSyncExcluded(ctx context.Context, orgID uuid.UUID, provider, instanceKey, externalRepoID, repoFullName string) (bool, error) {
	provider = strings.ToLower(strings.TrimSpace(provider))
	if provider == "" {
		provider = "github"
	}
	instanceKey = strings.ToLower(strings.TrimSpace(instanceKey))
	externalRepoID = strings.TrimSpace(externalRepoID)
	repoFullName = strings.ToLower(strings.TrimSpace(repoFullName))
	var exists bool
	err := s.pool.QueryRow(ctx, `
		SELECT EXISTS (
			SELECT 1 FROM project_sync_exclusions
			WHERE org_id = $1 AND provider = $2 AND (instance_key = $3 OR instance_key = '')
				AND (
					($4 <> '' AND external_repo_id = $4)
					OR ($5 <> '' AND lower(repo_full_name) = $5)
				)
		)`, orgID, provider, instanceKey, externalRepoID, repoFullName).Scan(&exists)
	return exists, err
}

// ProjectExistsForSync reports whether a matching project row already exists in
// the org (used so skip_archived_repos skips only newly discovered archived repos).
func (s *Store) ProjectExistsForSync(ctx context.Context, orgID uuid.UUID, provider, instanceKey, externalRepoID, repoFullName string) (bool, error) {
	provider = strings.ToLower(strings.TrimSpace(provider))
	if provider == "" {
		provider = "github"
	}
	instanceKey = strings.ToLower(strings.TrimSpace(instanceKey))
	externalRepoID = strings.TrimSpace(externalRepoID)
	repoFullName = strings.ToLower(strings.TrimSpace(repoFullName))
	var exists bool
	err := s.pool.QueryRow(ctx, `
		SELECT EXISTS (
			SELECT 1 FROM projects
			WHERE org_id = $1 AND provider = $2 AND (instance_key = $3 OR instance_key = '')
				AND (
					($4 <> '' AND external_repo_id = $4)
					OR ($5 <> '' AND lower(repo_full_name) = $5)
				)
		)`, orgID, provider, instanceKey, externalRepoID, repoFullName).Scan(&exists)
	return exists, err
}
