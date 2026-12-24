package store

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/dvorinka/parcelot/internal/ownership"
)

// ProjectCodeowners is the parsed CODEOWNERS record captured for one project.
type ProjectCodeowners struct {
	ProjectID  uuid.UUID        `json:"project_id"`
	OrgID      uuid.UUID        `json:"org_id"`
	SourcePath string           `json:"source_path"`
	CommitSHA  string           `json:"commit_sha"`
	Rules      []ownership.Rule `json:"rules"`
	UpdatedAt  time.Time        `json:"updated_at"`
}

// UpsertProjectCodeowners stores the latest parsed CODEOWNERS rules for a project.
func (s *Store) UpsertProjectCodeowners(ctx context.Context, orgID, projectID uuid.UUID, sourcePath, commitSHA string, rules []ownership.Rule) error {
	if rules == nil {
		rules = []ownership.Rule{}
	}
	raw, err := json.Marshal(rules)
	if err != nil {
		return err
	}
	_, err = s.pool.Exec(ctx, `
		INSERT INTO project_codeowners (project_id, org_id, source_path, commit_sha, rules, updated_at)
		VALUES ($1,$2,$3,$4,$5::jsonb,now())
		ON CONFLICT (project_id) DO UPDATE SET
			org_id=EXCLUDED.org_id, source_path=EXCLUDED.source_path, commit_sha=EXCLUDED.commit_sha,
			rules=EXCLUDED.rules, updated_at=now()`,
		projectID, orgID, sourcePath, commitSHA, raw)
	return err
}

// ProjectCodeowners returns a project's stored CODEOWNERS rules. A project
// without a stored record returns an empty rule set and no error.
func (s *Store) ProjectCodeowners(ctx context.Context, orgID, projectID uuid.UUID) (ProjectCodeowners, error) {
	var out ProjectCodeowners
	var raw []byte
	err := s.pool.QueryRow(ctx, `
		SELECT project_id, org_id, source_path, commit_sha, rules, updated_at
		FROM project_codeowners WHERE org_id=$1 AND project_id=$2`, orgID, projectID).Scan(
		&out.ProjectID, &out.OrgID, &out.SourcePath, &out.CommitSHA, &raw, &out.UpdatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return ProjectCodeowners{ProjectID: projectID, OrgID: orgID, Rules: []ownership.Rule{}}, nil
	}
	if err != nil {
		return ProjectCodeowners{}, err
	}
	if err := json.Unmarshal(raw, &out.Rules); err != nil {
		return ProjectCodeowners{}, err
	}
	if out.Rules == nil {
		out.Rules = []ownership.Rule{}
	}
	return out, nil
}

// AllProjectCodeowners returns every stored CODEOWNERS record for an org.
func (s *Store) AllProjectCodeowners(ctx context.Context, orgID uuid.UUID) (map[uuid.UUID]ProjectCodeowners, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT project_id, org_id, source_path, commit_sha, rules, updated_at
		FROM project_codeowners WHERE org_id=$1`, orgID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[uuid.UUID]ProjectCodeowners{}
	for rows.Next() {
		var rec ProjectCodeowners
		var raw []byte
		if err := rows.Scan(&rec.ProjectID, &rec.OrgID, &rec.SourcePath, &rec.CommitSHA, &raw, &rec.UpdatedAt); err != nil {
			return nil, err
		}
		if err := json.Unmarshal(raw, &rec.Rules); err != nil {
			return nil, err
		}
		if rec.Rules == nil {
			rec.Rules = []ownership.Rule{}
		}
		out[rec.ProjectID] = rec
	}
	return out, rows.Err()
}

func (s *Store) projectRepoFullNames(ctx context.Context, orgID uuid.UUID) (map[uuid.UUID]string, error) {
	rows, err := s.pool.Query(ctx, `SELECT id, repo_full_name FROM projects WHERE org_id=$1`, orgID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[uuid.UUID]string{}
	for rows.Next() {
		var id uuid.UUID
		var name string
		if err := rows.Scan(&id, &name); err != nil {
			return nil, err
		}
		out[id] = name
	}
	return out, rows.Err()
}

// OwnerResolver maps a finding's project and source path to a CODEOWNERS owner,
// falling back to the repository namespace owner when no rule matches.
type OwnerResolver struct {
	codeowners map[uuid.UUID]ProjectCodeowners
	repos      map[uuid.UUID]string
}

func (s *Store) NewOwnerResolver(ctx context.Context, orgID uuid.UUID) (*OwnerResolver, error) {
	codeowners, err := s.AllProjectCodeowners(ctx, orgID)
	if err != nil {
		return nil, err
	}
	repos, err := s.projectRepoFullNames(ctx, orgID)
	if err != nil {
		return nil, err
	}
	return &OwnerResolver{codeowners: codeowners, repos: repos}, nil
}

// Owner returns the display owner for a project path.
func (r *OwnerResolver) Owner(projectID uuid.UUID, sourcePath string) string {
	if r == nil {
		return "unowned"
	}
	rec := r.codeowners[projectID]
	fallback := ownership.FallbackOwner(r.repos[projectID])
	return ownership.OwnerForPath(rec.Rules, sourcePath, fallback)
}

// Owners returns all matching owner tokens for a project path.
func (r *OwnerResolver) Owners(projectID uuid.UUID, sourcePath string) []string {
	if r == nil {
		return []string{"unowned"}
	}
	rec := r.codeowners[projectID]
	fallback := ownership.FallbackOwner(r.repos[projectID])
	return ownership.OwnersForPath(rec.Rules, sourcePath, fallback)
}
