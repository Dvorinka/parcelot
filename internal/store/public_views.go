package store

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// Public view scopes. A project view covers one project; a repository view
// covers every project with the same repo path; a github account view covers
// every project linked to that GitHub connection account.
const (
	PublicScopeProject       = "project"
	PublicScopeRepository    = "repository"
	PublicScopeGitHubAccount = "github_account"
)

// PublicViewSections are the opt-in content sections a public view may show.
var PublicViewSections = []string{"verdict", "pull_request", "evidence", "repository", "history"}

// PublicView is an explicitly enabled, unauthenticated share of gate results.
type PublicView struct {
	ID           uuid.UUID  `json:"id"`
	OrgID        uuid.UUID  `json:"org_id"`
	Scope        string     `json:"scope"`
	ScopeKey     string     `json:"scope_key"`
	ProjectID    *uuid.UUID `json:"project_id,omitempty"`
	RepoFullName string     `json:"repo_full_name,omitempty"`
	AccountLogin string     `json:"account_login,omitempty"`
	PublicID     string     `json:"public_id"`
	Enabled      bool       `json:"enabled"`
	Title        string     `json:"title"`
	Subtitle     string     `json:"subtitle"`
	Sections     []string   `json:"sections"`
	ExpiresAt    *time.Time `json:"expires_at,omitempty"`
	CreatedBy    *uuid.UUID `json:"created_by,omitempty"`
	CreatedAt    time.Time  `json:"created_at"`
	UpdatedAt    time.Time  `json:"updated_at"`
}

// Active reports whether the view currently grants public access.
func (v PublicView) Active(now time.Time) bool {
	return v.Enabled && (v.ExpiresAt == nil || v.ExpiresAt.After(now))
}

// HasSection reports whether a content section is visible in this view.
func (v PublicView) HasSection(section string) bool {
	for _, s := range v.Sections {
		if s == section {
			return true
		}
	}
	return false
}

const publicViewCols = `id, org_id, scope, scope_key, project_id, repo_full_name, account_login,
	public_id, enabled, title, subtitle, sections, expires_at, created_by, created_at, updated_at`

func scanPublicView(row interface{ Scan(...any) error }) (PublicView, error) {
	var v PublicView
	var sectionsRaw []byte
	err := row.Scan(&v.ID, &v.OrgID, &v.Scope, &v.ScopeKey, &v.ProjectID, &v.RepoFullName,
		&v.AccountLogin, &v.PublicID, &v.Enabled, &v.Title, &v.Subtitle, &sectionsRaw,
		&v.ExpiresAt, &v.CreatedBy, &v.CreatedAt, &v.UpdatedAt)
	if err != nil {
		return PublicView{}, err
	}
	if len(sectionsRaw) > 0 {
		_ = json.Unmarshal(sectionsRaw, &v.Sections)
	}
	if len(v.Sections) == 0 {
		v.Sections = append([]string(nil), PublicViewSections...)
	}
	return v, nil
}

// NormalizePublicViewSections validates and de-duplicates section ids in a
// stable order. Unknown sections are rejected.
func NormalizePublicViewSections(raw []string) ([]string, bool) {
	if len(raw) == 0 {
		return append([]string(nil), PublicViewSections...), true
	}
	allowed := map[string]bool{}
	for _, s := range PublicViewSections {
		allowed[s] = true
	}
	seen := map[string]bool{}
	for _, s := range raw {
		s = strings.ToLower(strings.TrimSpace(s))
		if !allowed[s] {
			return nil, false
		}
		seen[s] = true
	}
	// Verdict metadata is the core of a public gate view and is always shown.
	seen["verdict"] = true
	out := make([]string, 0, len(seen))
	for _, s := range PublicViewSections {
		if seen[s] {
			out = append(out, s)
		}
	}
	return out, true
}

func generatePublicViewID() (string, error) {
	buf := make([]byte, 16)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return hex.EncodeToString(buf), nil
}

// PublicViewByPublicID resolves an unauthenticated share token.
func (s *Store) PublicViewByPublicID(ctx context.Context, publicID string) (PublicView, error) {
	v, err := scanPublicView(s.pool.QueryRow(ctx, `SELECT `+publicViewCols+` FROM public_views WHERE public_id=$1`, strings.TrimSpace(publicID)))
	if errors.Is(err, pgx.ErrNoRows) {
		return PublicView{}, ErrNotFound
	}
	return v, err
}

// PublicViewByID loads an org-scoped public view.
func (s *Store) PublicViewByID(ctx context.Context, orgID, id uuid.UUID) (PublicView, error) {
	v, err := scanPublicView(s.pool.QueryRow(ctx, `SELECT `+publicViewCols+` FROM public_views WHERE org_id=$1 AND id=$2`, orgID, id))
	if errors.Is(err, pgx.ErrNoRows) {
		return PublicView{}, ErrNotFound
	}
	return v, err
}

// PublicViewByScope loads one org-scoped view by its scope target.
func (s *Store) PublicViewByScope(ctx context.Context, orgID uuid.UUID, scope, scopeKey string) (PublicView, error) {
	v, err := scanPublicView(s.pool.QueryRow(ctx, `SELECT `+publicViewCols+` FROM public_views WHERE org_id=$1 AND scope=$2 AND scope_key=$3`,
		orgID, scope, scopeKey))
	if errors.Is(err, pgx.ErrNoRows) {
		return PublicView{}, ErrNotFound
	}
	return v, err
}

// ListPublicViews returns all configured views for an org.
func (s *Store) ListPublicViews(ctx context.Context, orgID uuid.UUID) ([]PublicView, error) {
	rows, err := s.pool.Query(ctx, `SELECT `+publicViewCols+` FROM public_views WHERE org_id=$1 ORDER BY updated_at DESC, scope, scope_key`, orgID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []PublicView{}
	for rows.Next() {
		v, err := scanPublicView(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, rows.Err()
}

// CreatePublicView creates a new view; public_id is unguessable and stable
// across updates so existing links keep working while disabled or expired.
func (s *Store) CreatePublicView(ctx context.Context, v PublicView) (PublicView, error) {
	publicID, err := generatePublicViewID()
	if err != nil {
		return PublicView{}, err
	}
	sections := v.Sections
	if len(sections) == 0 {
		sections = append([]string(nil), PublicViewSections...)
	}
	raw, _ := json.Marshal(sections)
	out, err := scanPublicView(s.pool.QueryRow(ctx, `
		INSERT INTO public_views (org_id, scope, scope_key, project_id, repo_full_name, account_login,
			public_id, enabled, title, subtitle, sections, expires_at, created_by)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13)
		RETURNING `+publicViewCols,
		v.OrgID, v.Scope, v.ScopeKey, v.ProjectID, v.RepoFullName, v.AccountLogin,
		publicID, v.Enabled, v.Title, v.Subtitle, string(raw), v.ExpiresAt, v.CreatedBy))
	return out, err
}

// UpdatePublicView updates the customizable fields of one org-scoped view.
func (s *Store) UpdatePublicView(ctx context.Context, orgID, id uuid.UUID, enabled bool, title, subtitle string, sections []string, expiresAt *time.Time) (PublicView, error) {
	if len(sections) == 0 {
		sections = append([]string(nil), PublicViewSections...)
	}
	raw, _ := json.Marshal(sections)
	out, err := scanPublicView(s.pool.QueryRow(ctx, `
		UPDATE public_views SET enabled=$3, title=$4, subtitle=$5, sections=$6, expires_at=$7, updated_at=now()
		WHERE org_id=$1 AND id=$2 RETURNING `+publicViewCols,
		orgID, id, enabled, title, subtitle, string(raw), expiresAt))
	if errors.Is(err, pgx.ErrNoRows) {
		return PublicView{}, ErrNotFound
	}
	return out, err
}

// DeletePublicView removes one org-scoped view, revoking its public URL.
func (s *Store) DeletePublicView(ctx context.Context, orgID, id uuid.UUID) error {
	tag, err := s.pool.Exec(ctx, `DELETE FROM public_views WHERE org_id=$1 AND id=$2`, orgID, id)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

// ProjectsForPublicView resolves the active projects covered by a view.
func (s *Store) ProjectsForPublicView(ctx context.Context, orgID uuid.UUID, v PublicView) ([]Project, error) {
	switch v.Scope {
	case PublicScopeProject:
		if v.ProjectID == nil {
			return []Project{}, nil
		}
		p, err := scanProject(s.pool.QueryRow(ctx, `SELECT `+projectCols+` FROM projects WHERE org_id=$1 AND id=$2 AND status='active' AND NOT hidden`, orgID, *v.ProjectID))
		if errors.Is(err, pgx.ErrNoRows) {
			return []Project{}, nil
		}
		if err != nil {
			return nil, err
		}
		return []Project{p}, nil
	case PublicScopeRepository:
		return s.ProjectsByRepoName(ctx, orgID, v.RepoFullName)
	case PublicScopeGitHubAccount:
		rows, err := s.pool.Query(ctx, `
			SELECT `+projectCols+` FROM projects p
			WHERE p.org_id=$1 AND p.status='active' AND NOT p.hidden AND lower(p.provider)='github'
				AND (
					EXISTS (
						SELECT 1 FROM connections c
						WHERE c.org_id=p.org_id AND lower(c.provider)='github'
							AND lower(c.account_login)=lower($2)
							AND p.connection_id = c.id
					)
					OR (
						p.connection_id IS NULL
						AND lower(split_part(p.repo_full_name, '/', 1)) = lower($2)
					)
				)
			ORDER BY p.repo_full_name`, orgID, v.AccountLogin)
		if err != nil {
			return nil, err
		}
		defer rows.Close()
		out := []Project{}
		for rows.Next() {
			p, err := scanProject(rows)
			if err != nil {
				return nil, err
			}
			out = append(out, p)
		}
		return out, rows.Err()
	default:
		return []Project{}, nil
	}
}

// EnabledPublicViewForProject returns the active public view that covers a
// project, if one exists. Project-specific views win over repository/account
// scope when more than one is enabled.
func (s *Store) EnabledPublicViewForProject(ctx context.Context, orgID uuid.UUID, project Project) (PublicView, error) {
	var connectionID *uuid.UUID
	if project.ConnectionID != nil {
		connectionID = project.ConnectionID
	}
	owner := strings.SplitN(project.RepoFullName, "/", 2)[0]
	v, err := scanPublicView(s.pool.QueryRow(ctx, `
		SELECT `+publicViewCols+` FROM public_views pv
		WHERE pv.org_id=$1 AND pv.enabled
			AND (pv.expires_at IS NULL OR pv.expires_at > now())
			AND (
				(pv.scope='project' AND pv.project_id=$2)
				OR (pv.scope='repository' AND lower(pv.repo_full_name)=lower($3))
				OR (pv.scope='github_account' AND (
					EXISTS (
						SELECT 1 FROM connections c
						WHERE c.org_id=pv.org_id AND c.id=$4::uuid AND lower(c.provider)='github'
							AND lower(c.account_login)=lower(pv.account_login)
					)
					OR lower(pv.account_login)=lower($5)
				))
			)
		ORDER BY CASE pv.scope WHEN 'project' THEN 0 WHEN 'repository' THEN 1 ELSE 2 END, pv.updated_at DESC
		LIMIT 1`, orgID, project.ID, project.RepoFullName, connectionID, owner))
	if errors.Is(err, pgx.ErrNoRows) {
		return PublicView{}, ErrNotFound
	}
	return v, err
}
