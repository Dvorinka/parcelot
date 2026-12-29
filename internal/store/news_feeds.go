package store

import (
	"context"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// IntelligenceNewsFeed is one organization-managed security-news source. Its
// synchronized items and match counts live in intelligence_sources/items.
type IntelligenceNewsFeed struct {
	ID        uuid.UUID  `json:"id"`
	OrgID     uuid.UUID  `json:"org_id"`
	Key       string     `json:"key"`
	Name      string     `json:"name"`
	FeedURL   string     `json:"feed_url"`
	SiteURL   string     `json:"site_url"`
	Enabled   bool       `json:"enabled"`
	CreatedBy *uuid.UUID `json:"created_by"`
	CreatedAt time.Time  `json:"created_at"`
	UpdatedAt time.Time  `json:"updated_at"`
}

const intelligenceNewsFeedCols = `id, org_id, key, name, feed_url, site_url, enabled, created_by, created_at, updated_at`

func scanIntelligenceNewsFeed(row interface{ Scan(...any) error }) (IntelligenceNewsFeed, error) {
	var f IntelligenceNewsFeed
	err := row.Scan(&f.ID, &f.OrgID, &f.Key, &f.Name, &f.FeedURL, &f.SiteURL, &f.Enabled, &f.CreatedBy, &f.CreatedAt, &f.UpdatedAt)
	return f, err
}

func (s *Store) CreateIntelligenceNewsFeed(ctx context.Context, feed IntelligenceNewsFeed) (IntelligenceNewsFeed, error) {
	out, err := scanIntelligenceNewsFeed(s.pool.QueryRow(ctx, `
		INSERT INTO intelligence_news_feeds (org_id, key, name, feed_url, site_url, enabled, created_by)
		VALUES ($1,$2,$3,$4,$5,$6,$7) RETURNING `+intelligenceNewsFeedCols,
		feed.OrgID, feed.Key, feed.Name, feed.FeedURL, feed.SiteURL, feed.Enabled, feed.CreatedBy))
	if isUniqueViolation(err) {
		return IntelligenceNewsFeed{}, ErrExists
	}
	return out, err
}

func (s *Store) IntelligenceNewsFeeds(ctx context.Context, orgID uuid.UUID) ([]IntelligenceNewsFeed, error) {
	rows, err := s.pool.Query(ctx, `SELECT `+intelligenceNewsFeedCols+` FROM intelligence_news_feeds WHERE org_id=$1 ORDER BY created_at, id`, orgID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []IntelligenceNewsFeed{}
	for rows.Next() {
		f, err := scanIntelligenceNewsFeed(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, f)
	}
	return out, rows.Err()
}

func (s *Store) IntelligenceNewsFeedByID(ctx context.Context, orgID, id uuid.UUID) (IntelligenceNewsFeed, error) {
	f, err := scanIntelligenceNewsFeed(s.pool.QueryRow(ctx, `SELECT `+intelligenceNewsFeedCols+` FROM intelligence_news_feeds WHERE org_id=$1 AND id=$2`, orgID, id))
	if errors.Is(err, pgx.ErrNoRows) {
		return IntelligenceNewsFeed{}, ErrNotFound
	}
	return f, err
}

func (s *Store) IntelligenceNewsFeedByKey(ctx context.Context, orgID uuid.UUID, key string) (IntelligenceNewsFeed, error) {
	f, err := scanIntelligenceNewsFeed(s.pool.QueryRow(ctx, `SELECT `+intelligenceNewsFeedCols+` FROM intelligence_news_feeds WHERE org_id=$1 AND key=$2`, orgID, key))
	if errors.Is(err, pgx.ErrNoRows) {
		return IntelligenceNewsFeed{}, ErrNotFound
	}
	return f, err
}

func (s *Store) IntelligenceNewsFeedByURL(ctx context.Context, orgID uuid.UUID, feedURL string) (IntelligenceNewsFeed, error) {
	f, err := scanIntelligenceNewsFeed(s.pool.QueryRow(ctx, `SELECT `+intelligenceNewsFeedCols+` FROM intelligence_news_feeds WHERE org_id=$1 AND feed_url=$2`, orgID, feedURL))
	if errors.Is(err, pgx.ErrNoRows) {
		return IntelligenceNewsFeed{}, ErrNotFound
	}
	return f, err
}

// IntelligenceNewsFeedUpdate contains the full post-update editable fields.
type IntelligenceNewsFeedUpdate struct {
	Name    string
	FeedURL string
	SiteURL string
	Enabled bool
}

func (s *Store) UpdateIntelligenceNewsFeed(ctx context.Context, orgID, id uuid.UUID, update IntelligenceNewsFeedUpdate) (IntelligenceNewsFeed, error) {
	out, err := scanIntelligenceNewsFeed(s.pool.QueryRow(ctx, `
		UPDATE intelligence_news_feeds
		SET name=$3, feed_url=$4, site_url=$5, enabled=$6, updated_at=now()
		WHERE org_id=$1 AND id=$2 RETURNING `+intelligenceNewsFeedCols,
		orgID, id, update.Name, update.FeedURL, update.SiteURL, update.Enabled))
	if errors.Is(err, pgx.ErrNoRows) {
		return IntelligenceNewsFeed{}, ErrNotFound
	}
	if isUniqueViolation(err) {
		return IntelligenceNewsFeed{}, ErrExists
	}
	return out, err
}

// DeleteIntelligenceNewsFeed removes the feed configuration and its local
// mirror (intelligence items and matches cascade from intelligence_sources).
func (s *Store) DeleteIntelligenceNewsFeed(ctx context.Context, orgID, id uuid.UUID) (IntelligenceNewsFeed, error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return IntelligenceNewsFeed{}, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	feed, err := scanIntelligenceNewsFeed(tx.QueryRow(ctx, `DELETE FROM intelligence_news_feeds WHERE org_id=$1 AND id=$2 RETURNING `+intelligenceNewsFeedCols, orgID, id))
	if errors.Is(err, pgx.ErrNoRows) {
		return IntelligenceNewsFeed{}, ErrNotFound
	}
	if err != nil {
		return IntelligenceNewsFeed{}, err
	}
	if _, err := tx.Exec(ctx, `DELETE FROM intelligence_sources WHERE org_id=$1 AND key=$2`, orgID, feed.Key); err != nil {
		return IntelligenceNewsFeed{}, err
	}
	if err := tx.Commit(ctx); err != nil {
		return IntelligenceNewsFeed{}, err
	}
	return feed, nil
}

// DueNewsIntelligenceSources returns enabled custom news sources plus
// configured environment news sources whose last finished refresh is older
// than staleBefore. Disabled custom feeds are skipped without deleting items.
func (s *Store) DueNewsIntelligenceSources(ctx context.Context, configuredKeys []string, staleBefore time.Time, limit int) ([]IntelligenceSource, error) {
	if limit <= 0 || limit > 50 {
		limit = 10
	}
	if configuredKeys == nil {
		configuredKeys = []string{}
	}
	rows, err := s.pool.Query(ctx, `
		SELECT `+intelligenceSourceCols+`
		FROM intelligence_sources s
		WHERE s.transformer='parcelot-intel-news'
			AND s.status NOT IN ('queued', 'running')
			AND (s.last_finished_at IS NULL OR s.last_finished_at < $1)
			AND (
				s.key = ANY($2)
				OR EXISTS (
					SELECT 1 FROM intelligence_news_feeds f
					WHERE f.org_id=s.org_id AND f.key=s.key AND f.enabled
				)
			)
		ORDER BY COALESCE(s.last_finished_at, to_timestamp(0)) ASC, s.key ASC
		LIMIT $3`, staleBefore, configuredKeys, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []IntelligenceSource{}
	for rows.Next() {
		src, err := scanIntelligenceSource(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, src)
	}
	return out, rows.Err()
}
