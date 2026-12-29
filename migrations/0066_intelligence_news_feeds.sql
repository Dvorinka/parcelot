-- +goose Up
-- Organization-managed security news feeds. Headlines are copied locally and
-- matched only by explicit CVE/GHSA identifiers; environment-configured feeds
-- (PARCELOT_INTEL_NEWS_FEEDS) remain read-only in the console and are not
-- stored here.
CREATE TABLE intelligence_news_feeds (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id uuid NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
    key text NOT NULL CHECK (key ~ '^news-[a-z0-9][a-z0-9-]{0,39}$'),
    name text NOT NULL CHECK (char_length(name) BETWEEN 1 AND 120),
    -- Public feeds are HTTPS-enforced in the application; loopback/private
    -- internal mirrors may use HTTP.
    feed_url text NOT NULL CHECK (char_length(feed_url) BETWEEN 1 AND 2048 AND feed_url ~ '^https?://'),
    site_url text NOT NULL DEFAULT '' CHECK (char_length(site_url) <= 2048),
    enabled boolean NOT NULL DEFAULT true,
    created_by uuid REFERENCES users(id) ON DELETE SET NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    UNIQUE (org_id, key),
    UNIQUE (org_id, feed_url)
);
CREATE INDEX intelligence_news_feeds_org_idx ON intelligence_news_feeds (org_id, created_at, id);

-- +goose Down
DROP TABLE IF EXISTS intelligence_news_feeds;
