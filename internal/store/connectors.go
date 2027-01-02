package store

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/dvorinka/parcelot/internal/connectors"
)

// ConnectorConnection is one tenant BYO-key connector configuration. Sealed
// API key bytes never serialize to API responses or logs.
type ConnectorConnection struct {
	ID               uuid.UUID  `json:"id"`
	OrgID            uuid.UUID  `json:"org_id"`
	Provider         string     `json:"provider"`
	Name             string     `json:"name"`
	BaseURL          string     `json:"base_url"`
	Status           string     `json:"status"`
	LastError        string     `json:"last_error"`
	LastSyncAt       *time.Time `json:"last_sync_at,omitempty"`
	ItemCount        int        `json:"item_count"`
	HasAPIKey        bool       `json:"has_api_key"`
	APIKeyCiphertext []byte     `json:"-"`
	APIKeyNonce      []byte     `json:"-"`
	CreatedBy        *uuid.UUID `json:"created_by,omitempty"`
	CreatedAt        time.Time  `json:"created_at"`
	UpdatedAt        time.Time  `json:"updated_at"`
}

const connectorColumns = `c.id, c.org_id, c.provider, c.name, c.base_url, c.status, c.last_error,
	c.last_sync_at, c.created_by, c.created_at, c.updated_at, c.api_key_ciphertext, c.api_key_nonce,
	(SELECT count(*)::int FROM byo_connector_items i WHERE i.connector_id=c.id)`

func scanConnector(row interface{ Scan(...any) error }) (ConnectorConnection, error) {
	var c ConnectorConnection
	err := row.Scan(&c.ID, &c.OrgID, &c.Provider, &c.Name, &c.BaseURL, &c.Status, &c.LastError,
		&c.LastSyncAt, &c.CreatedBy, &c.CreatedAt, &c.UpdatedAt, &c.APIKeyCiphertext, &c.APIKeyNonce, &c.ItemCount)
	c.HasAPIKey = len(c.APIKeyCiphertext) > 0
	return c, err
}

// CreateConnectorConnection inserts a tenant-local connector.
func (s *Store) CreateConnectorConnection(ctx context.Context, c ConnectorConnection) (ConnectorConnection, error) {
	if c.OrgID == uuid.Nil || c.Provider == "" || c.Name == "" || len(c.APIKeyCiphertext) == 0 || len(c.APIKeyNonce) == 0 {
		return ConnectorConnection{}, errors.New("org, provider, name and sealed api key are required")
	}
	if c.Status == "" {
		c.Status = "connected"
	}
	row := s.pool.QueryRow(ctx, `
		INSERT INTO byo_connectors (org_id, provider, name, base_url, api_key_ciphertext, api_key_nonce, status, created_by)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8)
		RETURNING id, org_id, provider, name, base_url, status, last_error, last_sync_at, created_by, created_at, updated_at, api_key_ciphertext, api_key_nonce, 0`,
		c.OrgID, c.Provider, c.Name, c.BaseURL, c.APIKeyCiphertext, c.APIKeyNonce, c.Status, c.CreatedBy)
	created, err := scanConnector(row)
	if err != nil {
		if isUniqueViolation(err) {
			return ConnectorConnection{}, ErrExists
		}
		return ConnectorConnection{}, err
	}
	return created, nil
}

// ListConnectorConnections lists tenant connectors without decrypted secrets.
func (s *Store) ListConnectorConnections(ctx context.Context, orgID uuid.UUID) ([]ConnectorConnection, error) {
	rows, err := s.pool.Query(ctx, `SELECT `+connectorColumns+` FROM byo_connectors c WHERE c.org_id=$1 ORDER BY c.provider, c.id`, orgID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []ConnectorConnection{}
	for rows.Next() {
		c, err := scanConnector(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// GetConnectorConnection returns one tenant connector.
func (s *Store) GetConnectorConnection(ctx context.Context, orgID, id uuid.UUID) (ConnectorConnection, error) {
	row := s.pool.QueryRow(ctx, `SELECT `+connectorColumns+` FROM byo_connectors c WHERE c.org_id=$1 AND c.id=$2`, orgID, id)
	c, err := scanConnector(row)
	if errors.Is(err, pgx.ErrNoRows) {
		return ConnectorConnection{}, ErrNotFound
	}
	return c, err
}

// UpdateConnectorSyncResult records the outcome of a connector sync. lastSyncAt
// is only set on successful syncs; failures keep the last successful time.
func (s *Store) UpdateConnectorSyncResult(ctx context.Context, orgID, id uuid.UUID, status, lastError string, lastSyncAt *time.Time) error {
	if status != "connected" && status != "error" && status != "disabled" {
		return errors.New("invalid connector status")
	}
	tag, err := s.pool.Exec(ctx, `
		UPDATE byo_connectors SET status=$3, last_error=$4,
			last_sync_at = COALESCE($5, last_sync_at), updated_at=now()
		WHERE org_id=$1 AND id=$2`, orgID, id, status, lastError, lastSyncAt)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

// ReplaceConnectorItems atomically replaces all stored items for one connector
// with the latest verified fetch. Items remain tenant-local and carry
// license/provenance metadata.
func (s *Store) ReplaceConnectorItems(ctx context.Context, orgID, connectorID uuid.UUID, items []connectors.Item, fetchedAt time.Time, license, redistribution string) (int, error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return 0, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	var exists bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM byo_connectors WHERE org_id=$1 AND id=$2)`, orgID, connectorID).Scan(&exists); err != nil {
		return 0, err
	}
	if !exists {
		return 0, ErrNotFound
	}
	if _, err := tx.Exec(ctx, `DELETE FROM byo_connector_items WHERE org_id=$1 AND connector_id=$2`, orgID, connectorID); err != nil {
		return 0, err
	}
	for _, item := range items {
		aliases, err := json.Marshal(append([]string{}, item.Aliases...))
		if err != nil {
			return 0, err
		}
		fixed, err := json.Marshal(append([]string{}, item.FixedVersions...))
		if err != nil {
			return 0, err
		}
		provenance, err := json.Marshal(item.Provenance)
		if err != nil {
			return 0, err
		}
		if len(item.Raw) == 0 || len(item.RawSHA256) != 64 || !json.Valid(item.Raw) {
			return 0, errors.New("connector item has invalid raw evidence or digest")
		}
		if _, err := tx.Exec(ctx, `
			INSERT INTO byo_connector_items
				(connector_id, org_id, external_id, title, summary, severity, package_name, ecosystem,
				 aliases, fixed_versions, evidence_url, license, redistribution_class, provenance, raw, raw_sha256, fetched_at)
			VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17)`,
			connectorID, orgID, item.ExternalID, item.Title, item.Summary, item.Severity,
			item.PackageName, item.Ecosystem, aliases, fixed, item.EvidenceURL,
			license, redistribution, provenance, []byte(item.Raw), item.RawSHA256, fetchedAt); err != nil {
			return 0, err
		}
	}
	if err := tx.Commit(ctx); err != nil {
		return 0, err
	}
	return len(items), nil
}

// ConnectorItem is one stored tenant-local connector item with full provenance.
type ConnectorItem struct {
	ID                  uuid.UUID       `json:"id"`
	ConnectorID         uuid.UUID       `json:"connector_id"`
	OrgID               uuid.UUID       `json:"org_id"`
	ExternalID          string          `json:"external_id"`
	Title               string          `json:"title"`
	Summary             string          `json:"summary"`
	Severity            string          `json:"severity"`
	PackageName         string          `json:"package_name"`
	Ecosystem           string          `json:"ecosystem"`
	Aliases             []string        `json:"aliases"`
	FixedVersions       []string        `json:"fixed_versions"`
	EvidenceURL         string          `json:"evidence_url"`
	License             string          `json:"license"`
	RedistributionClass string          `json:"redistribution_class"`
	Provenance          map[string]any  `json:"provenance"`
	Raw                 json.RawMessage `json:"raw"`
	RawSHA256           string          `json:"raw_sha256"`
	FetchedAt           time.Time       `json:"fetched_at"`
}

const connectorItemCols = `id, connector_id, org_id, external_id, title, summary, severity, package_name, ecosystem,
	aliases, fixed_versions, evidence_url, license, redistribution_class, provenance, raw, raw_sha256, fetched_at`

func scanConnectorItem(row pgx.Row) (ConnectorItem, error) {
	var it ConnectorItem
	var aliases, fixed, provenance, raw []byte
	err := row.Scan(&it.ID, &it.ConnectorID, &it.OrgID, &it.ExternalID, &it.Title, &it.Summary, &it.Severity,
		&it.PackageName, &it.Ecosystem, &aliases, &fixed, &it.EvidenceURL, &it.License, &it.RedistributionClass,
		&provenance, &raw, &it.RawSHA256, &it.FetchedAt)
	if err != nil {
		return ConnectorItem{}, err
	}
	it.Aliases = []string{}
	_ = json.Unmarshal(aliases, &it.Aliases)
	it.FixedVersions = []string{}
	_ = json.Unmarshal(fixed, &it.FixedVersions)
	it.Provenance = map[string]any{}
	_ = json.Unmarshal(provenance, &it.Provenance)
	it.Raw = raw
	return it, nil
}

// ListConnectorItems returns paginated tenant-local items for one connector.
func (s *Store) ListConnectorItems(ctx context.Context, orgID, connectorID uuid.UUID, limit, offset int) ([]ConnectorItem, int, error) {
	if limit <= 0 || limit > 200 {
		limit = 100
	}
	if offset < 0 {
		offset = 0
	}
	var exists bool
	if err := s.pool.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM byo_connectors WHERE org_id=$1 AND id=$2)`, orgID, connectorID).Scan(&exists); err != nil {
		return nil, 0, err
	}
	if !exists {
		return nil, 0, ErrNotFound
	}
	var total int
	if err := s.pool.QueryRow(ctx, `SELECT count(*)::int FROM byo_connector_items WHERE org_id=$1 AND connector_id=$2`, orgID, connectorID).Scan(&total); err != nil {
		return nil, 0, err
	}
	rows, err := s.pool.Query(ctx, `SELECT `+connectorItemCols+` FROM byo_connector_items
		WHERE org_id=$1 AND connector_id=$2 ORDER BY severity DESC, external_id LIMIT $3 OFFSET $4`, orgID, connectorID, limit, offset)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	out := []ConnectorItem{}
	for rows.Next() {
		it, err := scanConnectorItem(rows)
		if err != nil {
			return nil, 0, err
		}
		out = append(out, it)
	}
	return out, total, rows.Err()
}

// DeleteConnectorConnection removes a tenant connector and all tenant-local
// items (ON DELETE CASCADE), returning the number of deleted items.
func (s *Store) DeleteConnectorConnection(ctx context.Context, orgID, id uuid.UUID) (int, error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return 0, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	var deleted int
	if err := tx.QueryRow(ctx, `SELECT count(*)::int FROM byo_connector_items WHERE org_id=$1 AND connector_id=$2`, orgID, id).Scan(&deleted); err != nil {
		return 0, err
	}
	tag, err := tx.Exec(ctx, `DELETE FROM byo_connectors WHERE org_id=$1 AND id=$2`, orgID, id)
	if err != nil {
		return 0, err
	}
	if tag.RowsAffected() == 0 {
		return 0, ErrNotFound
	}
	if err := tx.Commit(ctx); err != nil {
		return 0, err
	}
	return deleted, nil
}
