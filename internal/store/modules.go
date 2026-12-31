package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/dvorinka/parcelot/internal/module"
)

// InstalledModule is one org-scoped signed module registration. The archive
// bytes live in the verified artifact store at ArchiveStorage/ArchiveKey.
type InstalledModule struct {
	ID               uuid.UUID       `json:"id"`
	OrgID            uuid.UUID       `json:"org_id"`
	ModuleID         string          `json:"module_id"`
	Version          string          `json:"version"`
	Type             string          `json:"type"`
	Manifest         module.Manifest `json:"manifest"`
	ManifestSHA256   string          `json:"manifest_sha256"`
	ArchiveSHA256    string          `json:"archive_sha256"`
	ArchiveStorage   string          `json:"archive_storage"`
	ArchiveKey       string          `json:"archive_key"`
	ArchiveSizeBytes int64           `json:"archive_size_bytes"`
	Signature        string          `json:"signature"`
	SigningKey       string          `json:"signing_key"`
	License          string          `json:"license"`
	InstalledBy      *uuid.UUID      `json:"installed_by,omitempty"`
	CreatedAt        time.Time       `json:"created_at"`
	UpdatedAt        time.Time       `json:"updated_at"`
}

const installedModuleCols = `id, org_id, module_id, version, module_type, manifest, manifest_sha256,
	archive_sha256, archive_storage, archive_key, archive_size_bytes, signature, signing_key, license,
	installed_by, created_at, updated_at`

func installedModule(row pgx.Row) (InstalledModule, error) {
	var m InstalledModule
	var manifest []byte
	if err := row.Scan(&m.ID, &m.OrgID, &m.ModuleID, &m.Version, &m.Type, &manifest, &m.ManifestSHA256,
		&m.ArchiveSHA256, &m.ArchiveStorage, &m.ArchiveKey, &m.ArchiveSizeBytes, &m.Signature, &m.SigningKey, &m.License,
		&m.InstalledBy, &m.CreatedAt, &m.UpdatedAt); err != nil {
		return InstalledModule{}, err
	}
	if err := json.Unmarshal(manifest, &m.Manifest); err != nil {
		return InstalledModule{}, fmt.Errorf("decode installed module manifest: %w", err)
	}
	return m, nil
}

// InstallModule registers one signed module archive. The archive is immutable;
// installing the same module/version twice is a conflict.
func (s *Store) InstallModule(ctx context.Context, mod InstalledModule) (InstalledModule, error) {
	manifestRaw, err := json.Marshal(mod.Manifest)
	if err != nil {
		return InstalledModule{}, err
	}
	stored, err := installedModule(s.pool.QueryRow(ctx, `
		INSERT INTO modules (org_id, module_id, version, module_type, manifest, manifest_sha256,
			archive_sha256, archive_storage, archive_key, archive_size_bytes, signature, signing_key, license, installed_by)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14)
		RETURNING `+installedModuleCols,
		mod.OrgID, mod.ModuleID, mod.Version, mod.Type, manifestRaw, mod.ManifestSHA256,
		mod.ArchiveSHA256, mod.ArchiveStorage, mod.ArchiveKey, mod.ArchiveSizeBytes, mod.Signature, mod.SigningKey, mod.License, mod.InstalledBy))
	if err != nil {
		if isUniqueViolation(err) {
			return InstalledModule{}, ErrExists
		}
		return InstalledModule{}, err
	}
	return stored, nil
}

// ListModules returns bounded org-scoped installed modules.
func (s *Store) ListModules(ctx context.Context, orgID uuid.UUID, limit int) ([]InstalledModule, error) {
	if limit <= 0 || limit > 200 {
		limit = 100
	}
	rows, err := s.pool.Query(ctx, `
		SELECT `+installedModuleCols+` FROM modules WHERE org_id=$1
		ORDER BY module_id, created_at DESC LIMIT $2`, orgID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []InstalledModule{}
	for rows.Next() {
		m, err := installedModule(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, m)
	}
	return out, rows.Err()
}

// ModuleByID loads one org-scoped installed module.
func (s *Store) ModuleByID(ctx context.Context, orgID, id uuid.UUID) (InstalledModule, error) {
	m, err := installedModule(s.pool.QueryRow(ctx, `SELECT `+installedModuleCols+` FROM modules WHERE org_id=$1 AND id=$2`, orgID, id))
	if errors.Is(err, pgx.ErrNoRows) {
		return InstalledModule{}, ErrNotFound
	}
	return m, err
}

// RemoveModule deletes one registration. Artifact bytes stay immutable in the
// artifact store for audit retention; no new scan can pin the removed module.
func (s *Store) RemoveModule(ctx context.Context, orgID, id uuid.UUID) error {
	tag, err := s.pool.Exec(ctx, `DELETE FROM modules WHERE org_id=$1 AND id=$2`, orgID, id)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}
