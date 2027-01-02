package store

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/dvorinka/parcelot/internal/pqc"
)

type CryptoReadinessSnapshot struct {
	ID                    uuid.UUID       `json:"id"`
	OrgID                 uuid.UUID       `json:"org_id"`
	ProjectID             *uuid.UUID      `json:"project_id,omitempty"`
	Target                string          `json:"target"`
	CryptoPolicy          string          `json:"crypto_policy"`
	TotalAssets           int             `json:"total_assets"`
	QuantumSafe           int             `json:"quantum_safe"`
	GroverReduced         int             `json:"grover_reduced"`
	QuantumVulnerableShor int             `json:"quantum_vulnerable_shor"`
	WeakClassical         int             `json:"weak_classical"`
	CBOMJSON              json.RawMessage `json:"cbom_json"`
	CycloneDXJSON         json.RawMessage `json:"cyclonedx_json"`
	CreatedBy             *uuid.UUID      `json:"created_by,omitempty"`
	CreatedAt             time.Time       `json:"created_at"`
}

func (s *Store) SaveCryptoSnapshot(ctx context.Context, orgID uuid.UUID, projectID *uuid.UUID, userID *uuid.UUID, policy string, doc pqc.CBOMDocument) (CryptoReadinessSnapshot, error) {
	cbomRaw, err := json.Marshal(doc)
	if err != nil {
		return CryptoReadinessSnapshot{}, err
	}
	cdxRaw, err := json.Marshal(pqc.ToCycloneDX16(doc))
	if err != nil {
		return CryptoReadinessSnapshot{}, err
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return CryptoReadinessSnapshot{}, err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	var out CryptoReadinessSnapshot
	if err := tx.QueryRow(ctx, `
		INSERT INTO crypto_readiness_snapshots (
			org_id, project_id, target, crypto_policy,
			total_assets, quantum_safe, grover_reduced, quantum_vulnerable_shor, weak_classical,
			cbom_json, cyclonedx_json, created_by
		) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)
		RETURNING id, org_id, project_id, target, crypto_policy,
			total_assets, quantum_safe, grover_reduced, quantum_vulnerable_shor, weak_classical,
			cbom_json, cyclonedx_json, created_by, created_at`,
		orgID, projectID, doc.Target, policy,
		doc.Summary.TotalAssets, doc.Summary.QuantumSafe, doc.Summary.GroverReduced, doc.Summary.QuantumVulnerableShor, doc.Summary.WeakClassical,
		cbomRaw, cdxRaw, userID,
	).Scan(&out.ID, &out.OrgID, &out.ProjectID, &out.Target, &out.CryptoPolicy,
		&out.TotalAssets, &out.QuantumSafe, &out.GroverReduced, &out.QuantumVulnerableShor, &out.WeakClassical,
		&out.CBOMJSON, &out.CycloneDXJSON, &out.CreatedBy, &out.CreatedAt); err != nil {
		return CryptoReadinessSnapshot{}, err
	}
	for _, a := range doc.Assets {
		evRaw, _ := json.Marshal(a.Evidence)
		if _, err := tx.Exec(ctx, `
			INSERT INTO crypto_assets (
				org_id, snapshot_id, project_id, bom_ref, name, asset_type, algorithm,
				key_size_bits, primitive, file_path, line_number, quantum_risk, migration_hint, evidence
			) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14)`,
			orgID, out.ID, projectID, a.ID, a.Name, a.AssetType, a.Algorithm,
			a.KeySizeBits, a.Primitive, a.FilePath, a.LineNumber, a.QuantumRisk, a.MigrationHint, evRaw,
		); err != nil {
			return CryptoReadinessSnapshot{}, err
		}
	}
	if err := tx.Commit(ctx); err != nil {
		return CryptoReadinessSnapshot{}, err
	}
	return out, nil
}

func (s *Store) LatestCryptoSnapshot(ctx context.Context, orgID uuid.UUID, projectID *uuid.UUID) (CryptoReadinessSnapshot, error) {
	var out CryptoReadinessSnapshot
	var err error
	if projectID != nil && *projectID != uuid.Nil {
		err = s.pool.QueryRow(ctx, `
			SELECT id, org_id, project_id, target, crypto_policy,
				total_assets, quantum_safe, grover_reduced, quantum_vulnerable_shor, weak_classical,
				cbom_json, cyclonedx_json, created_by, created_at
			FROM crypto_readiness_snapshots
			WHERE org_id=$1 AND project_id=$2
			ORDER BY created_at DESC LIMIT 1`, orgID, *projectID,
		).Scan(&out.ID, &out.OrgID, &out.ProjectID, &out.Target, &out.CryptoPolicy,
			&out.TotalAssets, &out.QuantumSafe, &out.GroverReduced, &out.QuantumVulnerableShor, &out.WeakClassical,
			&out.CBOMJSON, &out.CycloneDXJSON, &out.CreatedBy, &out.CreatedAt)
	} else {
		err = s.pool.QueryRow(ctx, `
			SELECT id, org_id, project_id, target, crypto_policy,
				total_assets, quantum_safe, grover_reduced, quantum_vulnerable_shor, weak_classical,
				cbom_json, cyclonedx_json, created_by, created_at
			FROM crypto_readiness_snapshots
			WHERE org_id=$1
			ORDER BY created_at DESC LIMIT 1`, orgID,
		).Scan(&out.ID, &out.OrgID, &out.ProjectID, &out.Target, &out.CryptoPolicy,
			&out.TotalAssets, &out.QuantumSafe, &out.GroverReduced, &out.QuantumVulnerableShor, &out.WeakClassical,
			&out.CBOMJSON, &out.CycloneDXJSON, &out.CreatedBy, &out.CreatedAt)
	}
	if errors.Is(err, pgx.ErrNoRows) {
		return out, ErrNotFound
	}
	return out, err
}
