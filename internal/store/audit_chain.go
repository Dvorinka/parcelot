package store

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"
)

// AuditChainVerification reports whether an organization's hash-chained audit rows are intact.
type AuditChainVerification struct {
	Valid       bool  `json:"valid"`
	Checked     int   `json:"checked"`
	BrokenAtSeq int64 `json:"broken_at_seq,omitempty"`
}

func computeAuditHash(prevHash string, orgID uuid.UUID, action, subject, metadata string, seq int64) string {
	h := sha256.New()
	_, _ = fmt.Fprintf(h, "%s|%d|%s|%s|%s|%s", prevHash, seq, orgID.String(), action, subject, metadata)
	return hex.EncodeToString(h.Sum(nil))
}

// VerifyAuditChain walks all chained audit_events rows for orgID in chain_seq
// order and detects any modified entry or broken prev_hash link.
func (s *Store) VerifyAuditChain(ctx context.Context, orgID uuid.UUID) (AuditChainVerification, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT chain_seq, action, subject, metadata::text, prev_hash, entry_hash
		FROM audit_events
		WHERE org_id = $1 AND chain_seq IS NOT NULL
		ORDER BY chain_seq ASC`, orgID)
	if err != nil {
		return AuditChainVerification{}, err
	}
	defer rows.Close()
	expectedPrev := ""
	checked := 0
	for rows.Next() {
		var seq int64
		var action, subject, metadata, prevHash, entryHash string
		if err := rows.Scan(&seq, &action, &subject, &metadata, &prevHash, &entryHash); err != nil {
			return AuditChainVerification{}, err
		}
		checked++
		if prevHash != expectedPrev {
			return AuditChainVerification{Valid: false, Checked: checked, BrokenAtSeq: seq}, nil
		}
		want := computeAuditHash(prevHash, orgID, action, subject, metadata, seq)
		if entryHash != want {
			return AuditChainVerification{Valid: false, Checked: checked, BrokenAtSeq: seq}, nil
		}
		expectedPrev = entryHash
	}
	return AuditChainVerification{Valid: true, Checked: checked}, rows.Err()
}

// RecordChainedAudit writes a tamper-evident hash-chained audit row serialized
// by a per-org PostgreSQL advisory lock so chain_seq stays linear under concurrency.
func (s *Store) RecordChainedAudit(ctx context.Context, orgID uuid.UUID, userID *uuid.UUID, action, subject, metadata string) error {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	lockKey := int64(sha256.Sum256([]byte("audit-chain:" + orgID.String()))[0])<<24 |
		int64(sha256.Sum256([]byte("audit-chain:" + orgID.String()))[1])<<16 |
		int64(sha256.Sum256([]byte("audit-chain:" + orgID.String()))[2])<<8 |
		int64(sha256.Sum256([]byte("audit-chain:" + orgID.String()))[3])
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock($1)`, lockKey); err != nil {
		return err
	}
	var lastSeq int64
	var prevHash string
	_ = tx.QueryRow(ctx, `
		SELECT COALESCE(chain_seq, 0), COALESCE(entry_hash, '')
		FROM audit_events
		WHERE org_id = $1 AND chain_seq IS NOT NULL
		ORDER BY chain_seq DESC LIMIT 1`, orgID).Scan(&lastSeq, &prevHash)
	seq := lastSeq + 1
	if strings.TrimSpace(metadata) == "" {
		metadata = "{}"
	}
	// Hash the exact canonical JSON text stored by Postgres jsonb so verification matches byte-for-byte.
	var storedMeta string
	if err := tx.QueryRow(ctx, `SELECT $1::jsonb::text`, metadata).Scan(&storedMeta); err != nil {
		storedMeta = metadata
	}
	entryHash := computeAuditHash(prevHash, orgID, action, subject, storedMeta, seq)
	if _, err := tx.Exec(ctx, `
		INSERT INTO audit_events (org_id, user_id, action, subject, metadata, chain_seq, prev_hash, entry_hash, created_at)
		VALUES ($1,$2,$3,$4,$5::jsonb,$6,$7,$8,$9)`,
		orgID, userID, action, subject, storedMeta, seq, prevHash, entryHash, time.Now().UTC()); err != nil {
		return err
	}
	return tx.Commit(ctx)
}
