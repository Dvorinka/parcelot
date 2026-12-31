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

// Detonation is one org-scoped sandboxed package detonation record and its
// signed behavioral evidence report. Reports never grant block authority.
type Detonation struct {
	ID                 uuid.UUID       `json:"id"`
	OrgID              uuid.UUID       `json:"org_id"`
	ProjectID          uuid.UUID       `json:"project_id"`
	ScanRequestID      uuid.UUID       `json:"scan_request_id"`
	PackageName        string          `json:"package_name"`
	PackageVersion     string          `json:"package_version"`
	Ecosystem          string          `json:"ecosystem"`
	ArchiveSHA256      string          `json:"archive_sha256"`
	NetworkPolicy      string          `json:"network_policy"`
	Status             string          `json:"status"`
	Report             json.RawMessage `json:"report,omitempty"`
	ReportSHA256       string          `json:"report_sha256,omitempty"`
	Signature          string          `json:"signature,omitempty"`
	SigningKeySHA256   string          `json:"signing_key_sha256,omitempty"`
	BehavioralEvidence bool            `json:"behavioral_evidence"`
	BlockAuthority     bool            `json:"block_authority"`
	CreatedAt          time.Time       `json:"created_at"`
	UpdatedAt          time.Time       `json:"updated_at"`
}

const detonationCols = `id, org_id, project_id, scan_request_id, package_name, package_version,
	ecosystem, archive_sha256, network_policy, status, report, report_sha256, signature,
	signing_key_sha256, behavioral_evidence, block_authority, created_at, updated_at`

func scanDetonation(row interface{ Scan(...any) error }) (Detonation, error) {
	var d Detonation
	var report []byte
	if err := row.Scan(&d.ID, &d.OrgID, &d.ProjectID, &d.ScanRequestID, &d.PackageName, &d.PackageVersion,
		&d.Ecosystem, &d.ArchiveSHA256, &d.NetworkPolicy, &d.Status, &report, &d.ReportSHA256,
		&d.Signature, &d.SigningKeySHA256, &d.BehavioralEvidence, &d.BlockAuthority, &d.CreatedAt, &d.UpdatedAt); err != nil {
		return Detonation{}, err
	}
	if len(report) > 0 {
		d.Report = json.RawMessage(report)
	}
	return d, nil
}

// CreateDetonation records the queue-time detonation row linked to a scan
// request. The report fields are filled at terminal completion.
func (s *Store) CreateDetonation(ctx context.Context, d Detonation) (Detonation, error) {
	if !d.BehavioralEvidence || d.BlockAuthority {
		return Detonation{}, fmt.Errorf("%w: detonation records are behavioral evidence and never sole block authority", ErrInvalid)
	}
	return scanDetonation(s.pool.QueryRow(ctx, `
		INSERT INTO detonations (org_id, project_id, scan_request_id, package_name, package_version,
			ecosystem, archive_sha256, network_policy, status, behavioral_evidence, block_authority)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)
		RETURNING `+detonationCols,
		d.OrgID, d.ProjectID, d.ScanRequestID, d.PackageName, d.PackageVersion,
		d.Ecosystem, d.ArchiveSHA256, d.NetworkPolicy, d.Status, d.BehavioralEvidence, d.BlockAuthority))
}

// ListDetonations returns bounded org-scoped detonations newest first with
// optional project and status filters.
func (s *Store) ListDetonations(ctx context.Context, orgID uuid.UUID, projectID *uuid.UUID, status string, limit, offset int) ([]Detonation, int, error) {
	if limit <= 0 || limit > 200 {
		limit = 100
	}
	if offset < 0 {
		offset = 0
	}
	conds := []string{"org_id=$1"}
	args := []any{orgID}
	if projectID != nil {
		args = append(args, *projectID)
		conds = append(conds, fmt.Sprintf("project_id=$%d", len(args)))
	}
	status = strings.ToLower(strings.TrimSpace(status))
	if status != "" {
		switch status {
		case "queued", "running", "cancelling", "succeeded", "failed", "cancelled":
		default:
			return nil, 0, fmt.Errorf("%w: unsupported detonation status %q", ErrInvalid, status)
		}
		args = append(args, status)
		conds = append(conds, fmt.Sprintf("status=$%d", len(args)))
	}
	where := strings.Join(conds, " AND ")
	var total int
	if err := s.pool.QueryRow(ctx, `SELECT count(*) FROM detonations WHERE `+where, args...).Scan(&total); err != nil {
		return nil, 0, err
	}
	pageArgs := append(append([]any(nil), args...), limit, offset)
	rows, err := s.pool.Query(ctx, fmt.Sprintf(`SELECT %s FROM detonations WHERE %s
		ORDER BY created_at DESC, id DESC LIMIT $%d OFFSET $%d`, detonationCols, where, len(pageArgs)-1, len(pageArgs)), pageArgs...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	out := []Detonation{}
	for rows.Next() {
		d, err := scanDetonation(rows)
		if err != nil {
			return nil, 0, err
		}
		out = append(out, d)
	}
	return out, total, rows.Err()
}

// DetonationByID loads one org-scoped detonation record.
func (s *Store) DetonationByID(ctx context.Context, orgID, id uuid.UUID) (Detonation, error) {
	d, err := scanDetonation(s.pool.QueryRow(ctx, `SELECT `+detonationCols+` FROM detonations WHERE org_id=$1 AND id=$2`, orgID, id))
	if errors.Is(err, pgx.ErrNoRows) {
		return Detonation{}, ErrNotFound
	}
	return d, err
}
