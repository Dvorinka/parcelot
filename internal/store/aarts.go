package store

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/dvorinka/parcelot/internal/aarts"
)

// AARTSPolicyRecord persists an org's AARTS runtime safety configuration.
type AARTSPolicyRecord struct {
	OrgID uuid.UUID `json:"org_id"`
	aarts.Policy
	UpdatedBy *uuid.UUID `json:"updated_by,omitempty"`
	UpdatedAt time.Time  `json:"updated_at"`
}

// AARTSVerdictRecord persists one evaluated AARTS hook verdict.
type AARTSVerdictRecord struct {
	ID              uuid.UUID      `json:"id"`
	OrgID           uuid.UUID      `json:"org_id"`
	ProjectID       *uuid.UUID     `json:"project_id,omitempty"`
	Host            string         `json:"host"`
	HookPoint       string         `json:"hook_point"`
	ToolCategory    string         `json:"tool_category"`
	Decision        string         `json:"decision"`
	Severity        string         `json:"severity"`
	Confidence      string         `json:"confidence"`
	RuleIDs         []string       `json:"rule_ids"`
	Explanation     string         `json:"explanation"`
	RedactedSubject string         `json:"redacted_subject"`
	Evidence        map[string]any `json:"evidence"`
	CreatedAt       time.Time      `json:"created_at"`
}

// AgentPRGuardRecord persists one agent-authored PR guardrail evaluation.
type AgentPRGuardRecord struct {
	ID             uuid.UUID      `json:"id"`
	OrgID          uuid.UUID      `json:"org_id"`
	ProjectID      *uuid.UUID     `json:"project_id,omitempty"`
	RepoFullName   string         `json:"repo_full_name"`
	PRNumber       int            `json:"pr_number"`
	HeadSHA        string         `json:"head_sha"`
	DetectedAgent  string         `json:"detected_agent"`
	Passed         bool           `json:"passed"`
	Reasons        []string       `json:"reasons"`
	EvidencePacket map[string]any `json:"evidence_packet"`
	CreatedAt      time.Time      `json:"created_at"`
}

func (s *Store) GetAARTSPolicy(ctx context.Context, orgID uuid.UUID) (AARTSPolicyRecord, error) {
	var (
		rec            AARTSPolicyRecord
		blocked, hosts []byte
		authorPatterns []string
	)
	err := s.pool.QueryRow(ctx, `
		SELECT org_id, profile, fail_mode, blocked_patterns, allowed_hosts, require_pr_verification, agent_author_patterns, updated_by, updated_at
		FROM aarts_policies
		WHERE org_id = $1`, orgID).Scan(
		&rec.OrgID, &rec.Profile, &rec.FailMode, &blocked, &hosts,
		&rec.RequirePRVerification, &authorPatterns, &rec.UpdatedBy, &rec.UpdatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return AARTSPolicyRecord{OrgID: orgID, Policy: aarts.DefaultPolicy(aarts.ProfileDev)}, nil
	}
	if err != nil {
		return AARTSPolicyRecord{}, err
	}
	_ = json.Unmarshal(blocked, &rec.BlockedPatterns)
	_ = json.Unmarshal(hosts, &rec.AllowedHosts)
	rec.AgentAuthorPatterns = nonNil(authorPatterns)
	if rec.BlockedPatterns == nil {
		rec.BlockedPatterns = []string{}
	}
	if rec.AllowedHosts == nil {
		rec.AllowedHosts = []string{}
	}
	return rec, nil
}

func (s *Store) UpsertAARTSPolicy(ctx context.Context, orgID uuid.UUID, userID *uuid.UUID, pol aarts.Policy) (AARTSPolicyRecord, error) {
	if pol.Profile == "" {
		pol.Profile = aarts.ProfileDev
	}
	if pol.FailMode != aarts.FailOpen && pol.FailMode != aarts.FailClosed {
		pol.FailMode = aarts.DefaultPolicy(pol.Profile).FailMode
	}
	blocked, _ := json.Marshal(nonNil(pol.BlockedPatterns))
	hosts, _ := json.Marshal(nonNil(pol.AllowedHosts))
	_, err := s.pool.Exec(ctx, `
		INSERT INTO aarts_policies (org_id, profile, fail_mode, blocked_patterns, allowed_hosts, require_pr_verification, agent_author_patterns, updated_by, updated_at)
		VALUES ($1,$2,$3,$4::jsonb,$5::jsonb,$6,$7,$8,now())
		ON CONFLICT (org_id) DO UPDATE SET
			profile = EXCLUDED.profile,
			fail_mode = EXCLUDED.fail_mode,
			blocked_patterns = EXCLUDED.blocked_patterns,
			allowed_hosts = EXCLUDED.allowed_hosts,
			require_pr_verification = EXCLUDED.require_pr_verification,
			agent_author_patterns = EXCLUDED.agent_author_patterns,
			updated_by = EXCLUDED.updated_by,
			updated_at = now()`,
		orgID, pol.Profile, pol.FailMode, string(blocked), string(hosts),
		pol.RequirePRVerification, nonNil(pol.AgentAuthorPatterns), userID)
	if err != nil {
		return AARTSPolicyRecord{}, err
	}
	return s.GetAARTSPolicy(ctx, orgID)
}

func (s *Store) RecordAARTSVerdict(ctx context.Context, orgID uuid.UUID, projectID *uuid.UUID, host string, v aarts.Verdict) (AARTSVerdictRecord, error) {
	evJSON, _ := json.Marshal(v.Evidence)
	var rec AARTSVerdictRecord
	var rawEv []byte
	err := s.pool.QueryRow(ctx, `
		INSERT INTO aarts_verdicts (org_id, project_id, host, hook_point, tool_category, decision, severity, confidence, rule_ids, explanation, redacted_subject, evidence_json, created_at)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12::jsonb,$13)
		RETURNING id, org_id, project_id, host, hook_point, tool_category, decision, severity, confidence, rule_ids, explanation, redacted_subject, evidence_json, created_at`,
		orgID, projectID, host, v.HookPoint, v.ToolCategory, v.Decision, v.Severity, v.Confidence,
		nonNil(v.RuleIDs), v.Explanation, v.RedactedSubject, string(evJSON), v.EvaluatedAt).Scan(
		&rec.ID, &rec.OrgID, &rec.ProjectID, &rec.Host, &rec.HookPoint, &rec.ToolCategory,
		&rec.Decision, &rec.Severity, &rec.Confidence, &rec.RuleIDs, &rec.Explanation,
		&rec.RedactedSubject, &rawEv, &rec.CreatedAt)
	if err != nil {
		return AARTSVerdictRecord{}, err
	}
	rec.RuleIDs = nonNil(rec.RuleIDs)
	_ = json.Unmarshal(rawEv, &rec.Evidence)
	if rec.Evidence == nil {
		rec.Evidence = map[string]any{}
	}
	return rec, nil
}

func (s *Store) ListAARTSVerdicts(ctx context.Context, orgID uuid.UUID, limit int) ([]AARTSVerdictRecord, error) {
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	rows, err := s.pool.Query(ctx, `
		SELECT id, org_id, project_id, host, hook_point, tool_category, decision, severity, confidence, rule_ids, explanation, redacted_subject, evidence_json, created_at
		FROM aarts_verdicts
		WHERE org_id = $1
		ORDER BY created_at DESC
		LIMIT $2`, orgID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []AARTSVerdictRecord{}
	for rows.Next() {
		var rec AARTSVerdictRecord
		var rawEv []byte
		if err := rows.Scan(
			&rec.ID, &rec.OrgID, &rec.ProjectID, &rec.Host, &rec.HookPoint, &rec.ToolCategory,
			&rec.Decision, &rec.Severity, &rec.Confidence, &rec.RuleIDs, &rec.Explanation,
			&rec.RedactedSubject, &rawEv, &rec.CreatedAt); err != nil {
			return nil, err
		}
		rec.RuleIDs = nonNil(rec.RuleIDs)
		_ = json.Unmarshal(rawEv, &rec.Evidence)
		if rec.Evidence == nil {
			rec.Evidence = map[string]any{}
		}
		out = append(out, rec)
	}
	return out, rows.Err()
}

func (s *Store) RecordAgentPRGuard(ctx context.Context, orgID uuid.UUID, projectID *uuid.UUID, in aarts.PRGuardInput, res aarts.PRGuardResult) (AgentPRGuardRecord, error) {
	reasonsJSON, _ := json.Marshal(nonNil(res.Reasons))
	evJSON, _ := json.Marshal(res.EvidencePacket)
	var rec AgentPRGuardRecord
	var rawReasons, rawEv []byte
	err := s.pool.QueryRow(ctx, `
		INSERT INTO agent_pr_guard_evaluations (org_id, project_id, repo_full_name, pr_number, head_sha, detected_agent, passed, reasons, evidence_packet, created_at)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8::jsonb,$9::jsonb,$10)
		RETURNING id, org_id, project_id, repo_full_name, pr_number, head_sha, detected_agent, passed, reasons, evidence_packet, created_at`,
		orgID, projectID, in.RepoFullName, in.PRNumber, in.HeadSHA, res.DetectedAgent,
		res.Passed, string(reasonsJSON), string(evJSON), res.EvaluatedAt).Scan(
		&rec.ID, &rec.OrgID, &rec.ProjectID, &rec.RepoFullName, &rec.PRNumber, &rec.HeadSHA,
		&rec.DetectedAgent, &rec.Passed, &rawReasons, &rawEv, &rec.CreatedAt)
	if err != nil {
		return AgentPRGuardRecord{}, err
	}
	_ = json.Unmarshal(rawReasons, &rec.Reasons)
	_ = json.Unmarshal(rawEv, &rec.EvidencePacket)
	if rec.Reasons == nil {
		rec.Reasons = []string{}
	}
	if rec.EvidencePacket == nil {
		rec.EvidencePacket = map[string]any{}
	}
	return rec, nil
}

func (s *Store) ListAgentPRGuards(ctx context.Context, orgID uuid.UUID, limit int) ([]AgentPRGuardRecord, error) {
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	rows, err := s.pool.Query(ctx, `
		SELECT id, org_id, project_id, repo_full_name, pr_number, head_sha, detected_agent, passed, reasons, evidence_packet, created_at
		FROM agent_pr_guard_evaluations
		WHERE org_id = $1
		ORDER BY created_at DESC
		LIMIT $2`, orgID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []AgentPRGuardRecord{}
	for rows.Next() {
		var rec AgentPRGuardRecord
		var rawReasons, rawEv []byte
		if err := rows.Scan(
			&rec.ID, &rec.OrgID, &rec.ProjectID, &rec.RepoFullName, &rec.PRNumber, &rec.HeadSHA,
			&rec.DetectedAgent, &rec.Passed, &rawReasons, &rawEv, &rec.CreatedAt); err != nil {
			return nil, err
		}
		_ = json.Unmarshal(rawReasons, &rec.Reasons)
		_ = json.Unmarshal(rawEv, &rec.EvidencePacket)
		if rec.Reasons == nil {
			rec.Reasons = []string{}
		}
		if rec.EvidencePacket == nil {
			rec.EvidencePacket = map[string]any{}
		}
		out = append(out, rec)
	}
	return out, rows.Err()
}
