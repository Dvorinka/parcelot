package api

import (
	"bytes"
	"errors"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"

	"github.com/dvorinka/parcelot/internal/artifacts"
	"github.com/dvorinka/parcelot/internal/ingest"
	"github.com/dvorinka/parcelot/internal/scancontract"
	"github.com/dvorinka/parcelot/internal/store"
)

const importFindingsConfigSHA256 = "44136fa355b3678a1146ad16f7e8649e94fb4fc21fe77e8310c060f61caaff8a"

func engineSlug(name string) string {
	var b strings.Builder
	lastDash := false
	for _, r := range strings.ToLower(strings.TrimSpace(name)) {
		ok := (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '.' || r == '+' || r == '_' || r == '-'
		if ok {
			b.WriteRune(r)
			lastDash = false
		} else if !lastDash {
			b.WriteByte('-')
			lastDash = true
		}
	}
	slug := strings.Trim(b.String(), "-.")
	if len(slug) < 2 {
		slug = "imported-engine"
	}
	if len(slug) > 64 {
		slug = slug[:64]
	}
	return slug
}

func readImportBody(c *gin.Context) ([]byte, bool) {
	raw, err := io.ReadAll(io.LimitReader(c.Request.Body, ingest.MaxBytes+1))
	if err != nil {
		fail(c, http.StatusBadRequest, "invalid_body", "failed to read request body")
		return nil, false
	}
	if len(raw) > ingest.MaxBytes {
		fail(c, http.StatusRequestEntityTooLarge, "payload_too_large", "imported document exceeds the 16 MiB limit")
		return nil, false
	}
	return raw, true
}

func (s *Server) persistImportedDocument(c *gin.Context, user store.User, projectID uuid.UUID, scanType scancontract.ScanType, doc ingest.Document, raw []byte) bool {
	ctx := c.Request.Context()
	requestID, runID := uuid.New(), uuid.New()
	prefix := artifacts.RunKeyPrefix(user.OrgID, runID)
	rawSHA := ingest.Digest(raw)
	normalized, err := ingest.NormalizedJSON(doc)
	if err != nil {
		s.internalError(c, err)
		return false
	}
	normalizedSHA := ingest.Digest(normalized)
	storage := s.Artifacts.DefaultStorage()
	rawExtension := doc.SourceFormat + ".json"
	rawRef := scancontract.ArtifactRef{
		Kind: scancontract.ArtifactRawOutput, Storage: storage, Key: prefix + "raw/imported-" + rawExtension,
		SHA256: rawSHA, SizeBytes: int64(len(raw)), MediaType: doc.MediaType, Schema: doc.RawSchema,
	}
	normalizedRef := scancontract.ArtifactRef{
		Kind: scancontract.ArtifactNormalizedOutput, Storage: storage, Key: prefix + "normalized/imported-normalized.json",
		SHA256: normalizedSHA, SizeBytes: int64(len(normalized)), MediaType: "application/json", Schema: ingest.NormalizedSchema,
	}
	if _, _, err := s.Artifacts.Put(ctx, rawRef, bytes.NewReader(raw)); err != nil {
		writeArtifactError(c, err)
		return false
	}
	if _, _, err := s.Artifacts.Put(ctx, normalizedRef, bytes.NewReader(normalized)); err != nil {
		writeArtifactError(c, err)
		return false
	}
	target := scancontract.ScanTarget{Kind: scancontract.TargetImportedDocument, Reference: rawSHA}
	engine := scancontract.EngineSpec{Name: engineSlug(doc.EngineName), Version: doc.EngineVersion, ConfigSHA256: importFindingsConfigSHA256}
	if engine.Version == "" {
		engine.Version = "unknown" // The scan envelope requires a version even when the import omitted it.
	}
	isolation := scancontract.IsolationPolicy{
		DisposableWorkspace: true, NetworkPolicy: "artifact-only", CredentialMode: "none",
		ReadOnlyRootFilesystem: true, NoNewPrivileges: true,
		MaxOutputBytes: ingest.MaxBytes, MaxArtifactBytes: ingest.MaxBytes,
		MaxMemoryMiB: 128, MaxPIDs: 16, MaxCPUMillicores: 1000, MaxDiskMiB: 64,
	}
	digest, err := scancontract.WorkEnvelope{
		Contract: scancontract.Version, OrgID: user.OrgID, ProjectID: projectID,
		ScanType: scanType, Engine: engine, Target: target, Isolation: isolation,
	}.ComputeInputDigest()
	if err != nil {
		s.internalError(c, err)
		return false
	}
	req, ev, findings, err := s.Store.PersistImportedFindings(ctx, struct {
		OrgID              uuid.UUID
		ProjectID          uuid.UUID
		RequestedBy        uuid.UUID
		ScanRequestID      uuid.UUID
		ScanRunID          uuid.UUID
		ScanType           scancontract.ScanType
		SourceFormat       string
		Target             scancontract.ScanTarget
		Engine             scancontract.EngineSpec
		EngineDisplayName  string
		InputDigest        string
		IdempotencyKey     string
		RawArtifact        scancontract.ArtifactRef
		NormalizedArtifact scancontract.ArtifactRef
		Document           ingest.Document
		Warnings           []string
		FinishedAt         time.Time
	}{
		OrgID: user.OrgID, ProjectID: projectID, RequestedBy: user.ID,
		ScanRequestID: requestID, ScanRunID: runID, ScanType: scanType, SourceFormat: doc.SourceFormat,
		Target: target, Engine: engine, EngineDisplayName: doc.EngineName, InputDigest: digest,
		IdempotencyKey: "import-" + projectID.String() + "-" + doc.SourceFormat + "-" + rawSHA,
		RawArtifact:    rawRef, NormalizedArtifact: normalizedRef, Document: doc, Warnings: doc.Warnings,
		FinishedAt: time.Now().UTC(),
	})
	if err != nil {
		if errors.Is(err, store.ErrExists) {
			fail(c, http.StatusConflict, "document_already_imported", "an identical document has already been imported for this project")
			return false
		}
		s.internalError(c, err)
		return false
	}
	s.Store.AuditWithMeta(ctx, user.OrgID, &user.ID, "ingest."+doc.SourceFormat, req.ID.String(),
		map[string]any{"engine": doc.EngineName, "findings": len(findings), "raw_sha256": rawSHA})
	c.JSON(http.StatusCreated, gin.H{"scan_request": req, "evidence": ev, "findings": findings})
	return true
}

func (s *Server) importProjectDocument(c *gin.Context, scanType scancontract.ScanType, parse func([]byte) (ingest.Document, error), invalidCode string) {
	user, _ := currentUser(c)
	projectID, err := uuid.Parse(c.Param("id"))
	if err != nil {
		fail(c, http.StatusBadRequest, "invalid_id", "project id must be a uuid")
		return
	}
	if _, err := s.Store.ProjectByID(c.Request.Context(), user.OrgID, projectID); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			fail(c, http.StatusNotFound, "not_found", "project not found")
			return
		}
		s.internalError(c, err)
		return
	}
	if s.Artifacts == nil {
		fail(c, http.StatusServiceUnavailable, "artifact_storage_unavailable", "control-plane artifact storage is not configured")
		return
	}
	raw, ok := readImportBody(c)
	if !ok {
		return
	}
	doc, err := parse(raw)
	if err != nil {
		fail(c, http.StatusBadRequest, invalidCode, err.Error())
		return
	}
	s.persistImportedDocument(c, user, projectID, scanType, doc, raw)
}

func (s *Server) importProjectSARIF(c *gin.Context) {
	s.importProjectDocument(c, scancontract.ScanSARIF, ingest.ParseSARIF, "invalid_sarif")
}

func (s *Server) importProjectFindings(c *gin.Context) {
	s.importProjectDocument(c, scancontract.ScanGenericFindings, ingest.ParseGeneric, "invalid_findings")
}

func (s *Server) importProjectCSAF(c *gin.Context) {
	s.importProjectDocument(c, scancontract.ScanCSAF, ingest.ParseCSAF, "invalid_csaf")
}

func (s *Server) listProjectIngestedFindings(c *gin.Context) {
	user, _ := currentUser(c)
	projectID, err := uuid.Parse(c.Param("id"))
	if err != nil {
		fail(c, http.StatusBadRequest, "invalid_id", "project id must be a uuid")
		return
	}
	limit, offset, ok := boundedPageParams(c, 100, 1000)
	if !ok {
		return
	}
	var scanRequestID *uuid.UUID
	if raw := strings.TrimSpace(c.Query("scan_request_id")); raw != "" {
		id, err := uuid.Parse(raw)
		if err != nil {
			fail(c, http.StatusBadRequest, "invalid_scan_request_id", "scan_request_id must be a uuid")
			return
		}
		scanRequestID = &id
	}
	rows, total, err := s.Store.ListIngestedFindings(c.Request.Context(), user.OrgID, projectID, store.IngestedFindingFilter{
		ScanRequestID: scanRequestID, SourceFormat: c.Query("source_format"), Limit: limit, Offset: offset,
	})
	if err != nil {
		if errors.Is(err, store.ErrInvalid) {
			fail(c, http.StatusBadRequest, "invalid_filter", err.Error())
			return
		}
		s.internalError(c, err)
		return
	}
	engineFindings := make([]ingest.EngineFinding, 0, len(rows))
	for _, row := range rows {
		engineFindings = append(engineFindings, ingest.EngineFinding{
			ScanRequestID: row.ScanRequestID.String(), SourceFormat: row.SourceFormat, EngineName: row.EngineName, EngineVersion: row.EngineVersion,
			RuleID: row.RuleID, Title: row.Title, Severity: row.Severity, Message: row.Message,
			SourcePath: row.SourcePath, StartLine: row.StartLine, EndLine: row.EndLine,
			Evidence: row.Evidence, Properties: row.Properties,
		})
	}
	correlations := ingest.Correlate(engineFindings)
	summary := map[string]int{"groups": len(correlations), "single": 0, "unanimous": 0, "conflicting": 0}
	for _, group := range correlations {
		summary[group.Agreement]++
	}
	c.JSON(http.StatusOK, gin.H{
		"findings": rows, "correlations": correlations, "correlation_summary": summary,
		"page": gin.H{"limit": limit, "offset": offset, "total": total},
	})
}

// importProjectOpenVEX maps OpenVEX 0.2.0 statements to governed finding
// assessments after resolving each package identity to recorded scan evidence.
func (s *Server) importProjectOpenVEX(c *gin.Context) {
	user, _ := currentUser(c)
	projectID, err := uuid.Parse(c.Param("id"))
	if err != nil {
		fail(c, http.StatusBadRequest, "invalid_id", "project id must be a uuid")
		return
	}
	if _, err := s.Store.ProjectByID(c.Request.Context(), user.OrgID, projectID); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			fail(c, http.StatusNotFound, "not_found", "project not found")
			return
		}
		s.internalError(c, err)
		return
	}
	raw, ok := readImportBody(c)
	if !ok {
		return
	}
	statements, err := ingest.ParseOpenVEX(raw)
	if err != nil {
		fail(c, http.StatusBadRequest, "invalid_vex", err.Error())
		return
	}
	imported := []store.FindingAssessment{}
	for i, stmt := range statements {
		if msg := validateAssessmentInput(stmt.State, stmt.Justification, stmt.Detail, stmt.ImpactStatement, stmt.ActionStatement); msg != "" {
			fail(c, http.StatusBadRequest, "invalid_vex", msg)
			return
		}
		sourcePath := stmt.SourcePath
		if sourcePath == "" {
			paths, err := s.Store.FindingSourcePaths(c.Request.Context(), user.OrgID, projectID, stmt.PackagePURL, stmt.VulnerabilityID)
			if err != nil {
				s.internalError(c, err)
				return
			}
			if len(paths) == 0 {
				fail(c, http.StatusBadRequest, "unresolved_vex_target", "OpenVEX statement "+stmt.VulnerabilityID+" does not match recorded project finding evidence")
				return
			}
			if len(paths) > 1 {
				fail(c, http.StatusBadRequest, "ambiguous_vex_target", "OpenVEX statement "+stmt.VulnerabilityID+" targets multiple source paths; include identifiers.source_path")
				return
			}
			sourcePath = paths[0]
		}
		assessment, err := s.Store.UpsertFindingAssessment(c.Request.Context(), store.FindingAssessment{
			OrgID: user.OrgID, ProjectID: projectID,
			Fingerprint:     findingFingerprint(stmt.PackagePURL, stmt.VulnerabilityID, sourcePath),
			VulnerabilityID: stmt.VulnerabilityID, PackagePURL: stmt.PackagePURL, SourcePath: sourcePath,
			State: stmt.State, Justification: stmt.Justification, Detail: stmt.Detail,
			ImpactStatement: stmt.ImpactStatement, ActionStatement: stmt.ActionStatement,
			CreatedBy: &user.ID, UpdatedBy: &user.ID,
		})
		if err != nil {
			s.internalError(c, err)
			return
		}
		imported = append(imported, assessment)
		_ = i
	}
	s.Store.AuditWithMeta(c.Request.Context(), user.OrgID, &user.ID, "vex.import", projectID.String(),
		map[string]any{"statements": len(statements), "assessments": len(imported)})
	c.JSON(http.StatusOK, gin.H{"imported": len(imported), "assessments": imported})
}
