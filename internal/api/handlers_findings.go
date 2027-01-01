package api

import (
	"errors"
	"net/http"
	"strings"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"

	"github.com/dvorinka/parcelot/internal/scancontract"
	"github.com/dvorinka/parcelot/internal/store"
)

// evidencePage serves one page of persisted normalized evidence. The evidence
// record states exactly which run produced the rows; nothing is aggregated or
// merged across runs.
func (s *Server) evidencePage(c *gin.Context, evidence store.ScanEvidence, packages bool) {
	s.evidencePageExtra(c, evidence, packages, nil)
}

func (s *Server) evidencePageExtra(c *gin.Context, evidence store.ScanEvidence, packages bool, extra gin.H) {
	user, _ := currentUser(c)
	limit, offset, ok := dependencyPageParams(c)
	if !ok {
		return
	}
	body := gin.H{"evidence": evidence}
	for key, value := range extra {
		body[key] = value
	}
	var total int
	if packages {
		rows, err := s.Store.ScanPackages(c.Request.Context(), user.OrgID, evidence.ScanRunID, limit, offset)
		if err != nil {
			s.internalError(c, err)
			return
		}
		body["packages"], total = rows, evidence.PackageCount
	} else {
		rows, err := s.Store.ScanFindings(c.Request.Context(), user.OrgID, evidence.ScanRunID, limit, offset)
		if err != nil {
			s.internalError(c, err)
			return
		}
		if project, pErr := s.Store.ProjectByID(c.Request.Context(), user.OrgID, evidence.ProjectID); pErr == nil {
			s.enrichFindingOwners(c.Request.Context(), user.OrgID, project, rows)
		}
		assessments, err := s.Store.FindingAssessmentsByFingerprint(c.Request.Context(), user.OrgID, evidence.ProjectID)
		if err != nil {
			s.internalError(c, err)
			return
		}
		for i := range rows {
			if assessment, ok := assessments[findingFingerprint(rows[i].PackagePURL, rows[i].VulnerabilityID, rows[i].SourcePath)]; ok {
				rows[i].Assessment = &assessment
				store.PopulateScanFindingEvidenceQuality(&rows[i])
			}
		}
		if !packages && len(rows) > 0 {
			if snap := s.latestIntelligenceSnapshotRef(c.Request.Context(), user.OrgID); snap != nil {
				for i := range rows {
					rows[i].IntelligenceSnapshotID = snap.SnapshotID
				}
			}
		}
		body["findings"], total = rows, evidence.FindingCount
	}
	body["page"] = gin.H{"limit": limit, "offset": offset, "total": total}
	c.JSON(http.StatusOK, body)
}

func (s *Server) scanRequestEvidence(packages bool) gin.HandlerFunc {
	return func(c *gin.Context) {
		user, _ := currentUser(c)
		id, err := uuid.Parse(c.Param("id"))
		if err != nil {
			fail(c, http.StatusBadRequest, "invalid_id", "scan request id must be a uuid")
			return
		}
		evidence, err := s.Store.ScanEvidenceForRequest(c.Request.Context(), user.OrgID, id)
		if errors.Is(err, store.ErrNotFound) {
			fail(c, http.StatusNotFound, "evidence_not_found", "no persisted scan evidence exists for this scan request")
			return
		}
		if err != nil {
			s.internalError(c, err)
			return
		}
		if !s.ensureProjectPermission(c, user, evidence.ProjectID, "read") {
			return
		}
		s.evidencePage(c, evidence, packages)
	}
}

// scanRequestObservations serves persisted non-package observations of one
// scan request. Rows are exactly the digest-verified normalized-output artifact;
// no cross-run aggregation is performed.
func (s *Server) scanRequestObservations(c *gin.Context) {
	user, _ := currentUser(c)
	id, err := uuid.Parse(c.Param("id"))
	if err != nil {
		fail(c, http.StatusBadRequest, "invalid_id", "scan request id must be a uuid")
		return
	}
	evidence, err := s.Store.ScanEvidenceForRequest(c.Request.Context(), user.OrgID, id)
	if errors.Is(err, store.ErrNotFound) {
		fail(c, http.StatusNotFound, "evidence_not_found", "no persisted scan evidence exists for this scan request")
		return
	}
	if err != nil {
		s.internalError(c, err)
		return
	}
	if !s.ensureProjectPermission(c, user, evidence.ProjectID, "read") {
		return
	}
	limit, offset, ok := dependencyPageParams(c)
	if !ok {
		return
	}
	rows, err := s.Store.ScanObservations(c.Request.Context(), user.OrgID, evidence.ScanRunID, limit, offset)
	if err != nil {
		s.internalError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"evidence": evidence, "observations": rows, "page": gin.H{"limit": limit, "offset": offset, "total": evidence.FindingCount}})
}

// projectFindings returns the findings of the most recently finished succeeded
// dependency-vulnerability scan of the project. An empty result means no scan
// has succeeded, never "no vulnerabilities".
func (s *Server) projectFindings(c *gin.Context) {
	user, _ := currentUser(c)
	projectID, err := uuid.Parse(c.Param("id"))
	if err != nil {
		fail(c, http.StatusBadRequest, "invalid_id", "project id must be a uuid")
		return
	}
	ctx := c.Request.Context()
	project, err := s.Store.ProjectByID(ctx, user.OrgID, projectID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			fail(c, http.StatusNotFound, "not_found", "project not found")
			return
		}
		s.internalError(c, err)
		return
	}
	var posture *scanPostureInfo
	upload, err := s.Store.LatestScanUploadEvidence(ctx, user.OrgID, projectID, string(scancontract.ScanDependencyVulnerabilities))
	if err == nil {
		info := buildScanPosture(upload.Branch, project.DefaultBranch, 0, !upload.OnDefaultBranch)
		posture = &info
	} else if !errors.Is(err, store.ErrNotFound) {
		s.internalError(c, err)
		return
	}
	evidence, err := s.Store.LatestScanEvidence(ctx, user.OrgID, projectID, string(scancontract.ScanDependencyVulnerabilities))
	if errors.Is(err, store.ErrNotFound) {
		c.JSON(http.StatusOK, gin.H{"project_id": projectID, "evidence": nil, "findings": []store.ScanFinding{}, "page": gin.H{"limit": 0, "offset": 0, "total": 0}, "posture": posture})
		return
	}
	if err != nil {
		s.internalError(c, err)
		return
	}
	s.evidencePageExtra(c, evidence, false, gin.H{"project_id": projectID, "posture": posture})
}

const scanDiffLimit = 200

// scanRequestDiff compares the persisted findings of one scan with the
// previous succeeded scan of the same project. "Added" and "resolved" describe
// differences between two evidence sets only: they can come from changed
// manifests or from a changed vulnerability database, and the response says
// which commits were scanned so the reader can tell.
func (s *Server) scanRequestDiff(c *gin.Context) {
	user, _ := currentUser(c)
	id, err := uuid.Parse(c.Param("id"))
	if err != nil {
		fail(c, http.StatusBadRequest, "invalid_id", "scan request id must be a uuid")
		return
	}
	ctx := c.Request.Context()
	head, err := s.Store.ScanEvidenceForRequest(ctx, user.OrgID, id)
	if errors.Is(err, store.ErrNotFound) {
		fail(c, http.StatusNotFound, "evidence_not_found", "no persisted scan evidence exists for this scan request")
		return
	}
	if err != nil {
		s.internalError(c, err)
		return
	}
	if !s.ensureProjectPermission(c, user, head.ProjectID, "read") {
		return
	}
	base, err := s.Store.PreviousScanEvidence(ctx, user.OrgID, head)
	if errors.Is(err, store.ErrNotFound) {
		c.JSON(http.StatusOK, gin.H{"head": head, "base": nil, "added": []store.ScanFinding{}, "resolved": []store.ScanFinding{},
			"added_total": 0, "resolved_total": 0, "unchanged_total": 0, "list_limit": scanDiffLimit})
		return
	}
	if err != nil {
		s.internalError(c, err)
		return
	}
	added, addedTotal, err := s.Store.ScanFindingsOnlyIn(ctx, user.OrgID, head.ScanRunID, base.ScanRunID, scanDiffLimit)
	if err != nil {
		s.internalError(c, err)
		return
	}
	resolved, resolvedTotal, err := s.Store.ScanFindingsOnlyIn(ctx, user.OrgID, base.ScanRunID, head.ScanRunID, scanDiffLimit)
	if err != nil {
		s.internalError(c, err)
		return
	}
	if project, pErr := s.Store.ProjectByID(ctx, user.OrgID, head.ProjectID); pErr == nil {
		s.enrichFindingOwners(ctx, user.OrgID, project, added)
		s.enrichFindingOwners(ctx, user.OrgID, project, resolved)
	}
	c.JSON(http.StatusOK, gin.H{"head": head, "base": base, "added": added, "resolved": resolved,
		"added_total": addedTotal, "resolved_total": resolvedTotal,
		"unchanged_total": head.FindingCount - addedTotal, "list_limit": scanDiffLimit})
}

func (s *Server) listSBOMs(c *gin.Context) {
	user, _ := currentUser(c)
	projectID, ok := parseOptionalProjectID(c)
	if !ok || !s.ensureOptionalProjectRead(c, user, projectID) {
		return
	}
	scanType := strings.TrimSpace(c.Query("scan_type"))
	if scanType != "" && scanType != string(scancontract.ScanSBOM) && scanType != string(scancontract.ScanDependencyVulnerabilities) {
		fail(c, http.StatusBadRequest, "invalid_scan_type", "scan_type must be sbom-analysis or dependency-vulnerabilities")
		return
	}
	limit, offset, ok := dependencyPageParams(c)
	if !ok {
		return
	}
	latestOnly, ok := parseBoolQuery(c, "latest_only")
	if !ok {
		return
	}
	q := strings.TrimSpace(c.Query("q"))
	rows, summary, total, err := s.Store.SBOMCatalogFiltered(c.Request.Context(), user.OrgID, store.SBOMCatalogFilter{
		ProjectID:  projectID,
		ScanType:   scanType,
		Query:      q,
		LatestOnly: latestOnly,
		Limit:      limit,
		Offset:     offset,
	})
	if err != nil {
		s.internalError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{
		"sboms":   rows,
		"summary": summary,
		"page":    gin.H{"limit": limit, "offset": offset, "total": total},
	})
}

func (s *Server) scanRequestSBOMDiff(c *gin.Context) {
	user, _ := currentUser(c)
	id, err := uuid.Parse(c.Param("id"))
	if err != nil {
		fail(c, http.StatusBadRequest, "invalid_id", "scan request id must be a uuid")
		return
	}
	ctx := c.Request.Context()
	head, err := s.Store.ScanEvidenceForRequest(ctx, user.OrgID, id)
	if errors.Is(err, store.ErrNotFound) {
		fail(c, http.StatusNotFound, "evidence_not_found", "no persisted scan evidence exists for this scan request")
		return
	}
	if err != nil {
		s.internalError(c, err)
		return
	}
	if !s.ensureProjectPermission(c, user, head.ProjectID, "read") {
		return
	}
	var base store.ScanEvidence
	if rawBase := strings.TrimSpace(c.Query("base")); rawBase != "" {
		baseID, parseErr := uuid.Parse(rawBase)
		if parseErr != nil || baseID == id {
			fail(c, http.StatusBadRequest, "invalid_base", "base must be a distinct scan request uuid")
			return
		}
		base, err = s.Store.ScanEvidenceForRequest(ctx, user.OrgID, baseID)
		if errors.Is(err, store.ErrNotFound) {
			fail(c, http.StatusNotFound, "evidence_not_found", "no persisted scan evidence exists for base scan request")
			return
		}
		if err != nil {
			s.internalError(c, err)
			return
		}
		if !s.ensureProjectPermission(c, user, base.ProjectID, "read") {
			return
		}
	} else {
		base, err = s.Store.PreviousScanEvidence(ctx, user.OrgID, head)
		if errors.Is(err, store.ErrNotFound) {
			c.JSON(http.StatusOK, gin.H{"head": head, "base": nil, "added": []store.ScanPackage{}, "removed": []store.ScanPackage{},
				"added_total": 0, "removed_total": 0, "unchanged_total": 0, "list_limit": scanDiffLimit})
			return
		}
		if err != nil {
			s.internalError(c, err)
			return
		}
	}
	added, addedTotal, err := s.Store.ScanPackagesOnlyIn(ctx, user.OrgID, head.ScanRunID, base.ScanRunID, scanDiffLimit)
	if err != nil {
		s.internalError(c, err)
		return
	}
	removed, removedTotal, err := s.Store.ScanPackagesOnlyIn(ctx, user.OrgID, base.ScanRunID, head.ScanRunID, scanDiffLimit)
	if err != nil {
		s.internalError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"head": head, "base": base, "added": added, "removed": removed,
		"added_total": addedTotal, "removed_total": removedTotal,
		"unchanged_total": head.PackageCount - addedTotal, "list_limit": scanDiffLimit})
}
