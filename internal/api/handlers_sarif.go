package api

import (
	"errors"
	"net/http"
	"strconv"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"go.uber.org/zap"

	"github.com/dvorinka/parcelot/internal/ciscan"
	"github.com/dvorinka/parcelot/internal/store"
)

// downloadScanSARIF streams persisted normalized scan evidence as SARIF 2.1.0
// for code-scanning uploads. Secrets and misconfigurations stay redacted.
func (s *Server) downloadScanSARIF(c *gin.Context) {
	user, _ := currentUser(c)
	id, err := uuid.Parse(c.Param("id"))
	if err != nil {
		fail(c, http.StatusBadRequest, "invalid_id", "scan request id must be a uuid")
		return
	}
	request, err := s.Store.ScanRequestByID(c.Request.Context(), user.OrgID, id)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			fail(c, http.StatusNotFound, "not_found", "scan request not found")
			return
		}
		s.internalError(c, err)
		return
	}
	if !s.ensureProjectPermission(c, user, request.ProjectID, "read") {
		return
	}
	if request.Status != "succeeded" {
		fail(c, http.StatusConflict, "invalid_state", "only succeeded scans with persisted evidence can be exported as SARIF")
		return
	}
	evidence, err := s.Store.ScanEvidenceForRequest(c.Request.Context(), user.OrgID, id)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			fail(c, http.StatusNotFound, "evidence_not_found", "scan has no persisted normalized evidence")
			return
		}
		s.internalError(c, err)
		return
	}
	findings, err := s.Store.ScanFindings(c.Request.Context(), user.OrgID, evidence.ScanRunID, evidence.FindingCount, 0)
	if err != nil {
		s.internalError(c, err)
		return
	}
	observations, err := s.Store.ScanObservations(c.Request.Context(), user.OrgID, evidence.ScanRunID, evidence.FindingCount, 0)
	if err != nil {
		s.internalError(c, err)
		return
	}
	report := ciscan.Report{
		Schema:       "parcelot.ciscan.v1",
		Findings:     make([]ciscan.Finding, 0, len(findings)),
		Secrets:      []ciscan.Observation{},
		Misconfigs:   []ciscan.Observation{},
		Packages:     []ciscan.Package{},
		Manifests:    []string{},
		Warnings:     evidence.Warnings,
		Coverage:     ciscan.Coverage{Failed: []ciscan.CoverageFile{}, Skipped: []ciscan.CoverageFile{}},
		FileDigests:  map[string]string{},
		FileWarnings: map[string][]string{},
	}
	for i := range findings {
		f := &findings[i]
		report.Findings = append(report.Findings, ciscan.Finding{
			VulnerabilityID:    f.VulnerabilityID,
			Aliases:            f.Aliases,
			Summary:            f.Summary,
			Severity:           f.Severity,
			SeveritySource:     f.SeveritySource,
			FixedVersions:      f.FixedVersions,
			AffectedRanges:     f.AffectedRanges,
			RangeEvaluation:    f.RangeEvaluation,
			PackagePURL:        f.PackagePURL,
			PackageName:        f.PackageName,
			PackageVersion:     f.PackageVersion,
			Ecosystem:          f.Ecosystem,
			SourcePath:         f.SourcePath,
			Called:             f.Called,
			Reachability:       f.Reachability,
			ReachabilitySource: f.ReachabilitySource,
			ReachabilityTier:   f.ReachabilityTier,
		})
	}
	for _, o := range observations {
		obs := ciscan.Observation{
			ObservationID: o.ObservationID,
			Kind:          o.Kind,
			Category:      o.Category,
			Title:         o.Title,
			Severity:      o.Severity,
			SourcePath:    o.SourcePath,
			StartLine:     o.StartLine,
			EndLine:       o.EndLine,
			MatchOffset:   o.MatchOffset,
			RedactedMatch: o.RedactedMatch,
		}
		if obs.RedactedMatch == "" {
			obs.RedactedMatch = "[redacted]"
		}
		if o.Kind == "secret" {
			report.Secrets = append(report.Secrets, obs)
		} else {
			report.Misconfigs = append(report.Misconfigs, obs)
		}
	}
	filename := "parcelot-scan-" + id.String() + ".sarif"
	c.Header("Content-Type", "application/sarif+json")
	c.Header("Content-Disposition", "attachment; filename="+strconv.Quote(filename))
	c.Header("X-Parcelot-SARIF-Schema", "sarif-2.1.0")
	c.Header("Cache-Control", "private, no-store")
	c.Status(http.StatusOK)
	if err := ciscan.WriteSARIF(c.Writer, report); err != nil {
		s.Log.Error("streamed SARIF export failed", zap.Error(err))
		return
	}
	if f, ok := c.Writer.(http.Flusher); ok {
		f.Flush()
	}
}
