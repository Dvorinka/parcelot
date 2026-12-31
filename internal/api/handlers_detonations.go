package api

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"

	"github.com/dvorinka/parcelot/internal/archiveinspect"
	"github.com/dvorinka/parcelot/internal/detonation"
	"github.com/dvorinka/parcelot/internal/scancontract"
	"github.com/dvorinka/parcelot/internal/store"
)

const maxDetonationUploadBytes = detonation.MaxArchiveSize

func detonationPublicKeyForWorker(worker store.ScanWorker) (ed25519.PublicKey, error) {
	var capabilities struct {
		DetonationPublicKey string `json:"detonation_public_key"`
	}
	if err := json.Unmarshal(worker.Capabilities, &capabilities); err != nil {
		return nil, errors.New("worker capabilities are not valid JSON for detonation verification")
	}
	if strings.TrimSpace(capabilities.DetonationPublicKey) == "" {
		return nil, errors.New("scan worker has no capabilities.detonation_public_key registered for signed detonation output")
	}
	key, err := detonation.ParsePublicKey(capabilities.DetonationPublicKey)
	if err != nil {
		return nil, fmt.Errorf("worker detonation public key: %w", err)
	}
	return key, nil
}

// createDetonation accepts a package archive upload, validates it statically,
// stores immutable bytes in artifact storage and queues one opt-in
// package-detonation scan. No package code executes in parcelot-api.
func (s *Server) createDetonation(c *gin.Context) {
	user, _ := currentUser(c)
	projectID, err := uuid.Parse(c.Param("id"))
	if err != nil {
		fail(c, http.StatusBadRequest, "invalid_id", "project id must be a uuid")
		return
	}
	if s.Artifacts == nil {
		fail(c, http.StatusServiceUnavailable, "artifact_storage_unavailable", "control-plane artifact storage is not configured")
		return
	}
	project, err := s.Store.ProjectByID(c.Request.Context(), user.OrgID, projectID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			fail(c, http.StatusNotFound, "not_found", "project not found")
			return
		}
		s.internalError(c, err)
		return
	}
	if !s.ensureProjectPermission(c, user, project.ID, "maintain") {
		return
	}
	c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, maxDetonationUploadBytes+(1<<20))
	if err := c.Request.ParseMultipartForm(1 << 20); err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			fail(c, http.StatusRequestEntityTooLarge, "archive_too_large", "package archive exceeds the 64 MiB API limit")
			return
		}
		fail(c, http.StatusBadRequest, "invalid_multipart", "request must be multipart/form-data with field archive")
		return
	}
	if c.Request.MultipartForm != nil {
		defer func() { _ = c.Request.MultipartForm.RemoveAll() }()
	}
	file, _, err := c.Request.FormFile("archive")
	if err != nil {
		fail(c, http.StatusBadRequest, "missing_archive", "multipart field archive is required")
		return
	}
	defer func() { _ = file.Close() }()
	raw, err := io.ReadAll(io.LimitReader(file, maxDetonationUploadBytes+1))
	if err != nil {
		fail(c, http.StatusBadRequest, "invalid_archive", "package archive could not be read")
		return
	}
	if len(raw) == 0 {
		fail(c, http.StatusBadRequest, "invalid_archive", "package archive is empty")
		return
	}
	if len(raw) > maxDetonationUploadBytes {
		fail(c, http.StatusRequestEntityTooLarge, "archive_too_large", "package archive exceeds the 64 MiB API limit")
		return
	}
	inspected, err := archiveinspect.InspectArchive(raw)
	if err != nil {
		fail(c, http.StatusBadRequest, "invalid_archive", err.Error())
		return
	}
	ecosystem := detonation.NormalizeEcosystem(c.Request.FormValue("ecosystem"))
	packageName := strings.TrimSpace(c.Request.FormValue("package_name"))
	packageVersion := strings.TrimSpace(c.Request.FormValue("package_version"))
	if err := detonation.ValidatePackageTarget(ecosystem, packageName, packageVersion); err != nil {
		fail(c, http.StatusBadRequest, "invalid_package", err.Error())
		return
	}
	networkPolicy := strings.ToLower(strings.TrimSpace(c.Request.FormValue("network_policy")))
	if networkPolicy == "" {
		networkPolicy = detonation.NetworkPolicyNone
	}
	allowedEgress := []string{}
	switch networkPolicy {
	case detonation.NetworkPolicyNone:
		if strings.TrimSpace(c.Request.FormValue("allowed_egress")) != "" {
			fail(c, http.StatusBadRequest, "invalid_network_policy", "allowed_egress is valid only with network_policy=controlled-egress")
			return
		}
	case detonation.NetworkPolicyControlledEgress:
		for _, host := range strings.Split(c.Request.FormValue("allowed_egress"), ",") {
			host = detonation.NormalizeHostname(host)
			if host == "" {
				continue
			}
			if !detonation.ValidHostname(host) {
				fail(c, http.StatusBadRequest, "invalid_network_policy", fmt.Sprintf("allowed_egress host %q is not a bare lowercase hostname", host))
				return
			}
			allowedEgress = append(allowedEgress, host)
		}
		if len(allowedEgress) == 0 {
			fail(c, http.StatusBadRequest, "invalid_network_policy", "controlled-egress requires at least one allowed host")
			return
		}
		if len(allowedEgress) > 16 {
			fail(c, http.StatusBadRequest, "invalid_network_policy", "at most 16 allowed egress hosts are permitted")
			return
		}
	default:
		fail(c, http.StatusBadRequest, "invalid_network_policy", "network_policy must be none or controlled-egress")
		return
	}
	maxAttempts := 3
	if raw := strings.TrimSpace(c.Request.FormValue("max_attempts")); raw != "" {
		parsed, parseErr := strconv.Atoi(raw)
		if parseErr != nil || parsed < 1 || parsed > 10 {
			fail(c, http.StatusBadRequest, "invalid_scan_request", "max_attempts must be between 1 and 10")
			return
		}
		maxAttempts = parsed
	}
	priority := 100
	if raw := strings.TrimSpace(c.Request.FormValue("priority")); raw != "" {
		parsed, parseErr := strconv.Atoi(raw)
		if parseErr != nil || parsed < 1 || parsed > 1000 {
			fail(c, http.StatusBadRequest, "invalid_scan_request", "priority must be between 1 and 1000")
			return
		}
		priority = parsed
	}
	idempotencyKey := strings.TrimSpace(c.Request.FormValue("idempotency_key"))
	if idempotencyKey == "" {
		idempotencyKey = "detonation-" + uuid.NewString()
	}
	archiveSum := sha256.Sum256(raw)
	archiveSHA := hex.EncodeToString(archiveSum[:])
	extension := "tar.gz"
	mediaType := "application/gzip"
	if inspected.Format == "zip" {
		extension = "zip"
		mediaType = "application/zip"
	}
	storage := s.Artifacts.DefaultStorage()
	key := fmt.Sprintf("orgs/%s/detonations/packages/%s.%s", user.OrgID, archiveSHA, extension)
	archiveRef := scancontract.ArtifactRef{
		Kind: scancontract.ArtifactPackage, Storage: storage, Key: key, SHA256: archiveSHA,
		SizeBytes: int64(len(raw)), MediaType: mediaType, Schema: "package-archive",
	}
	if _, _, err := s.Artifacts.Put(c.Request.Context(), archiveRef, bytes.NewReader(raw)); err != nil {
		writeArtifactError(c, err)
		return
	}
	limits := detonation.DefaultLimits()
	policy := scancontract.IsolationPolicy{
		DisposableWorkspace: true, NetworkPolicy: networkPolicy, AllowedEgress: allowedEgress,
		CredentialMode: "none", ReadOnlyRootFilesystem: true, NoNewPrivileges: true,
		MaxOutputBytes: 8 << 20, MaxArtifactBytes: 32 << 20,
		MaxMemoryMiB: limits.MaxMemoryMiB, MaxPIDs: limits.MaxPIDs,
		MaxCPUMillicores: limits.MaxCPUMillicores, MaxDiskMiB: limits.MaxDiskMiB,
		ReadOnlyWorkspace: false,
	}
	target := scancontract.ScanTarget{
		Kind: scancontract.TargetPackageArchive, Reference: archiveSHA,
		Ecosystem: ecosystem, PackageName: packageName, PackageVersion: packageVersion,
	}
	engine := scancontract.EngineSpec{Name: "detonation-probe", Version: detonation.ProbeVersion, ConfigSHA256: detonation.DefaultConfigSHA256}
	timeout := limits.TimeoutSeconds
	work := scancontract.WorkEnvelope{
		Contract: scancontract.Version, ScanRequestID: uuid.New(), ScanRunID: uuid.New(),
		OrgID: user.OrgID, ProjectID: project.ID, IdempotencyKey: idempotencyKey,
		ScanType: scancontract.ScanDetonation, Engine: engine, Target: target,
		InputArtifacts: []scancontract.ArtifactRef{archiveRef}, Isolation: policy,
		TimeoutSeconds: timeout,
		Lease:          scancontract.Lease{ID: uuid.New(), ExpiresAt: time.Now().UTC().Add(time.Duration(timeout) * time.Second), HeartbeatIntervalSeconds: 15},
		Priority:       priority, Attempt: 1,
	}
	if err := work.SealInputDigest(); err != nil {
		fail(c, http.StatusBadRequest, "invalid_scan_request", err.Error())
		return
	}
	if err := work.Validate(); err != nil {
		fail(c, http.StatusBadRequest, "invalid_scan_request", err.Error())
		return
	}
	targetRaw, _ := json.Marshal(work.Target)
	engineRaw, _ := json.Marshal(work.Engine)
	isolationRaw, _ := json.Marshal(work.Isolation)
	stored, err := s.Store.CreateScanRequest(c.Request.Context(), store.ScanRequest{
		ID: work.ScanRequestID, OrgID: user.OrgID, ProjectID: project.ID, ScanType: string(work.ScanType),
		Target: targetRaw, Engine: engineRaw, Isolation: isolationRaw, WorkerPool: "default",
		InputDigest: work.InputDigest, IdempotencyKey: work.IdempotencyKey,
		Priority: work.Priority, TimeoutSeconds: work.TimeoutSeconds,
		MaxAttempts: maxAttempts, RequestedBy: &user.ID,
	}, []store.ScanArtifact{{
		Kind: string(archiveRef.Kind), Storage: archiveRef.Storage, Key: archiveRef.Key, SHA256: archiveRef.SHA256,
		SizeBytes: archiveRef.SizeBytes, MediaType: archiveRef.MediaType, Schema: archiveRef.Schema,
	}})
	if err != nil {
		if errors.Is(err, store.ErrExists) {
			fail(c, http.StatusConflict, "scan_request_exists", "idempotency key already exists for this organization")
			return
		}
		s.internalError(c, err)
		return
	}
	det, err := s.Store.CreateDetonation(c.Request.Context(), store.Detonation{
		OrgID: user.OrgID, ProjectID: project.ID, ScanRequestID: stored.ID,
		PackageName: packageName, PackageVersion: packageVersion, Ecosystem: ecosystem,
		ArchiveSHA256: archiveSHA, NetworkPolicy: networkPolicy, Status: "queued",
		BehavioralEvidence: true, BlockAuthority: false,
	})
	if err != nil {
		s.internalError(c, err)
		return
	}
	s.Store.AuditWithMeta(c.Request.Context(), user.OrgID, &user.ID, "detonation.queued",
		det.ID.String(), map[string]any{
			"scan_request_id": stored.ID.String(), "ecosystem": ecosystem,
			"package_name": packageName, "package_version": packageVersion,
			"archive_sha256": archiveSHA, "network_policy": networkPolicy,
		})
	c.JSON(http.StatusCreated, gin.H{"detonation": det, "scan_request": stored})
}

func (s *Server) listDetonations(c *gin.Context) {
	user, _ := currentUser(c)
	projectID, ok := parseOptionalProjectID(c)
	if !ok || !s.ensureOptionalProjectRead(c, user, projectID) {
		return
	}
	limit, offset, ok := boundedPageParams(c, 100, 200)
	if !ok {
		return
	}
	rows, total, err := s.Store.ListDetonations(c.Request.Context(), user.OrgID, projectID, c.Query("status"), limit, offset)
	if err != nil {
		if errors.Is(err, store.ErrInvalid) {
			fail(c, http.StatusBadRequest, "invalid_filter", err.Error())
			return
		}
		s.internalError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{
		"detonations": rows,
		"page":        gin.H{"limit": limit, "offset": offset, "total": total},
	})
}

func (s *Server) getDetonation(c *gin.Context) {
	user, _ := currentUser(c)
	id, err := uuid.Parse(c.Param("id"))
	if err != nil {
		fail(c, http.StatusBadRequest, "invalid_id", "detonation id must be a uuid")
		return
	}
	det, err := s.Store.DetonationByID(c.Request.Context(), user.OrgID, id)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			fail(c, http.StatusNotFound, "not_found", "detonation not found")
			return
		}
		s.internalError(c, err)
		return
	}
	if !s.ensureProjectPermission(c, user, det.ProjectID, "read") {
		return
	}
	c.JSON(http.StatusOK, gin.H{"detonation": det})
}
