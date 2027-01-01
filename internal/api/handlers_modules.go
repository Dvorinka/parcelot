package api

import (
	"bytes"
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

	"github.com/dvorinka/parcelot/internal/ingest"
	"github.com/dvorinka/parcelot/internal/module"
	"github.com/dvorinka/parcelot/internal/scancontract"
	"github.com/dvorinka/parcelot/internal/store"
)

const maxModuleUploadBytes = module.MaxArchiveBytes

func (s *Server) listModules(c *gin.Context) {
	user, _ := currentUser(c)
	limit := 100
	if raw := strings.TrimSpace(c.Query("limit")); raw != "" {
		parsed, err := strconv.Atoi(raw)
		if err != nil || parsed < 1 || parsed > 200 {
			fail(c, http.StatusBadRequest, "invalid_limit", "limit must be an integer between 1 and 200")
			return
		}
		limit = parsed
	}
	rows, err := s.Store.ListModules(c.Request.Context(), user.OrgID, limit)
	if err != nil {
		s.internalError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"modules": rows})
}

func (s *Server) listEngineAdapters(c *gin.Context) {
	c.JSON(http.StatusOK, gin.H{"adapters": ingest.EngineAdapters()})
}

// installModule verifies a signed parcelot.module.v1 archive, pins its archive
// and manifest digests, and records the module. Module code never runs here.
func (s *Server) installModule(c *gin.Context) {
	user, _ := currentUser(c)
	if s.Artifacts == nil {
		fail(c, http.StatusServiceUnavailable, "artifact_storage_unavailable", "control-plane artifact storage is not configured")
		return
	}
	trusted := ""
	if s.Cfg != nil {
		trusted = s.Cfg.ModuleTrustedKeys
	}
	keys, err := module.ParseTrustedKeys(trusted)
	if err != nil || len(keys) == 0 {
		fail(c, http.StatusConflict, "module_signing_unavailable", "no trusted module signing keys are configured in PARCELOT_MODULE_TRUSTED_KEYS")
		return
	}
	c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, maxModuleUploadBytes+(1<<20))
	if err := c.Request.ParseMultipartForm(1 << 20); err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			fail(c, http.StatusRequestEntityTooLarge, "module_too_large", "module archive exceeds the 16 MiB API limit")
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
	raw, err := io.ReadAll(io.LimitReader(file, maxModuleUploadBytes+1))
	if err != nil {
		fail(c, http.StatusBadRequest, "invalid_archive", "module archive could not be read")
		return
	}
	if len(raw) > maxModuleUploadBytes {
		fail(c, http.StatusRequestEntityTooLarge, "module_too_large", "module archive exceeds the 16 MiB API limit")
		return
	}
	manifest, _, err := module.ParseArchive(raw)
	if err != nil {
		fail(c, http.StatusBadRequest, "invalid_module", err.Error())
		return
	}
	fingerprint, err := module.VerifySignature(manifest, keys)
	if err != nil {
		fail(c, http.StatusBadRequest, "invalid_signature", err.Error())
		return
	}
	manifestDigest, err := manifest.Digest()
	if err != nil {
		fail(c, http.StatusBadRequest, "invalid_module", err.Error())
		return
	}
	archiveSum := sha256.Sum256(raw)
	archiveSHA := hex.EncodeToString(archiveSum[:])
	storage := s.Artifacts.DefaultStorage()
	key := fmt.Sprintf("orgs/%s/modules/%s/%s/%s.tar.gz", user.OrgID, manifest.ID, manifest.Version, archiveSHA)
	ref := scancontract.ArtifactRef{
		Kind: scancontract.ArtifactModule, Storage: storage, Key: key,
		SHA256: archiveSHA, SizeBytes: int64(len(raw)), MediaType: "application/gzip", Schema: module.ManifestSchema,
	}
	if _, _, err := s.Artifacts.Put(c.Request.Context(), ref, bytes.NewReader(raw)); err != nil {
		writeArtifactError(c, err)
		return
	}
	installed, err := s.Store.InstallModule(c.Request.Context(), store.InstalledModule{
		OrgID: user.OrgID, ModuleID: manifest.ID, Version: manifest.Version, Type: manifest.Type,
		Manifest: manifest, ManifestSHA256: manifestDigest, ArchiveSHA256: archiveSHA,
		ArchiveStorage: storage, ArchiveKey: key, ArchiveSizeBytes: int64(len(raw)),
		Signature: manifest.Signature, SigningKey: fingerprint, License: manifest.License, InstalledBy: &user.ID,
	})
	if err != nil {
		if errors.Is(err, store.ErrExists) {
			fail(c, http.StatusConflict, "module_exists", "this module id and version is already installed")
			return
		}
		s.internalError(c, err)
		return
	}
	s.Store.AuditWithMeta(c.Request.Context(), user.OrgID, &user.ID, "module.installed",
		installed.ID.String(), map[string]any{
			"module_id": installed.ModuleID, "version": installed.Version,
			"manifest_sha256": installed.ManifestSHA256, "archive_sha256": installed.ArchiveSHA256,
			"signing_key": installed.SigningKey,
		})
	c.JSON(http.StatusCreated, gin.H{"module": installed})
}

func (s *Server) removeModule(c *gin.Context) {
	user, _ := currentUser(c)
	id, err := uuid.Parse(c.Param("id"))
	if err != nil {
		fail(c, http.StatusBadRequest, "invalid_id", "module id must be a uuid")
		return
	}
	if err := s.Store.RemoveModule(c.Request.Context(), user.OrgID, id); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			fail(c, http.StatusNotFound, "not_found", "module not found")
			return
		}
		s.internalError(c, err)
		return
	}
	s.Store.Audit(c.Request.Context(), user.OrgID, &user.ID, "module.removed", id.String())
	c.Status(http.StatusNoContent)
}

type createModuleScanInput struct {
	ModuleID       uuid.UUID `json:"module_id"`
	IdempotencyKey string    `json:"idempotency_key"`
	Priority       int       `json:"priority"`
	MaxAttempts    int       `json:"max_attempts"`
}

// createModuleScan queues one installed scanner module against the project's
// latest complete repository snapshot. The worker receives only the pinned
// module archive and manifest-derived isolation policy; the API executes no
// module code.
func (s *Server) createModuleScan(c *gin.Context) {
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
	var input createModuleScanInput
	if err := c.ShouldBindJSON(&input); err != nil {
		fail(c, http.StatusBadRequest, "invalid_json", "request body must be valid json")
		return
	}
	if input.ModuleID == uuid.Nil {
		fail(c, http.StatusBadRequest, "invalid_module", "module_id is required")
		return
	}
	if input.MaxAttempts == 0 {
		input.MaxAttempts = 3
	}
	if input.MaxAttempts < 1 || input.MaxAttempts > 10 {
		fail(c, http.StatusBadRequest, "invalid_scan_request", "max_attempts must be between 1 and 10")
		return
	}
	if input.Priority == 0 {
		input.Priority = 100
	}
	if input.Priority < 1 || input.Priority > 1000 {
		fail(c, http.StatusBadRequest, "invalid_scan_request", "priority must be between 1 and 1000")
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
	if !s.ensureProjectPermission(c, user, project.ID, "maintain") {
		return
	}
	mod, err := s.Store.ModuleByID(ctx, user.OrgID, input.ModuleID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			fail(c, http.StatusNotFound, "not_found", "module not found")
			return
		}
		s.internalError(c, err)
		return
	}
	if mod.Type != module.TypeScanner {
		fail(c, http.StatusBadRequest, "invalid_module_type", "only scanner modules can run as scan requests")
		return
	}
	snapshot, err := s.Store.LatestRepositorySnapshot(ctx, user.OrgID, project.ID)
	if errors.Is(err, store.ErrNotFound) {
		fail(c, http.StatusConflict, "no_scan_input", "project has no repository snapshot; connect a provider and wait for inventory")
		return
	}
	if err != nil {
		s.internalError(c, err)
		return
	}
	if snapshot.Truncated || snapshot.Error != "" {
		fail(c, http.StatusConflict, "snapshot_incomplete", "the latest repository snapshot is incomplete and cannot be scanned")
		return
	}
	snapshotID := snapshot.ID
	target := scancontract.ScanTarget{Kind: scancontract.TargetRepositorySnapshot, SnapshotID: &snapshotID, Reference: snapshot.CommitSHA}
	engine := scancontract.EngineSpec{Name: "module", Version: mod.Version, ConfigSHA256: mod.ManifestSHA256}
	moduleRef := scancontract.ArtifactRef{
		Kind: scancontract.ArtifactModule, Storage: mod.ArchiveStorage, Key: mod.ArchiveKey,
		SHA256: mod.ArchiveSHA256, SizeBytes: mod.ArchiveSizeBytes, MediaType: "application/gzip", Schema: module.ManifestSchema,
	}
	if !s.Artifacts.Supports(mod.ArchiveStorage) {
		fail(c, http.StatusConflict, "artifact_storage_unavailable", "module archive storage backend is not configured on this control plane")
		return
	}
	if err := s.Artifacts.Verify(ctx, moduleRef); err != nil {
		writeArtifactError(c, err)
		return
	}
	idempotencyKey := strings.TrimSpace(input.IdempotencyKey)
	if idempotencyKey == "" {
		idempotencyKey = "module-scan-" + uuid.NewString()
	}
	timeout := mod.Manifest.ResourceLimits.TimeoutSeconds
	work := scancontract.WorkEnvelope{
		Contract: scancontract.Version, ScanRequestID: uuid.New(), ScanRunID: uuid.New(),
		OrgID: user.OrgID, ProjectID: project.ID, IdempotencyKey: idempotencyKey,
		ScanType: scancontract.ScanModule, Engine: engine, Target: target,
		InputArtifacts: []scancontract.ArtifactRef{moduleRef},
		Isolation:      module.IsolationPolicy(mod.Manifest),
		TimeoutSeconds: timeout,
		Lease:          scancontract.Lease{ID: uuid.New(), ExpiresAt: time.Now().UTC().Add(time.Duration(timeout) * time.Second), HeartbeatIntervalSeconds: 15},
		Priority:       input.Priority, Attempt: 1,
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
	stored, err := s.Store.CreateScanRequest(ctx, store.ScanRequest{
		ID: work.ScanRequestID, OrgID: user.OrgID, ProjectID: project.ID, ScanType: string(work.ScanType),
		Target: targetRaw, Engine: engineRaw, Isolation: isolationRaw, WorkerPool: "default",
		InputDigest: work.InputDigest, IdempotencyKey: work.IdempotencyKey,
		Priority: work.Priority, TimeoutSeconds: work.TimeoutSeconds,
		MaxAttempts: input.MaxAttempts, RequestedBy: &user.ID,
	}, []store.ScanArtifact{{
		Kind: string(moduleRef.Kind), Storage: moduleRef.Storage, Key: moduleRef.Key, SHA256: moduleRef.SHA256,
		SizeBytes: moduleRef.SizeBytes, MediaType: moduleRef.MediaType, Schema: moduleRef.Schema,
	}})
	if err != nil {
		if errors.Is(err, store.ErrExists) {
			fail(c, http.StatusConflict, "scan_request_exists", "idempotency key already exists for this organization")
			return
		}
		s.internalError(c, err)
		return
	}
	s.Store.AuditWithMeta(ctx, user.OrgID, &user.ID, "scan_request.create", stored.ID.String(),
		map[string]any{"module_id": mod.ModuleID, "module_version": mod.Version, "module_record_id": mod.ID.String()})
	c.JSON(http.StatusCreated, gin.H{"scan_request": stored, "module": gin.H{"id": mod.ID, "module_id": mod.ModuleID, "version": mod.Version}})
}
