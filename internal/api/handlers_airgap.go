package api

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/gin-gonic/gin"

	"github.com/dvorinka/parcelot/internal/airgap"
	"github.com/dvorinka/parcelot/internal/intel"
	"github.com/dvorinka/parcelot/internal/osvmirror"
	"github.com/dvorinka/parcelot/internal/store"
)

const (
	maxAirgapRequestBytes = 1 << 20
	maxAirgapBundleBytes  = 64 << 20
	maxAirgapRecordBytes  = 8 << 20
	maxAirgapKeyBytes     = 16 << 10
	airgapEcosystemBatch  = 500
)

var (
	errAirgapBadPrivateKey      = errors.New("invalid private key PEM")
	errAirgapBadPublicKey       = errors.New("invalid public key PEM")
	errAirgapBundleTooLarge     = errors.New("air-gap bundle exceeds size limit")
	errAirgapInvalidPayload     = errors.New("invalid air-gap bundle payload")
	errAirgapUnsupportedPayload = errors.New("unsupported air-gap bundle payload")
	errAirgapNoChanges          = errors.New("no intelligence sources changed since the base snapshot")
)

var airgapImportLimits = airgap.Limits{
	MaxFiles:      512,
	MaxFileBytes:  64 << 20,
	MaxTotalBytes: 128 << 20,
}

type airgapExportRequest struct {
	PrivateKeyPEM   string   `json:"private_key_pem"`
	Ecosystems      []string `json:"ecosystems"`
	SinceSnapshotID string   `json:"since_snapshot_id,omitempty"`
}

type airgapEcosystemImport struct {
	Ecosystem    string     `json:"ecosystem"`
	Records      int        `json:"records"`
	LastModified *time.Time `json:"last_modified,omitempty"`
}

// normalizeAirgapEcosystems validates and canonicalizes requested OSV
// ecosystems via osvmirror.ParseEcosystems. Empty input returns nil, nil.
func normalizeAirgapEcosystems(list []string) ([]string, error) {
	if len(list) == 0 {
		return nil, nil
	}
	parsed, err := osvmirror.ParseEcosystems(strings.Join(list, ","))
	if err != nil {
		return nil, err
	}
	return parsed, nil
}

// buildAirgapMirrorBundle packs factual OSV mirror records into an
// Ed25519-signed tar.gz bundle containing manifest.json, signature.json, and
// files/osv_mirror/<ecosystem>.jsonl payload files.
func buildAirgapMirrorBundle(recordsByEco map[string][]store.OSVRecordRow, privateKeyPEM string, maxBytes int64) ([]byte, airgap.Manifest, error) {
	if err := airgap.ValidatePrivateKeyPEM(privateKeyPEM); err != nil {
		return nil, airgap.Manifest{}, fmt.Errorf("%w: %v", errAirgapBadPrivateKey, err)
	}
	if maxBytes <= 0 {
		maxBytes = maxAirgapBundleBytes
	}
	ecosystems := make([]string, 0, len(recordsByEco))
	for eco := range recordsByEco {
		ecosystems = append(ecosystems, eco)
	}
	sort.Strings(ecosystems)
	tmpRoot, err := os.MkdirTemp("", "parcelot-airgap-export-*")
	if err != nil {
		return nil, airgap.Manifest{}, err
	}
	defer func() { _ = os.RemoveAll(tmpRoot) }()
	srcDir := filepath.Join(tmpRoot, "src")
	if err := os.MkdirAll(srcDir, 0o750); err != nil {
		return nil, airgap.Manifest{}, err
	}
	totalWritten := int64(0)
	for _, eco := range ecosystems {
		rows := recordsByEco[eco]
		if len(rows) == 0 {
			continue
		}
		canonical, ok := osvmirror.Ecosystem(eco)
		if !ok || canonical != eco {
			return nil, airgap.Manifest{}, fmt.Errorf("%w: unsupported ecosystem %q", errAirgapInvalidPayload, eco)
		}
		var buf bytes.Buffer
		for _, row := range rows {
			if len(row.Raw) == 0 {
				return nil, airgap.Manifest{}, fmt.Errorf("%w: record %q has no raw JSON", errAirgapInvalidPayload, row.ID)
			}
			var compact bytes.Buffer
			if err := json.Compact(&compact, row.Raw); err != nil {
				return nil, airgap.Manifest{}, fmt.Errorf("%w: record %q is not valid JSON", errAirgapInvalidPayload, row.ID)
			}
			if compact.Len() > maxAirgapRecordBytes {
				return nil, airgap.Manifest{}, fmt.Errorf("%w: record exceeds size limit", errAirgapBundleTooLarge)
			}
			buf.Write(compact.Bytes())
			buf.WriteByte('\n')
			totalWritten += int64(compact.Len() + 1)
			if totalWritten > maxBytes {
				return nil, airgap.Manifest{}, errAirgapBundleTooLarge
			}
		}
		rel := "osv_mirror/" + eco + ".jsonl"
		target := filepath.Join(srcDir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(target), 0o750); err != nil {
			return nil, airgap.Manifest{}, err
		}
		if err := os.WriteFile(target, buf.Bytes(), 0o600); err != nil {
			return nil, airgap.Manifest{}, err
		}
	}
	if totalWritten == 0 {
		return nil, airgap.Manifest{}, errAirgapInvalidPayload
	}
	// The bundle output lives outside the source tree so ExportBundle never
	// packs its own archive.
	outPath := filepath.Join(tmpRoot, "bundle.tar.gz")
	manifest, err := airgap.ExportBundle(airgap.ExportOptions{
		SourceDir:     srcDir,
		OutputPath:    outPath,
		PrivateKeyPEM: privateKeyPEM,
		MaxFiles:      airgapImportLimits.MaxFiles,
		MaxFileBytes:  airgapImportLimits.MaxFileBytes,
		MaxTotalBytes: airgapImportLimits.MaxTotalBytes,
	})
	if err != nil {
		return nil, airgap.Manifest{}, err
	}
	if len(manifest.Files) == 0 {
		return nil, airgap.Manifest{}, errAirgapInvalidPayload
	}
	f, err := os.Open(outPath)
	if err != nil {
		return nil, airgap.Manifest{}, err
	}
	defer func() { _ = f.Close() }()
	raw, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return nil, airgap.Manifest{}, err
	}
	if int64(len(raw)) > maxBytes {
		return nil, airgap.Manifest{}, errAirgapBundleTooLarge
	}
	return raw, manifest, nil
}

// parseAirgapMirrorBundle verifies the bundle signature and every payload
// digest before parsing any payload record. It accepts only the documented
// files/osv_mirror/<ecosystem>.jsonl payload shape.
func parseAirgapMirrorBundle(bundleBytes []byte, publicKeyPEM string) (airgap.Manifest, map[string][]store.OSVRecordRow, error) {
	if err := airgap.ValidatePublicKeyPEM(publicKeyPEM); err != nil {
		return airgap.Manifest{}, nil, fmt.Errorf("%w: %v", errAirgapBadPublicKey, err)
	}
	if len(bundleBytes) == 0 || len(bundleBytes) > maxAirgapBundleBytes {
		return airgap.Manifest{}, nil, errAirgapBundleTooLarge
	}
	tmpDir, err := os.MkdirTemp("", "parcelot-airgap-import-*")
	if err != nil {
		return airgap.Manifest{}, nil, err
	}
	defer func() { _ = os.RemoveAll(tmpDir) }()
	bundlePath := filepath.Join(tmpDir, "bundle.tar.gz")
	if err := os.WriteFile(bundlePath, bundleBytes, 0o600); err != nil {
		return airgap.Manifest{}, nil, err
	}
	destDir := filepath.Join(tmpDir, "files")
	manifest, err := airgap.ImportBundleWithLimits(bundlePath, publicKeyPEM, destDir, airgapImportLimits)
	if err != nil {
		return airgap.Manifest{}, nil, fmt.Errorf("%w: %v", errAirgapInvalidPayload, err)
	}
	if len(manifest.Files) == 0 {
		return airgap.Manifest{}, nil, fmt.Errorf("%w: bundle has no payload files", errAirgapInvalidPayload)
	}
	recordsByEco := map[string][]store.OSVRecordRow{}
	for _, mf := range manifest.Files {
		path := mf.Path
		if !strings.HasPrefix(path, "osv_mirror/") || !strings.HasSuffix(path, ".jsonl") {
			return airgap.Manifest{}, nil, fmt.Errorf("%w: unexpected payload file %q", errAirgapUnsupportedPayload, path)
		}
		name := strings.TrimSuffix(strings.TrimPrefix(path, "osv_mirror/"), ".jsonl")
		if name == "" || strings.ContainsAny(name, "/\\") || name == "." || name == ".." {
			return airgap.Manifest{}, nil, fmt.Errorf("%w: invalid ecosystem payload path %q", errAirgapInvalidPayload, path)
		}
		if eco, ok := osvmirror.Ecosystem(name); !ok || eco != name {
			return airgap.Manifest{}, nil, fmt.Errorf("%w: unsupported ecosystem payload %q", errAirgapUnsupportedPayload, path)
		}
		target := filepath.Join(destDir, filepath.FromSlash(path))
		raw, err := os.ReadFile(target)
		if err != nil {
			return airgap.Manifest{}, nil, fmt.Errorf("%w: read payload %q: %v", errAirgapInvalidPayload, path, err)
		}
		var rows []store.OSVRecordRow
		reader := bufio.NewReaderSize(bytes.NewReader(raw), 64<<10)
		lineNo := 0
		for {
			line, readErr := reader.ReadBytes('\n')
			if len(line) > maxAirgapRecordBytes {
				return airgap.Manifest{}, nil, fmt.Errorf("%w: record in %q exceeds size limit", errAirgapInvalidPayload, path)
			}
			trimmed := bytes.TrimSpace(line)
			if len(trimmed) > 0 {
				lineNo++
				row, parseErr := osvmirror.ParseRecordRow(trimmed, name)
				if parseErr != nil {
					return airgap.Manifest{}, nil, fmt.Errorf("%w: %q line %d: %v", errAirgapInvalidPayload, path, lineNo, parseErr)
				}
				if len(row.Names) == 0 {
					return airgap.Manifest{}, nil, fmt.Errorf("%w: %q line %d names no %s package", errAirgapInvalidPayload, path, lineNo, name)
				}
				rows = append(rows, row)
			}
			if errors.Is(readErr, io.EOF) {
				break
			}
			if readErr != nil {
				return airgap.Manifest{}, nil, fmt.Errorf("%w: read payload %q: %v", errAirgapInvalidPayload, path, readErr)
			}
		}
		if len(rows) == 0 {
			return airgap.Manifest{}, nil, fmt.Errorf("%w: payload %q has no records", errAirgapInvalidPayload, path)
		}
		recordsByEco[name] = rows
	}
	if len(recordsByEco) == 0 {
		return airgap.Manifest{}, nil, fmt.Errorf("%w: bundle has no OSV mirror records", errAirgapInvalidPayload)
	}
	return manifest, recordsByEco, nil
}

func writeAirgapError(c *gin.Context, s *Server, err error) {
	switch {
	case errors.Is(err, errAirgapBundleTooLarge):
		fail(c, http.StatusRequestEntityTooLarge, "bundle_too_large", "air-gap bundle exceeds the 64 MiB API limit")
	case errors.Is(err, errAirgapBadPrivateKey):
		fail(c, http.StatusBadRequest, "invalid_private_key", "private_key_pem must be a PEM-encoded Ed25519 private key")
	case errors.Is(err, errAirgapBadPublicKey):
		fail(c, http.StatusBadRequest, "invalid_public_key", "public_key_pem must be a PEM-encoded Ed25519 public key")
	case errors.Is(err, errAirgapUnsupportedPayload):
		fail(c, http.StatusBadRequest, "unsupported_payload", "air-gap bundle contains an unsupported payload file")
	case errors.Is(err, errAirgapInvalidPayload):
		fail(c, http.StatusBadRequest, "invalid_bundle", "air-gap bundle could not be verified or parsed")
	default:
		if s != nil && s.Log != nil {
			s.internalError(c, err)
		} else {
			fail(c, http.StatusInternalServerError, "internal_error", "internal server error")
		}
	}
}

// exportAirgapBundle verifies the request, reads factual OSV mirror records
// from PostgreSQL, and returns an Ed25519-signed application/gzip bundle
// attachment. Private key material is never included in the response.
func (s *Server) exportAirgapBundle(c *gin.Context) {
	body, err := io.ReadAll(io.LimitReader(c.Request.Body, maxAirgapRequestBytes+1))
	if err != nil {
		fail(c, http.StatusBadRequest, "invalid_body", "request body could not be read")
		return
	}
	if len(body) > maxAirgapRequestBytes {
		fail(c, http.StatusRequestEntityTooLarge, "body_too_large", "request body exceeds 1 MiB")
		return
	}
	var req airgapExportRequest
	if err := json.Unmarshal(body, &req); err != nil {
		fail(c, http.StatusBadRequest, "invalid_json", "request body must be JSON with private_key_pem and optional ecosystems")
		return
	}
	if strings.TrimSpace(req.PrivateKeyPEM) == "" || len(req.PrivateKeyPEM) > maxAirgapKeyBytes {
		fail(c, http.StatusBadRequest, "invalid_private_key", "private_key_pem is required and must be at most 16 KiB")
		return
	}
	if err := airgap.ValidatePrivateKeyPEM(req.PrivateKeyPEM); err != nil {
		writeAirgapError(c, s, fmt.Errorf("%w: %v", errAirgapBadPrivateKey, err))
		return
	}
	selected, err := normalizeAirgapEcosystems(req.Ecosystems)
	if err != nil {
		fail(c, http.StatusBadRequest, "invalid_ecosystems", err.Error())
		return
	}
	if len(selected) == 0 && len(req.Ecosystems) > 0 {
		fail(c, http.StatusBadRequest, "invalid_ecosystems", "ecosystems must name at least one supported OSV ecosystem")
		return
	}
	ctx := c.Request.Context()
	if len(selected) == 0 && s.Cfg != nil {
		selected = append([]string(nil), s.Cfg.OSVMirrorEcosystems...)
	}
	if len(selected) == 0 && s.Store != nil {
		rows, lerr := s.Store.ListOSVMirrorEcosystems(ctx)
		if lerr != nil {
			s.internalError(c, lerr)
			return
		}
		for _, row := range rows {
			if row.RecordCount > 0 {
				selected = append(selected, row.Ecosystem)
			}
		}
	}
	if s.Store == nil && len(selected) == 0 {
		fail(c, http.StatusNotFound, "no_mirror_records", "no OSV mirror records are stored for export")
		return
	}
	if s.Store == nil {
		fail(c, http.StatusInternalServerError, "internal_error", "server store is not configured")
		return
	}
	recordsByEco := map[string][]store.OSVRecordRow{}
	totalRecords := 0
	for _, eco := range selected {
		rows, qerr := s.Store.OSVMirrorRecordsForEcosystem(ctx, eco)
		if qerr != nil {
			s.internalError(c, qerr)
			return
		}
		if len(rows) > 0 {
			recordsByEco[eco] = rows
			totalRecords += len(rows)
		}
	}
	var maliciousSnapshot *store.MaliciousFeedSnapshot
	user, ok := currentUser(c)
	if !ok {
		fail(c, http.StatusUnauthorized, "unauthenticated", "authentication required")
		return
	}
	snapshot, snapErr := s.Store.MaliciousFeedSnapshot(ctx, user.OrgID, intel.MaliciousSourceKeys(), []string{intel.OpenSSFMaliciousKey}, maxFullMaliciousExportItems)
	if snapErr != nil {
		s.internalError(c, snapErr)
		return
	}
	if len(snapshot.Sources) > 0 {
		maliciousSnapshot = &snapshot
	}
	if totalRecords == 0 && maliciousSnapshot == nil {
		fail(c, http.StatusNotFound, "no_mirror_records", "no OSV mirror records or malicious feed snapshots are stored for export")
		return
	}
	meta := airgapBuildMeta{CreatedAt: time.Now().UTC(), BundleType: intel.SnapshotBundleFull, DataAsOf: map[string]time.Time{}}
	if mirrorRows, mErr := s.Store.ListOSVMirrorEcosystems(ctx); mErr == nil {
		for _, row := range mirrorRows {
			if row.LastSyncedAt != nil {
				meta.DataAsOf[osvSnapshotSourceKey(row.Ecosystem)] = *row.LastSyncedAt
			}
		}
	}
	if maliciousSnapshot != nil {
		for _, src := range maliciousSnapshot.Sources {
			if src.Source.LastSucceededAt != nil {
				meta.DataAsOf[src.Source.Key] = *src.Source.LastSucceededAt
			}
		}
	}
	if since := strings.TrimSpace(req.SinceSnapshotID); since != "" {
		baseSnap, baseErr := s.Store.GetIntelligenceSnapshot(ctx, user.OrgID, since)
		if errors.Is(baseErr, store.ErrNotFound) {
			fail(c, http.StatusNotFound, "snapshot_not_found", "base snapshot was not found for this organization")
			return
		}
		if baseErr != nil {
			s.internalError(c, baseErr)
			return
		}
		var baseManifest intel.SnapshotManifest
		if uErr := json.Unmarshal(baseSnap.Manifest, &baseManifest); uErr != nil {
			s.internalError(c, fmt.Errorf("decode base snapshot manifest: %w", uErr))
			return
		}
		baseDigests := map[string]string{}
		for _, src := range baseManifest.Sources {
			baseDigests[src.Key] = src.Digest
		}
		meta.BundleType = intel.SnapshotBundleDelta
		meta.BaseSnapshotID = since
		meta.DeltaBase = baseDigests
	}
	raw, manifest, snapshotManifest, err := buildAirgapBundleWithMeta(recordsByEco, maliciousSnapshot, meta, req.PrivateKeyPEM, maxAirgapBundleBytes)
	if errors.Is(err, errAirgapNoChanges) {
		fail(c, http.StatusNotFound, "no_snapshot_delta", "no intelligence source changed since the base snapshot")
		return
	}
	if err != nil {
		writeAirgapError(c, s, err)
		return
	}
	if _, err := s.recordIntelligenceSnapshot(ctx, user.OrgID, &user.ID, "exported", snapshotManifest); err != nil {
		s.internalError(c, err)
		return
	}
	filename := "parcelot-airgap-" + manifest.CreatedAt.UTC().Format("20060102T150405Z") + ".tar.gz"
	c.Header("Content-Disposition", `attachment; filename="`+filename+`"`)
	c.Header("X-Parcelot-Airgap-Key-Id", manifest.KeyID)
	c.Header("X-Parcelot-Airgap-Files", fmt.Sprintf("%d", len(manifest.Files)))
	c.Header("X-Parcelot-Intel-Snapshot-Id", snapshotManifest.SnapshotID)
	c.Header("X-Parcelot-Intel-Snapshot-Type", snapshotManifest.BundleType)
	c.Data(http.StatusOK, "application/gzip", raw)
}

type airgapImportResponse struct {
	Status               string                         `json:"status"`
	Manifest             airgap.Manifest                `json:"manifest"`
	Ecosystems           []airgapEcosystemImport        `json:"ecosystems"`
	MaliciousFeeds       []airgapMaliciousImport        `json:"malicious_feeds,omitempty"`
	IntelligenceSnapshot *store.IntelligenceSnapshotRef `json:"intelligence_snapshot,omitempty"`
}

// importAirgapMirrorRecords upserts verified OSV records idempotently using
// the same store paths as the mirror syncer, then marks each ecosystem ready.
func (s *Server) importAirgapMirrorRecords(ctx context.Context, recordsByEco map[string][]store.OSVRecordRow) ([]airgapEcosystemImport, error) {
	if s.Store == nil {
		return nil, errors.New("store is not configured")
	}
	ecosystems := make([]string, 0, len(recordsByEco))
	for eco := range recordsByEco {
		ecosystems = append(ecosystems, eco)
	}
	sort.Strings(ecosystems)
	results := make([]airgapEcosystemImport, 0, len(ecosystems))
	seenAt := time.Now().UTC().Truncate(time.Microsecond)
	for _, eco := range ecosystems {
		rows := recordsByEco[eco]
		if _, err := s.Store.OSVMirrorEcosystem(ctx, eco); err != nil {
			return nil, err
		}
		var maxModified time.Time
		for start := 0; start < len(rows); start += airgapEcosystemBatch {
			end := start + airgapEcosystemBatch
			if end > len(rows) {
				end = len(rows)
			}
			batch := rows[start:end]
			if err := s.Store.UpsertOSVRecords(ctx, eco, batch, seenAt); err != nil {
				return nil, err
			}
			for _, row := range batch {
				if row.Modified.After(maxModified) {
					maxModified = row.Modified
				}
			}
		}
		cursor := maxModified
		if err := s.Store.FinishOSVMirrorSync(ctx, eco, store.OSVMirrorSyncResult{
			Cursor:       &cursor,
			Bootstrapped: true,
			Recount:      true,
		}); err != nil {
			return nil, err
		}
		var lastModified *time.Time
		if !maxModified.IsZero() {
			t := maxModified.UTC()
			lastModified = &t
		}
		results = append(results, airgapEcosystemImport{
			Ecosystem:    eco,
			Records:      len(rows),
			LastModified: lastModified,
		})
	}
	return results, nil
}

// importAirgapBundle accepts multipart form fields bundle (file) and
// public_key_pem (string), verifies the Ed25519 signature and every payload
// digest before trusting any bytes, then imports OSV mirror records.
func (s *Server) importAirgapBundle(c *gin.Context) {
	if s.Store == nil {
		fail(c, http.StatusInternalServerError, "internal_error", "server store is not configured")
		return
	}
	c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, maxAirgapBundleBytes+(1<<20))
	if err := c.Request.ParseMultipartForm(1 << 20); err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			fail(c, http.StatusRequestEntityTooLarge, "bundle_too_large", "air-gap bundle exceeds the 64 MiB API limit")
			return
		}
		fail(c, http.StatusBadRequest, "invalid_multipart", "request must be multipart/form-data with bundle and public_key_pem")
		return
	}
	if c.Request.MultipartForm != nil {
		defer func() { _ = c.Request.MultipartForm.RemoveAll() }()
	}
	publicKey := c.Request.FormValue("public_key_pem")
	if strings.TrimSpace(publicKey) == "" || len(publicKey) > maxAirgapKeyBytes {
		fail(c, http.StatusBadRequest, "invalid_public_key", "public_key_pem is required and must be at most 16 KiB")
		return
	}
	if err := airgap.ValidatePublicKeyPEM(publicKey); err != nil {
		writeAirgapError(c, s, fmt.Errorf("%w: %v", errAirgapBadPublicKey, err))
		return
	}
	file, _, err := c.Request.FormFile("bundle")
	if err != nil {
		fail(c, http.StatusBadRequest, "missing_bundle", "multipart field bundle is required")
		return
	}
	defer func() { _ = file.Close() }()
	raw, err := io.ReadAll(io.LimitReader(file, maxAirgapBundleBytes+1))
	if err != nil {
		fail(c, http.StatusBadRequest, "invalid_bundle", "bundle file could not be read")
		return
	}
	if len(raw) > maxAirgapBundleBytes {
		fail(c, http.StatusRequestEntityTooLarge, "bundle_too_large", "air-gap bundle exceeds the 64 MiB API limit")
		return
	}
	parsed, err := parseAirgapBundle(raw, publicKey)
	if err != nil {
		writeAirgapError(c, s, err)
		return
	}
	user, hasUser := currentUser(c)
	var snapshotRef *store.IntelligenceSnapshotRef
	if parsed.Snapshot != nil {
		if !hasUser {
			fail(c, http.StatusUnauthorized, "unauthenticated", "authentication required")
			return
		}
		if parsed.Snapshot.BundleType == intel.SnapshotBundleDelta {
			baseSnap, baseErr := s.Store.GetIntelligenceSnapshot(c.Request.Context(), user.OrgID, parsed.Snapshot.BaseSnapshotID)
			if errors.Is(baseErr, store.ErrNotFound) {
				fail(c, http.StatusConflict, "snapshot_base_missing", "delta snapshot requires its base snapshot to be applied first")
				return
			}
			if baseErr != nil {
				s.internalError(c, baseErr)
				return
			}
			if baseSnap.Status != "applied" {
				fail(c, http.StatusConflict, "snapshot_base_missing", "delta snapshot base is not applied in this organization")
				return
			}
		}
	}
	results, err := s.importAirgapMirrorRecords(c.Request.Context(), parsed.MirrorRecords)
	if err != nil {
		s.internalError(c, err)
		return
	}
	maliciousResults := []airgapMaliciousImport{}
	if parsed.Malicious != nil {
		if !hasUser {
			fail(c, http.StatusUnauthorized, "unauthenticated", "authentication required")
			return
		}
		maliciousResults, err = s.importAirgapMaliciousFeeds(c.Request.Context(), user.OrgID, parsed.Malicious)
		if err != nil {
			s.internalError(c, err)
			return
		}
	}
	if hasUser && s.Store != nil {
		s.Store.Audit(c.Request.Context(), user.OrgID, &user.ID, "airgap.import", parsed.Manifest.KeyID)
		if parsed.Snapshot != nil {
			stored, snapErr := s.recordIntelligenceSnapshot(c.Request.Context(), user.OrgID, &user.ID, "applied", *parsed.Snapshot)
			if snapErr != nil {
				s.internalError(c, snapErr)
				return
			}
			ref := stored.Ref()
			snapshotRef = &ref
			s.Store.Audit(c.Request.Context(), user.OrgID, &user.ID, "airgap.snapshot_import", parsed.Snapshot.SnapshotID)
		}
	}
	c.JSON(http.StatusOK, airgapImportResponse{
		Status:               "imported",
		Manifest:             parsed.Manifest,
		Ecosystems:           results,
		MaliciousFeeds:       maliciousResults,
		IntelligenceSnapshot: snapshotRef,
	})
}
