package api

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/google/uuid"

	"github.com/dvorinka/parcelot/internal/airgap"
	"github.com/dvorinka/parcelot/internal/intel"
	"github.com/dvorinka/parcelot/internal/osvmirror"
	"github.com/dvorinka/parcelot/internal/store"
)

const (
	maxFullMaliciousExportItems = 10000
	maxMaliciousFeedItemBytes   = 2 << 20
	maxMaliciousFeedSources     = 16
)

type airgapMaliciousParse struct {
	Sources []intel.MaliciousFeedSource
	Items   map[string][]store.IntelligenceItemInput
}

type airgapParsedBundle struct {
	Manifest      airgap.Manifest
	MirrorRecords map[string][]store.OSVRecordRow
	Malicious     *airgapMaliciousParse
}

// buildAirgapBundle packs factual OSV mirror records and/or malicious-package
// feed snapshots into one signed tar.gz bundle. Malicious snapshots preserve
// source license, normalization version, upstream revision and digest metadata.
func buildAirgapBundle(recordsByEco map[string][]store.OSVRecordRow, malicious *store.MaliciousFeedSnapshot, privateKeyPEM string, maxBytes int64) ([]byte, airgap.Manifest, error) {
	if err := airgap.ValidatePrivateKeyPEM(privateKeyPEM); err != nil {
		return nil, airgap.Manifest{}, fmt.Errorf("%w: %v", errAirgapBadPrivateKey, err)
	}
	if maxBytes <= 0 {
		maxBytes = maxAirgapBundleBytes
	}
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
	writeFile := func(rel string, data []byte) error {
		totalWritten += int64(len(data))
		if totalWritten > maxBytes {
			return errAirgapBundleTooLarge
		}
		target := filepath.Join(srcDir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(target), 0o750); err != nil {
			return err
		}
		return os.WriteFile(target, data, 0o600)
	}
	ecosystems := make([]string, 0, len(recordsByEco))
	for eco := range recordsByEco {
		ecosystems = append(ecosystems, eco)
	}
	sort.Strings(ecosystems)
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
		}
		if err := writeFile("osv_mirror/"+eco+".jsonl", buf.Bytes()); err != nil {
			return nil, airgap.Manifest{}, err
		}
	}
	if malicious != nil && len(malicious.Sources) > 0 {
		manifest := intel.MaliciousFeedManifest{Schema: intel.MaliciousFeedSchema}
		for _, snapshot := range malicious.Sources {
			meta := intel.MaliciousFeedSource{
				Key: snapshot.Source.Key, Name: snapshot.Source.Name, UpstreamURL: snapshot.Source.UpstreamURL,
				License: snapshot.Source.License, Attribution: snapshot.Source.Attribution,
				RedistributionClass: snapshot.Source.RedistributionClass, Transformer: snapshot.Source.Transformer,
				NormalizationVersion: snapshot.Source.NormalizationVersion,
				UpstreamRevision:     snapshot.Source.UpstreamRevision, SourceRawSHA256: snapshot.Source.RawSHA256,
				SourceItemCount: snapshot.Source.ItemCount, ExportedItemCount: snapshot.ExportedItemCount,
				Subset: snapshot.Subset,
			}
			var buf bytes.Buffer
			for _, item := range snapshot.Items {
				encoded, err := json.Marshal(item)
				if err != nil {
					return nil, airgap.Manifest{}, fmt.Errorf("%w: encode malicious item: %v", errAirgapInvalidPayload, err)
				}
				if len(encoded) > maxMaliciousFeedItemBytes {
					return nil, airgap.Manifest{}, fmt.Errorf("%w: malicious feed item exceeds size limit", errAirgapBundleTooLarge)
				}
				buf.Write(encoded)
				buf.WriteByte('\n')
			}
			if meta.Subset {
				sum := sha256.Sum256(buf.Bytes())
				meta.SubsetSHA256 = hex.EncodeToString(sum[:])
			}
			if err := intel.ValidateMaliciousFeedSource(meta); err != nil {
				return nil, airgap.Manifest{}, fmt.Errorf("%w: %v", errAirgapInvalidPayload, err)
			}
			if err := writeFile("malicious_feed/"+meta.Key+".jsonl", buf.Bytes()); err != nil {
				return nil, airgap.Manifest{}, err
			}
			manifest.Sources = append(manifest.Sources, meta)
		}
		sort.Slice(manifest.Sources, func(i, j int) bool { return manifest.Sources[i].Key < manifest.Sources[j].Key })
		encoded, err := json.MarshalIndent(manifest, "", "  ")
		if err != nil {
			return nil, airgap.Manifest{}, err
		}
		encoded = append(encoded, '\n')
		if err := writeFile("malicious_feed/sources.json", encoded); err != nil {
			return nil, airgap.Manifest{}, err
		}
	}
	if totalWritten == 0 {
		return nil, airgap.Manifest{}, errAirgapInvalidPayload
	}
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

func parseAirgapBundle(bundleBytes []byte, publicKeyPEM string) (airgapParsedBundle, error) {
	if err := airgap.ValidatePublicKeyPEM(publicKeyPEM); err != nil {
		return airgapParsedBundle{}, fmt.Errorf("%w: %v", errAirgapBadPublicKey, err)
	}
	if len(bundleBytes) == 0 || len(bundleBytes) > maxAirgapBundleBytes {
		return airgapParsedBundle{}, errAirgapBundleTooLarge
	}
	tmpDir, err := os.MkdirTemp("", "parcelot-airgap-import-*")
	if err != nil {
		return airgapParsedBundle{}, err
	}
	defer func() { _ = os.RemoveAll(tmpDir) }()
	bundlePath := filepath.Join(tmpDir, "bundle.tar.gz")
	if err := os.WriteFile(bundlePath, bundleBytes, 0o600); err != nil {
		return airgapParsedBundle{}, err
	}
	destDir := filepath.Join(tmpDir, "files")
	manifest, err := airgap.ImportBundleWithLimits(bundlePath, publicKeyPEM, destDir, airgapImportLimits)
	if err != nil {
		return airgapParsedBundle{}, fmt.Errorf("%w: %v", errAirgapInvalidPayload, err)
	}
	if len(manifest.Files) == 0 {
		return airgapParsedBundle{}, fmt.Errorf("%w: bundle has no payload files", errAirgapInvalidPayload)
	}
	parsed := airgapParsedBundle{MirrorRecords: map[string][]store.OSVRecordRow{}}
	for _, mf := range manifest.Files {
		path := mf.Path
		switch {
		case strings.HasPrefix(path, "osv_mirror/") && strings.HasSuffix(path, ".jsonl"):
			name := strings.TrimSuffix(strings.TrimPrefix(path, "osv_mirror/"), ".jsonl")
			if name == "" || strings.ContainsAny(name, "/\\") || name == "." || name == ".." {
				return airgapParsedBundle{}, fmt.Errorf("%w: invalid ecosystem payload path %q", errAirgapInvalidPayload, path)
			}
			if _, ok := osvmirror.Ecosystem(name); !ok {
				return airgapParsedBundle{}, fmt.Errorf("%w: unsupported ecosystem payload %q", errAirgapUnsupportedPayload, path)
			}
			rows, parseErr := parseAirgapMirrorPayloadFile(filepath.Join(destDir, filepath.FromSlash(path)), name)
			if parseErr != nil {
				return airgapParsedBundle{}, parseErr
			}
			parsed.MirrorRecords[name] = rows
		case path == "malicious_feed/sources.json" || strings.HasPrefix(path, "malicious_feed/"):
			// Malicious payload files are processed after every archive path is
			// validated so no unverified extra file is ignored.
		default:
			return airgapParsedBundle{}, fmt.Errorf("%w: unexpected payload file %q", errAirgapUnsupportedPayload, path)
		}
	}
	maliciousManifestPath := filepath.Join(destDir, "malicious_feed", "sources.json")
	if rawManifest, readErr := os.ReadFile(maliciousManifestPath); readErr == nil {
		malicious, parseErr := parseAirgapMaliciousPayload(rawManifest, destDir)
		if parseErr != nil {
			return airgapParsedBundle{}, parseErr
		}
		parsed.Malicious = malicious
	} else {
		for _, mf := range manifest.Files {
			if strings.HasPrefix(mf.Path, "malicious_feed/") {
				return airgapParsedBundle{}, fmt.Errorf("%w: malicious_feed/sources.json is required with malicious feed files", errAirgapInvalidPayload)
			}
		}
	}
	parsed.Manifest = manifest
	if len(parsed.MirrorRecords) == 0 && parsed.Malicious == nil {
		return airgapParsedBundle{}, fmt.Errorf("%w: bundle has no OSV mirror records or malicious feed snapshots", errAirgapInvalidPayload)
	}
	return parsed, nil
}

func parseAirgapMaliciousPayload(rawManifest []byte, destDir string) (*airgapMaliciousParse, error) {
	var manifest intel.MaliciousFeedManifest
	decoder := json.NewDecoder(bytes.NewReader(rawManifest))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&manifest); err != nil {
		return nil, fmt.Errorf("%w: decode malicious feed manifest: %v", errAirgapInvalidPayload, err)
	}
	if manifest.Schema != intel.MaliciousFeedSchema {
		return nil, fmt.Errorf("%w: unsupported malicious feed schema %q", errAirgapInvalidPayload, manifest.Schema)
	}
	if len(manifest.Sources) == 0 || len(manifest.Sources) > maxMaliciousFeedSources {
		return nil, fmt.Errorf("%w: malicious feed manifest must declare 1..%d sources", errAirgapInvalidPayload, maxMaliciousFeedSources)
	}
	seenKeys := map[string]bool{}
	parsed := &airgapMaliciousParse{Items: map[string][]store.IntelligenceItemInput{}}
	for _, meta := range manifest.Sources {
		if seenKeys[meta.Key] {
			return nil, fmt.Errorf("%w: duplicate malicious feed source %q", errAirgapInvalidPayload, meta.Key)
		}
		seenKeys[meta.Key] = true
		if err := intel.ValidateMaliciousFeedSource(meta); err != nil {
			return nil, fmt.Errorf("%w: %v", errAirgapInvalidPayload, err)
		}
		filePath := filepath.Join(destDir, "malicious_feed", meta.Key+".jsonl")
		raw, err := os.ReadFile(filePath)
		if err != nil {
			return nil, fmt.Errorf("%w: malicious feed source %q payload is missing", errAirgapInvalidPayload, meta.Key)
		}
		if meta.Subset {
			sum := sha256.Sum256(raw)
			if hex.EncodeToString(sum[:]) != meta.SubsetSHA256 {
				return nil, fmt.Errorf("%w: malicious feed source %q subset digest mismatch", errAirgapInvalidPayload, meta.Key)
			}
		}
		items, err := parseAirgapMaliciousItems(raw, meta)
		if err != nil {
			return nil, err
		}
		parsed.Sources = append(parsed.Sources, meta)
		parsed.Items[meta.Key] = items
	}
	// Reject orphan malicious_feed JSONL files not listed in the manifest.
	entries, err := os.ReadDir(filepath.Join(destDir, "malicious_feed"))
	if err != nil {
		return nil, fmt.Errorf("%w: malicious feed directory missing", errAirgapInvalidPayload)
	}
	for _, entry := range entries {
		name := entry.Name()
		if name == "sources.json" {
			continue
		}
		if !strings.HasSuffix(name, ".jsonl") || !seenKeys[strings.TrimSuffix(name, ".jsonl")] {
			return nil, fmt.Errorf("%w: unexpected malicious feed payload %q", errAirgapUnsupportedPayload, name)
		}
	}
	return parsed, nil
}

func parseAirgapMaliciousItems(raw []byte, meta intel.MaliciousFeedSource) ([]store.IntelligenceItemInput, error) {
	items := []store.IntelligenceItemInput{}
	reader := bufio.NewReaderSize(bytes.NewReader(raw), 64<<10)
	lineNo := 0
	for {
		line, readErr := reader.ReadBytes('\n')
		if len(line) > maxMaliciousFeedItemBytes {
			return nil, fmt.Errorf("%w: malicious feed item in %q exceeds size limit", errAirgapInvalidPayload, meta.Key)
		}
		trimmed := bytes.TrimSpace(line)
		if len(trimmed) > 0 {
			lineNo++
			var item store.IntelligenceItemInput
			decoder := json.NewDecoder(bytes.NewReader(trimmed))
			decoder.DisallowUnknownFields()
			if err := decoder.Decode(&item); err != nil {
				return nil, fmt.Errorf("%w: malicious feed %s line %d: %v", errAirgapInvalidPayload, meta.Key, lineNo, err)
			}
			if strings.TrimSpace(item.ExternalID) == "" || len(item.Raw) == 0 || len(item.RawSHA256) != 64 || !json.Valid(item.Raw) {
				return nil, fmt.Errorf("%w: malicious feed %s line %d has invalid identity, raw evidence, or digest", errAirgapInvalidPayload, meta.Key, lineNo)
			}
			for _, alias := range item.Aliases {
				if strings.TrimSpace(alias) == "" || strings.ContainsAny(alias, " \t\r\n\x00") {
					return nil, fmt.Errorf("%w: malicious feed %s line %d has invalid alias", errAirgapInvalidPayload, meta.Key, lineNo)
				}
			}
			if meta.Subset && !intel.IsMaliciousItem(meta.Key, item.ExternalID, item.Aliases) {
				return nil, fmt.Errorf("%w: malicious subset source %s contains non-malicious item %q", errAirgapInvalidPayload, meta.Key, item.ExternalID)
			}
			items = append(items, item)
		}
		if errors.Is(readErr, io.EOF) {
			break
		}
		if readErr != nil {
			return nil, fmt.Errorf("%w: read malicious feed %q: %v", errAirgapInvalidPayload, meta.Key, readErr)
		}
	}
	if len(items) != meta.ExportedItemCount {
		return nil, fmt.Errorf("%w: malicious feed source %q item count %d does not match manifest %d", errAirgapInvalidPayload, meta.Key, len(items), meta.ExportedItemCount)
	}
	return items, nil
}

func parseAirgapMirrorPayloadFile(path, eco string) ([]store.OSVRecordRow, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("%w: read payload %q: %v", errAirgapInvalidPayload, path, err)
	}
	var rows []store.OSVRecordRow
	reader := bufio.NewReaderSize(bytes.NewReader(raw), 64<<10)
	lineNo := 0
	for {
		line, readErr := reader.ReadBytes('\n')
		if len(line) > maxAirgapRecordBytes {
			return nil, fmt.Errorf("%w: record in %q exceeds size limit", errAirgapInvalidPayload, path)
		}
		trimmed := bytes.TrimSpace(line)
		if len(trimmed) > 0 {
			lineNo++
			row, parseErr := osvmirror.ParseRecordRow(trimmed, eco)
			if parseErr != nil {
				return nil, fmt.Errorf("%w: %q line %d: %v", errAirgapInvalidPayload, path, lineNo, parseErr)
			}
			if len(row.Names) == 0 {
				return nil, fmt.Errorf("%w: %q line %d names no %s package", errAirgapInvalidPayload, path, lineNo, eco)
			}
			rows = append(rows, row)
		}
		if errors.Is(readErr, io.EOF) {
			break
		}
		if readErr != nil {
			return nil, fmt.Errorf("%w: read payload %q: %v", errAirgapInvalidPayload, path, readErr)
		}
	}
	if len(rows) == 0 {
		return nil, fmt.Errorf("%w: payload %q has no records", errAirgapInvalidPayload, path)
	}
	return rows, nil
}

type airgapMaliciousImport struct {
	Key                  string `json:"key"`
	Items                int    `json:"items"`
	Subset               bool   `json:"subset"`
	License              string `json:"license"`
	NormalizationVersion int    `json:"normalization_version"`
	UpstreamRevision     string `json:"upstream_revision"`
	RawSHA256            string `json:"raw_sha256"`
}

// importAirgapMaliciousFeeds ensures each verified malicious source row carries
// the bundled license/version metadata, imports items (full replace or
// malicious-subset upsert) and rebuilds deterministic matches/provenance.
func (s *Server) importAirgapMaliciousFeeds(ctx context.Context, orgID uuid.UUID, payload *airgapMaliciousParse) ([]airgapMaliciousImport, error) {
	if s.Store == nil || payload == nil {
		return []airgapMaliciousImport{}, nil
	}
	sources := append([]intel.MaliciousFeedSource(nil), payload.Sources...)
	sort.Slice(sources, func(i, j int) bool { return sources[i].Key < sources[j].Key })
	results := make([]airgapMaliciousImport, 0, len(sources))
	for _, meta := range sources {
		if err := intel.ValidateMaliciousFeedSource(meta); err != nil {
			return nil, err
		}
		def, _ := intel.Definition(meta.Key)
		src, err := s.Store.EnsureIntelligenceSource(ctx, store.IntelligenceSource{
			OrgID: orgID, Key: def.Key, Name: def.Name, UpstreamURL: def.UpstreamURL,
			License: def.License, Attribution: def.Attribution, RedistributionClass: def.RedistributionClass,
			Transformer: def.Transformer, NormalizationVersion: def.NormalizationVersion,
		})
		if err != nil {
			return nil, err
		}
		rawSHA, revision := intel.EffectiveMaliciousSnapshotVersion(meta)
		imported, err := s.Store.ImportMaliciousFeedSource(ctx, orgID, src.ID, payload.Items[meta.Key], meta.Subset, rawSHA, revision)
		if err != nil {
			return nil, err
		}
		if err := s.Store.RebuildIntelligenceMatchesForSource(ctx, orgID, src.ID); err != nil {
			return nil, err
		}
		results = append(results, airgapMaliciousImport{
			Key: meta.Key, Items: imported, Subset: meta.Subset, License: meta.License,
			NormalizationVersion: meta.NormalizationVersion, UpstreamRevision: revision, RawSHA256: rawSHA,
		})
	}
	return results, nil
}
