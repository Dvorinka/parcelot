package api

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/dvorinka/parcelot/internal/airgap"
	"github.com/dvorinka/parcelot/internal/intel"
	"github.com/dvorinka/parcelot/internal/osvmirror"
	"github.com/dvorinka/parcelot/internal/store"
)

// airgapBuildMeta carries snapshot metadata for one air-gap export. When
// DeltaBase is set, only sources whose payload digest differs from the base
// snapshot are written into the bundle.
type airgapBuildMeta struct {
	CreatedAt      time.Time
	BundleType     string
	BaseSnapshotID string
	DataAsOf       map[string]time.Time
	DeltaBase      map[string]string // snapshot source key -> digest
}

func osvSnapshotSourceKey(ecosystem string) string {
	return "osv-mirror:" + ecosystem
}

func osvSnapshotDefinitionKey(ecosystem string) string {
	switch ecosystem {
	case "npm":
		return intel.OSVNPMKey
	case "Maven":
		return intel.OSVMavenKey
	case "RubyGems":
		return intel.OSVRubyGemsKey
	case "NuGet":
		return intel.OSVNuGetKey
	case "Packagist":
		return intel.OSVComposerKey
	case "Pub":
		return intel.OSVPubKey
	default:
		return intel.OSVKey
	}
}

func sha256Hex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

// latestIntelligenceSnapshotRef returns the compact latest applied snapshot
// reference, or nil when no signed snapshot has been applied.
func (s *Server) latestIntelligenceSnapshotRef(ctx context.Context, orgID uuid.UUID) *store.IntelligenceSnapshotRef {
	if s == nil || s.Store == nil {
		return nil
	}
	return s.Store.LatestIntelligenceSnapshotRef(ctx, orgID)
}

// recordIntelligenceSnapshot stores the signed snapshot manifest after an
// export or verified import so reports and findings can reference its id.
func (s *Server) recordIntelligenceSnapshot(ctx context.Context, orgID uuid.UUID, userID *uuid.UUID, status string, m intel.SnapshotManifest) (store.IntelligenceSnapshot, error) {
	if s.Store == nil {
		return store.IntelligenceSnapshot{}, fmt.Errorf("server store is not configured")
	}
	raw, err := intel.EncodeSnapshotManifest(m)
	if err != nil {
		return store.IntelligenceSnapshot{}, err
	}
	return s.Store.RecordIntelligenceSnapshot(ctx, store.IntelligenceSnapshot{
		OrgID:          orgID,
		SnapshotID:     m.SnapshotID,
		Schema:         m.Schema,
		BundleType:     m.BundleType,
		BaseSnapshotID: m.BaseSnapshotID,
		KeyID:          m.Signature.KeyID,
		ManifestSHA256: sha256Hex(raw),
		Signature:      m.Signature.Signature,
		SourceCount:    len(m.Sources),
		Manifest:       raw,
		Status:         status,
		CreatedBy:      userID,
	})
}

func dataAsOfFor(meta airgapBuildMeta, key string) *time.Time {
	if ts, ok := meta.DataAsOf[key]; ok && !ts.IsZero() {
		t := ts.UTC()
		return &t
	}
	if !meta.CreatedAt.IsZero() {
		t := meta.CreatedAt.UTC()
		return &t
	}
	return nil
}

// buildAirgapBundleWithMeta packs factual OSV mirror records and/or
// malicious-package feed snapshots into one signed tar.gz bundle. It adds
// snapshot/manifest.json with per-source digests, data timestamps, license
// metadata and an Ed25519 signature, then returns the signed manifest.
func buildAirgapBundleWithMeta(recordsByEco map[string][]store.OSVRecordRow, malicious *store.MaliciousFeedSnapshot, meta airgapBuildMeta, privateKeyPEM string, maxBytes int64) ([]byte, airgap.Manifest, intel.SnapshotManifest, error) {
	if err := airgap.ValidatePrivateKeyPEM(privateKeyPEM); err != nil {
		return nil, airgap.Manifest{}, intel.SnapshotManifest{}, fmt.Errorf("%w: %v", errAirgapBadPrivateKey, err)
	}
	if maxBytes <= 0 {
		maxBytes = maxAirgapBundleBytes
	}
	if meta.CreatedAt.IsZero() {
		meta.CreatedAt = time.Now().UTC()
	}
	if strings.TrimSpace(meta.BundleType) == "" {
		meta.BundleType = intel.SnapshotBundleFull
	}
	delta := strings.EqualFold(meta.BundleType, intel.SnapshotBundleDelta)
	if delta && len(meta.DeltaBase) == 0 {
		meta.DeltaBase = map[string]string{}
	}
	tmpRoot, err := os.MkdirTemp("", "parcelot-airgap-export-*")
	if err != nil {
		return nil, airgap.Manifest{}, intel.SnapshotManifest{}, err
	}
	defer func() { _ = os.RemoveAll(tmpRoot) }()
	srcDir := filepath.Join(tmpRoot, "src")
	if err := os.MkdirAll(srcDir, 0o750); err != nil {
		return nil, airgap.Manifest{}, intel.SnapshotManifest{}, err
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

	sources := []intel.SnapshotSource{}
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
			return nil, airgap.Manifest{}, intel.SnapshotManifest{}, fmt.Errorf("%w: unsupported ecosystem %q", errAirgapInvalidPayload, eco)
		}
		var buf bytes.Buffer
		for _, row := range rows {
			if len(row.Raw) == 0 {
				return nil, airgap.Manifest{}, intel.SnapshotManifest{}, fmt.Errorf("%w: record %q has no raw JSON", errAirgapInvalidPayload, row.ID)
			}
			var compact bytes.Buffer
			if err := json.Compact(&compact, row.Raw); err != nil {
				return nil, airgap.Manifest{}, intel.SnapshotManifest{}, fmt.Errorf("%w: record %q is not valid JSON", errAirgapInvalidPayload, row.ID)
			}
			if compact.Len() > maxAirgapRecordBytes {
				return nil, airgap.Manifest{}, intel.SnapshotManifest{}, fmt.Errorf("%w: record exceeds size limit", errAirgapBundleTooLarge)
			}
			buf.Write(compact.Bytes())
			buf.WriteByte('\n')
		}
		payload := buf.Bytes()
		digest := sha256Hex(payload)
		sourceKey := osvSnapshotSourceKey(eco)
		if delta && meta.DeltaBase[sourceKey] == digest {
			continue
		}
		rel := "osv_mirror/" + eco + ".jsonl"
		if err := writeFile(rel, payload); err != nil {
			return nil, airgap.Manifest{}, intel.SnapshotManifest{}, err
		}
		defKey := osvSnapshotDefinitionKey(eco)
		def, _ := intel.Definition(defKey)
		sources = append(sources, intel.SnapshotSource{
			Key:                  sourceKey,
			Name:                 def.Name + " (" + eco + " mirror)",
			Digest:               digest,
			ItemCount:            len(rows),
			DataAsOf:             dataAsOfFor(meta, sourceKey),
			License:              def.License,
			Attribution:          def.Attribution,
			RedistributionClass:  def.RedistributionClass,
			Transformer:          def.Transformer,
			NormalizationVersion: def.NormalizationVersion,
			PayloadFiles:         []string{rel},
		})
	}

	if malicious != nil && len(malicious.Sources) > 0 {
		manifest := intel.MaliciousFeedManifest{Schema: intel.MaliciousFeedSchema}
		for _, snapshot := range malicious.Sources {
			metaItem := intel.MaliciousFeedSource{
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
					return nil, airgap.Manifest{}, intel.SnapshotManifest{}, fmt.Errorf("%w: encode malicious item: %v", errAirgapInvalidPayload, err)
				}
				if len(encoded) > maxMaliciousFeedItemBytes {
					return nil, airgap.Manifest{}, intel.SnapshotManifest{}, fmt.Errorf("%w: malicious feed item exceeds size limit", errAirgapBundleTooLarge)
				}
				buf.Write(encoded)
				buf.WriteByte('\n')
			}
			payload := buf.Bytes()
			if metaItem.Subset {
				metaItem.SubsetSHA256 = sha256Hex(payload)
			}
			if err := intel.ValidateMaliciousFeedSource(metaItem); err != nil {
				return nil, airgap.Manifest{}, intel.SnapshotManifest{}, fmt.Errorf("%w: %v", errAirgapInvalidPayload, err)
			}
			digest := sha256Hex(payload)
			if delta && meta.DeltaBase[metaItem.Key] == digest {
				continue
			}
			rel := "malicious_feed/" + metaItem.Key + ".jsonl"
			if err := writeFile(rel, payload); err != nil {
				return nil, airgap.Manifest{}, intel.SnapshotManifest{}, err
			}
			manifest.Sources = append(manifest.Sources, metaItem)
			sources = append(sources, intel.SnapshotSource{
				Key:                  metaItem.Key,
				Name:                 metaItem.Name,
				Digest:               digest,
				ItemCount:            len(snapshot.Items),
				DataAsOf:             dataAsOfFor(meta, metaItem.Key),
				License:              metaItem.License,
				Attribution:          metaItem.Attribution,
				RedistributionClass:  metaItem.RedistributionClass,
				Transformer:          metaItem.Transformer,
				NormalizationVersion: metaItem.NormalizationVersion,
				UpstreamRevision:     metaItem.UpstreamRevision,
				Subset:               metaItem.Subset,
				PayloadFiles:         []string{rel},
			})
		}
		if len(manifest.Sources) == 0 {
			// Delta bundle with no changed malicious sources: omit the payload.
			if len(sources) == 0 {
				return nil, airgap.Manifest{}, intel.SnapshotManifest{}, errAirgapNoChanges
			}
		} else {
			sort.Slice(manifest.Sources, func(i, j int) bool { return manifest.Sources[i].Key < manifest.Sources[j].Key })
			encoded, err := json.MarshalIndent(manifest, "", "  ")
			if err != nil {
				return nil, airgap.Manifest{}, intel.SnapshotManifest{}, err
			}
			encoded = append(encoded, '\n')
			if err := writeFile("malicious_feed/sources.json", encoded); err != nil {
				return nil, airgap.Manifest{}, intel.SnapshotManifest{}, err
			}
		}
	}
	if len(sources) == 0 || totalWritten == 0 {
		if delta {
			return nil, airgap.Manifest{}, intel.SnapshotManifest{}, errAirgapNoChanges
		}
		return nil, airgap.Manifest{}, intel.SnapshotManifest{}, errAirgapInvalidPayload
	}
	snapshotManifest, err := intel.BuildSnapshotManifest(meta.CreatedAt, meta.BundleType, meta.BaseSnapshotID, sources, privateKeyPEM)
	if err != nil {
		return nil, airgap.Manifest{}, intel.SnapshotManifest{}, fmt.Errorf("%w: %v", errAirgapInvalidPayload, err)
	}
	snapshotBytes, err := intel.EncodeSnapshotManifest(snapshotManifest)
	if err != nil {
		return nil, airgap.Manifest{}, intel.SnapshotManifest{}, err
	}
	if err := writeFile("snapshot/manifest.json", snapshotBytes); err != nil {
		return nil, airgap.Manifest{}, intel.SnapshotManifest{}, err
	}

	outPath := filepath.Join(tmpRoot, "bundle.tar.gz")
	manifest, err := airgap.ExportBundle(airgap.ExportOptions{
		SourceDir:     srcDir,
		OutputPath:    outPath,
		PrivateKeyPEM: privateKeyPEM,
		MaxFiles:      airgapImportLimits.MaxFiles,
		MaxFileBytes:  airgapImportLimits.MaxFileBytes,
		MaxTotalBytes: airgapImportLimits.MaxTotalBytes,
		CreatedAt:     meta.CreatedAt,
	})
	if err != nil {
		return nil, airgap.Manifest{}, intel.SnapshotManifest{}, err
	}
	if len(manifest.Files) == 0 {
		return nil, airgap.Manifest{}, intel.SnapshotManifest{}, errAirgapInvalidPayload
	}
	f, err := os.Open(outPath)
	if err != nil {
		return nil, airgap.Manifest{}, intel.SnapshotManifest{}, err
	}
	defer func() { _ = f.Close() }()
	raw, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return nil, airgap.Manifest{}, intel.SnapshotManifest{}, err
	}
	if int64(len(raw)) > maxBytes {
		return nil, airgap.Manifest{}, intel.SnapshotManifest{}, errAirgapBundleTooLarge
	}
	return raw, manifest, snapshotManifest, nil
}
