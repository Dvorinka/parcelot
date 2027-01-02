package intel

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/dvorinka/parcelot/internal/airgap"
)

const (
	// SnapshotSchema identifies the signed intelligence snapshot manifest.
	SnapshotSchema = "parcelot.intel.snapshot.v1"

	// SnapshotBundleFull exports every selected source. SnapshotBundleDelta
	// exports only sources changed since BaseSnapshotID.
	SnapshotBundleFull  = "full"
	SnapshotBundleDelta = "delta"
)

var (
	snapshotSourceKeyPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9:._-]{0,127}$`)
	snapshotDigestPattern    = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

// SnapshotSource is one source's signed provenance inside an intelligence
// snapshot: payload digest, data timestamp, license and item count.
type SnapshotSource struct {
	Key                  string     `json:"key"`
	Name                 string     `json:"name"`
	Digest               string     `json:"digest"`
	ItemCount            int        `json:"item_count"`
	DataAsOf             *time.Time `json:"data_as_of,omitempty"`
	License              string     `json:"license"`
	Attribution          string     `json:"attribution,omitempty"`
	RedistributionClass  string     `json:"redistribution_class,omitempty"`
	Transformer          string     `json:"transformer,omitempty"`
	NormalizationVersion int        `json:"normalization_version,omitempty"`
	UpstreamRevision     string     `json:"upstream_revision,omitempty"`
	Subset               bool       `json:"subset,omitempty"`
	PayloadFiles         []string   `json:"payload_files"`
}

// SnapshotSignature is an Ed25519 signature over the canonical snapshot
// manifest bytes (the manifest with signature zeroed and sources sorted).
type SnapshotSignature struct {
	KeyID     string `json:"key_id"`
	Algorithm string `json:"algorithm"`
	Signature string `json:"signature"`
}

// SnapshotManifest is written to snapshot/manifest.json inside an air-gap
// bundle. The outer bundle signature covers this file's digest; the inner
// signature lets a recipient verify snapshot metadata independently.
type SnapshotManifest struct {
	Schema         string            `json:"schema"`
	SnapshotID     string            `json:"snapshot_id"`
	BundleType     string            `json:"bundle_type"`
	BaseSnapshotID string            `json:"base_snapshot_id,omitempty"`
	CreatedAt      time.Time         `json:"created_at"`
	Sources        []SnapshotSource  `json:"sources"`
	Signature      SnapshotSignature `json:"signature"`
}

// CanonicalSnapshotBytes returns the deterministic unsigned bytes that the
// snapshot signature covers and the snapshot id is derived from.
func CanonicalSnapshotBytes(m SnapshotManifest) ([]byte, error) {
	clone := m
	clone.SnapshotID = ""
	clone.Signature = SnapshotSignature{}
	if clone.Schema == "" {
		clone.Schema = SnapshotSchema
	}
	clone.BundleType = normalizeSnapshotBundleType(clone.BundleType)
	clone.Sources = append([]SnapshotSource(nil), m.Sources...)
	sort.Slice(clone.Sources, func(i, j int) bool { return clone.Sources[i].Key < clone.Sources[j].Key })
	for i := range clone.Sources {
		files := append([]string(nil), clone.Sources[i].PayloadFiles...)
		sort.Strings(files)
		clone.Sources[i].PayloadFiles = files
	}
	clone.CreatedAt = clone.CreatedAt.UTC()
	return json.Marshal(clone)
}

func normalizeSnapshotBundleType(raw string) string {
	if strings.TrimSpace(raw) == "" {
		return SnapshotBundleFull
	}
	return strings.ToLower(strings.TrimSpace(raw))
}

// SnapshotIDFor returns the deterministic snapshot id for canonical metadata.
func SnapshotIDFor(m SnapshotManifest) (string, []byte, error) {
	raw, err := CanonicalSnapshotBytes(m)
	if err != nil {
		return "", nil, err
	}
	sum := sha256.Sum256(raw)
	return "isnap-" + hex.EncodeToString(sum[:16]), raw, nil
}

// BuildSnapshotManifest validates sources, derives the snapshot id and signs
// the canonical manifest with privateKeyPEM.
func BuildSnapshotManifest(createdAt time.Time, bundleType, baseSnapshotID string, sources []SnapshotSource, privateKeyPEM string) (SnapshotManifest, error) {
	if createdAt.IsZero() {
		createdAt = time.Now().UTC()
	}
	bundleType = normalizeSnapshotBundleType(bundleType)
	if bundleType != SnapshotBundleFull && bundleType != SnapshotBundleDelta {
		return SnapshotManifest{}, fmt.Errorf("unsupported snapshot bundle_type %q", bundleType)
	}
	baseSnapshotID = strings.TrimSpace(baseSnapshotID)
	if bundleType == SnapshotBundleDelta && baseSnapshotID == "" {
		return SnapshotManifest{}, errors.New("delta snapshot requires base_snapshot_id")
	}
	if bundleType == SnapshotBundleFull && baseSnapshotID != "" {
		return SnapshotManifest{}, errors.New("full snapshot must not declare base_snapshot_id")
	}
	if len(sources) == 0 {
		return SnapshotManifest{}, errors.New("snapshot must include at least one source")
	}
	m := SnapshotManifest{
		Schema:         SnapshotSchema,
		BundleType:     bundleType,
		BaseSnapshotID: baseSnapshotID,
		CreatedAt:      createdAt.UTC(),
		Sources:        append([]SnapshotSource(nil), sources...),
	}
	if err := ValidateSnapshotSources(m.Sources); err != nil {
		return SnapshotManifest{}, err
	}
	sort.Slice(m.Sources, func(i, j int) bool { return m.Sources[i].Key < m.Sources[j].Key })
	id, canonical, err := SnapshotIDFor(m)
	if err != nil {
		return SnapshotManifest{}, err
	}
	m.SnapshotID = id
	keyID, sig, err := airgap.SignPayload(privateKeyPEM, canonical)
	if err != nil {
		return SnapshotManifest{}, err
	}
	m.Signature = SnapshotSignature{KeyID: keyID, Algorithm: "Ed25519", Signature: sig}
	return m, nil
}

// ValidateSnapshotSources bounds and checks each source entry.
func ValidateSnapshotSources(sources []SnapshotSource) error {
	if len(sources) == 0 {
		return errors.New("snapshot has no sources")
	}
	if len(sources) > 1024 {
		return errors.New("snapshot declares too many sources")
	}
	seen := map[string]bool{}
	for _, s := range sources {
		if !snapshotSourceKeyPattern.MatchString(s.Key) {
			return fmt.Errorf("snapshot source key %q is invalid", s.Key)
		}
		if seen[s.Key] {
			return fmt.Errorf("duplicate snapshot source key %q", s.Key)
		}
		seen[s.Key] = true
		if !snapshotDigestPattern.MatchString(s.Digest) {
			return fmt.Errorf("snapshot source %q digest is invalid", s.Key)
		}
		if s.ItemCount < 0 {
			return fmt.Errorf("snapshot source %q item count is negative", s.Key)
		}
		if strings.TrimSpace(s.License) == "" || strings.ContainsAny(s.License, "\x00\r\n") {
			return fmt.Errorf("snapshot source %q is missing license metadata", s.Key)
		}
		if len(s.PayloadFiles) == 0 {
			return fmt.Errorf("snapshot source %q lists no payload files", s.Key)
		}
		for _, f := range s.PayloadFiles {
			if strings.TrimSpace(f) == "" || strings.HasPrefix(f, "/") || strings.Contains(f, "..") || strings.ContainsAny(f, "\\\x00\r\n") {
				return fmt.Errorf("snapshot source %q has invalid payload path %q", s.Key, f)
			}
		}
		if len(s.UpstreamRevision) > 256 || strings.ContainsAny(s.UpstreamRevision, "\x00\r\n") {
			return fmt.Errorf("snapshot source %q upstream_revision is invalid", s.Key)
		}
	}
	return nil
}

// ValidateSnapshotManifest validates schema, bounds, snapshot id and signature.
func ValidateSnapshotManifest(m SnapshotManifest, publicKeyPEM string) error {
	if m.Schema != SnapshotSchema {
		return fmt.Errorf("unsupported snapshot schema %q", m.Schema)
	}
	bundleType := normalizeSnapshotBundleType(m.BundleType)
	if bundleType != SnapshotBundleFull && bundleType != SnapshotBundleDelta {
		return fmt.Errorf("unsupported snapshot bundle_type %q", m.BundleType)
	}
	if bundleType == SnapshotBundleDelta && strings.TrimSpace(m.BaseSnapshotID) == "" {
		return errors.New("delta snapshot requires base_snapshot_id")
	}
	if bundleType == SnapshotBundleFull && strings.TrimSpace(m.BaseSnapshotID) != "" {
		return errors.New("full snapshot must not declare base_snapshot_id")
	}
	if err := ValidateSnapshotSources(m.Sources); err != nil {
		return err
	}
	id, canonical, err := SnapshotIDFor(m)
	if err != nil {
		return err
	}
	if m.SnapshotID != id {
		return errors.New("snapshot_id does not match canonical manifest")
	}
	if m.Signature.Algorithm != "Ed25519" || strings.TrimSpace(m.Signature.Signature) == "" || strings.TrimSpace(m.Signature.KeyID) == "" {
		return errors.New("snapshot signature metadata is incomplete")
	}
	keyID, err := airgap.VerifyPayload(publicKeyPEM, canonical, m.Signature.Signature)
	if err != nil {
		return err
	}
	if m.Signature.KeyID != keyID {
		return errors.New("snapshot signature key_id does not match the verifying public key")
	}
	return nil
}

// DecodeSnapshotManifest parses strict JSON snapshot manifest bytes.
func DecodeSnapshotManifest(raw []byte) (SnapshotManifest, error) {
	var m SnapshotManifest
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&m); err != nil {
		return SnapshotManifest{}, fmt.Errorf("decode snapshot manifest: %w", err)
	}
	return m, nil
}

// EncodeSnapshotManifest returns indented JSON bytes for storage in a bundle.
func EncodeSnapshotManifest(m SnapshotManifest) ([]byte, error) {
	raw, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(raw, '\n'), nil
}
