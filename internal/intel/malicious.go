package intel

import (
	"errors"
	"fmt"
	"regexp"
	"strings"
)

const (
	// MaliciousFeedSchema is the signed air-gap payload manifest schema for
	// malicious-package feed snapshots.
	MaliciousFeedSchema = "parcelot.malicious-feed.v1"

	maxMaliciousSourceItems = 200000
)

var sha256HexPattern = regexp.MustCompile(`^[0-9a-f]{64}$`)

// MaliciousSourceKeys returns the source keys whose mirrors may carry
// malicious-package records: OpenSSF malicious packages / GitHub malware
// advisories plus OSV per-ecosystem mirrors that include MAL-* entries.
func MaliciousSourceKeys() []string {
	return []string{OpenSSFMaliciousKey, PyPAKey, RustSecKey, GoVulnDBKey, OSVKey}
}

// IsMaliciousSourceKey reports whether key is a supported malicious-feed
// snapshot source.
func IsMaliciousSourceKey(key string) bool {
	for _, candidate := range MaliciousSourceKeys() {
		if key == candidate {
			return true
		}
	}
	return false
}

// IsMaliciousItem reports whether a normalized item represents a malicious
// package record. The OpenSSF malicious/GitHub malware source is malicious by
// definition; other mirrors contribute exact MAL-* entries.
func IsMaliciousItem(sourceKey, externalID string, aliases []string) bool {
	if sourceKey == OpenSSFMaliciousKey {
		return true
	}
	if strings.HasPrefix(strings.ToUpper(strings.TrimSpace(externalID)), "MAL-") {
		return true
	}
	for _, alias := range aliases {
		if strings.HasPrefix(strings.ToUpper(strings.TrimSpace(alias)), "MAL-") {
			return true
		}
	}
	return false
}

// MaliciousFeedSource describes one source snapshot inside an air-gap
// malicious-feed payload, preserving versioning and license metadata.
type MaliciousFeedSource struct {
	Key                  string `json:"key"`
	Name                 string `json:"name"`
	UpstreamURL          string `json:"upstream_url"`
	License              string `json:"license"`
	Attribution          string `json:"attribution"`
	RedistributionClass  string `json:"redistribution_class"`
	Transformer          string `json:"transformer"`
	NormalizationVersion int    `json:"normalization_version"`
	UpstreamRevision     string `json:"upstream_revision"`
	SourceRawSHA256      string `json:"source_raw_sha256"`
	SourceItemCount      int    `json:"source_item_count"`
	ExportedItemCount    int    `json:"exported_item_count"`
	Subset               bool   `json:"subset"`
	SubsetSHA256         string `json:"subset_sha256,omitempty"`
}

// MaliciousFeedManifest is the payload document at
// malicious_feed/sources.json inside an air-gap bundle.
type MaliciousFeedManifest struct {
	Schema  string                `json:"schema"`
	Sources []MaliciousFeedSource `json:"sources"`
}

// ValidateMaliciousFeedSource proves a bundled source snapshot matches the
// known source definition (license, attribution, redistribution class,
// transformer and normalization version) and has bounded metadata.
func ValidateMaliciousFeedSource(meta MaliciousFeedSource) error {
	if !IsMaliciousSourceKey(meta.Key) {
		return fmt.Errorf("unsupported malicious-feed source key %q", meta.Key)
	}
	def, ok := Definition(meta.Key)
	if !ok {
		return fmt.Errorf("unknown source definition %q", meta.Key)
	}
	if meta.Name != def.Name || meta.UpstreamURL != def.UpstreamURL ||
		meta.License != def.License || meta.Attribution != def.Attribution ||
		meta.RedistributionClass != def.RedistributionClass ||
		meta.Transformer != def.Transformer ||
		meta.NormalizationVersion != def.NormalizationVersion {
		return fmt.Errorf("malicious-feed source %q license/version metadata does not match the supported source definition", meta.Key)
	}
	if meta.SourceItemCount < 0 || meta.SourceItemCount > maxMaliciousSourceItems {
		return fmt.Errorf("malicious-feed source %q item count is outside bounds", meta.Key)
	}
	if meta.ExportedItemCount <= 0 || meta.ExportedItemCount > maxMaliciousSourceItems {
		return fmt.Errorf("malicious-feed source %q must export 1..%d items", meta.Key, maxMaliciousSourceItems)
	}
	if meta.Subset && meta.ExportedItemCount > meta.SourceItemCount {
		return fmt.Errorf("malicious-feed source %q subset exports more items than the source", meta.Key)
	}
	if meta.SourceRawSHA256 != "" && !sha256HexPattern.MatchString(meta.SourceRawSHA256) {
		return fmt.Errorf("malicious-feed source %q source_raw_sha256 is invalid", meta.Key)
	}
	if meta.Subset {
		if !sha256HexPattern.MatchString(meta.SubsetSHA256) {
			return errors.New("malicious-feed subset requires a valid subset_sha256")
		}
	} else if meta.SubsetSHA256 != "" && !sha256HexPattern.MatchString(meta.SubsetSHA256) {
		return fmt.Errorf("malicious-feed source %q subset_sha256 is invalid", meta.Key)
	}
	if len(meta.UpstreamRevision) > 256 || strings.ContainsAny(meta.UpstreamRevision, "\x00\r\n") {
		return fmt.Errorf("malicious-feed source %q upstream_revision is invalid", meta.Key)
	}
	return nil
}

// EffectiveMaliciousSnapshotVersion returns the raw digest and revision to
// persist for an imported source snapshot. Full snapshots round-trip the
// upstream digest exactly; subsets record the subset digest with an explicit
// airgap marker while preserving the upstream revision.
func EffectiveMaliciousSnapshotVersion(meta MaliciousFeedSource) (rawSHA, revision string) {
	if !meta.Subset {
		return meta.SourceRawSHA256, meta.UpstreamRevision
	}
	revision = strings.TrimSpace(meta.UpstreamRevision)
	if revision == "" {
		revision = "airgap-malicious-subset:" + meta.SubsetSHA256[:12]
	} else {
		revision = revision + ";airgap-malicious-subset"
	}
	return meta.SubsetSHA256, revision
}
