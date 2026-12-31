// Package risk defines Parcelot's typed, explainable risk-signal contract.
// Signals are stored with their evidence links and license so every judgment
// can be traced back to recorded facts instead of an opaque score.
package risk

import (
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/google/uuid"
)

const (
	SubjectTypePackage  = "package"
	SubjectTypeFinding  = "finding"
	SubjectTypeProject  = "project"
	SubjectTypeArtifact = "artifact"
	SubjectTypeAsset    = "asset"

	SeverityCritical = "critical"
	SeverityHigh     = "high"
	SeverityMedium   = "medium"
	SeverityLow      = "low"
	SeverityInfo     = "info"

	ConfidenceUnknown   = "unknown"
	ConfidenceLow       = "low"
	ConfidenceMedium    = "medium"
	ConfidenceHigh      = "high"
	ConfidenceConfirmed = "confirmed"

	EvidenceFinding  = "finding"
	EvidenceScanRun  = "scan_run"
	EvidenceArtifact = "artifact"
	EvidenceAdvisory = "advisory"
	EvidencePackage  = "package"
	EvidenceProject  = "project"
	EvidenceURL      = "url"
	EvidenceDocument = "document"

	FindingKindDependencyVulnerability = "dependency_vulnerability"
	FindingKindArtifactMalware         = "artifact_malware"
	FindingKindThreatIndicator         = "threat_indicator"
	FindingKindSAST                    = "sast"
	FindingKindSecret                  = "secret"
	FindingKindMisconfiguration        = "misconfiguration"
	FindingKindIaC                     = "iac"
	FindingKindLicense                 = "license"
	FindingKindPackageRisk             = "package_risk"
	FindingKindAIComponent             = "ai_component"

	ReachabilityTierDependency = "dependency"
	ReachabilityTierSymbol     = "symbol"
	ReachabilityTierRuntime    = "runtime"
	ReachabilityTierUnknown    = "unknown"

	DefaultSignalVersion = "1.0.0"
)

var (
	signalIDPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9._:-]{0,127}$`)
	versionPattern  = regexp.MustCompile(`^[0-9A-Za-z][0-9A-Za-z._+-]{0,31}$`)
	sha256Pattern   = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

// EvidenceLink points a signal at the recorded artifact, finding, feed item or
// document that explains why the signal exists.
type EvidenceLink struct {
	ID           uuid.UUID `json:"id,omitempty"`
	EvidenceType string    `json:"evidence_type"`
	EvidenceRef  string    `json:"evidence_ref"`
	Description  string    `json:"description,omitempty"`
	SHA256       string    `json:"sha256,omitempty"`
	CreatedAt    time.Time `json:"created_at,omitempty"`
}

// Signal is one typed, org-scoped risk signal for a package, finding, project,
// artifact or asset. The same signal id/version and subject key upserts in place.
type Signal struct {
	ID            uuid.UUID      `json:"id,omitempty"`
	OrgID         uuid.UUID      `json:"org_id,omitempty"`
	SignalID      string         `json:"signal_id"`
	SignalVersion string         `json:"signal_version"`
	SubjectType   string         `json:"subject_type"`
	SubjectKey    string         `json:"subject_key"`
	Severity      string         `json:"severity"`
	Confidence    string         `json:"confidence"`
	Title         string         `json:"title"`
	Explanation   string         `json:"explanation"`
	License       string         `json:"license"`
	Detail        map[string]any `json:"detail"`
	Evidence      []EvidenceLink `json:"evidence"`
	ObservedAt    time.Time      `json:"observed_at"`
	ExpiresAt     *time.Time     `json:"expires_at,omitempty"`
	CreatedAt     time.Time      `json:"created_at,omitempty"`
	UpdatedAt     time.Time      `json:"updated_at,omitempty"`
	DocsURL       string         `json:"docs_url,omitempty"`
}

// Normalize trims fields, fills defaults and deduplicates evidence links.
func (s *Signal) Normalize() {
	s.SignalID = strings.TrimSpace(s.SignalID)
	s.SignalVersion = strings.TrimSpace(s.SignalVersion)
	if s.SignalVersion == "" {
		s.SignalVersion = DefaultSignalVersion
	}
	s.SubjectType = strings.ToLower(strings.TrimSpace(s.SubjectType))
	s.SubjectKey = strings.TrimSpace(s.SubjectKey)
	s.Severity = strings.ToLower(strings.TrimSpace(s.Severity))
	if s.Severity == "" {
		s.Severity = SeverityInfo
	}
	s.Confidence = strings.ToLower(strings.TrimSpace(s.Confidence))
	if s.Confidence == "" {
		s.Confidence = ConfidenceUnknown
	}
	s.Title = strings.TrimSpace(s.Title)
	s.Explanation = strings.TrimSpace(s.Explanation)
	s.License = strings.TrimSpace(s.License)
	if s.Detail == nil {
		s.Detail = map[string]any{}
	}
	if s.ObservedAt.IsZero() {
		s.ObservedAt = time.Now().UTC()
	} else {
		s.ObservedAt = s.ObservedAt.UTC()
	}
	if s.ExpiresAt != nil {
		expires := s.ExpiresAt.UTC()
		s.ExpiresAt = &expires
	}
	seen := make(map[string]bool, len(s.Evidence))
	links := make([]EvidenceLink, 0, len(s.Evidence))
	for _, link := range s.Evidence {
		link.EvidenceType = strings.ToLower(strings.TrimSpace(link.EvidenceType))
		link.EvidenceRef = strings.TrimSpace(link.EvidenceRef)
		link.Description = strings.TrimSpace(link.Description)
		link.SHA256 = strings.ToLower(strings.TrimSpace(link.SHA256))
		key := link.EvidenceType + "\x00" + link.EvidenceRef
		if seen[key] {
			continue
		}
		seen[key] = true
		links = append(links, link)
	}
	s.Evidence = links
}

// Validate checks a normalized signal against the persisted schema rules.
func (s Signal) Validate() error {
	if !signalIDPattern.MatchString(s.SignalID) {
		return errors.New("signal_id must be 1-128 lowercase letters, digits, dot, underscore, colon or dash")
	}
	if !versionPattern.MatchString(s.SignalVersion) {
		return errors.New("signal_version must be 1-32 safe version characters")
	}
	if !ValidSubjectType(s.SubjectType) {
		return fmt.Errorf("unsupported subject_type %q", s.SubjectType)
	}
	if n := len(s.SubjectKey); n == 0 || n > 512 {
		return errors.New("subject_key must be 1-512 characters")
	}
	if !ValidSeverity(s.Severity) {
		return fmt.Errorf("unsupported severity %q", s.Severity)
	}
	if !ValidConfidence(s.Confidence) {
		return fmt.Errorf("unsupported confidence %q", s.Confidence)
	}
	if n := len(s.Title); n > 200 || strings.ContainsAny(s.Title, "\x00\r\n") {
		return errors.New("title must be at most 200 single-line characters")
	}
	if len(s.Explanation) > 4000 || strings.ContainsRune(s.Explanation, 0) {
		return errors.New("explanation must be at most 4000 characters without NUL")
	}
	if s.License == "" || len(s.License) > 128 {
		return errors.New("license is required (1-128 characters)")
	}
	detail, err := json.Marshal(s.Detail)
	if err != nil {
		return fmt.Errorf("detail is not valid JSON: %w", err)
	}
	if len(detail) > 8192 {
		return errors.New("detail must be at most 8192 bytes of JSON")
	}
	if len(s.Evidence) == 0 {
		return errors.New("at least one evidence link is required")
	}
	if len(s.Evidence) > 32 {
		return errors.New("at most 32 evidence links are allowed")
	}
	for i, link := range s.Evidence {
		if !ValidEvidenceType(link.EvidenceType) {
			return fmt.Errorf("evidence[%d].evidence_type %q is unsupported", i, link.EvidenceType)
		}
		if n := len(link.EvidenceRef); n == 0 || n > 1024 || strings.ContainsRune(link.EvidenceRef, 0) {
			return fmt.Errorf("evidence[%d].evidence_ref must be 1-1024 characters without NUL", i)
		}
		if len(link.Description) > 2000 || strings.ContainsRune(link.Description, 0) {
			return fmt.Errorf("evidence[%d].description must be at most 2000 characters", i)
		}
		if link.SHA256 != "" && !sha256Pattern.MatchString(link.SHA256) {
			return fmt.Errorf("evidence[%d].sha256 must be 64 lowercase hex characters", i)
		}
	}
	if s.ExpiresAt != nil && !s.ExpiresAt.After(s.ObservedAt) {
		return errors.New("expires_at must be after observed_at")
	}
	return nil
}

// NormalizeAndValidate normalizes in place and validates it.
func (s *Signal) NormalizeAndValidate() error {
	s.Normalize()
	return s.Validate()
}

func ValidSubjectType(value string) bool {
	switch value {
	case SubjectTypePackage, SubjectTypeFinding, SubjectTypeProject, SubjectTypeArtifact, SubjectTypeAsset:
		return true
	default:
		return false
	}
}

func ValidSeverity(value string) bool {
	switch value {
	case SeverityCritical, SeverityHigh, SeverityMedium, SeverityLow, SeverityInfo:
		return true
	default:
		return false
	}
}

func ValidConfidence(value string) bool {
	switch value {
	case ConfidenceUnknown, ConfidenceLow, ConfidenceMedium, ConfidenceHigh, ConfidenceConfirmed:
		return true
	default:
		return false
	}
}

func ValidEvidenceType(value string) bool {
	switch value {
	case EvidenceFinding, EvidenceScanRun, EvidenceArtifact, EvidenceAdvisory, EvidencePackage, EvidenceProject, EvidenceURL, EvidenceDocument:
		return true
	default:
		return false
	}
}

// ValidFindingKind reports whether value is a known finding class. Empty is
// accepted by callers that default legacy findings to dependency_vulnerability.
func ValidFindingKind(value string) bool {
	switch value {
	case "", FindingKindDependencyVulnerability, FindingKindArtifactMalware, FindingKindThreatIndicator,
		FindingKindSAST, FindingKindSecret, FindingKindMisconfiguration, FindingKindIaC,
		FindingKindLicense, FindingKindPackageRisk, FindingKindAIComponent:
		return true
	default:
		return false
	}
}

// ValidReachabilityTier reports whether value is a known evidence tier. Empty
// is accepted by callers that default legacy findings to dependency.
func ValidReachabilityTier(value string) bool {
	switch value {
	case "", ReachabilityTierDependency, ReachabilityTierSymbol, ReachabilityTierRuntime, ReachabilityTierUnknown:
		return true
	default:
		return false
	}
}

// NormalizeFindingKind maps empty to the legacy dependency class.
func NormalizeFindingKind(value string) string {
	value = strings.ToLower(strings.TrimSpace(value))
	if value == "" {
		return FindingKindDependencyVulnerability
	}
	return value
}

// NormalizeReachabilityTier maps empty to the legacy dependency tier.
func NormalizeReachabilityTier(value string) string {
	value = strings.ToLower(strings.TrimSpace(value))
	if value == "" {
		return ReachabilityTierDependency
	}
	return value
}
