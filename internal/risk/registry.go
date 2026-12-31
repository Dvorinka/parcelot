package risk

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strings"
	"time"
)

const DocsBaseURL = "https://github.com/Dvorinka/parcelot/blob/main/docs/architecture/package-risk-signals.md"

// Definition documents one built-in deterministic package risk signal.
type Definition struct {
	ID          string `json:"id"`
	Version     string `json:"version"`
	Title       string `json:"title"`
	Explanation string `json:"explanation"`
	License     string `json:"license"`
	DocsURL     string `json:"docs_url"`
	Category    string `json:"category"`
}

var definitions = []Definition{
	{ID: "pkg.advisory.match", Version: "1.0.0", Title: "Advisory match", Explanation: "The installed package version matches a recorded vulnerability advisory.", Category: "advisory", License: "Parcelot"},
	{ID: "pkg.malware.feed", Version: "1.0.0", Title: "Malicious package feed match", Explanation: "The package matches a recorded malicious-package feed entry (OSV MAL-*, OpenSSF, PyPA or vendor connector).", Category: "malware", License: "Parcelot"},
	{ID: "pkg.install-script.present", Version: "1.0.0", Title: "Install script or lifecycle hook", Explanation: "The package ships an install/lifecycle hook or suspicious install-script behavior.", Category: "behavior", License: "Parcelot"},
	{ID: "pkg.age.version-burst", Version: "1.0.0", Title: "New package or version burst", Explanation: "The package is recent or publishes an unusual burst of versions, a common takeover/typosquat pattern.", Category: "provenance", License: "Parcelot"},
	{ID: "pkg.maintainer.ownership-change", Version: "1.0.0", Title: "Maintainer or ownership change", Explanation: "Package maintainers or ownership changed around a release window.", Category: "provenance", License: "Parcelot"},
	{ID: "pkg.typosquat.distance", Version: "1.0.0", Title: "Typosquat candidate", Explanation: "The package name is within a small edit distance of a popular package name.", Category: "identity", License: "Parcelot"},
	{ID: "pkg.dependency-confusion.indicator", Version: "1.0.0", Title: "Dependency-confusion indicator", Explanation: "An internal/private package name appears to resolve from a public registry or mismatched scope.", Category: "identity", License: "Parcelot"},
	{ID: "pkg.provenance.repository", Version: "1.0.0", Title: "Missing repository/provenance", Explanation: "The package has no recorded source repository or provenance attestation.", Category: "provenance", License: "Parcelot"},
	{ID: "pkg.payload.obfuscated-or-binary", Version: "1.0.0", Title: "Obfuscated or embedded binary payload", Explanation: "Static inspection found obfuscated code or unexpected embedded binary payloads in the package archive.", Category: "payload", License: "Parcelot"},
	{ID: "pkg.license.policy", Version: "1.0.0", Title: "License policy concern", Explanation: "The recorded package license is outside the organization allowlist or requires legal review.", Category: "license", License: "Parcelot"},
}

// Registry returns the immutable built-in package risk signal definitions.
func Registry() []Definition {
	out := make([]Definition, len(definitions))
	copy(out, definitions)
	for i := range out {
		out[i].DocsURL = DocsBaseURL + "#" + strings.ReplaceAll(out[i].ID, ".", "")
	}
	return out
}

// LookupDefinition resolves one built-in signal definition.
func LookupDefinition(id string) (Definition, bool) {
	for _, def := range Registry() {
		if def.ID == id {
			return def, true
		}
	}
	return Definition{}, false
}

// PackageFacts are deterministic recorded facts used to evaluate package risk.
type PackageFacts struct {
	SubjectKey          string
	AdvisoryIDs         []string
	KEVExploited        bool
	MalwareSources      []string
	InstallHooks        []string
	InstallRedFlags     []string
	PackageAgeDays      int
	VersionBurstCount   int
	MaintainerChanged   bool
	TyposquatTargets    []string
	DependencyConfusion bool
	RepositoryURL       string
	ProvenanceSources   []string
	BinaryFiles         []string
	ObfuscatedFiles     []string
	License             string
	AllowedLicenses     []string
	NeedsLegalReview    bool
}

func definitionSignal(def Definition, subjectKey string, severity, confidence string, evidence []EvidenceLink, detail map[string]any) Signal {
	return Signal{
		SignalID: def.ID, SignalVersion: def.Version, SubjectType: SubjectTypePackage, SubjectKey: subjectKey,
		Severity: severity, Confidence: confidence, Title: def.Title, Explanation: def.Explanation,
		License: def.License, Detail: detail, Evidence: evidence, ObservedAt: time.Now().UTC(),
		DocsURL: def.DocsURL,
	}
}

// EvaluatePackageSignals deterministically emits explainable signals from facts.
// Facts that are absent emit no signal; nothing is invented.
func EvaluatePackageSignals(facts PackageFacts) []Signal {
	subject := strings.TrimSpace(facts.SubjectKey)
	if subject == "" {
		return nil
	}
	out := []Signal{}
	emit := func(id, severity, confidence string, evidence []EvidenceLink, detail map[string]any) {
		def, ok := LookupDefinition(id)
		if !ok {
			return
		}
		out = append(out, definitionSignal(def, subject, severity, confidence, evidence, detail))
	}
	if len(facts.AdvisoryIDs) > 0 {
		sev, conf := SeverityHigh, ConfidenceHigh
		if facts.KEVExploited {
			sev, conf = SeverityCritical, ConfidenceConfirmed
		}
		links := make([]EvidenceLink, 0, len(facts.AdvisoryIDs))
		for _, id := range facts.AdvisoryIDs {
			links = append(links, EvidenceLink{EvidenceType: EvidenceAdvisory, EvidenceRef: id})
		}
		emit("pkg.advisory.match", sev, conf, links, map[string]any{"advisory_ids": facts.AdvisoryIDs, "kev": facts.KEVExploited})
	}
	if len(facts.MalwareSources) > 0 {
		links := make([]EvidenceLink, 0, len(facts.MalwareSources))
		for _, src := range facts.MalwareSources {
			links = append(links, EvidenceLink{EvidenceType: EvidenceAdvisory, EvidenceRef: src})
		}
		emit("pkg.malware.feed", SeverityCritical, ConfidenceConfirmed, links, map[string]any{"sources": facts.MalwareSources})
	}
	if len(facts.InstallHooks) > 0 || len(facts.InstallRedFlags) > 0 {
		sev := SeverityMedium
		if len(facts.InstallRedFlags) > 0 {
			sev = SeverityHigh
		}
		links := []EvidenceLink{{EvidenceType: EvidencePackage, EvidenceRef: subject, Description: "lifecycle metadata"}}
		detail := map[string]any{"hooks": facts.InstallHooks, "red_flags": facts.InstallRedFlags}
		emit("pkg.install-script.present", sev, ConfidenceHigh, links, detail)
	}
	if facts.PackageAgeDays >= 0 && facts.PackageAgeDays < 30 && facts.VersionBurstCount >= 5 {
		emit("pkg.age.version-burst", SeverityMedium, ConfidenceMedium,
			[]EvidenceLink{{EvidenceType: EvidencePackage, EvidenceRef: subject, Description: "registry version history"}},
			map[string]any{"age_days": facts.PackageAgeDays, "version_burst_count": facts.VersionBurstCount})
	}
	if facts.MaintainerChanged {
		emit("pkg.maintainer.ownership-change", SeverityMedium, ConfidenceMedium,
			[]EvidenceLink{{EvidenceType: EvidencePackage, EvidenceRef: subject, Description: "maintainer metadata"}},
			map[string]any{"ownership_changed": true})
	}
	if len(facts.TyposquatTargets) > 0 {
		links := []EvidenceLink{}
		for _, target := range facts.TyposquatTargets {
			links = append(links, EvidenceLink{EvidenceType: EvidencePackage, EvidenceRef: target, Description: "popular package name"})
		}
		emit("pkg.typosquat.distance", SeverityHigh, ConfidenceMedium, links, map[string]any{"candidates": facts.TyposquatTargets})
	}
	if facts.DependencyConfusion {
		emit("pkg.dependency-confusion.indicator", SeverityHigh, ConfidenceMedium,
			[]EvidenceLink{{EvidenceType: EvidencePackage, EvidenceRef: subject, Description: "public registry resolution of internal name"}},
			map[string]any{"dependency_confusion": true})
	}
	if strings.TrimSpace(facts.RepositoryURL) == "" && len(facts.ProvenanceSources) == 0 {
		emit("pkg.provenance.repository", SeverityMedium, ConfidenceMedium,
			[]EvidenceLink{{EvidenceType: EvidencePackage, EvidenceRef: subject, Description: "no repository or provenance metadata recorded"}},
			map[string]any{"repository_url": "", "provenance_sources": []string{}})
	}
	if len(facts.BinaryFiles) > 0 || len(facts.ObfuscatedFiles) > 0 {
		sev := SeverityHigh
		if len(facts.BinaryFiles) == 0 {
			sev = SeverityMedium
		}
		detail := map[string]any{"binary_files": facts.BinaryFiles, "obfuscated_files": facts.ObfuscatedFiles}
		emit("pkg.payload.obfuscated-or-binary", sev, ConfidenceHigh,
			[]EvidenceLink{{EvidenceType: EvidenceArtifact, EvidenceRef: subject, Description: "static archive inspection"}}, detail)
	}
	if strings.TrimSpace(facts.License) != "" {
		allowed := false
		for _, candidate := range facts.AllowedLicenses {
			if strings.EqualFold(strings.TrimSpace(candidate), strings.TrimSpace(facts.License)) {
				allowed = true
				break
			}
		}
		if facts.NeedsLegalReview || (len(facts.AllowedLicenses) > 0 && !allowed) {
			sev := SeverityMedium
			if facts.NeedsLegalReview {
				sev = SeverityHigh
			}
			emit("pkg.license.policy", sev, ConfidenceConfirmed,
				[]EvidenceLink{{EvidenceType: EvidencePackage, EvidenceRef: subject, Description: "declared license " + facts.License}},
				map[string]any{"license": facts.License, "allowed": facts.AllowedLicenses, "needs_legal_review": facts.NeedsLegalReview})
		}
	}
	for i := range out {
		if len(out[i].Evidence) == 0 {
			out[i].Evidence = []EvidenceLink{{EvidenceType: EvidencePackage, EvidenceRef: subject, Description: "package facts"}}
		}
	}
	return out
}

// ValidateAgainstRegistry reports whether a stored signal's id/version is a
// registered definition.
func ValidateAgainstRegistry(s Signal) error {
	def, ok := LookupDefinition(s.SignalID)
	if !ok {
		return fmt.Errorf("signal_id %q is not in the package risk registry", s.SignalID)
	}
	if s.SignalVersion != def.Version {
		return fmt.Errorf("signal %s version %q does not match registry version %q", s.SignalID, s.SignalVersion, def.Version)
	}
	return nil
}

// EvidenceDigest returns a stable digest of one signal's explanation/evidence.
func EvidenceDigest(s Signal) string {
	parts := []string{s.SignalID, s.SignalVersion, s.Explanation}
	for _, e := range s.Evidence {
		parts = append(parts, e.EvidenceType+":"+e.EvidenceRef)
	}
	sum := sha256.Sum256([]byte(strings.Join(parts, "|")))
	return hex.EncodeToString(sum[:])
}
