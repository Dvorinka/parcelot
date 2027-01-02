package upgradeconfidence

import (
	"regexp"
	"strconv"
	"strings"
)

// ReleaseNoteEvidence summarizes breaking-change indicators found in untrusted
// changelog or release-note text. Confidence is explicitly "unknown" when no
// release notes were supplied.
type ReleaseNoteEvidence struct {
	FromVersion     string   `json:"from_version"`
	ToVersion       string   `json:"to_version"`
	MajorBump       bool     `json:"major_bump"`
	BreakingMarkers []string `json:"breaking_markers"`
	Confidence      string   `json:"confidence"` // high | medium | low | unknown
	HasBreakingRisk bool     `json:"has_breaking_risk"`
	UntrustedData   bool     `json:"untrusted_data"`
	Note            string   `json:"note"`
}

var (
	breakingLineRe = regexp.MustCompile(`(?i)\b(breaking\s+change|breaking:|removed\s+(?:api|support|method|option|flag)|deprecated\s+(?:and\s+)?removed|incompatible\s+change|requires\s+(?:node|go|python|java)\s*>=?\s*[0-9]+|migration\s+required)\b`)
	htmlTagRe      = regexp.MustCompile(`<[^>]+>`)
	rnSecretRe     = regexp.MustCompile(`(?i)(sk-[a-z0-9_-]{16,}|gh[pousr]_[a-z0-9]{16,}|AKIA[0-9A-Z]{16}|bearer\s+[a-z0-9._-]{16,})`)
)

func parseMajor(v string) (int, bool) {
	v = strings.TrimPrefix(strings.TrimSpace(v), "v")
	if v == "" {
		return 0, false
	}
	parts := strings.SplitN(v, ".", 2)
	n, err := strconv.Atoi(parts[0])
	if err != nil || n < 0 {
		return 0, false
	}
	return n, true
}

// AnalyzeReleaseNotes inspects bounded, untrusted release-note text for
// breaking-change signals and combines them with semver major-version checks.
// No predictions are invented when notes are empty.
func AnalyzeReleaseNotes(fromVer, toVer, notes string) ReleaseNoteEvidence {
	fromMajor, okFrom := parseMajor(fromVer)
	toMajor, okTo := parseMajor(toVer)
	majorBump := okFrom && okTo && toMajor > fromMajor

	if len(notes) > 64<<10 {
		notes = notes[:64<<10]
	}
	cleaned := rnSecretRe.ReplaceAllString(htmlTagRe.ReplaceAllString(notes, ""), "[REDACTED]")
	markers := []string{}
	if strings.TrimSpace(cleaned) != "" {
		for _, line := range strings.Split(cleaned, "\n") {
			t := strings.TrimSpace(line)
			if t == "" || !breakingLineRe.MatchString(t) {
				continue
			}
			if len(t) > 180 {
				t = t[:180] + "..."
			}
			markers = append(markers, t)
			if len(markers) >= 10 {
				break
			}
		}
	}

	ev := ReleaseNoteEvidence{
		FromVersion:     strings.TrimSpace(fromVer),
		ToVersion:       strings.TrimSpace(toVer),
		MajorBump:       majorBump,
		BreakingMarkers: markers,
		HasBreakingRisk: majorBump || len(markers) > 0,
		UntrustedData:   true,
	}
	switch {
	case strings.TrimSpace(cleaned) == "" && !okFrom && !okTo:
		ev.Confidence = "unknown"
		ev.Note = "No release notes or comparable semver versions provided; breaking-change risk is unknown."
	case strings.TrimSpace(cleaned) == "":
		ev.Confidence = "low"
		if majorBump {
			ev.Note = "Major semver bump detected, but no release notes were supplied."
		} else {
			ev.Note = "No release notes supplied; non-major semver bump alone cannot rule out breaking changes."
		}
	case len(markers) > 0:
		ev.Confidence = "high"
		ev.Note = "Cited breaking-change phrases found in release notes. Treat text as untrusted data."
	default:
		ev.Confidence = "medium"
		ev.Note = "No breaking-change phrases matched supplied release notes. Verify with CI tests."
	}
	return ev
}
