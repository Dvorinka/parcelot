// Package licenseevidence normalizes SPDX license declarations into explicit
// technical obligations and review states. It is not legal advice and never
// claims a license is legally safe or unsafe; unknown and copyleft/network
// licenses explicitly require or recommend review.
package licenseevidence

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"path"
	"regexp"
	"sort"
	"strings"

	"github.com/dvorinka/parcelot/internal/deps"
)

const (
	Schema   = "parcelot.license.evidence.v1"
	Notice   = "License evidence is technical metadata, not legal advice; consult counsel before relying on it."
	MaxBytes = 16 << 20
)

const (
	CategoryPermissive      = "permissive"
	CategoryWeakCopyleft    = "weak_copyleft"
	CategoryStrongCopyleft  = "strong_copyleft"
	CategoryNetworkCopyleft = "network_copyleft"
	CategoryPublicDomain    = "public_domain"
	CategoryProprietary     = "proprietary"
	CategoryUnknown         = "unknown"

	RiskLow     = "low"
	RiskMedium  = "medium"
	RiskHigh    = "high"
	RiskUnknown = "unknown"

	ReviewNotRequired = "not_required"
	ReviewRecommended = "recommended"
	ReviewNeedsLegal  = "needs_legal_review"
	ReviewUnknown     = "unknown"
)

// Evidence is normalized license metadata plus explicit obligations and review
// state for one declared license or SPDX expression.
type Evidence struct {
	Schema           string   `json:"schema"`
	Declared         string   `json:"declared,omitempty"`
	Normalized       string   `json:"normalized,omitempty"`
	Valid            bool     `json:"valid"`
	Category         string   `json:"category"`
	Risk             string   `json:"risk"`
	Obligations      []string `json:"obligations"`
	LegalReview      string   `json:"legal_review"`
	NeedsLegalReview bool     `json:"needs_legal_review"`
	Rationale        string   `json:"rationale"`
	Notice           string   `json:"notice"`
	Source           string   `json:"source,omitempty"`
}

type licenseInfo struct {
	category    string
	risk        string
	legalReview string
	obligations []string
}

var catalog = map[string]licenseInfo{
	"MIT":               {CategoryPermissive, RiskLow, ReviewNotRequired, []string{"preserve copyright and license notice"}},
	"MIT-0":             {CategoryPermissive, RiskLow, ReviewNotRequired, []string{"preserve copyright notice"}},
	"ISC":               {CategoryPermissive, RiskLow, ReviewNotRequired, []string{"preserve copyright and license notice"}},
	"BSD-2-Clause":      {CategoryPermissive, RiskLow, ReviewNotRequired, []string{"preserve copyright and license notice"}},
	"BSD-3-Clause":      {CategoryPermissive, RiskLow, ReviewNotRequired, []string{"preserve copyright and license notice", "do not use contributor names for endorsement"}},
	"0BSD":              {CategoryPermissive, RiskLow, ReviewNotRequired, []string{}},
	"Apache-2.0":        {CategoryPermissive, RiskLow, ReviewNotRequired, []string{"preserve license and NOTICE file", "include patent grant notice where required"}},
	"BSL-1.0":           {CategoryPermissive, RiskLow, ReviewNotRequired, []string{"preserve copyright and license notice"}},
	"Zlib":              {CategoryPermissive, RiskLow, ReviewNotRequired, []string{"preserve copyright and license notice", "do not misrepresent origin"}},
	"Unlicense":         {CategoryPublicDomain, RiskLow, ReviewNotRequired, []string{}},
	"CC0-1.0":           {CategoryPublicDomain, RiskLow, ReviewNotRequired, []string{}},
	"PSF-2.0":           {CategoryPermissive, RiskLow, ReviewNotRequired, []string{"preserve copyright and license notice"}},
	"Python-2.0":        {CategoryPermissive, RiskLow, ReviewNotRequired, []string{"preserve copyright and license notice"}},
	"Artistic-2.0":      {CategoryPermissive, RiskLow, ReviewNotRequired, []string{"preserve copyright and license notice"}},
	"MPL-2.0":           {CategoryWeakCopyleft, RiskMedium, ReviewRecommended, []string{"disclose modified covered source files", "preserve license notice"}},
	"LGPL-2.1-only":     {CategoryWeakCopyleft, RiskMedium, ReviewRecommended, []string{"provide relinking ability or source offer", "preserve license notice"}},
	"LGPL-2.1-or-later": {CategoryWeakCopyleft, RiskMedium, ReviewRecommended, []string{"provide relinking ability or source offer", "preserve license notice"}},
	"LGPL-3.0-only":     {CategoryWeakCopyleft, RiskMedium, ReviewRecommended, []string{"provide relinking ability or source offer", "preserve license notice"}},
	"LGPL-3.0-or-later": {CategoryWeakCopyleft, RiskMedium, ReviewRecommended, []string{"provide relinking ability or source offer", "preserve license notice"}},
	"EPL-2.0":           {CategoryWeakCopyleft, RiskMedium, ReviewRecommended, []string{"disclose modified covered source files", "preserve license notice"}},
	"CDDL-1.0":          {CategoryWeakCopyleft, RiskMedium, ReviewRecommended, []string{"disclose modified covered source files", "preserve license notice"}},
	"CDDL-1.1":          {CategoryWeakCopyleft, RiskMedium, ReviewRecommended, []string{"disclose modified covered source files", "preserve license notice"}},
	"EUPL-1.2":          {CategoryWeakCopyleft, RiskMedium, ReviewRecommended, []string{"disclose modified covered source files", "preserve license notice"}},
	"CC-BY-4.0":         {CategoryPermissive, RiskLow, ReviewNotRequired, []string{"provide attribution"}},
	"CC-BY-SA-4.0":      {CategoryWeakCopyleft, RiskMedium, ReviewRecommended, []string{"provide attribution", "share adaptations under the same license"}},
	"GPL-2.0-only":      {CategoryStrongCopyleft, RiskHigh, ReviewNeedsLegal, []string{"disclose derivative source code under the same license", "provide license text"}},
	"GPL-2.0-or-later":  {CategoryStrongCopyleft, RiskHigh, ReviewNeedsLegal, []string{"disclose derivative source code under the same license", "provide license text"}},
	"GPL-3.0-only":      {CategoryStrongCopyleft, RiskHigh, ReviewNeedsLegal, []string{"disclose derivative source code under the same license", "provide license text"}},
	"GPL-3.0-or-later":  {CategoryStrongCopyleft, RiskHigh, ReviewNeedsLegal, []string{"disclose derivative source code under the same license", "provide license text"}},
	"GPL-2.0":           {CategoryStrongCopyleft, RiskHigh, ReviewNeedsLegal, []string{"disclose derivative source code under the same license", "provide license text"}},
	"GPL-2.0+":          {CategoryStrongCopyleft, RiskHigh, ReviewNeedsLegal, []string{"disclose derivative source code under the same license", "provide license text"}},
	"GPL-3.0":           {CategoryStrongCopyleft, RiskHigh, ReviewNeedsLegal, []string{"disclose derivative source code under the same license", "provide license text"}},
	"GPL-3.0+":          {CategoryStrongCopyleft, RiskHigh, ReviewNeedsLegal, []string{"disclose derivative source code under the same license", "provide license text"}},
	"AGPL-3.0":          {CategoryNetworkCopyleft, RiskHigh, ReviewNeedsLegal, []string{"provide source to network users", "disclose derivative source code under the same license"}},
	"AGPL-3.0+":         {CategoryNetworkCopyleft, RiskHigh, ReviewNeedsLegal, []string{"provide source to network users", "disclose derivative source code under the same license"}},
	"LGPL-2.1":          {CategoryWeakCopyleft, RiskMedium, ReviewRecommended, []string{"provide relinking ability or source offer", "preserve license notice"}},
	"LGPL-3.0":          {CategoryWeakCopyleft, RiskMedium, ReviewRecommended, []string{"provide relinking ability or source offer", "preserve license notice"}},
	"AGPL-3.0-only":     {CategoryNetworkCopyleft, RiskHigh, ReviewNeedsLegal, []string{"provide source to network users", "disclose derivative source code under the same license"}},
	"AGPL-3.0-or-later": {CategoryNetworkCopyleft, RiskHigh, ReviewNeedsLegal, []string{"provide source to network users", "disclose derivative source code under the same license"}},
	"GFDL-1.3":          {CategoryStrongCopyleft, RiskHigh, ReviewNeedsLegal, []string{"preserve license terms for documentation derivatives"}},
	"SSPL-1.0":          {CategoryProprietary, RiskHigh, ReviewNeedsLegal, []string{"service source disclosure applies", "do not assume open-source reuse rights"}},
	"BUSL-1.1":          {CategoryProprietary, RiskHigh, ReviewNeedsLegal, []string{"production use may be time-limited", "do not assume open-source reuse rights"}},
	"Elastic-2.0":       {CategoryProprietary, RiskHigh, ReviewNeedsLegal, []string{"service and redistribution restrictions apply", "do not assume open-source reuse rights"}},
}

var categoryRank = map[string]int{
	CategoryPublicDomain: 0, CategoryPermissive: 1, CategoryWeakCopyleft: 2,
	CategoryStrongCopyleft: 3, CategoryNetworkCopyleft: 4, CategoryUnknown: 5, CategoryProprietary: 6,
}

var reviewRank = map[string]int{
	ReviewNotRequired: 0, ReviewRecommended: 1, ReviewUnknown: 2, ReviewNeedsLegal: 3,
}

var tokenSplit = regexp.MustCompile(`[()]+`)

// Analyze normalizes one declared license or SPDX expression and produces
// conservative technical evidence with explicit obligations and review state.
func Analyze(raw string) Evidence {
	declared := strings.TrimSpace(raw)
	ev := Evidence{
		Schema: Schema, Declared: declared, Obligations: []string{},
		Notice: Notice, Source: "declared",
	}
	if declared == "" {
		ev.Category = CategoryUnknown
		ev.Risk = RiskUnknown
		ev.LegalReview = ReviewUnknown
		ev.NeedsLegalReview = true
		ev.Rationale = "no license was declared; treat reuse rights as unknown and request review before reliance. This is technical metadata, not legal advice."
		return ev
	}
	normalized := deps.NormalizeSPDXLicense(declared)
	ev.Normalized = normalized
	if normalized == "" {
		ev.Category = CategoryUnknown
		ev.Risk = RiskUnknown
		ev.LegalReview = ReviewUnknown
		ev.NeedsLegalReview = true
		ev.Rationale = "declared license is not a recognizable SPDX identifier or expression; treat reuse rights as unknown and request review before reliance."
		return ev
	}
	ev.Valid = true
	tokens := expressionTokens(normalized)
	if len(tokens) == 0 {
		ev.Category = CategoryUnknown
		ev.Risk = RiskUnknown
		ev.LegalReview = ReviewUnknown
		ev.NeedsLegalReview = true
		ev.Rationale = "SPDX expression contained no recognizable license identifiers; request review before reliance."
		return ev
	}
	category := CategoryPublicDomain
	risk := RiskLow
	review := ReviewNotRequired
	obligations := map[string]bool{}
	unknownTokens := []string{}
	for _, token := range tokens {
		if token == "" {
			continue
		}
		info, ok := catalog[token]
		if !ok {
			if strings.HasPrefix(token, "LicenseRef-") || strings.HasPrefix(token, "DocumentRef-") {
				info = licenseInfo{CategoryProprietary, RiskHigh, ReviewNeedsLegal, []string{"custom license reference requires manual review"}}
			} else {
				unknownTokens = append(unknownTokens, token)
				info = licenseInfo{CategoryUnknown, RiskUnknown, ReviewNeedsLegal, []string{"license identifier is not in the embedded catalog; review its terms"}}
			}
		}
		if categoryRank[info.category] > categoryRank[category] {
			category = info.category
		}
		if riskRank(info.risk) > riskRank(risk) {
			risk = info.risk
		}
		if reviewRank[info.legalReview] > reviewRank[review] {
			review = info.legalReview
		}
		for _, ob := range info.obligations {
			obligations[ob] = true
		}
	}
	ev.Category = category
	ev.Risk = risk
	ev.LegalReview = review
	ev.NeedsLegalReview = review == ReviewNeedsLegal || review == ReviewUnknown || category == CategoryUnknown || category == CategoryProprietary
	for ob := range obligations {
		ev.Obligations = append(ev.Obligations, ob)
	}
	sort.Strings(ev.Obligations)
	ev.Rationale = rationale(declared, normalized, category, risk, review, ev.Obligations, unknownTokens)
	return ev
}

func riskRank(r string) int {
	switch r {
	case RiskLow:
		return 0
	case RiskMedium:
		return 1
	case RiskHigh:
		return 2
	default:
		return 3
	}
}

func expressionTokens(expr string) []string {
	clean := tokenSplit.ReplaceAllString(expr, " ")
	parts := strings.Fields(clean)
	out := make([]string, 0, len(parts))
	withException := false
	for _, part := range parts {
		upper := strings.ToUpper(part)
		if upper == "AND" || upper == "OR" {
			withException = false
			continue
		}
		if upper == "WITH" {
			withException = true
			continue
		}
		token := strings.TrimSpace(part)
		if withException {
			// The token after WITH is a license exception, not a license.
			continue
		}
		if token == "" {
			continue
		}
		if canonical := deps.NormalizeSPDXLicense(token); canonical != "" {
			token = canonical
		}
		out = append(out, token)
	}
	return out
}

func rationale(declared, normalized, category, risk, review string, obligations, unknown []string) string {
	label := normalized
	if label == "" {
		label = declared
	}
	var b strings.Builder
	fmt.Fprintf(&b, "%s is classified %s with %s risk; review state: %s.", label, category, risk, review)
	if len(obligations) > 0 {
		fmt.Fprintf(&b, " Technical obligations to verify: %s.", strings.Join(obligations, "; "))
	} else {
		b.WriteString(" No attribution/source obligations are recorded in the embedded catalog.")
	}
	if len(unknown) > 0 {
		fmt.Fprintf(&b, " Unknown identifier(s): %s.", strings.Join(unknown, ", "))
	}
	b.WriteString(" This is technical metadata, not legal advice.")
	return b.String()
}

// ParseScanCode normalizes a bounded ScanCode JSON output into per-file
// license evidence. It never runs ScanCode in the control plane.
func ParseScanCode(raw []byte) ([]FileEvidence, error) {
	if len(raw) == 0 || len(raw) > MaxBytes || bytes.IndexByte(raw, 0) >= 0 {
		return nil, errors.New("ScanCode document size is outside bounds or contains NUL")
	}
	var doc struct {
		Files []struct {
			Path                          string `json:"path"`
			LicenseExpression             string `json:"license_expression"`
			DetectedLicenseExpressionSPDX string `json:"detected_license_expression_spdx"`
			LicenseDetections             []struct {
				LicenseExpression             string `json:"license_expression"`
				DetectedLicenseExpressionSPDX string `json:"detected_license_expression_spdx"`
			} `json:"license_detections"`
		} `json:"files"`
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	if err := dec.Decode(&doc); err != nil {
		return nil, fmt.Errorf("decode ScanCode JSON: %w", err)
	}
	if len(doc.Files) == 0 || len(doc.Files) > 10000 {
		return nil, errors.New("ScanCode document must contain 1..10000 files")
	}
	out := make([]FileEvidence, 0, len(doc.Files))
	for _, f := range doc.Files {
		if f.Path == "" || strings.ContainsAny(f.Path, "\\\x00") || strings.HasPrefix(f.Path, "/") {
			return nil, errors.New("ScanCode file path must be a relative path")
		}
		clean := path.Clean(f.Path)
		if clean == "." || clean == ".." || strings.HasPrefix(clean, "../") {
			return nil, errors.New("ScanCode file path escapes the repository")
		}
		declared := strings.TrimSpace(f.DetectedLicenseExpressionSPDX)
		if declared == "" {
			declared = strings.TrimSpace(f.LicenseExpression)
		}
		if declared == "" && len(f.LicenseDetections) > 0 {
			d := f.LicenseDetections[0]
			declared = strings.TrimSpace(d.DetectedLicenseExpressionSPDX)
			if declared == "" {
				declared = strings.TrimSpace(d.LicenseExpression)
			}
		}
		ev := Analyze(declared)
		ev.Source = "scancode"
		out = append(out, FileEvidence{Path: clean, Evidence: ev})
	}
	return out, nil
}

// FileEvidence associates normalized license evidence with a repository path.
type FileEvidence struct {
	Path     string   `json:"path"`
	Evidence Evidence `json:"evidence"`
}

// ParseORT normalizes a bounded ORT JSON license report into package evidence.
func ParseORT(raw []byte) ([]PackageEvidence, error) {
	if len(raw) == 0 || len(raw) > MaxBytes || bytes.IndexByte(raw, 0) >= 0 {
		return nil, errors.New("ORT document size is outside bounds or contains NUL")
	}
	var doc struct {
		Packages []struct {
			ID      string `json:"id"`
			Package struct {
				ID string `json:"id"`
			} `json:"package"`
			DeclaredLicenses  []string `json:"declared_licenses"`
			ConcludedLicenses []string `json:"concluded_licenses"`
			EffectiveLicenses []string `json:"effective_licenses"`
		} `json:"packages"`
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	if err := dec.Decode(&doc); err != nil {
		return nil, fmt.Errorf("decode ORT JSON: %w", err)
	}
	if len(doc.Packages) == 0 || len(doc.Packages) > 10000 {
		return nil, errors.New("ORT document must contain 1..10000 packages")
	}
	out := make([]PackageEvidence, 0, len(doc.Packages))
	for _, p := range doc.Packages {
		id := strings.TrimSpace(p.ID)
		if id == "" {
			id = strings.TrimSpace(p.Package.ID)
		}
		if id == "" || len(id) > 512 || strings.ContainsAny(id, "\x00\r\n") {
			return nil, errors.New("ORT package has no valid identifier")
		}
		licenses := p.ConcludedLicenses
		if len(licenses) == 0 {
			licenses = p.EffectiveLicenses
		}
		if len(licenses) == 0 {
			licenses = p.DeclaredLicenses
		}
		declared := ""
		if len(licenses) > 0 {
			parts := make([]string, 0, len(licenses))
			for _, l := range licenses {
				if trimmed := strings.TrimSpace(l); trimmed != "" {
					parts = append(parts, trimmed)
				}
			}
			declared = strings.Join(parts, " AND ")
		}
		ev := Analyze(declared)
		ev.Source = "ort"
		out = append(out, PackageEvidence{PackageID: id, Evidence: ev})
	}
	return out, nil
}

// PackageEvidence associates normalized license evidence with a package id.
type PackageEvidence struct {
	PackageID string   `json:"package_id"`
	Evidence  Evidence `json:"evidence"`
}
