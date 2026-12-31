package intel

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/dvorinka/parcelot/internal/taxonomy"
)

type csafDocument struct {
	Document struct {
		CSAFVersion string `json:"csaf_version"`
		Title       string `json:"title"`
		Tracking    struct {
			ID                 string `json:"id"`
			InitialReleaseDate string `json:"initial_release_date"`
			CurrentReleaseDate string `json:"current_release_date"`
		} `json:"tracking"`
		References []struct {
			URL string `json:"url"`
		} `json:"references"`
	} `json:"document"`
	Vulnerabilities []struct {
		CVE   string `json:"cve"`
		Title string `json:"title"`
		CWE   struct {
			ID   string `json:"id"`
			Name string `json:"name"`
		} `json:"cwe"`
		Notes []struct {
			Title string `json:"title"`
			Text  string `json:"text"`
		} `json:"notes"`
		Scores []struct {
			CVSSV3 struct {
				BaseScore    float64 `json:"baseScore"`
				BaseSeverity string  `json:"baseSeverity"`
			} `json:"cvss_v3"`
		} `json:"scores"`
		References []struct {
			URL string `json:"url"`
		} `json:"references"`
	} `json:"vulnerabilities"`
}

// ParseCSAFAdvisories normalizes a CSAF 2.0 advisory document, or a JSON array
// of advisory documents, into intelligence Items keyed by vulnerability CVE
// (or the advisory tracking id when a vulnerability has no CVE). It is used
// for operator-configured CSAF provider feeds.
func ParseCSAFAdvisories(data []byte, maxRows int) ([]Item, string, error) {
	if maxRows <= 0 {
		maxRows = 500000
	}
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 {
		return nil, "", fmt.Errorf("CSAF feed is empty")
	}
	var docs []csafDocument
	if trimmed[0] == '[' {
		if err := json.Unmarshal(trimmed, &docs); err != nil {
			return nil, "", fmt.Errorf("decode CSAF feed array: %w", err)
		}
	} else {
		var doc csafDocument
		if err := json.Unmarshal(trimmed, &doc); err != nil {
			return nil, "", fmt.Errorf("decode CSAF document: %w", err)
		}
		docs = []csafDocument{doc}
	}
	if len(docs) == 0 || len(docs) > maxRows {
		return nil, "", fmt.Errorf("CSAF feed must contain 1-%d documents", maxRows)
	}
	items := []Item{}
	seen := map[string]bool{}
	var maxModified *time.Time
	for di, doc := range docs {
		if strings.TrimSpace(doc.Document.CSAFVersion) != "2.0" {
			return nil, "", fmt.Errorf("CSAF document %d document.csaf_version must be 2.0", di+1)
		}
		tracking := strings.TrimSpace(doc.Document.Tracking.ID)
		if tracking == "" {
			return nil, "", fmt.Errorf("CSAF document %d is missing document.tracking.id", di+1)
		}
		if !advisoryIDPattern.MatchString(tracking) {
			return nil, "", fmt.Errorf("CSAF document %d tracking id %q is invalid", di+1, tracking)
		}
		title := truncateText(doc.Document.Title, 240)
		if title == "" {
			title = tracking
		}
		docRefs := []string{}
		for _, ref := range doc.Document.References {
			if u := strings.TrimSpace(ref.URL); u != "" {
				docRefs = append(docRefs, u)
			}
		}
		modified := parseFlexibleTime(doc.Document.Tracking.CurrentReleaseDate)
		published := parseFlexibleTime(doc.Document.Tracking.InitialReleaseDate)
		maxModified = updateMaxTime(maxModified, modified, published)
		vulns := doc.Vulnerabilities
		if len(vulns) == 0 {
			return nil, "", fmt.Errorf("CSAF document %s has no vulnerabilities", tracking)
		}
		for vi, vuln := range vulns {
			id := strings.TrimSpace(vuln.CVE)
			if id == "" {
				if len(vulns) == 1 {
					id = tracking
				} else {
					id = fmt.Sprintf("%s-%d", tracking, vi+1)
				}
			}
			if !advisoryIDPattern.MatchString(id) || len(id) > 64 {
				return nil, "", fmt.Errorf("CSAF document %s vulnerability %d id %q is invalid", tracking, vi+1, id)
			}
			if seen[id] {
				return nil, "", fmt.Errorf("CSAF feed contains duplicate vulnerability id %s", id)
			}
			seen[id] = true
			vtitle := truncateText(vuln.Title, 240)
			if vtitle == "" {
				vtitle = title
			}
			cwes := taxonomy.NormalizeCWEs([]string{vuln.CWE.ID})
			rawRefs := append([]string{}, docRefs...)
			for _, ref := range vuln.References {
				if u := strings.TrimSpace(ref.URL); u != "" {
					rawRefs = append(rawRefs, u)
				}
			}
			evidence := ""
			for _, rawRef := range rawRefs {
				if clean, ok := SanitizeEvidenceURL(rawRef); ok {
					evidence = clean
					break
				}
			}
			refs := SanitizeReferenceURLs(evidence, rawRefs, 8)
			notes := []string{}
			severity := ""
			for _, score := range vuln.Scores {
				if score.CVSSV3.BaseSeverity != "" {
					severity = NormalizeSeverity(score.CVSSV3.BaseSeverity)
				}
			}
			for _, note := range vuln.Notes {
				if text := truncateText(note.Text, 1000); text != "" {
					notes = append(notes, text)
				}
			}
			if len(notes) == 0 {
				for _, note := range vuln.Notes {
					if text := truncateText(note.Title, 240); text != "" {
						notes = append(notes, text)
					}
				}
			}
			if severity != "" {
				notes = append([]string{"Severity: " + severity}, notes...)
			}
			rawCompact, rawSHA, err := digestJSON(struct {
				ID       string   `json:"id"`
				Tracking string   `json:"tracking_id"`
				Title    string   `json:"title"`
				CWEs     []string `json:"cwes,omitempty"`
				Severity string   `json:"severity,omitempty"`
				Modified string   `json:"modified,omitempty"`
				Evidence string   `json:"evidence_url,omitempty"`
			}{id, tracking, vtitle, cwes, severity, doc.Document.Tracking.CurrentReleaseDate, evidence})
			if err != nil {
				return nil, "", err
			}
			items = append(items, Item{
				ExternalID:         id,
				CWEs:               cwes,
				VendorProject:      truncateText(doc.Document.Title, 128),
				Product:            tracking,
				VulnerabilityName:  vtitle,
				Notes:              strings.Join(notes, "; "),
				EvidenceURL:        evidence,
				ReferenceURLs:      refs,
				DateAdded:          published,
				Raw:                rawCompact,
				RawSHA256:          rawSHA,
				UpstreamModifiedAt: modified,
			})
			if len(items) > maxRows {
				return nil, "", fmt.Errorf("CSAF feed row count exceeds bound %d", maxRows)
			}
		}
	}
	revision := ""
	if maxModified != nil {
		revision = maxModified.Format(time.RFC3339)
	}
	return items, revision, nil
}
