package intel

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/dvorinka/parcelot/internal/taxonomy"
)

const (
	vulnrichmentEntryMaxBytes = 4 << 20
	vulnrichmentTotalMaxBytes = 512 << 20
)

var vulnrichmentFilePattern = regexp.MustCompile(`(?i)(?:^|/)CVE-\d{4}-\d{4,}\.json$`)

type vulnrichmentDocument struct {
	DataType    string `json:"dataType"`
	CVEMetadata struct {
		CVEID         string `json:"cveId"`
		State         string `json:"state"`
		DatePublished string `json:"datePublished"`
		DateUpdated   string `json:"dateUpdated"`
	} `json:"cveMetadata"`
	Containers struct {
		CNA struct {
			Affected []struct {
				Vendor  string `json:"vendor"`
				Product string `json:"product"`
			} `json:"affected"`
			Descriptions []struct {
				Lang  string `json:"lang"`
				Value string `json:"value"`
			} `json:"descriptions"`
			ProblemTypes []vulnrichmentProblemType `json:"problemTypes"`
			References   []struct {
				URL  string   `json:"url"`
				Tags []string `json:"tags"`
			} `json:"references"`
		} `json:"cna"`
		ADP []struct {
			Title            string `json:"title"`
			ProviderMetadata struct {
				ShortName   string `json:"shortName"`
				DateUpdated string `json:"dateUpdated"`
			} `json:"providerMetadata"`
			ProblemTypes []vulnrichmentProblemType `json:"problemTypes"`
			Metrics      []struct {
				Other struct {
					Type    string `json:"type"`
					Content struct {
						Timestamp string              `json:"timestamp"`
						Options   []map[string]string `json:"options"`
					} `json:"content"`
				} `json:"other"`
			} `json:"metrics"`
			References []struct {
				URL string `json:"url"`
			} `json:"references"`
		} `json:"adp"`
	} `json:"containers"`
}

type vulnrichmentProblemType struct {
	Descriptions []struct {
		Lang        string `json:"lang"`
		Description string `json:"description"`
		CWEID       string `json:"cweId"`
	} `json:"descriptions"`
}

// VulnrichmentParser normalizes CISA Vulnrichment CVE ADP JSON records entry
// by entry from a repository ZIP archive.
type VulnrichmentParser struct {
	zr                *zip.Reader
	idx               int
	seen              map[string]bool
	totalUncompressed int64
	maxRows           int
	count             int
	maxUpdated        *time.Time
}

func NewVulnrichmentParser(ra io.ReaderAt, size int64, maxRows int) (*VulnrichmentParser, error) {
	if maxRows <= 0 {
		maxRows = 500000
	}
	zr, err := zip.NewReader(ra, size)
	if err != nil {
		return nil, fmt.Errorf("open CISA Vulnrichment zip archive: %w", err)
	}
	return &VulnrichmentParser{zr: zr, seen: map[string]bool{}, maxRows: maxRows}, nil
}

func (p *VulnrichmentParser) Revision() string {
	if p.maxUpdated != nil {
		return p.maxUpdated.Format(time.RFC3339)
	}
	return ""
}

func (p *VulnrichmentParser) Next() (Item, bool, error) {
	for p.idx < len(p.zr.File) {
		file := p.zr.File[p.idx]
		p.idx++
		if !validZipEntryPath(file.Name) {
			return Item{}, false, fmt.Errorf("CISA Vulnrichment archive entry %q has unsafe path", file.Name)
		}
		if file.FileInfo().IsDir() || !vulnrichmentFilePattern.MatchString(file.Name) {
			continue
		}
		rc, err := file.Open()
		if err != nil {
			return Item{}, false, fmt.Errorf("open CISA Vulnrichment entry %s: %w", file.Name, err)
		}
		rawBytes, readErr := io.ReadAll(io.LimitReader(rc, vulnrichmentEntryMaxBytes+1))
		closeErr := rc.Close()
		if readErr != nil {
			return Item{}, false, fmt.Errorf("read CISA Vulnrichment entry %s: %w", file.Name, readErr)
		}
		if closeErr != nil {
			return Item{}, false, fmt.Errorf("close CISA Vulnrichment entry %s: %w", file.Name, closeErr)
		}
		if int64(len(rawBytes)) > vulnrichmentEntryMaxBytes {
			return Item{}, false, fmt.Errorf("CISA Vulnrichment entry %s exceeds per-entry size cap", file.Name)
		}
		p.totalUncompressed += int64(len(rawBytes))
		if p.totalUncompressed > vulnrichmentTotalMaxBytes {
			return Item{}, false, fmt.Errorf("CISA Vulnrichment archive uncompressed bytes exceed cap %d", vulnrichmentTotalMaxBytes)
		}
		item, skip, err := parseVulnrichmentRecord(rawBytes)
		if err != nil {
			return Item{}, false, fmt.Errorf("CISA Vulnrichment entry %s: %w", file.Name, err)
		}
		if skip {
			continue
		}
		if p.seen[item.ExternalID] {
			return Item{}, false, fmt.Errorf("CISA Vulnrichment record %s is duplicated", item.ExternalID)
		}
		p.seen[item.ExternalID] = true
		p.count++
		if p.count > p.maxRows {
			return Item{}, false, fmt.Errorf("CISA Vulnrichment row count exceeds bound %d", p.maxRows)
		}
		p.maxUpdated = updateMaxTime(p.maxUpdated, item.UpstreamModifiedAt, item.DateAdded)
		return item, true, nil
	}
	return Item{}, false, nil
}

func parseVulnrichmentRecord(raw []byte) (Item, bool, error) {
	var doc vulnrichmentDocument
	if err := json.Unmarshal(raw, &doc); err != nil {
		return Item{}, false, fmt.Errorf("decode CVE record: %w", err)
	}
	cveID := strings.TrimSpace(doc.CVEMetadata.CVEID)
	if !validCVE(cveID) {
		return Item{}, false, fmt.Errorf("invalid cveId %q", cveID)
	}
	state := strings.ToUpper(strings.TrimSpace(doc.CVEMetadata.State))
	if state == "REJECTED" {
		return Item{}, true, nil
	}
	rawCWEs := []string{}
	descriptions := []string{}
	for _, pt := range doc.Containers.CNA.ProblemTypes {
		for _, desc := range pt.Descriptions {
			if desc.CWEID != "" {
				rawCWEs = append(rawCWEs, desc.CWEID)
			}
		}
	}
	for _, aff := range doc.Containers.CNA.Affected {
		if aff.Product != "" {
			descriptions = append(descriptions, aff.Product)
			break
		}
	}
	for _, d := range doc.Containers.CNA.Descriptions {
		if strings.EqualFold(d.Lang, "en") && strings.TrimSpace(d.Value) != "" {
			descriptions = append([]string{d.Value}, descriptions...)
			break
		}
	}
	rawRefs := []string{}
	for _, ref := range doc.Containers.CNA.References {
		if strings.TrimSpace(ref.URL) != "" {
			rawRefs = append(rawRefs, ref.URL)
		}
	}
	enriched := false
	ssvcOptions := map[string]string{}
	var adpTimestamp string
	for _, adp := range doc.Containers.ADP {
		short := strings.ToLower(strings.TrimSpace(adp.ProviderMetadata.ShortName))
		if short != "cisa-adp" && !strings.Contains(strings.ToLower(adp.Title), "cisa adp") {
			continue
		}
		enriched = true
		for _, pt := range adp.ProblemTypes {
			for _, desc := range pt.Descriptions {
				if desc.CWEID != "" {
					rawCWEs = append(rawCWEs, desc.CWEID)
				}
			}
		}
		for _, metric := range adp.Metrics {
			if strings.EqualFold(metric.Other.Type, "ssvc") {
				for _, opt := range metric.Other.Content.Options {
					for k, v := range opt {
						ssvcOptions[k] = v
					}
				}
				if metric.Other.Content.Timestamp != "" {
					adpTimestamp = metric.Other.Content.Timestamp
				}
			}
		}
		for _, ref := range adp.References {
			if strings.TrimSpace(ref.URL) != "" {
				rawRefs = append(rawRefs, ref.URL)
			}
		}
		if adp.ProviderMetadata.DateUpdated != "" && adpTimestamp == "" {
			adpTimestamp = adp.ProviderMetadata.DateUpdated
		}
	}
	if !enriched {
		return Item{}, true, nil
	}
	cwes := taxonomy.NormalizeCWEs(rawCWEs)
	evidence, _ := SanitizeEvidenceURL("https://www.cve.org/CVERecord?id=" + url.QueryEscape(cveID))
	refs := SanitizeReferenceURLs(evidence, rawRefs, 8)
	title := ""
	for _, d := range descriptions {
		if trimmed := truncateText(firstLine(d), 240); trimmed != "" {
			title = trimmed
			break
		}
	}
	notesParts := []string{}
	if len(descriptions) > 0 {
		notesParts = append(notesParts, truncateText(descriptions[0], 800))
	}
	if len(ssvcOptions) > 0 {
		keys := make([]string, 0, len(ssvcOptions))
		for key := range ssvcOptions {
			keys = append(keys, key)
		}
		sort.Strings(keys)
		parts := make([]string, 0, len(keys))
		for _, key := range keys {
			parts = append(parts, key+"="+ssvcOptions[key])
		}
		notesParts = append(notesParts, "CISA SSVC: "+strings.Join(parts, ", "))
	}
	modified := parseFlexibleTime(doc.CVEMetadata.DateUpdated)
	if modified == nil {
		modified = parseFlexibleTime(adpTimestamp)
	}
	published := parseFlexibleTime(doc.CVEMetadata.DatePublished)
	rawCompact, rawSHA, err := digestJSON(struct {
		ID          string            `json:"id"`
		State       string            `json:"state"`
		DateUpdated string            `json:"date_updated,omitempty"`
		CWEs        []string          `json:"cwes,omitempty"`
		SSVC        map[string]string `json:"ssvc,omitempty"`
		Title       string            `json:"title,omitempty"`
		EvidenceURL string            `json:"evidence_url"`
	}{cveID, state, doc.CVEMetadata.DateUpdated, cwes, ssvcOptions, title, evidence})
	if err != nil {
		return Item{}, false, err
	}
	vendor, product := "", ""
	if len(doc.Containers.CNA.Affected) > 0 {
		vendor = truncateText(doc.Containers.CNA.Affected[0].Vendor, 128)
		product = truncateText(doc.Containers.CNA.Affected[0].Product, 256)
	}
	return Item{
		ExternalID: cveID, CWEs: cwes, VendorProject: vendor, Product: product,
		VulnerabilityName: title, Notes: strings.Join(notesParts, "; "),
		EvidenceURL: evidence, ReferenceURLs: refs, DateAdded: published,
		Raw: rawCompact, RawSHA256: rawSHA, UpstreamModifiedAt: modified,
	}, false, nil
}

// ParseVulnrichment normalizes an in-memory CISA Vulnrichment ZIP archive.
func ParseVulnrichment(data []byte, maxRows int) ([]Item, string, error) {
	parser, err := NewVulnrichmentParser(bytes.NewReader(data), int64(len(data)), maxRows)
	if err != nil {
		return nil, "", err
	}
	items := []Item{}
	for {
		item, ok, err := parser.Next()
		if err != nil {
			return nil, "", err
		}
		if !ok {
			break
		}
		items = append(items, item)
	}
	return items, parser.Revision(), nil
}
