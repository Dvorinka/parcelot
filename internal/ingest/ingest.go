// Package ingest normalizes generic external security documents (SARIF 2.1.0,
// generic finding JSON, CSAF 2.0 advisories and OpenVEX 0.2.0 assessments) into
// bounded, deduplicated Parcelot records with explicit engine provenance.
// Scanners and engines never execute here; raw bytes remain immutable artifacts.
package ingest

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"path"
	"sort"
	"strings"
)

const (
	MaxBytes = 16 << 20

	NormalizedSchema = "parcelot.ingest.findings.v1"
	GenericSchema    = "parcelot.findings.v1"
	CSAFVersion      = "2.0"
	OpenVEXContext   = "https://openvex.dev/ns/v0.2.0"
)

// Finding is one normalized generic security finding. DedupeKey is deterministic
// over source format, engine, rule id, location and available fingerprints.
type Finding struct {
	EngineName    string         `json:"engine_name,omitempty"`
	EngineVersion string         `json:"engine_version,omitempty"`
	DedupeKey     string         `json:"dedupe_key"`
	RuleID        string         `json:"rule_id"`
	Title         string         `json:"title"`
	Severity      string         `json:"severity"`
	Message       string         `json:"message"`
	SourcePath    string         `json:"source_path"`
	StartLine     int            `json:"start_line"`
	EndLine       int            `json:"end_line"`
	StartColumn   int            `json:"start_column"`
	EndColumn     int            `json:"end_column"`
	Evidence      map[string]any `json:"evidence"`
	Properties    map[string]any `json:"properties"`
}

// Document is the normalized result of one imported document.
type Document struct {
	SourceFormat  string    `json:"source_format"`
	RawSchema     string    `json:"raw_schema"`
	MediaType     string    `json:"media_type"`
	EngineName    string    `json:"engine_name"`
	EngineVersion string    `json:"engine_version"`
	Findings      []Finding `json:"findings"`
	Warnings      []string  `json:"warnings"`
}

func decodeStrict(raw []byte, out any) error {
	if len(raw) == 0 || len(raw) > MaxBytes {
		return fmt.Errorf("document size is outside 1 byte..%d bytes", MaxBytes)
	}
	if bytes.IndexByte(raw, 0) >= 0 {
		return errors.New("document contains NUL bytes")
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	if err := dec.Decode(out); err != nil {
		return fmt.Errorf("decode document: %w", err)
	}
	if _, err := dec.Token(); err != io.EOF {
		return errors.New("document contains trailing data")
	}
	return nil
}

func text(value string, max int) error {
	if len(value) > max || strings.ContainsRune(value, 0) {
		return fmt.Errorf("text value exceeds %d bytes or contains NUL", max)
	}
	return nil
}

func safePath(value string) (string, error) {
	value = strings.TrimSpace(value)
	if value == "" {
		return "", nil
	}
	if len(value) > 1024 || strings.ContainsAny(value, "\\\x00") || strings.HasPrefix(value, "/") || strings.HasPrefix(value, "http://") || strings.HasPrefix(value, "https://") || strings.HasPrefix(value, "file:") {
		return "", fmt.Errorf("location path %q must be a relative repository path", value)
	}
	clean := path.Clean(value)
	if clean == "." || clean == ".." || strings.HasPrefix(clean, "../") {
		return "", fmt.Errorf("location path %q escapes the repository", value)
	}
	return clean, nil
}

func normalizeSeverity(value string) string {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "critical", "error/critical", "security-severity-9", "9+", "10":
		return "CRITICAL"
	case "high", "error", "security-severity-7", "8":
		return "HIGH"
	case "medium", "warning", "moderate", "security-severity-4", "5":
		return "MEDIUM"
	case "low", "note", "informational", "info", "security-severity-2", "3":
		return "LOW"
	default:
		return "UNKNOWN"
	}
}

func severityFromSarif(level string, properties map[string]any) string {
	if raw, ok := properties["security-severity"]; ok {
		var score float64
		switch v := raw.(type) {
		case float64:
			score = v
		case string:
			_, _ = fmt.Sscanf(v, "%f", &score)
		}
		switch {
		case score >= 9:
			return "CRITICAL"
		case score >= 7:
			return "HIGH"
		case score >= 4:
			return "MEDIUM"
		case score > 0:
			return "LOW"
		}
	}
	if raw, ok := properties["severity"].(string); ok && strings.TrimSpace(raw) != "" {
		if mapped := normalizeSeverity(raw); mapped != "UNKNOWN" {
			return mapped
		}
	}
	return normalizeSeverity(level)
}

func dedupeKey(format, engine, ruleID, sourcePath string, startLine, endLine int, fingerprint string, extra ...string) string {
	parts := []string{format, strings.ToLower(strings.TrimSpace(engine)), strings.TrimSpace(ruleID), sourcePath, fmt.Sprintf("%d", startLine), fmt.Sprintf("%d", endLine), fingerprint}
	if len(extra) > 0 {
		return identityDigest(append(parts, extra...)...)
	}
	return Digest([]byte(strings.Join(parts, "|")))
}

// JSON string arrays preserve field boundaries even when paths contain delimiters.
func identityDigest(parts ...string) string {
	data, _ := json.Marshal(parts)
	return Digest(data)
}

func dedupeFindings(findings []Finding, warnings []string) ([]Finding, []string) {
	seen := map[string]bool{}
	out := make([]Finding, 0, len(findings))
	for _, f := range findings {
		if seen[f.DedupeKey] {
			continue
		}
		seen[f.DedupeKey] = true
		out = append(out, f)
	}
	if len(out) < len(findings) {
		warnings = append(warnings, fmt.Sprintf("collapsed %d duplicate finding(s) by dedupe key", len(findings)-len(out)))
	}
	return out, warnings
}

// ParseSARIF strictly parses SARIF 2.1.0 into normalized findings.
func ParseSARIF(raw []byte) (Document, error) {
	var doc struct {
		Version string `json:"version"`
		Runs    []struct {
			Tool struct {
				Driver struct {
					Name            string `json:"name"`
					Version         string `json:"version"`
					SemanticVersion string `json:"semanticVersion"`
					Rules           []struct {
						ID               string `json:"id"`
						Name             string `json:"name"`
						ShortDescription struct {
							Text string `json:"text"`
						} `json:"shortDescription"`
						Properties map[string]any `json:"properties"`
					} `json:"rules"`
				} `json:"driver"`
			} `json:"tool"`
			Results []struct {
				RuleID    string `json:"ruleId"`
				RuleIndex *int   `json:"ruleIndex"`
				Level     string `json:"level"`
				Kind      string `json:"kind"`
				Message   struct {
					Text string `json:"text"`
				} `json:"message"`
				Locations []struct {
					PhysicalLocation struct {
						ArtifactLocation struct {
							URI string `json:"uri"`
						} `json:"artifactLocation"`
						Region struct {
							StartLine   int `json:"startLine"`
							EndLine     int `json:"endLine"`
							StartColumn int `json:"startColumn"`
							EndColumn   int `json:"endColumn"`
						} `json:"region"`
					} `json:"physicalLocation"`
				} `json:"locations"`
				Fingerprints        map[string]string `json:"fingerprints"`
				PartialFingerprints map[string]string `json:"partialFingerprints"`
				Properties          map[string]any    `json:"properties"`
			} `json:"results"`
		} `json:"runs"`
	}
	if err := decodeStrict(raw, &doc); err != nil {
		return Document{}, err
	}
	if doc.Version != "2.1.0" {
		return Document{}, fmt.Errorf("unsupported SARIF version %q (expected 2.1.0)", doc.Version)
	}
	if len(doc.Runs) == 0 || len(doc.Runs) > 32 {
		return Document{}, errors.New("SARIF document must contain 1-32 runs")
	}
	out := Document{
		SourceFormat: "sarif", RawSchema: "sarif-2.1.0", MediaType: "application/sarif+json",
		Findings: []Finding{}, Warnings: []string{},
	}
	total := 0
	for runIndex, run := range doc.Runs {
		engine := strings.TrimSpace(run.Tool.Driver.Name)
		if engine == "" {
			return Document{}, fmt.Errorf("SARIF run %d is missing tool.driver.name", runIndex)
		}
		if err := text(engine, 200); err != nil {
			return Document{}, err
		}
		version := strings.TrimSpace(run.Tool.Driver.Version)
		if version == "" {
			version = strings.TrimSpace(run.Tool.Driver.SemanticVersion)
		}
		if text(version, 96) != nil || strings.ContainsAny(engine+version, "\r\n") {
			return Document{}, fmt.Errorf("invalid SARIF driver in run %d", runIndex)
		}
		if runIndex == 0 {
			out.EngineName, out.EngineVersion = engine, version
		} else if out.EngineName != engine || out.EngineVersion != version {
			out.EngineName, out.EngineVersion = "multi-engine-sarif", doc.Version
		}
		rules := map[string]struct {
			title string
			props map[string]any
		}{}
		for _, rule := range run.Tool.Driver.Rules {
			title := strings.TrimSpace(rule.ShortDescription.Text)
			if title == "" {
				title = strings.TrimSpace(rule.Name)
			}
			if title == "" {
				title = rule.ID
			}
			rules[rule.ID] = struct {
				title string
				props map[string]any
			}{title: title, props: rule.Properties}
		}
		for resultIndex, res := range run.Results {
			total++
			if total > 200000 {
				return Document{}, errors.New("SARIF results exceed 200000 rows")
			}
			ruleID := strings.TrimSpace(res.RuleID)
			if ruleID == "" && res.RuleIndex != nil && *res.RuleIndex >= 0 && *res.RuleIndex < len(run.Tool.Driver.Rules) {
				ruleID = run.Tool.Driver.Rules[*res.RuleIndex].ID
			}
			if ruleID == "" {
				return Document{}, fmt.Errorf("SARIF run %d result %d is missing ruleId and ruleIndex", runIndex, resultIndex)
			}
			if err := text(ruleID, 256); err != nil {
				return Document{}, err
			}
			message := strings.TrimSpace(res.Message.Text)
			if err := text(message, 8192); err != nil {
				return Document{}, err
			}
			title := rules[ruleID].title
			if title == "" {
				title = ruleID
			}
			if err := text(title, 512); err != nil {
				return Document{}, err
			}
			sourcePath := ""
			startLine, endLine, startCol, endCol := 0, 0, 0, 0
			if len(res.Locations) > 0 {
				pl := res.Locations[0].PhysicalLocation
				pathValue, err := safePath(pl.ArtifactLocation.URI)
				if err != nil {
					return Document{}, err
				}
				sourcePath = pathValue
				startLine, endLine = pl.Region.StartLine, pl.Region.EndLine
				startCol, endCol = pl.Region.StartColumn, pl.Region.EndColumn
				if startLine < 0 || endLine < 0 || startCol < 0 || endCol < 0 || startLine > 10000000 || endLine > 10000000 {
					return Document{}, errors.New("SARIF location line/column is out of range")
				}
				if endLine == 0 {
					endLine = startLine
				}
			}
			props := map[string]any{}
			for k, v := range rules[ruleID].props {
				props[k] = v
			}
			for k, v := range res.Properties {
				props[k] = v
			}
			fingerprint := ""
			for _, key := range []string{"primaryLocationLineHash", "partialFingerprints"} {
				if v := res.PartialFingerprints[key]; v != "" {
					fingerprint = v
					break
				}
			}
			if fingerprint == "" {
				var keys []string
				for key, value := range res.Fingerprints {
					if value != "" {
						keys = append(keys, key)
					}
				}
				if len(keys) > 0 {
					sort.Strings(keys)
					fingerprint = res.Fingerprints[keys[0]]
				}
			}
			if len(fingerprint) > 512 {
				fingerprint = fingerprint[:512]
			}
			severity := severityFromSarif(res.Level, props)
			if res.Kind == "pass" || res.Kind == "notApplicable" {
				continue
			}
			f := Finding{
				EngineName: engine, EngineVersion: version,
				DedupeKey: dedupeKey("sarif", engine, ruleID, sourcePath, startLine, endLine, fingerprint,
					version, mapString(props, "image_digest"), mapString(props, "package_purl", "purl"),
					mapString(props, "vulnerability_id", "cve", "cve_id", "advisory_id", "vuln_id", "ghsa", "id")),
				RuleID: ruleID, Title: title, Severity: severity, Message: message,
				SourcePath: sourcePath, StartLine: startLine, EndLine: endLine,
				StartColumn: startCol, EndColumn: endCol,
				Evidence: map[string]any{
					"message": message, "level": res.Level, "kind": res.Kind, "fingerprint": fingerprint,
				},
				Properties: props,
			}
			out.Findings = append(out.Findings, f)
		}
	}
	out.Findings, out.Warnings = dedupeFindings(out.Findings, out.Warnings)
	return out, nil
}

// ParseGeneric parses parcelot.findings.v1 generic finding JSON.
func ParseGeneric(raw []byte) (Document, error) {
	var doc struct {
		Schema string `json:"schema"`
		Engine struct {
			Name    string `json:"name"`
			Version string `json:"version"`
		} `json:"engine"`
		Findings []struct {
			RuleID      string         `json:"rule_id"`
			Title       string         `json:"title"`
			Severity    string         `json:"severity"`
			Message     string         `json:"message"`
			SourcePath  string         `json:"source_path"`
			StartLine   int            `json:"start_line"`
			EndLine     int            `json:"end_line"`
			StartColumn int            `json:"start_column"`
			EndColumn   int            `json:"end_column"`
			Fingerprint string         `json:"fingerprint"`
			Evidence    map[string]any `json:"evidence"`
			Properties  map[string]any `json:"properties"`
		} `json:"findings"`
	}
	if err := decodeStrict(raw, &doc); err != nil {
		return Document{}, err
	}
	if doc.Schema != GenericSchema {
		return Document{}, fmt.Errorf("generic findings schema must be %s", GenericSchema)
	}
	engine := strings.TrimSpace(doc.Engine.Name)
	if engine == "" || len(engine) > 200 || strings.ContainsAny(engine, "\x00\r\n") {
		return Document{}, errors.New("generic findings engine.name is required (1-200 single-line characters)")
	}
	if text(doc.Engine.Version, 96) != nil || strings.ContainsAny(doc.Engine.Version, "\r\n") {
		return Document{}, errors.New("invalid generic findings engine version")
	}
	if len(doc.Findings) == 0 || len(doc.Findings) > 200000 {
		return Document{}, errors.New("generic findings must contain 1-200000 findings")
	}
	out := Document{
		SourceFormat: "generic", RawSchema: GenericSchema, MediaType: "application/json",
		EngineName: engine, EngineVersion: strings.TrimSpace(doc.Engine.Version),
		Findings: []Finding{}, Warnings: []string{},
	}
	for i, f := range doc.Findings {
		ruleID := strings.TrimSpace(f.RuleID)
		if ruleID == "" || len(ruleID) > 256 || strings.ContainsAny(ruleID, "\x00\r\n") {
			return Document{}, fmt.Errorf("finding %d rule_id is required", i)
		}
		if len(f.Title) > 512 || strings.ContainsAny(f.Title, "\x00\r\n") {
			return Document{}, fmt.Errorf("finding %d title is invalid", i)
		}
		if err := text(f.Message, 8192); err != nil {
			return Document{}, fmt.Errorf("finding %d message: %w", i, err)
		}
		sourcePath, err := safePath(f.SourcePath)
		if err != nil {
			return Document{}, fmt.Errorf("finding %d: %w", i, err)
		}
		if f.StartLine < 0 || f.EndLine < 0 || f.StartColumn < 0 || f.EndColumn < 0 || f.StartLine > 10000000 || f.EndLine > 10000000 {
			return Document{}, fmt.Errorf("finding %d line/column is out of range", i)
		}
		if f.EndLine == 0 {
			f.EndLine = f.StartLine
		}
		title := strings.TrimSpace(f.Title)
		if title == "" {
			title = ruleID
		}
		severity := normalizeSeverity(f.Severity)
		fingerprint := strings.TrimSpace(f.Fingerprint)
		if len(fingerprint) > 512 {
			return Document{}, fmt.Errorf("finding %d fingerprint exceeds 512 chars", i)
		}
		evidence := f.Evidence
		if evidence == nil {
			evidence = map[string]any{}
		}
		evidence["message"] = f.Message
		props := f.Properties
		if props == nil {
			props = map[string]any{}
		}
		out.Findings = append(out.Findings, Finding{
			DedupeKey: dedupeKey("generic", engine, ruleID, sourcePath, f.StartLine, f.EndLine, fingerprint),
			RuleID:    ruleID, Title: title, Severity: severity, Message: f.Message,
			SourcePath: sourcePath, StartLine: f.StartLine, EndLine: f.EndLine,
			StartColumn: f.StartColumn, EndColumn: f.EndColumn,
			Evidence: evidence, Properties: props,
		})
	}
	out.Findings, out.Warnings = dedupeFindings(out.Findings, out.Warnings)
	return out, nil
}

// ParseCSAF parses a minimal CSAF 2.0 advisory: known_affected products with
// PURL identifiers become generic advisory findings keyed by vulnerability id.
func ParseCSAF(raw []byte) (Document, error) {
	var doc struct {
		Document struct {
			CSAFVersion string `json:"csaf_version"`
			Title       string `json:"title"`
			Publisher   struct {
				Name string `json:"name"`
			} `json:"publisher"`
		} `json:"document"`
		ProductTree struct {
			Branches        []csafBranch `json:"branches"`
			FullProductName []struct {
				ProductID string `json:"product_id"`
				Name      string `json:"name"`
			} `json:"full_product_name"`
		} `json:"product_tree"`
		Vulnerabilities []struct {
			CVE   string `json:"cve"`
			Title string `json:"title"`
			Notes []struct {
				Text string `json:"text"`
			} `json:"notes"`
			ProductStatus struct {
				KnownAffected []string `json:"known_affected"`
			} `json:"product_status"`
			Scores []struct {
				Products []string `json:"products"`
				CVSSV3   struct {
					BaseScore    float64 `json:"baseScore"`
					BaseSeverity string  `json:"baseSeverity"`
				} `json:"cvss_v3"`
			} `json:"scores"`
		} `json:"vulnerabilities"`
	}
	if err := decodeStrict(raw, &doc); err != nil {
		return Document{}, err
	}
	if doc.Document.CSAFVersion != CSAFVersion {
		return Document{}, fmt.Errorf("CSAF document.csaf_version must be %s", CSAFVersion)
	}
	if len(doc.Document.Title) > 512 || strings.ContainsAny(doc.Document.Title, "\x00\r\n") {
		return Document{}, errors.New("CSAF document.title is invalid")
	}
	if len(doc.Vulnerabilities) == 0 || len(doc.Vulnerabilities) > 10000 {
		return Document{}, errors.New("CSAF document must contain 1-10000 vulnerabilities")
	}
	products := map[string]string{}
	var walk func([]csafBranch) error
	walk = func(branches []csafBranch) error {
		if len(products) > 50000 {
			return errors.New("CSAF product tree exceeds 50000 products")
		}
		for _, b := range branches {
			if b.Product != nil {
				purl := strings.TrimSpace(b.Product.ProductIdentificationHelper.PURL)
				if purl != "" {
					if !strings.HasPrefix(purl, "pkg:") || len(purl) > 1024 || strings.ContainsAny(purl, "\x00\r\n") {
						return fmt.Errorf("CSAF product purl %q is invalid", purl)
					}
					products[b.Product.ProductID] = purl
				}
			}
			if err := walk(b.Branches); err != nil {
				return err
			}
		}
		return nil
	}
	if err := walk(doc.ProductTree.Branches); err != nil {
		return Document{}, err
	}
	out := Document{
		SourceFormat: "csaf", RawSchema: "csaf-2.0", MediaType: "application/json",
		EngineName: "csaf-import", EngineVersion: CSAFVersion,
		Findings: []Finding{}, Warnings: []string{},
	}
	for i, vuln := range doc.Vulnerabilities {
		id := strings.TrimSpace(vuln.CVE)
		if id == "" {
			id = fmt.Sprintf("CSAF-VULN-%d", i+1)
		}
		if len(id) > 256 || strings.ContainsAny(id, "\x00\r\n") {
			return Document{}, errors.New("CSAF vulnerability identifier is invalid")
		}
		title := strings.TrimSpace(vuln.Title)
		if title == "" {
			title = id
		}
		if len(title) > 512 || strings.ContainsAny(title, "\x00\r\n") {
			return Document{}, errors.New("CSAF vulnerability title is invalid")
		}
		severity := ""
		affected := append([]string(nil), vuln.ProductStatus.KnownAffected...)
		for _, score := range vuln.Scores {
			if len(score.Products) > 0 {
				affected = append(affected, score.Products...)
			}
			if score.CVSSV3.BaseSeverity != "" {
				severity = score.CVSSV3.BaseSeverity
			}
			if score.CVSSV3.BaseScore >= 9 {
				severity = "critical"
			} else if score.CVSSV3.BaseScore >= 7 && (severity == "" || normalizeSeverity(severity) == "MEDIUM" || normalizeSeverity(severity) == "LOW") {
				severity = "high"
			}
		}
		message := ""
		if len(vuln.Notes) > 0 {
			message = strings.TrimSpace(vuln.Notes[0].Text)
		}
		if err := text(message, 8192); err != nil {
			return Document{}, err
		}
		seenProducts := map[string]bool{}
		for _, productID := range affected {
			purl, ok := products[productID]
			if !ok || seenProducts[purl] {
				continue
			}
			seenProducts[purl] = true
			out.Findings = append(out.Findings, Finding{
				DedupeKey: dedupeKey("csaf", "csaf-import", id, purl, 0, 0, ""),
				RuleID:    id,
				Title:     title,
				Severity:  normalizeSeverity(severity),
				Message:   message,
				Evidence:  map[string]any{"message": message, "product_purl": purl, "product_id": productID},
				Properties: map[string]any{
					"package_purl": purl, "csaf_version": CSAFVersion, "publisher": strings.TrimSpace(doc.Document.Publisher.Name),
				},
			})
		}
	}
	if len(out.Findings) == 0 {
		return Document{}, errors.New("CSAF document has no known_affected products with PURL identifiers")
	}
	out.Findings, out.Warnings = dedupeFindings(out.Findings, out.Warnings)
	return out, nil
}

type csafBranch struct {
	Name     string       `json:"name"`
	Product  *csafProduct `json:"product"`
	Branches []csafBranch `json:"branches"`
}

type csafProduct struct {
	ProductID                   string `json:"product_id"`
	Name                        string `json:"name"`
	ProductIdentificationHelper struct {
		PURL string `json:"purl"`
	} `json:"product_identification_helper"`
}

// VEXStatement is one normalized OpenVEX 0.2.0 statement. SourcePath is optional
// because OpenVEX identifies packages by PURL; import resolves a unique source
// path when it is omitted.
type VEXStatement struct {
	VulnerabilityID string `json:"vulnerability_id"`
	PackagePURL     string `json:"package_purl"`
	SourcePath      string `json:"source_path"`
	State           string `json:"state"`
	Justification   string `json:"justification"`
	Detail          string `json:"detail"`
	ImpactStatement string `json:"impact_statement"`
	ActionStatement string `json:"action_statement"`
}

// ParseOpenVEX strictly parses OpenVEX 0.2.0 statements.
func ParseOpenVEX(raw []byte) ([]VEXStatement, error) {
	var doc struct {
		Context    string `json:"@context"`
		Version    int    `json:"version"`
		Statements []struct {
			Vulnerability struct {
				Name string `json:"name"`
			} `json:"vulnerability"`
			Products []struct {
				Subcomponents []struct {
					ID          string            `json:"@id"`
					Identifiers map[string]string `json:"identifiers"`
				} `json:"subcomponents"`
			} `json:"products"`
			Status          string `json:"status"`
			Justification   string `json:"justification"`
			StatusNotes     string `json:"status_notes"`
			ImpactStatement string `json:"impact_statement"`
			ActionStatement string `json:"action_statement"`
		} `json:"statements"`
	}
	if err := decodeStrict(raw, &doc); err != nil {
		return nil, err
	}
	if doc.Context != OpenVEXContext || doc.Version != 1 {
		return nil, fmt.Errorf("OpenVEX document must use @context %s and version 1", OpenVEXContext)
	}
	if len(doc.Statements) == 0 || len(doc.Statements) > 100000 {
		return nil, errors.New("OpenVEX document must contain 1-100000 statements")
	}
	out := []VEXStatement{}
	for i, stmt := range doc.Statements {
		vuln := strings.TrimSpace(stmt.Vulnerability.Name)
		if vuln == "" || len(vuln) > 256 || strings.ContainsAny(vuln, "\x00\r\n") {
			return nil, fmt.Errorf("OpenVEX statement %d missing vulnerability.name", i)
		}
		switch stmt.Status {
		case "under_investigation", "affected", "fixed", "not_affected":
		default:
			return nil, fmt.Errorf("OpenVEX statement %d has unsupported status %q", i, stmt.Status)
		}
		switch stmt.Justification {
		case "", "component_not_present", "vulnerable_code_not_present", "vulnerable_code_not_in_execute_path",
			"vulnerable_code_cannot_be_controlled_by_adversary", "inline_mitigations_already_exist":
		default:
			return nil, fmt.Errorf("OpenVEX statement %d has unsupported justification %q", i, stmt.Justification)
		}
		if stmt.Status == "not_affected" && stmt.Justification == "" {
			return nil, fmt.Errorf("OpenVEX statement %d not_affected requires justification", i)
		}
		if stmt.Status != "not_affected" && stmt.Justification != "" {
			return nil, fmt.Errorf("OpenVEX statement %d justification is valid only for not_affected", i)
		}
		if err := text(stmt.StatusNotes, 8000); err != nil {
			return nil, fmt.Errorf("OpenVEX statement %d status_notes: %w", i, err)
		}
		if err := text(stmt.ImpactStatement, 8000); err != nil {
			return nil, fmt.Errorf("OpenVEX statement %d impact_statement: %w", i, err)
		}
		if err := text(stmt.ActionStatement, 8000); err != nil {
			return nil, fmt.Errorf("OpenVEX statement %d action_statement: %w", i, err)
		}
		productsFindings := 0
		for _, product := range stmt.Products {
			for _, sub := range product.Subcomponents {
				purl := strings.TrimSpace(sub.Identifiers["purl"])
				if purl == "" && strings.HasPrefix(sub.ID, "pkg:") {
					purl = sub.ID
				}
				if purl == "" || !strings.HasPrefix(purl, "pkg:") || len(purl) > 1024 || strings.ContainsAny(purl, "\x00\r\n") {
					continue
				}
				sourcePath, err := safePath(sub.Identifiers["source_path"])
				if err != nil {
					return nil, fmt.Errorf("OpenVEX statement %d: %w", i, err)
				}
				out = append(out, VEXStatement{
					VulnerabilityID: vuln, PackagePURL: purl, SourcePath: sourcePath,
					State: stmt.Status, Justification: strings.TrimSpace(stmt.Justification),
					Detail: strings.TrimSpace(stmt.StatusNotes), ImpactStatement: strings.TrimSpace(stmt.ImpactStatement),
					ActionStatement: strings.TrimSpace(stmt.ActionStatement),
				})
				productsFindings++
			}
		}
		if productsFindings == 0 {
			return nil, fmt.Errorf("OpenVEX statement %d has no package PURL subcomponents", i)
		}
	}
	return out, nil
}

// NormalizedJSON encodes the normalized findings document artifact.
func NormalizedJSON(doc Document) ([]byte, error) {
	payload := struct {
		Schema        string    `json:"schema"`
		SourceFormat  string    `json:"source_format"`
		EngineName    string    `json:"engine_name"`
		EngineVersion string    `json:"engine_version"`
		Findings      []Finding `json:"findings"`
		Warnings      []string  `json:"warnings"`
	}{
		Schema: NormalizedSchema, SourceFormat: doc.SourceFormat,
		EngineName: doc.EngineName, EngineVersion: doc.EngineVersion,
		Findings: doc.Findings, Warnings: doc.Warnings,
	}
	return json.Marshal(payload)
}

// Digest returns the lowercase SHA-256 of raw bytes.
func Digest(raw []byte) string {
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}
