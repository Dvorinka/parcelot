package airgap

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/dvorinka/parcelot/internal/module"
)

const SecurityBundleSchema = "parcelot.security.bundle.v1"

// SecurityRuleItem describes one YARA rule set or ClamAV metadata file inside a bundle.
type SecurityRuleItem struct {
	Name        string     `json:"name"`
	Kind        string     `json:"kind"` // yara | clamav
	Version     string     `json:"version"`
	License     string     `json:"license"`
	Attribution string     `json:"attribution"`
	SHA256      string     `json:"sha256"`
	Path        string     `json:"path"`
	ExpiresAt   *time.Time `json:"expires_at,omitempty"`
	Content     string     `json:"content,omitempty"`
}

// SecurityThreatFeedItem describes one threat indicator feed and its entries.
type SecurityThreatFeedItem struct {
	Name              string                     `json:"name"`
	SourceURL         string                     `json:"source_url,omitempty"`
	License           string                     `json:"license"`
	Attribution       string                     `json:"attribution"`
	FreshnessSLOHours int                        `json:"freshness_slo_hours"`
	SHA256            string                     `json:"sha256"`
	Path              string                     `json:"path"`
	Entries           []SecurityThreatEntryInput `json:"entries,omitempty"`
}

// SecurityThreatEntryInput is one serialized threat indicator row inside a bundle.
type SecurityThreatEntryInput struct {
	IndicatorType string         `json:"indicator_type"`
	Value         string         `json:"value"`
	Confidence    string         `json:"confidence"`
	Severity      string         `json:"severity"`
	Description   string         `json:"description,omitempty"`
	ExpiresAt     *time.Time     `json:"expires_at,omitempty"`
	Provenance    map[string]any `json:"provenance,omitempty"`
}

// SecurityModuleItem describes one already-signed parcelot.module.v1 archive inside a bundle.
type SecurityModuleItem struct {
	ID      string `json:"id"`
	Version string `json:"version"`
	License string `json:"license"`
	SHA256  string `json:"sha256"`
	Path    string `json:"path"`
	Archive []byte `json:"-"`
}

// SecurityManifest indexes all payloads inside a signed offline security bundle.
type SecurityManifest struct {
	Schema         string                   `json:"schema"`
	CreatedAt      time.Time                `json:"created_at"`
	YARARuleSets   []SecurityRuleItem       `json:"yara_rule_sets"`
	ClamAVMetadata []SecurityRuleItem       `json:"clamav_metadata"`
	ThreatFeeds    []SecurityThreatFeedItem `json:"threat_feeds"`
	Modules        []SecurityModuleItem     `json:"modules"`
}

// SecurityBundleInput holds data packed by ExportSecurityBundle.
type SecurityBundleInput struct {
	YARARuleSets   []SecurityRuleItem
	ClamAVMetadata []SecurityRuleItem
	ThreatFeeds    []SecurityThreatFeedItem
	Modules        []SecurityModuleItem
	PrivateKeyPEM  string
	CreatedAt      time.Time
}

// ParsedSecurityBundle is returned after outer Ed25519, digest, license, and
// inner module signature verification all succeed.
type ParsedSecurityBundle struct {
	Manifest       SecurityManifest
	OuterManifest  Manifest
	YARARuleSets   []SecurityRuleItem
	ClamAVMetadata []SecurityRuleItem
	ThreatFeeds    []SecurityThreatFeedItem
	Modules        []SecurityModuleItem
}

func slugName(s string) string {
	out := strings.ToLower(strings.TrimSpace(s))
	var b strings.Builder
	for _, r := range out {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '-' || r == '_' {
			b.WriteRune(r)
		} else {
			b.WriteByte('-')
		}
	}
	res := strings.Trim(b.String(), "-")
	if res == "" {
		return "item"
	}
	return res
}

func sumSHA256Hex(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

// ExportSecurityBundle packs rule sets, threat indicator feeds, and optional
// signed module archives into an Ed25519-signed parcelot.airgap.v1 archive.
func ExportSecurityBundle(in SecurityBundleInput) ([]byte, Manifest, SecurityManifest, error) {
	now := in.CreatedAt
	if now.IsZero() {
		now = time.Now().UTC()
	}
	tmpRoot, err := os.MkdirTemp("", "parcelot-secbundle-*")
	if err != nil {
		return nil, Manifest{}, SecurityManifest{}, err
	}
	defer func() { _ = os.RemoveAll(tmpRoot) }()
	srcDir := filepath.Join(tmpRoot, "src")
	if err := os.MkdirAll(srcDir, 0o750); err != nil {
		return nil, Manifest{}, SecurityManifest{}, err
	}

	sm := SecurityManifest{
		Schema:         SecurityBundleSchema,
		CreatedAt:      now,
		YARARuleSets:   []SecurityRuleItem{},
		ClamAVMetadata: []SecurityRuleItem{},
		ThreatFeeds:    []SecurityThreatFeedItem{},
		Modules:        []SecurityModuleItem{},
	}

	writePayload := func(rel string, data []byte) error {
		full := filepath.Join(srcDir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(full), 0o750); err != nil {
			return err
		}
		return os.WriteFile(full, data, 0o600)
	}

	for _, r := range in.YARARuleSets {
		if strings.TrimSpace(r.License) == "" {
			return nil, Manifest{}, SecurityManifest{}, fmt.Errorf("yara rule set %q missing license metadata", r.Name)
		}
		rel := "yara/" + slugName(r.Name) + ".yar"
		data := []byte(r.Content)
		if err := writePayload(rel, data); err != nil {
			return nil, Manifest{}, SecurityManifest{}, err
		}
		sm.YARARuleSets = append(sm.YARARuleSets, SecurityRuleItem{
			Name: r.Name, Kind: "yara", Version: r.Version, License: r.License,
			Attribution: r.Attribution, SHA256: sumSHA256Hex(data), Path: rel, ExpiresAt: r.ExpiresAt,
		})
	}
	for _, r := range in.ClamAVMetadata {
		if strings.TrimSpace(r.License) == "" {
			return nil, Manifest{}, SecurityManifest{}, fmt.Errorf("clamav metadata %q missing license metadata", r.Name)
		}
		rel := "clamav/" + slugName(r.Name) + ".meta.json"
		data, err := json.Marshal(map[string]any{
			"name": r.Name, "version": r.Version, "license": r.License,
			"attribution": r.Attribution, "content": r.Content, "expires_at": r.ExpiresAt,
		})
		if err != nil {
			return nil, Manifest{}, SecurityManifest{}, err
		}
		if err := writePayload(rel, data); err != nil {
			return nil, Manifest{}, SecurityManifest{}, err
		}
		sm.ClamAVMetadata = append(sm.ClamAVMetadata, SecurityRuleItem{
			Name: r.Name, Kind: "clamav", Version: r.Version, License: r.License,
			Attribution: r.Attribution, SHA256: sumSHA256Hex(data), Path: rel, ExpiresAt: r.ExpiresAt,
		})
	}
	for _, f := range in.ThreatFeeds {
		if strings.TrimSpace(f.License) == "" {
			return nil, Manifest{}, SecurityManifest{}, fmt.Errorf("threat feed %q missing license metadata", f.Name)
		}
		rel := "threat_indicators/" + slugName(f.Name) + ".jsonl"
		var buf strings.Builder
		for _, entry := range f.Entries {
			line, err := json.Marshal(entry)
			if err != nil {
				return nil, Manifest{}, SecurityManifest{}, err
			}
			buf.Write(line)
			buf.WriteByte('\n')
		}
		data := []byte(buf.String())
		if err := writePayload(rel, data); err != nil {
			return nil, Manifest{}, SecurityManifest{}, err
		}
		sm.ThreatFeeds = append(sm.ThreatFeeds, SecurityThreatFeedItem{
			Name: f.Name, SourceURL: f.SourceURL, License: f.License,
			Attribution: f.Attribution, FreshnessSLOHours: f.FreshnessSLOHours,
			SHA256: sumSHA256Hex(data), Path: rel,
		})
	}
	for _, m := range in.Modules {
		if strings.TrimSpace(m.License) == "" {
			return nil, Manifest{}, SecurityManifest{}, fmt.Errorf("module %q missing license metadata", m.ID)
		}
		rel := "modules/" + slugName(m.ID) + "-" + slugName(m.Version) + ".tar.gz"
		if err := writePayload(rel, m.Archive); err != nil {
			return nil, Manifest{}, SecurityManifest{}, err
		}
		sm.Modules = append(sm.Modules, SecurityModuleItem{
			ID: m.ID, Version: m.Version, License: m.License,
			SHA256: sumSHA256Hex(m.Archive), Path: rel,
		})
	}

	smBytes, err := json.Marshal(sm)
	if err != nil {
		return nil, Manifest{}, SecurityManifest{}, err
	}
	if err := writePayload("security-manifest.json", smBytes); err != nil {
		return nil, Manifest{}, SecurityManifest{}, err
	}

	outPath := filepath.Join(tmpRoot, "bundle.tar.gz")
	manifest, err := ExportBundle(ExportOptions{
		SourceDir:     srcDir,
		OutputPath:    outPath,
		PrivateKeyPEM: in.PrivateKeyPEM,
		CreatedAt:     now,
	})
	if err != nil {
		return nil, Manifest{}, SecurityManifest{}, err
	}
	raw, err := os.ReadFile(outPath)
	if err != nil {
		return nil, Manifest{}, SecurityManifest{}, err
	}
	return raw, manifest, sm, nil
}

// VerifyAndReadSecurityBundle verifies outer Ed25519 signature, payload digests,
// security-manifest consistency, required license metadata, and inner module
// Ed25519 signatures before returning parsed items.
func VerifyAndReadSecurityBundle(raw []byte, publicKeyPEM string, moduleTrustedKeys []ed25519.PublicKey, limits Limits) (ParsedSecurityBundle, error) {
	tmpRoot, err := os.MkdirTemp("", "parcelot-secbundle-verify-*")
	if err != nil {
		return ParsedSecurityBundle{}, err
	}
	defer func() { _ = os.RemoveAll(tmpRoot) }()
	bundlePath := filepath.Join(tmpRoot, "bundle.tar.gz")
	if err := os.WriteFile(bundlePath, raw, 0o600); err != nil {
		return ParsedSecurityBundle{}, err
	}
	destDir := filepath.Join(tmpRoot, "out")
	outerManifest, err := ImportBundleWithLimits(bundlePath, publicKeyPEM, destDir, limits)
	if err != nil {
		return ParsedSecurityBundle{}, err
	}
	smRaw, err := os.ReadFile(filepath.Join(destDir, "security-manifest.json"))
	if err != nil {
		return ParsedSecurityBundle{}, fmt.Errorf("missing security-manifest.json: %w", err)
	}
	var sm SecurityManifest
	if err := json.Unmarshal(smRaw, &sm); err != nil {
		return ParsedSecurityBundle{}, fmt.Errorf("decode security-manifest.json: %w", err)
	}
	if sm.Schema != SecurityBundleSchema {
		return ParsedSecurityBundle{}, fmt.Errorf("unsupported security bundle schema %q", sm.Schema)
	}

	readFile := func(rel, wantSHA string) ([]byte, error) {
		clean := filepath.Clean(filepath.FromSlash(rel))
		if filepath.IsAbs(clean) || strings.HasPrefix(clean, "..") {
			return nil, fmt.Errorf("invalid bundle payload path %q", rel)
		}
		b, err := os.ReadFile(filepath.Join(destDir, clean))
		if err != nil {
			return nil, err
		}
		if sumSHA256Hex(b) != wantSHA {
			return nil, fmt.Errorf("payload %q digest mismatch", rel)
		}
		return b, nil
	}

	parsed := ParsedSecurityBundle{
		Manifest:      sm,
		OuterManifest: outerManifest,
	}
	for _, r := range sm.YARARuleSets {
		if strings.TrimSpace(r.License) == "" {
			return ParsedSecurityBundle{}, fmt.Errorf("yara rule set %q missing license", r.Name)
		}
		b, err := readFile(r.Path, r.SHA256)
		if err != nil {
			return ParsedSecurityBundle{}, err
		}
		r.Content = string(b)
		parsed.YARARuleSets = append(parsed.YARARuleSets, r)
	}
	for _, r := range sm.ClamAVMetadata {
		if strings.TrimSpace(r.License) == "" {
			return ParsedSecurityBundle{}, fmt.Errorf("clamav metadata %q missing license", r.Name)
		}
		b, err := readFile(r.Path, r.SHA256)
		if err != nil {
			return ParsedSecurityBundle{}, err
		}
		var meta struct {
			Content string `json:"content"`
		}
		if err := json.Unmarshal(b, &meta); err != nil {
			return ParsedSecurityBundle{}, fmt.Errorf("decode clamav metadata %q: %w", r.Name, err)
		}
		r.Content = meta.Content
		parsed.ClamAVMetadata = append(parsed.ClamAVMetadata, r)
	}
	for _, f := range sm.ThreatFeeds {
		if strings.TrimSpace(f.License) == "" {
			return ParsedSecurityBundle{}, fmt.Errorf("threat feed %q missing license", f.Name)
		}
		b, err := readFile(f.Path, f.SHA256)
		if err != nil {
			return ParsedSecurityBundle{}, err
		}
		var entries []SecurityThreatEntryInput
		for _, line := range strings.Split(string(b), "\n") {
			line = strings.TrimSpace(line)
			if line == "" {
				continue
			}
			var e SecurityThreatEntryInput
			if err := json.Unmarshal([]byte(line), &e); err != nil {
				return ParsedSecurityBundle{}, fmt.Errorf("decode threat feed %q entry: %w", f.Name, err)
			}
			entries = append(entries, e)
		}
		f.Entries = entries
		parsed.ThreatFeeds = append(parsed.ThreatFeeds, f)
	}
	for _, m := range sm.Modules {
		if strings.TrimSpace(m.License) == "" {
			return ParsedSecurityBundle{}, fmt.Errorf("module %q missing license", m.ID)
		}
		b, err := readFile(m.Path, m.SHA256)
		if err != nil {
			return ParsedSecurityBundle{}, err
		}
		if len(moduleTrustedKeys) == 0 {
			return ParsedSecurityBundle{}, errors.New("module trusted keys are required to verify bundled modules")
		}
		modManifest, _, err := module.ParseArchive(b)
		if err != nil {
			return ParsedSecurityBundle{}, fmt.Errorf("parse bundled module %q: %w", m.ID, err)
		}
		if _, err := module.VerifySignature(modManifest, moduleTrustedKeys); err != nil {
			return ParsedSecurityBundle{}, fmt.Errorf("verify bundled module %q signature: %w", m.ID, err)
		}
		m.Archive = b
		parsed.Modules = append(parsed.Modules, m)
	}
	return parsed, nil
}
