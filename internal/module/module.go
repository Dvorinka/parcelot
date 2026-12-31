// Package module defines Parcelot's signed process-boundary module contract
// (`parcelot.module.v1`). Module code is untrusted from the control plane's
// perspective: the control plane verifies manifests, signatures and digests
// only; execution happens exclusively inside the isolated scan worker.
package module

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"path"
	"regexp"
	"strings"
	"time"

	"github.com/dvorinka/parcelot/internal/risk"
	"github.com/dvorinka/parcelot/internal/scancontract"
	"github.com/dvorinka/parcelot/internal/scanner/evidence"
)

const (
	ManifestSchema = "parcelot.module.v1"
	OutputSchema   = "parcelot.module.output.v1"

	TypeScanner    = "scanner"
	TypeSignaler   = "signaler"
	TypeMitigation = "mitigation"

	InputFilesystem = "filesystem"

	MaxArchiveBytes  = 16 << 20
	MaxManifestBytes = 64 << 10
	MaxOutputBytes   = 16 << 20
	MaxArchiveFiles  = 64
)

var (
	idPattern       = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{2,63}$`)
	versionPattern  = regexp.MustCompile(`^[0-9A-Za-z][0-9A-Za-z._+-]{0,31}$`)
	sha256Pattern   = regexp.MustCompile(`^[0-9a-f]{64}$`)
	hostnamePattern = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*$`)
)

type Capabilities struct {
	NetworkAllowlist []string `json:"network_allowlist,omitempty"`
	ReadScope        []string `json:"read_scope,omitempty"`
	WriteScope       []string `json:"write_scope,omitempty"`
}

type ResourceLimits struct {
	MaxMemoryMiB     int `json:"max_memory_mib"`
	MaxPIDs          int `json:"max_pids"`
	MaxCPUMillicores int `json:"max_cpu_millicores"`
	MaxDiskMiB       int `json:"max_disk_mib"`
	TimeoutSeconds   int `json:"timeout_seconds"`
}

type Outputs struct {
	Schema string `json:"schema"`
	Kind   string `json:"kind"`
}

type Provenance struct {
	Publisher string `json:"publisher,omitempty"`
	SourceURL string `json:"source_url,omitempty"`
}

// Manifest is the signed module declaration stored with an installed module and
// carried inside its immutable archive.
type Manifest struct {
	Schema         string         `json:"schema"`
	ID             string         `json:"id"`
	Version        string         `json:"version"`
	Type           string         `json:"type"`
	Entrypoint     string         `json:"entrypoint"`
	Inputs         []string       `json:"inputs"`
	Capabilities   Capabilities   `json:"capabilities"`
	ResourceLimits ResourceLimits `json:"resource_limits"`
	Outputs        Outputs        `json:"outputs"`
	License        string         `json:"license"`
	Provenance     Provenance     `json:"provenance"`
	Signature      string         `json:"signature"`
}

// Normalize trims fields and fills stable defaults before validation.
func (m *Manifest) Normalize() {
	m.Schema = strings.TrimSpace(m.Schema)
	m.ID = strings.ToLower(strings.TrimSpace(m.ID))
	m.Version = strings.TrimSpace(m.Version)
	m.Type = strings.ToLower(strings.TrimSpace(m.Type))
	m.Entrypoint = strings.TrimSpace(m.Entrypoint)
	m.License = strings.TrimSpace(m.License)
	m.Outputs.Schema = strings.TrimSpace(m.Outputs.Schema)
	m.Outputs.Kind = strings.ToLower(strings.TrimSpace(m.Outputs.Kind))
	m.Provenance.Publisher = strings.TrimSpace(m.Provenance.Publisher)
	m.Provenance.SourceURL = strings.TrimSpace(m.Provenance.SourceURL)
	m.Signature = strings.TrimSpace(m.Signature)
	if len(m.Inputs) == 0 {
		m.Inputs = []string{InputFilesystem}
	}
	if m.ResourceLimits.TimeoutSeconds == 0 {
		m.ResourceLimits.TimeoutSeconds = 300
	}
	for i := range m.Capabilities.NetworkAllowlist {
		m.Capabilities.NetworkAllowlist[i] = strings.ToLower(strings.TrimSpace(m.Capabilities.NetworkAllowlist[i]))
	}
	for i := range m.Capabilities.ReadScope {
		m.Capabilities.ReadScope[i] = strings.TrimSpace(m.Capabilities.ReadScope[i])
	}
	for i := range m.Capabilities.WriteScope {
		m.Capabilities.WriteScope[i] = strings.TrimSpace(m.Capabilities.WriteScope[i])
	}
}

// Validate enforces the parcelot.module.v1 manifest schema.
func (m Manifest) Validate() error {
	if m.Schema != ManifestSchema {
		return fmt.Errorf("module manifest schema must be %s", ManifestSchema)
	}
	if !idPattern.MatchString(m.ID) {
		return errors.New("module id must be 3-64 lowercase letters, digits, dot, underscore or dash")
	}
	if !versionPattern.MatchString(m.Version) {
		return errors.New("module version must be 1-32 safe version characters")
	}
	switch m.Type {
	case TypeScanner, TypeSignaler, TypeMitigation:
	default:
		return fmt.Errorf("unsupported module type %q", m.Type)
	}
	if !safeRelativePath(m.Entrypoint) {
		return errors.New("entrypoint must be a safe relative path")
	}
	if len(m.Inputs) == 0 || len(m.Inputs) > 8 {
		return errors.New("inputs must declare 1-8 supported input kinds")
	}
	for _, input := range m.Inputs {
		if input != InputFilesystem {
			return fmt.Errorf("unsupported module input %q", input)
		}
	}
	if len(m.Capabilities.NetworkAllowlist) > 16 {
		return errors.New("network_allowlist allows at most 16 hosts")
	}
	for _, host := range m.Capabilities.NetworkAllowlist {
		if !hostnamePattern.MatchString(host) {
			return fmt.Errorf("network_allowlist host %q is not a bare lowercase hostname", host)
		}
	}
	if err := validateScopes("read_scope", m.Capabilities.ReadScope); err != nil {
		return err
	}
	if err := validateScopes("write_scope", m.Capabilities.WriteScope); err != nil {
		return err
	}
	l := m.ResourceLimits
	if l.MaxMemoryMiB < 128 || l.MaxMemoryMiB > 32768 {
		return errors.New("max_memory_mib must be between 128 and 32768")
	}
	if l.MaxPIDs < 16 || l.MaxPIDs > 4096 {
		return errors.New("max_pids must be between 16 and 4096")
	}
	if l.MaxCPUMillicores < 100 || l.MaxCPUMillicores > 64000 {
		return errors.New("max_cpu_millicores must be between 100 and 64000")
	}
	if l.MaxDiskMiB < 64 || l.MaxDiskMiB > 65536 {
		return errors.New("max_disk_mib must be between 64 and 65536")
	}
	if l.TimeoutSeconds < 30 || l.TimeoutSeconds > 7200 {
		return errors.New("timeout_seconds must be between 30 and 7200")
	}
	if m.Outputs.Schema != OutputSchema {
		return fmt.Errorf("module outputs.schema must be %s", OutputSchema)
	}
	if m.Outputs.Kind != "findings" {
		return fmt.Errorf("unsupported module outputs.kind %q", m.Outputs.Kind)
	}
	if m.License == "" || len(m.License) > 128 || strings.ContainsRune(m.License, 0) {
		return errors.New("license is required (1-128 characters)")
	}
	if len(m.Provenance.Publisher) > 200 || len(m.Provenance.SourceURL) > 1024 {
		return errors.New("provenance fields are too long")
	}
	if m.Signature == "" {
		return errors.New("signature is required")
	}
	return nil
}

// CanonicalBytes returns the deterministic manifest bytes covered by the
// Ed25519 signature (signature field omitted).
func (m Manifest) CanonicalBytes() ([]byte, error) {
	unsigned := m
	unsigned.Signature = ""
	unsigned.Normalize()
	return json.Marshal(unsigned)
}

// Digest returns the SHA-256 of the canonical manifest bytes. The engine
// config digest sent to the worker is this digest, so the worker can prove the
// archive manifest matches the work envelope.
func (m Manifest) Digest() (string, error) {
	raw, err := m.CanonicalBytes()
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:]), nil
}

// Sign sets m.Signature with an Ed25519 signature over the canonical manifest.
func Sign(m *Manifest, privateKey ed25519.PrivateKey) error {
	if len(privateKey) != ed25519.PrivateKeySize {
		return errors.New("ed25519 private key is required")
	}
	m.Signature = ""
	m.Normalize()
	raw, err := m.CanonicalBytes()
	if err != nil {
		return err
	}
	m.Signature = base64.StdEncoding.EncodeToString(ed25519.Sign(privateKey, raw))
	return nil
}

// VerifySignature proves the manifest signature against one of the trusted
// keys and returns the matching key fingerprint (SHA-256 hex).
func VerifySignature(m Manifest, keys []ed25519.PublicKey) (string, error) {
	if len(keys) == 0 {
		return "", errors.New("no trusted module signing keys configured")
	}
	sig, err := base64.StdEncoding.DecodeString(strings.TrimSpace(m.Signature))
	if err != nil || len(sig) != ed25519.SignatureSize {
		return "", errors.New("module signature is invalid base64 or length")
	}
	raw, err := m.CanonicalBytes()
	if err != nil {
		return "", err
	}
	for _, key := range keys {
		if len(key) != ed25519.PublicKeySize {
			continue
		}
		if ed25519.Verify(key, raw, sig) {
			sum := sha256.Sum256(key)
			return hex.EncodeToString(sum[:]), nil
		}
	}
	return "", errors.New("module signature does not match any trusted key")
}

func validateScopes(name string, values []string) error {
	if len(values) > 16 {
		return fmt.Errorf("%s allows at most 16 paths", name)
	}
	for _, value := range values {
		if !safeRelativePath(value) {
			return fmt.Errorf("%s entry %q must be a safe relative path", name, value)
		}
	}
	return nil
}

func safeRelativePath(value string) bool {
	if value == "" || len(value) > 256 || strings.HasPrefix(value, "/") || strings.ContainsAny(value, "\\\x00") {
		return false
	}
	clean := path.Clean(value)
	if clean == "." || clean == ".." || strings.HasPrefix(clean, "../") {
		return false
	}
	for _, part := range strings.Split(clean, "/") {
		if part == "" || part == "." || part == ".." {
			return false
		}
	}
	return clean == value
}

// ParseManifest strictly decodes and validates one manifest document.
func ParseManifest(data []byte) (Manifest, error) {
	if len(data) == 0 || len(data) > MaxManifestBytes {
		return Manifest{}, errors.New("module manifest size is outside 1 byte..64 KiB")
	}
	var m Manifest
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&m); err != nil {
		return Manifest{}, fmt.Errorf("decode module manifest: %w", err)
	}
	if _, err := decoder.Token(); err != io.EOF {
		return Manifest{}, errors.New("trailing data after module manifest")
	}
	m.Normalize()
	if err := m.Validate(); err != nil {
		return Manifest{}, err
	}
	return m, nil
}

// ArchiveEntry describes one regular file validated inside a module archive.
type ArchiveEntry struct {
	Path string
	Mode int64
	Size int64
	Data []byte
}

// ParseArchive reads a bounded .tar.gz module archive, validates every entry
// and returns the manifest plus extracted file bytes (manifest.json excluded
// from Files only when callers request it via Files).
func ParseArchive(archive []byte) (Manifest, []ArchiveEntry, error) {
	if len(archive) == 0 || len(archive) > MaxArchiveBytes {
		return Manifest{}, nil, errors.New("module archive size is outside 1 byte..16 MiB")
	}
	gz, err := gzip.NewReader(bytes.NewReader(archive))
	if err != nil {
		return Manifest{}, nil, fmt.Errorf("open module archive gzip: %w", err)
	}
	defer func() { _ = gz.Close() }()
	tr := tar.NewReader(gz)
	seen := map[string]bool{}
	entries := []ArchiveEntry{}
	var manifestRaw []byte
	total := int64(0)
	for {
		header, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return Manifest{}, nil, fmt.Errorf("read module archive: %w", err)
		}
		if header.Typeflag != tar.TypeReg {
			return Manifest{}, nil, fmt.Errorf("module archive entry %q must be a regular file", header.Name)
		}
		name := header.Name
		if !safeRelativePath(name) {
			return Manifest{}, nil, fmt.Errorf("module archive entry %q has an unsafe path", header.Name)
		}
		if seen[name] {
			return Manifest{}, nil, fmt.Errorf("module archive contains duplicate path %q", name)
		}
		seen[name] = true
		if len(entries) >= MaxArchiveFiles {
			return Manifest{}, nil, errors.New("module archive has too many files")
		}
		if header.Size < 0 || header.Size > MaxArchiveBytes || total+header.Size > MaxArchiveBytes {
			return Manifest{}, nil, errors.New("module archive exceeds size limit")
		}
		data, err := io.ReadAll(io.LimitReader(tr, header.Size+1))
		if err != nil {
			return Manifest{}, nil, fmt.Errorf("read module archive entry %q: %w", name, err)
		}
		if int64(len(data)) != header.Size {
			return Manifest{}, nil, fmt.Errorf("module archive entry %q is truncated", name)
		}
		total += int64(len(data))
		if name == "manifest.json" {
			manifestRaw = data
			continue
		}
		mode := header.Mode & 0o777
		if mode&0o111 != 0 {
			mode = 0o755
		} else {
			mode = 0o644
		}
		entries = append(entries, ArchiveEntry{Path: name, Mode: mode, Size: header.Size, Data: data})
	}
	if len(manifestRaw) == 0 {
		return Manifest{}, nil, errors.New("module archive is missing manifest.json")
	}
	manifest, err := ParseManifest(manifestRaw)
	if err != nil {
		return Manifest{}, nil, err
	}
	foundEntrypoint := false
	for _, entry := range entries {
		if entry.Path == manifest.Entrypoint {
			if entry.Mode&0o111 == 0 {
				return Manifest{}, nil, errors.New("module entrypoint is not executable")
			}
			foundEntrypoint = true
		}
	}
	if !foundEntrypoint {
		return Manifest{}, nil, fmt.Errorf("module archive does not contain entrypoint %q", manifest.Entrypoint)
	}
	return manifest, entries, nil
}

// ParseOutput strictly decodes module stdout into normalized scan evidence and
// stamps trusted module provenance on every finding.
func ParseOutput(data []byte, manifest Manifest, manifestDigest string) (evidence.NormalizedOutput, error) {
	if len(data) == 0 || len(data) > MaxOutputBytes {
		return evidence.NormalizedOutput{}, errors.New("module output size is outside 1 byte..16 MiB")
	}
	var doc evidence.NormalizedOutput
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&doc); err != nil {
		return evidence.NormalizedOutput{}, fmt.Errorf("decode module output: %w", err)
	}
	if _, err := decoder.Token(); err != io.EOF {
		return evidence.NormalizedOutput{}, errors.New("trailing data after module output")
	}
	if doc.Schema != OutputSchema {
		return evidence.NormalizedOutput{}, fmt.Errorf("module output schema %q is unsupported", doc.Schema)
	}
	if doc.Packages == nil || doc.Findings == nil {
		return evidence.NormalizedOutput{}, errors.New("module output packages and findings must be arrays")
	}
	if len(doc.Packages) > 200000 || len(doc.Findings) > 200000 {
		return evidence.NormalizedOutput{}, errors.New("module output exceeds row limit")
	}
	for i := range doc.Findings {
		f := &doc.Findings[i]
		if !risk.ValidFindingKind(f.FindingKind) {
			return evidence.NormalizedOutput{}, fmt.Errorf("finding %d has unsupported finding_kind %q", i, f.FindingKind)
		}
		if !risk.ValidReachabilityTier(f.ReachabilityTier) {
			return evidence.NormalizedOutput{}, fmt.Errorf("finding %d has unsupported reachability_tier %q", i, f.ReachabilityTier)
		}
		f.FindingKind = risk.NormalizeFindingKind(f.FindingKind)
		f.ReachabilityTier = risk.NormalizeReachabilityTier(f.ReachabilityTier)
		if f.SourceProvenance == nil {
			f.SourceProvenance = map[string]any{}
		}
		f.SourceProvenance["module_id"] = manifest.ID
		f.SourceProvenance["module_version"] = manifest.Version
		f.SourceProvenance["module_manifest_sha256"] = manifestDigest
	}
	out := evidence.NormalizedOutput{
		Schema:    evidence.NormalizedSchema,
		ScanType:  string(scancontract.ScanModule),
		Packages:  doc.Packages,
		Findings:  doc.Findings,
		Warnings:  doc.Warnings,
		Truncated: doc.Truncated,
	}
	return out, nil
}

// IsolationPolicy builds the worker isolation policy from manifest capabilities
// and resource limits. Undeclared network means network_policy=none; undeclared
// write capability means a read-only workspace.
func IsolationPolicy(m Manifest) scancontract.IsolationPolicy {
	network := "none"
	allowlist := append([]string(nil), m.Capabilities.NetworkAllowlist...)
	if len(allowlist) > 0 {
		network = "controlled-egress"
	}
	l := m.ResourceLimits
	maxOut := int64(16 << 20)
	maxArtifact := int64(32 << 20)
	return scancontract.IsolationPolicy{
		DisposableWorkspace:    true,
		NetworkPolicy:          network,
		AllowedEgress:          allowlist,
		CredentialMode:         "none",
		ReadOnlyRootFilesystem: true,
		NoNewPrivileges:        true,
		MaxOutputBytes:         maxOut,
		MaxArtifactBytes:       maxArtifact,
		MaxMemoryMiB:           l.MaxMemoryMiB,
		MaxPIDs:                l.MaxPIDs,
		MaxCPUMillicores:       l.MaxCPUMillicores,
		MaxDiskMiB:             l.MaxDiskMiB,
		ReadOnlyWorkspace:      len(m.Capabilities.WriteScope) == 0,
	}
}

// ParseTrustedKeys parses comma-separated base64 Ed25519 public keys.
func ParseTrustedKeys(raw string) ([]ed25519.PublicKey, error) {
	parts := strings.Split(raw, ",")
	keys := make([]ed25519.PublicKey, 0, len(parts))
	for _, part := range parts {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		decoded, err := base64.StdEncoding.DecodeString(part)
		if err != nil || len(decoded) != ed25519.PublicKeySize {
			return nil, fmt.Errorf("trusted module key must be a base64 Ed25519 public key")
		}
		keys = append(keys, ed25519.PublicKey(decoded))
	}
	return keys, nil
}

// ValidateDigest reports whether value is a lowercase SHA-256 digest.
func ValidateDigest(value string) bool { return sha256Pattern.MatchString(value) }

// DefaultTimeout returns the manifest timeout as a duration.
func (m Manifest) DefaultTimeout() time.Duration {
	return time.Duration(m.ResourceLimits.TimeoutSeconds) * time.Second
}
