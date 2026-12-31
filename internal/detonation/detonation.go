// Package detonation defines Parcelot's sandboxed package detonation contract
// (`parcelot.detonation.v1`). The probe executes package-declared install hooks
// only inside the isolated scan worker sandbox; the control plane verifies the
// signed behavioral report and never executes package code itself.
package detonation

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"sort"
	"strings"
)

const (
	ReportSchema   = "parcelot.detonation.v1"
	OutputSchema   = "parcelot.detonation.output.v1"
	ProbeVersion   = "1"
	MaxArchiveSize = 64 << 20
	MaxReportBytes = 8 << 20
	MaxOutputBytes = 16 << 20

	NetworkPolicyNone             = "none"
	NetworkPolicyControlledEgress = "controlled-egress"

	BehavioralEvidenceNote = "Behavioral detonation evidence is never a sole cause for blocking; pair it with static, advisory or policy evidence."
)

var DefaultConfigSHA256 = func() string {
	sum := sha256.Sum256([]byte("parcelot.detonation.probe/v1"))
	return hex.EncodeToString(sum[:])
}()

var (
	ecosystemPattern = regexp.MustCompile(`^[a-z][a-z0-9-]{1,31}$`)
	packagePattern   = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._+@/-]{0,199}$`)
	versionPattern   = regexp.MustCompile(`^[0-9A-Za-z][0-9A-Za-z._+-]{0,63}$`)
	hostnamePattern  = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*$`)
	sha256Pattern    = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

// SupportedEcosystems are the package archive ecosystems the detonation probe
// can inspect and execute hooks for. Others are rejected rather than guessed.
func SupportedEcosystems() []string {
	return []string{"npm", "pypi", "cargo", "golang", "gem", "composer", "nuget", "pub"}
}

// ValidEcosystem reports whether value is supported by the detonation probe.
func ValidEcosystem(value string) bool {
	value = strings.ToLower(strings.TrimSpace(value))
	for _, supported := range SupportedEcosystems() {
		if value == supported {
			return true
		}
	}
	return false
}

// NormalizeEcosystem canonicalizes supported ecosystem names.
func NormalizeEcosystem(value string) string {
	value = strings.ToLower(strings.TrimSpace(value))
	switch value {
	case "python", "pip", "pypi":
		return "pypi"
	case "node", "npm", "javascript":
		return "npm"
	case "rust", "cargo", "crates.io":
		return "cargo"
	case "go", "golang":
		return "golang"
	case "ruby", "gem", "rubygems":
		return "gem"
	case "php", "composer", "packagist":
		return "composer"
	case "dotnet", "nuget":
		return "nuget"
	case "dart", "pub":
		return "pub"
	default:
		return value
	}
}

// ValidatePackageTarget checks bounded package identity fields carried in the
// scan target and detonation API request.
func ValidatePackageTarget(ecosystem, name, version string) error {
	ecosystem = NormalizeEcosystem(ecosystem)
	if !ecosystemPattern.MatchString(ecosystem) || !ValidEcosystem(ecosystem) {
		return fmt.Errorf("ecosystem %q is unsupported (supported: %s)", ecosystem, strings.Join(SupportedEcosystems(), ", "))
	}
	if !packagePattern.MatchString(strings.TrimSpace(name)) || strings.ContainsAny(name, " \t\r\n\x00") {
		return errors.New("package_name must be 1-200 safe package name characters")
	}
	if strings.TrimSpace(version) == "" || !versionPattern.MatchString(strings.TrimSpace(version)) || strings.ContainsAny(version, " \t\r\n\x00") {
		return errors.New("package_version must be 1-64 safe version characters")
	}
	return nil
}

// ValidHostname reports whether value is a bare lowercase hostname allowed in
// a controlled-egress allowlist.
func ValidHostname(value string) bool {
	return hostnamePattern.MatchString(strings.TrimSuffix(strings.ToLower(strings.TrimSpace(value)), "."))
}

// NormalizeHostname returns the canonical lower-case allowlist hostname.
func NormalizeHostname(value string) string {
	return strings.TrimSuffix(strings.ToLower(strings.TrimSpace(value)), ".")
}

// Limits mirrors the sandbox resource limits attached to one detonation.
type Limits struct {
	MaxMemoryMiB     int `json:"max_memory_mib"`
	MaxPIDs          int `json:"max_pids"`
	MaxCPUMillicores int `json:"max_cpu_millicores"`
	MaxDiskMiB       int `json:"max_disk_mib"`
	TimeoutSeconds   int `json:"timeout_seconds"`
}

// HookRun is one package lifecycle/install hook execution outcome. Raw script
// text, stdout and stderr are never stored.
type HookRun struct {
	Name         string `json:"name"`
	ScriptSHA256 string `json:"script_sha256"`
	ExitCode     int    `json:"exit_code"`
	TimedOut     bool   `json:"timed_out,omitempty"`
	DurationMS   int64  `json:"duration_ms"`
	StdoutBytes  int    `json:"stdout_bytes"`
	StderrBytes  int    `json:"stderr_bytes"`
	Error        string `json:"error,omitempty"`
}

// ProcessEvent is one observed executable name invoked by a hook shell trace.
type ProcessEvent struct {
	Hook       string `json:"hook"`
	Executable string `json:"executable"`
	Count      int    `json:"count"`
}

// FileEvent is one workspace file change or an observed attempt to address a
// path outside the disposable workspace.
type FileEvent struct {
	Hook      string `json:"hook,omitempty"`
	Path      string `json:"path"`
	Action    string `json:"action"`
	SizeBytes int64  `json:"size_bytes,omitempty"`
	SHA256    string `json:"sha256,omitempty"`
}

// NetworkEvent is one observed network tool invocation from a hook. Blocking is
// enforced by the sandbox network policy; the event records the policy verdict
// that applied to the observed target.
type NetworkEvent struct {
	Hook          string `json:"hook"`
	Tool          string `json:"tool"`
	TargetHost    string `json:"target_host,omitempty"`
	NetworkPolicy string `json:"network_policy"`
	Allowed       bool   `json:"allowed"`
	Blocked       bool   `json:"blocked"`
	PolicyAction  string `json:"policy_action"`
}

// SyscallTelemetry records the enforced sandbox syscall posture observed from
// inside the detonation sandbox.
type SyscallTelemetry struct {
	SeccompMode    string `json:"seccomp_mode"`
	SeccompFilters string `json:"seccomp_filters,omitempty"`
	NoNewPrivs     bool   `json:"no_new_privs"`
	PTraceBlocked  bool   `json:"ptrace_blocked"`
	MountBlocked   bool   `json:"mount_blocked"`
	ChrootBlocked  bool   `json:"chroot_blocked"`
}

// Report is the probe's `parcelot.detonation.v1` behavioral evidence document.
type Report struct {
	Schema               string           `json:"schema"`
	ProbeVersion         string           `json:"probe_version"`
	Ecosystem            string           `json:"ecosystem"`
	PackageName          string           `json:"package_name"`
	PackageVersion       string           `json:"package_version"`
	ArchiveSHA256        string           `json:"archive_sha256"`
	PackageRoot          string           `json:"package_root,omitempty"`
	Hooks                []HookRun        `json:"hooks"`
	ProcessEvents        []ProcessEvent   `json:"process_events"`
	FileEvents           []FileEvent      `json:"file_events"`
	NetworkEvents        []NetworkEvent   `json:"network_events"`
	SyscallTelemetry     SyscallTelemetry `json:"syscall_telemetry"`
	Limits               Limits           `json:"limits"`
	NetworkPolicy        string           `json:"network_policy"`
	AllowedEgress        []string         `json:"allowed_egress"`
	BehavioralEvidence   bool             `json:"behavioral_evidence"`
	BlockAuthority       bool             `json:"block_authority"`
	BlockAuthorityReason string           `json:"block_authority_reason"`
	Warnings             []string         `json:"warnings"`
	Truncated            bool             `json:"truncated"`
}

// Normalize fills safe stable defaults and sorts allowlist entries.
func (r *Report) Normalize() {
	r.Schema = strings.TrimSpace(r.Schema)
	r.ProbeVersion = strings.TrimSpace(r.ProbeVersion)
	r.Ecosystem = NormalizeEcosystem(r.Ecosystem)
	r.PackageName = strings.TrimSpace(r.PackageName)
	r.PackageVersion = strings.TrimSpace(r.PackageVersion)
	r.NetworkPolicy = strings.ToLower(strings.TrimSpace(r.NetworkPolicy))
	normalized := make([]string, 0, len(r.AllowedEgress))
	seen := map[string]bool{}
	for _, host := range r.AllowedEgress {
		host = NormalizeHostname(host)
		if host == "" || seen[host] {
			continue
		}
		seen[host] = true
		normalized = append(normalized, host)
	}
	sort.Strings(normalized)
	r.AllowedEgress = normalized
	if r.Hooks == nil {
		r.Hooks = []HookRun{}
	}
	if r.ProcessEvents == nil {
		r.ProcessEvents = []ProcessEvent{}
	}
	if r.FileEvents == nil {
		r.FileEvents = []FileEvent{}
	}
	if r.NetworkEvents == nil {
		r.NetworkEvents = []NetworkEvent{}
	}
	if r.Warnings == nil {
		r.Warnings = []string{}
	}
	r.BehavioralEvidence = true
	r.BlockAuthority = false
	r.BlockAuthorityReason = BehavioralEvidenceNote
}

// Validate enforces the parcelot.detonation.v1 document contract.
func (r Report) Validate() error {
	if r.Schema != ReportSchema {
		return fmt.Errorf("detonation report schema must be %s", ReportSchema)
	}
	if r.ProbeVersion != ProbeVersion {
		return fmt.Errorf("detonation probe version %q is unsupported", r.ProbeVersion)
	}
	if err := ValidatePackageTarget(r.Ecosystem, r.PackageName, r.PackageVersion); err != nil {
		return err
	}
	if !sha256Pattern.MatchString(r.ArchiveSHA256) {
		return errors.New("archive_sha256 must be 64 lowercase hex characters")
	}
	if r.NetworkPolicy != NetworkPolicyNone && r.NetworkPolicy != NetworkPolicyControlledEgress {
		return fmt.Errorf("unsupported network_policy %q", r.NetworkPolicy)
	}
	if r.NetworkPolicy == NetworkPolicyControlledEgress && len(r.AllowedEgress) == 0 {
		return errors.New("controlled-egress requires at least one allowed host")
	}
	if len(r.AllowedEgress) > 16 {
		return errors.New("at most 16 allowed egress hosts are permitted")
	}
	for _, host := range r.AllowedEgress {
		if !ValidHostname(host) {
			return fmt.Errorf("allowed_egress host %q is not a bare lowercase hostname", host)
		}
	}
	if r.Limits.MaxMemoryMiB < 128 || r.Limits.MaxPIDs < 16 || r.Limits.MaxCPUMillicores < 100 || r.Limits.MaxDiskMiB < 64 || r.Limits.TimeoutSeconds < 30 {
		return errors.New("detonation limits are missing or below contract minimums")
	}
	if len(r.Hooks) > 64 || len(r.ProcessEvents) > 256 || len(r.FileEvents) > 300 || len(r.NetworkEvents) > 128 || len(r.Warnings) > 64 {
		return errors.New("detonation report exceeds row bounds")
	}
	if !r.BehavioralEvidence || r.BlockAuthority {
		return errors.New("detonation output must be behavioral evidence and never sole block authority")
	}
	for _, hook := range r.Hooks {
		if len(hook.Name) > 64 || !sha256Pattern.MatchString(hook.ScriptSHA256) {
			return errors.New("hook run has invalid name or script digest")
		}
	}
	for _, file := range r.FileEvents {
		if file.Path == "" || len(file.Path) > 512 || strings.ContainsAny(file.Path, "\x00\r\n") {
			return errors.New("file event path is invalid")
		}
		if file.SHA256 != "" && !sha256Pattern.MatchString(file.SHA256) {
			return errors.New("file event sha256 is invalid")
		}
	}
	for _, network := range r.NetworkEvents {
		if len(network.Tool) > 64 || len(network.TargetHost) > 253 {
			return errors.New("network event fields exceed bounds")
		}
	}
	return nil
}

// CanonicalBytes returns the deterministic report bytes covered by the worker
// signature.
func (r Report) CanonicalBytes() ([]byte, error) {
	canonical := r
	canonical.Normalize()
	if err := canonical.Validate(); err != nil {
		return nil, err
	}
	return json.Marshal(canonical)
}

// ParseReport strictly decodes and validates one probe report.
func ParseReport(data []byte) (Report, error) {
	if len(data) == 0 || len(data) > MaxReportBytes {
		return Report{}, fmt.Errorf("detonation report size is outside 1 byte..%d bytes", MaxReportBytes)
	}
	var report Report
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&report); err != nil {
		return Report{}, fmt.Errorf("decode detonation report: %w", err)
	}
	if _, err := decoder.Token(); err != io.EOF {
		return Report{}, errors.New("trailing data after detonation report")
	}
	report.Normalize()
	if err := report.Validate(); err != nil {
		return Report{}, err
	}
	return report, nil
}

// SigningKeySHA256 returns the hex fingerprint of an Ed25519 public key.
func SigningKeySHA256(pub ed25519.PublicKey) string {
	sum := sha256.Sum256(pub)
	return hex.EncodeToString(sum[:])
}

func signedMessage(reportSHA string) []byte {
	return []byte("parcelot.detonation.v1\x00" + reportSHA)
}

// SignReport canonicalizes report bytes, hashes them and signs the digest with
// the worker Ed25519 key.
func SignReport(report Report, privateKey ed25519.PrivateKey) (canonical []byte, reportSHA, signature string, err error) {
	if len(privateKey) != ed25519.PrivateKeySize {
		return nil, "", "", errors.New("a 64-byte Ed25519 private key is required")
	}
	canonical, err = report.CanonicalBytes()
	if err != nil {
		return nil, "", "", err
	}
	sum := sha256.Sum256(canonical)
	reportSHA = hex.EncodeToString(sum[:])
	signature = base64.StdEncoding.EncodeToString(ed25519.Sign(privateKey, signedMessage(reportSHA)))
	return canonical, reportSHA, signature, nil
}

// VerifySignedReport proves the report digest and Ed25519 signature against
// the worker's registered public key and returns the validated report.
func VerifySignedReport(canonical []byte, wantSHA, signature string, publicKey ed25519.PublicKey) (Report, error) {
	if len(publicKey) != ed25519.PublicKeySize {
		return Report{}, errors.New("worker detonation public key is missing or invalid")
	}
	if !sha256Pattern.MatchString(wantSHA) {
		return Report{}, errors.New("report_sha256 must be 64 lowercase hex characters")
	}
	report, err := ParseReport(canonical)
	if err != nil {
		return Report{}, err
	}
	recanonical, err := report.CanonicalBytes()
	if err != nil {
		return Report{}, err
	}
	sum := sha256.Sum256(recanonical)
	if hex.EncodeToString(sum[:]) != wantSHA {
		return Report{}, errors.New("detonation report digest does not match report_sha256")
	}
	decoded, err := base64.StdEncoding.DecodeString(strings.TrimSpace(signature))
	if err != nil || len(decoded) != ed25519.SignatureSize {
		return Report{}, errors.New("detonation report signature is invalid base64 or length")
	}
	if !ed25519.Verify(publicKey, signedMessage(wantSHA), decoded) {
		return Report{}, errors.New("detonation report signature does not match the registered worker key")
	}
	return report, nil
}

// ParsePrivateKey decodes a base64 Ed25519 private key (64-byte key or 32-byte
// seed) from configuration.
func ParsePrivateKey(raw string) (ed25519.PrivateKey, error) {
	decoded, err := base64.StdEncoding.DecodeString(strings.TrimSpace(raw))
	if err != nil {
		return nil, errors.New("detonation signing key must be base64")
	}
	switch len(decoded) {
	case ed25519.PrivateKeySize:
		return ed25519.PrivateKey(decoded), nil
	case ed25519.SeedSize:
		return ed25519.NewKeyFromSeed(decoded), nil
	default:
		return nil, errors.New("detonation signing key must be a 32-byte seed or 64-byte Ed25519 private key")
	}
}

// ParsePublicKey decodes a base64 Ed25519 public key.
func ParsePublicKey(raw string) (ed25519.PublicKey, error) {
	decoded, err := base64.StdEncoding.DecodeString(strings.TrimSpace(raw))
	if err != nil || len(decoded) != ed25519.PublicKeySize {
		return nil, errors.New("detonation public key must be a base64 Ed25519 public key")
	}
	return ed25519.PublicKey(decoded), nil
}

// DefaultLimits is the fixed worker-side sandbox resource profile for one
// detonation unless a tighter valid policy is supplied.
func DefaultLimits() Limits {
	return Limits{MaxMemoryMiB: 256, MaxPIDs: 64, MaxCPUMillicores: 1000, MaxDiskMiB: 256, TimeoutSeconds: 120}
}
