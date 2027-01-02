// Package mitigation generates safe, approval-gated virtual patch rules
// (Coraza/ModSecurity SecLang and ingress annotations) from advisory version
// evidence plus an operator-supplied request signature. Generated rules are
// log-only by default and never auto-enable.
package mitigation

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

const (
	Schema = "parcelot.mitigation.v1"

	ModeLogOnly = "log_only"
	ModeBlock   = "block"

	EngineCoraza       = "coraza"
	EngineModSecurity  = "modsecurity"
	EngineIngressNginx = "nginx-ingress"
	defaultTTLHours    = 24 * 7
	maxTTLHours        = 24 * 30
	minTTLHours        = 1
	maxPatternBytes    = 1024
	ruleIDBase         = 9000000
	ruleIDRange        = 1000000
)

var safeIDPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$`)

// Spec is the operator input for one generated mitigation rule. FixedVersion is
// the version evidence that bounds the rule lifetime: mitigation is temporary
// until the package is upgraded, and expires at ExpiresAt regardless.
type Spec struct {
	VulnerabilityID  string `json:"vulnerability_id"`
	PackageName      string `json:"package_name"`
	Ecosystem        string `json:"ecosystem,omitempty"`
	InstalledVersion string `json:"installed_version"`
	FixedVersion     string `json:"fixed_version"`
	AffectedRange    string `json:"affected_range,omitempty"`
	Engine           string `json:"engine,omitempty"`
	Target           string `json:"target"`
	Pattern          string `json:"pattern"`
	Mode             string `json:"mode,omitempty"`
	TTLHours         int    `json:"ttl_hours,omitempty"`
}

// Rule is a generated, unsigned rule document. Storage and approval state live
// in the control plane; this package is pure and deterministic.
type Rule struct {
	Schema             string            `json:"schema"`
	RuleID             int64             `json:"rule_id"`
	RuleName           string            `json:"rule_name"`
	VulnerabilityID    string            `json:"vulnerability_id"`
	PackageName        string            `json:"package_name"`
	Ecosystem          string            `json:"ecosystem,omitempty"`
	InstalledVersion   string            `json:"installed_version"`
	FixedVersion       string            `json:"fixed_version"`
	AffectedRange      string            `json:"affected_range,omitempty"`
	Engine             string            `json:"engine"`
	Mode               string            `json:"mode"`
	LogOnly            bool              `json:"log_only"`
	Target             string            `json:"target"`
	Pattern            string            `json:"pattern"`
	SecLang            string            `json:"seclang"`
	IngressAnnotations map[string]string `json:"ingress_annotations"`
	VersionEvidence    map[string]any    `json:"version_evidence"`
	ExpiresAt          time.Time         `json:"expires_at"`
}

func normalizeMode(mode string) string {
	switch strings.ToLower(strings.TrimSpace(mode)) {
	case "", ModeLogOnly, "log", "detect", "detection":
		return ModeLogOnly
	case ModeBlock, "deny", "enforce":
		return ModeBlock
	default:
		return ""
	}
}

func normalizeEngine(engine string) string {
	switch strings.ToLower(strings.TrimSpace(engine)) {
	case "", EngineCoraza:
		return EngineCoraza
	case EngineModSecurity, "modsec":
		return EngineModSecurity
	case EngineIngressNginx, "ingress", "ingress-nginx":
		return EngineIngressNginx
	default:
		return ""
	}
}

func normalizeTarget(target string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(target)) {
	case "uri", "request_uri", "path":
		return "REQUEST_URI", nil
	case "query", "args", "request_args":
		return "ARGS", nil
	case "headers", "request_headers":
		return "REQUEST_HEADERS", nil
	case "user_agent", "user-agent":
		return "REQUEST_HEADERS:User-Agent", nil
	case "body", "request_body":
		return "REQUEST_BODY", nil
	case "method", "request_method":
		return "REQUEST_METHOD", nil
	default:
		return "", fmt.Errorf("unsupported request target %q", target)
	}
}

func parseVersion(raw string) ([]int, error) {
	trimmed := strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(raw), "v"))
	if trimmed == "" {
		return nil, errors.New("version is empty")
	}
	// Strip build metadata and prerelease suffix; numeric ordering only.
	if idx := strings.IndexAny(trimmed, "-+"); idx >= 0 {
		trimmed = trimmed[:idx]
	}
	parts := strings.Split(trimmed, ".")
	if len(parts) > 6 {
		return nil, fmt.Errorf("version %q has too many segments", raw)
	}
	out := make([]int, len(parts))
	for i, p := range parts {
		n, err := strconv.Atoi(p)
		if err != nil || n < 0 {
			return nil, fmt.Errorf("version %q is not numeric", raw)
		}
		out[i] = n
	}
	return out, nil
}

func compareVersions(a, b []int) int {
	maxLen := len(a)
	if len(b) > maxLen {
		maxLen = len(b)
	}
	for i := 0; i < maxLen; i++ {
		av, bv := 0, 0
		if i < len(a) {
			av = a[i]
		}
		if i < len(b) {
			bv = b[i]
		}
		if av < bv {
			return -1
		}
		if av > bv {
			return 1
		}
	}
	return 0
}

func slugify(parts ...string) string {
	raw := strings.ToLower(strings.Join(parts, "-"))
	var b strings.Builder
	for _, r := range raw {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
		} else if b.Len() > 0 && !strings.HasSuffix(b.String(), "-") {
			b.WriteByte('-')
		}
	}
	out := strings.Trim(b.String(), "-")
	if len(out) > 120 {
		out = strings.Trim(out[:120], "-")
	}
	return out
}

func deterministicRuleID(spec Spec) int64 {
	sum := sha256.Sum256([]byte(spec.VulnerabilityID + "\x00" + spec.PackageName + "\x00" + spec.Target + "\x00" + spec.Pattern))
	n := uint64(sum[0])<<40 | uint64(sum[1])<<32 | uint64(sum[2])<<24 | uint64(sum[3])<<16 | uint64(sum[4])<<8 | uint64(sum[5])
	return int64(ruleIDBase + n%ruleIDRange)
}

// Generate validates the specification and emits a deterministic SecLang rule
// plus ingress annotations. Rules default to log-only and require explicit
// approval before activation.
func Generate(spec Spec, now time.Time) (Rule, error) {
	spec.VulnerabilityID = strings.TrimSpace(spec.VulnerabilityID)
	if !safeIDPattern.MatchString(spec.VulnerabilityID) {
		return Rule{}, errors.New("vulnerability_id is required and must be a safe identifier")
	}
	spec.PackageName = strings.TrimSpace(spec.PackageName)
	if spec.PackageName == "" || len(spec.PackageName) > 256 || strings.ContainsAny(spec.PackageName, "\x00\r\n") {
		return Rule{}, errors.New("package_name is required and must be at most 256 chars")
	}
	spec.Ecosystem = strings.ToLower(strings.TrimSpace(spec.Ecosystem))
	if len(spec.Ecosystem) > 32 || strings.ContainsAny(spec.Ecosystem, "\x00\r\n") {
		return Rule{}, errors.New("ecosystem is invalid")
	}
	spec.InstalledVersion = strings.TrimSpace(spec.InstalledVersion)
	spec.FixedVersion = strings.TrimSpace(spec.FixedVersion)
	installed, err := parseVersion(spec.InstalledVersion)
	if err != nil {
		return Rule{}, fmt.Errorf("installed_version: %w", err)
	}
	fixed, err := parseVersion(spec.FixedVersion)
	if err != nil {
		return Rule{}, fmt.Errorf("fixed_version: %w", err)
	}
	if compareVersions(installed, fixed) >= 0 {
		return Rule{}, errors.New("fixed_version must be newer than installed_version (version evidence)")
	}
	spec.AffectedRange = strings.TrimSpace(spec.AffectedRange)
	if len(spec.AffectedRange) > 256 || strings.ContainsAny(spec.AffectedRange, "\x00\r\n") {
		return Rule{}, errors.New("affected_range is invalid")
	}
	mode := normalizeMode(spec.Mode)
	if mode == "" {
		return Rule{}, fmt.Errorf("unsupported mode %q (log_only or block)", spec.Mode)
	}
	engine := normalizeEngine(spec.Engine)
	if engine == "" {
		return Rule{}, fmt.Errorf("unsupported engine %q (coraza, modsecurity, nginx-ingress)", spec.Engine)
	}
	target, err := normalizeTarget(spec.Target)
	if err != nil {
		return Rule{}, err
	}
	pattern := strings.TrimSpace(spec.Pattern)
	if pattern == "" || len(pattern) > maxPatternBytes || strings.ContainsAny(pattern, "\x00\r\n") {
		return Rule{}, errors.New("pattern is required, single-line and at most 1024 bytes")
	}
	if _, err := regexp.Compile(pattern); err != nil {
		return Rule{}, fmt.Errorf("pattern is not a valid regular expression: %w", err)
	}
	ttl := spec.TTLHours
	if ttl == 0 {
		ttl = defaultTTLHours
	}
	if ttl < minTTLHours || ttl > maxTTLHours {
		return Rule{}, fmt.Errorf("ttl_hours must be between %d and %d", minTTLHours, maxTTLHours)
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	now = now.UTC()
	ruleID := deterministicRuleID(spec)
	name := slugify("parcelot", spec.VulnerabilityID, spec.PackageName, target)
	logOnly := mode == ModeLogOnly
	action := "pass"
	engineMode := "DetectionOnly"
	if !logOnly {
		action = "deny,status:403"
		engineMode = "On"
	}
	msg := fmt.Sprintf("Parcelot virtual patch %s for %s %s (fixed in %s) - %s", spec.VulnerabilityID, spec.PackageName, spec.InstalledVersion, spec.FixedVersion, mode)
	secLang := fmt.Sprintf("# %s (%d)\n# Temporary mitigation until %s >= %s; expires %s\nSecRuleEngine %s\nSecRule %s \"@rx %s\" \"id:%d,phase:1,%s,log,msg:'%s',tag:'parcelot-mitigation',tag:'%s'\"\n",
		name, ruleID, spec.PackageName, spec.FixedVersion, now.Add(time.Duration(ttl)*time.Hour).Format(time.RFC3339), engineMode,
		target, escapeQuotes(pattern), ruleID, action, escapeQuotes(msg), escapeQuotes(spec.VulnerabilityID))
	annotations := map[string]string{
		"nginx.ingress.kubernetes.io/modsecurity-snippet": secLang,
		"parcelot.dev/mitigation-rule-id":                 strconv.FormatInt(ruleID, 10),
		"parcelot.dev/mitigation-mode":                    mode,
		"parcelot.dev/mitigation-engine":                  engine,
		"parcelot.dev/mitigation-expires-at":              now.Add(time.Duration(ttl) * time.Hour).Format(time.RFC3339),
	}
	if engine == EngineIngressNginx {
		annotations["nginx.ingress.kubernetes.io/enable-modsecurity"] = "true"
	}
	evidence := map[string]any{
		"package_name":      spec.PackageName,
		"ecosystem":         spec.Ecosystem,
		"installed_version": spec.InstalledVersion,
		"fixed_version":     spec.FixedVersion,
		"affected_range":    spec.AffectedRange,
		"recorded_at":       now.Format(time.RFC3339),
		"expiry_basis":      "fixed_version upgrade evidence and expires_at",
	}
	return Rule{
		Schema:             Schema,
		RuleID:             ruleID,
		RuleName:           name,
		VulnerabilityID:    spec.VulnerabilityID,
		PackageName:        spec.PackageName,
		Ecosystem:          spec.Ecosystem,
		InstalledVersion:   spec.InstalledVersion,
		FixedVersion:       spec.FixedVersion,
		AffectedRange:      spec.AffectedRange,
		Engine:             engine,
		Mode:               mode,
		LogOnly:            logOnly,
		Target:             target,
		Pattern:            pattern,
		SecLang:            secLang,
		IngressAnnotations: annotations,
		VersionEvidence:    evidence,
		ExpiresAt:          now.Add(time.Duration(ttl) * time.Hour),
	}, nil
}

func escapeQuotes(s string) string {
	s = strings.ReplaceAll(s, "\\", "\\\\")
	s = strings.ReplaceAll(s, "\"", "\\\"")
	s = strings.ReplaceAll(s, "'", "\\'")
	return s
}

// FixtureRequest is one request evaluated by the positive/negative test
// harness against a generated rule.
type FixtureRequest struct {
	Name    string            `json:"name"`
	Method  string            `json:"method"`
	URI     string            `json:"uri"`
	Body    string            `json:"body,omitempty"`
	Query   map[string]string `json:"query,omitempty"`
	Headers map[string]string `json:"headers,omitempty"`
}

// FixtureResult reports whether a generated rule matches (and, in block mode,
// would block) one fixture request.
type FixtureResult struct {
	Name    string `json:"name"`
	Matched bool   `json:"matched"`
	Blocked bool   `json:"blocked"`
	LogOnly bool   `json:"log_only"`
	Action  string `json:"action"`
}

func targetValue(target string, req FixtureRequest) string {
	switch target {
	case "REQUEST_URI":
		if len(req.Query) == 0 {
			return req.URI
		}
		keys := make([]string, 0, len(req.Query))
		for k := range req.Query {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		parts := make([]string, 0, len(keys))
		for _, k := range keys {
			parts = append(parts, k+"="+req.Query[k])
		}
		sep := "?"
		if strings.Contains(req.URI, "?") {
			sep = "&"
		}
		return req.URI + sep + strings.Join(parts, "&")
	case "ARGS":
		parts := make([]string, 0, len(req.Query))
		for k, v := range req.Query {
			parts = append(parts, k+"="+v)
		}
		sort.Strings(parts)
		return strings.Join(parts, "&")
	case "REQUEST_HEADERS":
		parts := make([]string, 0, len(req.Headers))
		for k, v := range req.Headers {
			parts = append(parts, k+": "+v)
		}
		sort.Strings(parts)
		return strings.Join(parts, "\n")
	case "REQUEST_HEADERS:User-Agent":
		for k, v := range req.Headers {
			if strings.EqualFold(k, "User-Agent") {
				return v
			}
		}
		return ""
	case "REQUEST_BODY":
		return req.Body
	case "REQUEST_METHOD":
		return req.Method
	default:
		return ""
	}
}

// Evaluate matches the generated rule against one fixture request. A match in
// block mode is reported as blocked; a log-only rule matches but never blocks.
func Evaluate(rule Rule, req FixtureRequest) FixtureResult {
	re, err := regexp.Compile(rule.Pattern)
	matched := err == nil && re.MatchString(targetValue(rule.Target, req))
	action := "pass"
	if matched && !rule.LogOnly {
		action = "block"
	}
	return FixtureResult{
		Name:    req.Name,
		Matched: matched,
		Blocked: matched && !rule.LogOnly,
		LogOnly: rule.LogOnly,
		Action:  action,
	}
}

// RunSuite evaluates a rule against a fixture request suite.
func RunSuite(rule Rule, fixtures []FixtureRequest) []FixtureResult {
	out := make([]FixtureResult, 0, len(fixtures))
	for _, req := range fixtures {
		out = append(out, Evaluate(rule, req))
	}
	return out
}

// MarshalJSON is left to the default struct encoding; this guard keeps
// determinism tests explicit by marshaling version evidence keys in order.
func CanonicalRuleJSON(rule Rule) ([]byte, error) {
	clone := rule
	clone.IngressAnnotations = map[string]string{}
	for k, v := range rule.IngressAnnotations {
		clone.IngressAnnotations[k] = v
	}
	clone.VersionEvidence = map[string]any{}
	for k, v := range rule.VersionEvidence {
		clone.VersionEvidence[k] = v
	}
	return json.Marshal(clone)
}

// ShortHash returns a stable short digest used for idempotent rule identity.
func ShortHash(rule Rule) string {
	sum := sha256.Sum256([]byte(rule.SecLang))
	return hex.EncodeToString(sum[:8])
}
