// Package connectors implements a bring-your-own-key (BYO-key) threat-intel
// connector framework. Connectors run only on the control plane with
// tenant-local credentials, keep license/provenance metadata, and store data
// only for the tenant until the connector is disconnected.
package connectors

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/dvorinka/parcelot/internal/egress"
)

const (
	Schema = "parcelot.byo-connector.v1"

	RedistributionTenantLocal = "tenant_local_no_redistribution"
	maxResponseBytes          = 8 << 20
	maxItems                  = 10000
	maxItemBytes              = 512 << 10
	maxIdentifierBytes        = 256
)

// Full field compatibility is kept per provider through flexible field names;
// documented default endpoints are adapter defaults and can be overridden with
// a customer-controlled base_url (for regional or self-hosted endpoints).
type Provider struct {
	Key         string `json:"key"`
	Name        string `json:"name"`
	Description string `json:"description"`
	BaseURL     string `json:"base_url"`
	Path        string `json:"path"`
	AuthStyle   string `json:"auth_style"`
	License     string `json:"license"`
	Attribution string `json:"attribution"`
}

var providers = []Provider{
	{
		Key: "patchstack", Name: "Patchstack Threat Intelligence API",
		Description: "Customer-supplied Patchstack API key; vulnerability advisory records.",
		BaseURL:     "https://api.patchstack.com", Path: "/api/v1/threat-intel", AuthStyle: "bearer",
		License:     "Customer-supplied Patchstack Threat Intelligence API subscription; tenant-local use only",
		Attribution: "Patchstack (https://patchstack.com) Threat Intelligence API",
	},
	{
		Key: "snyk", Name: "Snyk vulnerability feed",
		Description: "Customer-supplied Snyk API token; vulnerability advisory records.",
		BaseURL:     "https://api.snyk.io", Path: "/v1/vulns", AuthStyle: "snyk-token",
		License:     "Customer-supplied Snyk API subscription; tenant-local use only",
		Attribution: "Snyk (https://snyk.io)",
	},
	{
		Key: "socket", Name: "Socket package issue feed",
		Description: "Customer-supplied Socket API token; package issue records.",
		BaseURL:     "https://api.socket.dev", Path: "/v1/package-issues", AuthStyle: "bearer",
		License:     "Customer-supplied Socket API subscription; tenant-local use only",
		Attribution: "Socket (https://socket.dev)",
	},
	{
		Key: "gen", Name: "Gen Digital threat intel feed",
		Description: "Customer-supplied Gen Digital API token; threat advisory records.",
		BaseURL:     "https://api.gendigital.com", Path: "/v1/threat-intel", AuthStyle: "bearer",
		License:     "Customer-supplied Gen Digital threat feed subscription; tenant-local use only",
		Attribution: "Gen Digital (https://www.gendigital.com)",
	},
}

// Providers lists supported BYO-key connectors in stable order.
func Providers() []Provider {
	out := make([]Provider, len(providers))
	copy(out, providers)
	return out
}

// Lookup finds a provider by key.
func Lookup(key string) (Provider, bool) {
	key = strings.ToLower(strings.TrimSpace(key))
	for _, p := range providers {
		if p.Key == key {
			return p, true
		}
	}
	return Provider{}, false
}

// Config is the per-tenant connector configuration passed to Fetch.
type Config struct {
	BaseURL string
	APIKey  string
}

// Item is one normalized tenant-local connector item with raw evidence.
type Item struct {
	ExternalID          string          `json:"external_id"`
	Title               string          `json:"title"`
	Summary             string          `json:"summary"`
	Severity            string          `json:"severity"`
	PackageName         string          `json:"package_name"`
	Ecosystem           string          `json:"ecosystem"`
	Aliases             []string        `json:"aliases"`
	FixedVersions       []string        `json:"fixed_versions"`
	EvidenceURL         string          `json:"evidence_url"`
	License             string          `json:"license"`
	RedistributionClass string          `json:"redistribution_class"`
	Provenance          map[string]any  `json:"provenance"`
	Raw                 json.RawMessage `json:"raw"`
	RawSHA256           string          `json:"raw_sha256"`
}

// Result is one successful connector fetch.
type Result struct {
	Provider   Provider
	BaseURL    string
	FetchedAt  time.Time
	Items      []Item
	License    string
	Provenance map[string]any
}

// ValidateBaseURL validates an optional customer-controlled connector base URL.
// HTTPS is required except for loopback/local hosts; credentials and metadata
// endpoints are refused.
func ValidateBaseURL(raw string) (string, error) {
	trimmed := strings.TrimRight(strings.TrimSpace(raw), "/")
	if trimmed == "" || len(trimmed) > 300 {
		return "", errors.New("base_url must be 1..300 characters")
	}
	parsed, err := url.Parse(trimmed)
	if err != nil || parsed.Hostname() == "" {
		return "", errors.New("base_url must be a valid absolute URL")
	}
	if parsed.User != nil {
		return "", errors.New("base_url must not contain credentials")
	}
	if parsed.RawQuery != "" || parsed.Fragment != "" {
		return "", errors.New("base_url must not contain a query string or fragment")
	}
	scheme := strings.ToLower(parsed.Scheme)
	if scheme != "https" && scheme != "http" {
		return "", errors.New("base_url must use HTTPS (HTTP is allowed only for local hosts)")
	}
	host := strings.ToLower(parsed.Hostname())
	if isCloudMetadataHost(host) {
		return "", errors.New("base_url must not target a cloud metadata endpoint")
	}
	local := egress.IsLocalHost(host)
	if scheme == "http" && !local {
		return "", errors.New("base_url must use HTTPS for non-local hosts")
	}
	return trimmed, nil
}

func isCloudMetadataHost(host string) bool {
	switch host {
	case "169.254.169.254", "metadata.google.internal", "metadata.goog", "100.100.100.200", "fd00:ec2::254":
		return true
	}
	return strings.HasPrefix(host, "169.254.") || strings.HasPrefix(host, "fe80:")
}

// Endpoint resolves the provider endpoint for a config.
func Endpoint(provider Provider, baseURL string) (string, error) {
	base := strings.TrimRight(strings.TrimSpace(baseURL), "/")
	if base == "" {
		base = provider.BaseURL
	}
	if _, err := ValidateBaseURL(base); err != nil {
		return "", err
	}
	return base + provider.Path, nil
}

// BuildRequest builds the bounded provider GET request with provider auth.
// API keys are placed only in request headers and never in URLs or errors.
func BuildRequest(ctx context.Context, provider Provider, cfg Config) (*http.Request, error) {
	endpoint, err := Endpoint(provider, cfg.BaseURL)
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(cfg.APIKey) == "" {
		return nil, errors.New("connector API key is required")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "Parcelot/2 BYO-Connector")
	req.Header.Set("X-Parcelot-Connector", provider.Key)
	switch provider.AuthStyle {
	case "snyk-token":
		req.Header.Set("Authorization", "token "+cfg.APIKey)
	default:
		req.Header.Set("Authorization", "Bearer "+cfg.APIKey)
	}
	return req, nil
}

// Provenance builds the tenant-local provenance label recorded with items.
func Provenance(provider Provider, baseURL string, fetchedAt time.Time) map[string]any {
	if baseURL == "" {
		baseURL = provider.BaseURL
	}
	return map[string]any{
		"provider":             provider.Key,
		"provider_name":        provider.Name,
		"license":              provider.License,
		"attribution":          provider.Attribution,
		"redistribution_class": RedistributionTenantLocal,
		"base_url":             baseURL,
		"fetched_at":           fetchedAt.UTC().Format(time.RFC3339),
		"data_scope":           "tenant_local",
		"source":               "customer-supplied BYO credentials",
	}
}

// Fetch performs one bounded HTTP GET, parses normalized items, and stamps
// license/provenance on every item. Errors never include the API key.
func Fetch(ctx context.Context, provider Provider, cfg Config, client *http.Client, now time.Time) (Result, error) {
	req, err := BuildRequest(ctx, provider, cfg)
	if err != nil {
		return Result{}, err
	}
	if client == nil {
		client = &http.Client{Timeout: 20 * time.Second, Transport: egress.WrapTransport(&http.Transport{Proxy: http.ProxyFromEnvironment})}
	}
	resp, err := client.Do(req)
	if err != nil {
		return Result{}, fmt.Errorf("connector request failed: %s", sanitizeErr(err, cfg.APIKey))
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
		return Result{}, fmt.Errorf("connector upstream returned HTTP %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes+1))
	if err != nil {
		return Result{}, fmt.Errorf("read connector response: %s", sanitizeErr(err, cfg.APIKey))
	}
	if len(body) > maxResponseBytes {
		return Result{}, fmt.Errorf("connector response exceeds %d bytes", maxResponseBytes)
	}
	items, err := Parse(provider.Key, body)
	if err != nil {
		return Result{}, err
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	now = now.UTC()
	base := cfg.BaseURL
	if base == "" {
		base = provider.BaseURL
	}
	prov := Provenance(provider, base, now)
	for i := range items {
		items[i].License = provider.License
		items[i].RedistributionClass = RedistributionTenantLocal
		items[i].Provenance = prov
	}
	return Result{
		Provider: provider, BaseURL: base, FetchedAt: now, Items: items,
		License: provider.License, Provenance: prov,
	}, nil
}

func sanitizeErr(err error, secret string) string {
	msg := err.Error()
	if strings.TrimSpace(secret) != "" {
		msg = strings.ReplaceAll(msg, secret, "[redacted]")
	}
	return msg
}

var envelopeKeys = []string{"items", "data", "vulns", "results", "issues", "advisories", "records"}

// Parse normalizes a provider JSON response into bounded connector items. It
// preserves each record's raw JSON and SHA-256 digest.
func Parse(providerKey string, body []byte) ([]Item, error) {
	provider, ok := Lookup(providerKey)
	if !ok {
		return nil, fmt.Errorf("unsupported connector provider %q", providerKey)
	}
	rawRecords, err := extractRecords(body)
	if err != nil {
		return nil, fmt.Errorf("%s response: %w", provider.Key, err)
	}
	if len(rawRecords) == 0 {
		return nil, fmt.Errorf("%s response contains no items", provider.Key)
	}
	if len(rawRecords) > maxItems {
		return nil, fmt.Errorf("%s response exceeds %d items", provider.Key, maxItems)
	}
	out := make([]Item, 0, len(rawRecords))
	for i, rec := range rawRecords {
		if len(rec) > maxItemBytes {
			return nil, fmt.Errorf("%s item %d exceeds size bound", provider.Key, i)
		}
		var obj map[string]any
		if err := json.Unmarshal(rec, &obj); err != nil {
			return nil, fmt.Errorf("%s item %d is not a JSON object: %w", provider.Key, i, err)
		}
		id := firstString(obj, "external_id", "id", "vuln_id", "issue_id", "advisory_id", "cve", "identifier")
		if id == "" || len(id) > maxIdentifierBytes || strings.ContainsAny(id, "\x00\r\n") {
			return nil, fmt.Errorf("%s item %d has no bounded external identifier", provider.Key, i)
		}
		aliases := stringList(obj, "aliases", "identifiers", "cves", "ids")
		if cve := firstString(obj, "cve", "cve_id"); cve != "" && !containsString(aliases, cve) && cve != id {
			aliases = append(aliases, cve)
		}
		encodeRaw, err := json.Marshal(obj)
		if err != nil {
			return nil, err
		}
		sum := sha256.Sum256(encodeRaw)
		out = append(out, Item{
			ExternalID:    id,
			Title:         firstString(obj, "title", "name", "headline", "summary"),
			Summary:       firstString(obj, "description", "details", "overview"),
			Severity:      normalizeSeverity(firstString(obj, "severity", "risk", "level", "priority")),
			PackageName:   firstString(obj, "package_name", "package", "product", "slug", "module", "plugin"),
			Ecosystem:     normalizeEcosystem(firstString(obj, "ecosystem", "package_manager", "type")),
			Aliases:       aliases,
			FixedVersions: stringList(obj, "fixed_versions", "fixed_in", "patched_versions", "fix_versions"),
			EvidenceURL:   firstString(obj, "evidence_url", "url", "link", "advisory_url", "permalink"),
			Raw:           encodeRaw,
			RawSHA256:     hex.EncodeToString(sum[:]),
		})
	}
	return out, nil
}

func extractRecords(body []byte) ([]json.RawMessage, error) {
	var top any
	dec := json.NewDecoder(strings.NewReader(string(body)))
	dec.UseNumber()
	if err := dec.Decode(&top); err != nil {
		return nil, fmt.Errorf("decode JSON: %w", err)
	}
	if arr, ok := top.([]any); ok {
		return marshalRecords(arr), nil
	}
	obj, ok := top.(map[string]any)
	if !ok {
		return nil, errors.New("top-level JSON must be an array or object")
	}
	for _, key := range envelopeKeys {
		if arr, ok := obj[key].([]any); ok {
			return marshalRecords(arr), nil
		}
		if nested, ok := obj[key].(map[string]any); ok {
			for _, inner := range envelopeKeys {
				if arr, ok := nested[inner].([]any); ok {
					return marshalRecords(arr), nil
				}
			}
		}
	}
	return nil, errors.New("response has no supported item array")
}

func marshalRecords(items []any) []json.RawMessage {
	out := make([]json.RawMessage, 0, len(items))
	for _, item := range items {
		raw, err := json.Marshal(item)
		if err != nil {
			continue
		}
		out = append(out, raw)
	}
	return out
}

func firstString(obj map[string]any, keys ...string) string {
	for _, key := range keys {
		switch v := obj[key].(type) {
		case string:
			if trimmed := strings.TrimSpace(v); trimmed != "" {
				return boundString(trimmed)
			}
		case []any:
			for _, item := range v {
				if s, ok := item.(string); ok && strings.TrimSpace(s) != "" {
					return boundString(strings.TrimSpace(s))
				}
			}
		}
	}
	return ""
}

func boundString(s string) string {
	s = strings.ToValidUTF8(s, "")
	if len(s) > 4096 {
		s = s[:4096]
	}
	return strings.TrimSpace(s)
}

func stringList(obj map[string]any, keys ...string) []string {
	out := []string{}
	add := func(s string) {
		s = boundString(s)
		if s != "" && len(s) <= maxIdentifierBytes && !containsString(out, s) {
			out = append(out, s)
		}
	}
	for _, key := range keys {
		switch v := obj[key].(type) {
		case string:
			add(v)
		case []any:
			for _, item := range v {
				if s, ok := item.(string); ok {
					add(s)
				}
			}
		}
	}
	return out
}

func containsString(list []string, want string) bool {
	for _, item := range list {
		if item == want {
			return true
		}
	}
	return false
}

func normalizeSeverity(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "critical", "crit":
		return "critical"
	case "high", "important":
		return "high"
	case "medium", "moderate":
		return "medium"
	case "low", "minor":
		return "low"
	default:
		return "unknown"
	}
}

func normalizeEcosystem(raw string) string {
	e := strings.ToLower(strings.TrimSpace(raw))
	switch e {
	case "npm", "pypi", "maven", "nuget", "rubygems", "packagist", "composer", "go", "cargo", "pub", "hex", "swift", "wordpress":
		if e == "composer" {
			return "packagist"
		}
		return e
	default:
		return e
	}
}
