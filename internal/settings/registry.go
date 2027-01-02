// Package settings defines Parcelot's typed runtime settings registry, the
// persisted-override resolver and the atomic managed ENV writeback contract.
package settings

import (
	"encoding/json"
	"fmt"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/dvorinka/parcelot/internal/egress"
)

const (
	TypeString   = "string"
	TypeBool     = "bool"
	TypeInt      = "int"
	TypeFloat    = "float"
	TypeDuration = "duration"
	TypeJSON     = "json"
	TypeCSV      = "csv"
	TypeURL      = "url"

	SourceAppOverride = "app_override"
	SourceEnvironment = "environment"
	SourceDefault     = "default"
)

// Entry is one typed runtime setting. ENV is the env variable consumed by
// internal/config; Key is the stable API/CLI/MCP identifier.
type Entry struct {
	Key             string `json:"key"`
	Env             string `json:"env"`
	Type            string `json:"type"`
	Default         string `json:"default"`
	Secret          bool   `json:"secret"`
	Scope           string `json:"scope"`
	HotReloadable   bool   `json:"hot_reloadable"`
	RestartRequired bool   `json:"restart_required"`
	BootstrapOnly   bool   `json:"bootstrap_only"`
}

// BootstrapEnvs are configuration values needed before the database or key
// store exists. They stay ENV-only and are never written by settings sync.
var BootstrapEnvs = map[string]bool{
	"PARCELOT_ENV":                true,
	"PARCELOT_HTTP_ADDR":          true,
	"PARCELOT_DATABASE_URL":       true,
	"PARCELOT_SECRET_KEY":         true,
	"PARCELOT_WEB_DIR":            true,
	"PARCELOT_BOOTSTRAP_EMAIL":    true,
	"PARCELOT_BOOTSTRAP_PASSWORD": true,
	"PARCELOT_BOOTSTRAP_ORG":      true,
	"PARCELOT_ENV_FILE":           true,
	"PARCELOT_WORKERS_ENV_FILE":   true,
}

// KeyForEnv derives the stable key from an env variable name.
func KeyForEnv(env string) string {
	trimmed := strings.TrimPrefix(env, "PARCELOT_")
	trimmed = strings.ToLower(trimmed)
	trimmed = strings.ReplaceAll(trimmed, "_", ".")
	return strings.Trim(trimmed, ".")
}

type entryOpt func(*Entry)

func secretEntry() entryOpt { return func(e *Entry) { e.Secret = true } }
func hotEntry() entryOpt    { return func(e *Entry) { e.HotReloadable = true } }
func bootstrapEntry() entryOpt {
	return func(e *Entry) { e.BootstrapOnly = true; e.HotReloadable = false }
}

// registrySpecs maps every non-bootstrap config env to its type/default and
// flags. Adding a setting is a one-place change here plus tests.
type spec struct {
	env  string
	typ  string
	def  string
	opts []entryOpt
}

var specs = []spec{
	// Bootstrap-only values (shown read-only in settings surfaces).
	{"PARCELOT_ENV", TypeString, "development", []entryOpt{bootstrapEntry()}},
	{"PARCELOT_HTTP_ADDR", TypeString, ":18080", []entryOpt{bootstrapEntry()}},
	{"PARCELOT_DATABASE_URL", TypeString, "postgres://parcelot:parcelot@localhost:15432/parcelot?sslmode=disable", []entryOpt{bootstrapEntry(), secretEntry()}},
	{"PARCELOT_SECRET_KEY", TypeString, "", []entryOpt{bootstrapEntry(), secretEntry()}},
	{"PARCELOT_WEB_DIR", TypeString, "", []entryOpt{bootstrapEntry()}},
	{"PARCELOT_BOOTSTRAP_EMAIL", TypeString, "admin@parcelot.local", []entryOpt{bootstrapEntry()}},
	{"PARCELOT_BOOTSTRAP_PASSWORD", TypeString, "", []entryOpt{bootstrapEntry(), secretEntry()}},
	{"PARCELOT_BOOTSTRAP_ORG", TypeString, "parcelot", []entryOpt{bootstrapEntry()}},
	{"PARCELOT_ENV_FILE", TypeString, "/etc/parcelot/api.env", []entryOpt{bootstrapEntry()}},
	{"PARCELOT_WORKERS_ENV_FILE", TypeString, "", []entryOpt{bootstrapEntry()}},

	// Base identity/origin.
	{"PARCELOT_PUBLIC_URL", TypeURL, "http://localhost:18080", nil},
	{"PARCELOT_LANDING_URL", TypeURL, "", nil},
	{"PARCELOT_ALLOWED_ORIGINS", TypeCSV, "http://localhost:5173,http://localhost:18080", nil},
	{"PARCELOT_SESSION_TTL", TypeDuration, "336h", nil},
	{"PARCELOT_JOB_POLL_INTERVAL", TypeDuration, "2s", nil},
	{"PARCELOT_SIEM_FLUSH_INTERVAL", TypeDuration, "5m", nil},
	{"PARCELOT_MANIFEST_MAX_BYTES", TypeInt, "4194304", nil},
	{"PARCELOT_DB_MAX_CONNS", TypeInt, "16", nil},
	{"PARCELOT_INSTANCE_ID", TypeString, "", nil},
	{"PARCELOT_REGION", TypeString, "", nil},

	// Repository providers/OAuth.
	{"PARCELOT_GITHUB_API_URL", TypeURL, "https://api.github.com", nil},
	{"PARCELOT_GITLAB_URL", TypeURL, "https://gitlab.com", nil},
	{"PARCELOT_GITLAB_CLIENT_ID", TypeString, "", nil},
	{"PARCELOT_GITLAB_CLIENT_SECRET", TypeString, "", []entryOpt{secretEntry()}},
	{"PARCELOT_GITEA_URL", TypeURL, "", nil},
	{"PARCELOT_GITEA_CLIENT_ID", TypeString, "", nil},
	{"PARCELOT_GITEA_CLIENT_SECRET", TypeString, "", []entryOpt{secretEntry()}},
	{"PARCELOT_FORGEJO_URL", TypeURL, "", nil},
	{"PARCELOT_FORGEJO_CLIENT_ID", TypeString, "", nil},
	{"PARCELOT_FORGEJO_CLIENT_SECRET", TypeString, "", []entryOpt{secretEntry()}},

	// Artifact storage (local or S3-compatible object store).
	{"PARCELOT_ARTIFACT_STORAGE", TypeString, "control-plane", nil},
	{"PARCELOT_ARTIFACT_DIR", TypeString, "./data/artifacts", nil},
	{"PARCELOT_ARTIFACT_S3_ENDPOINT", TypeURL, "", nil},
	{"PARCELOT_ARTIFACT_S3_BUCKET", TypeString, "", nil},
	{"PARCELOT_ARTIFACT_S3_REGION", TypeString, "us-east-1", nil},
	{"PARCELOT_ARTIFACT_S3_ACCESS_KEY_ID", TypeString, "", nil},
	{"PARCELOT_ARTIFACT_S3_SECRET_ACCESS_KEY", TypeString, "", []entryOpt{secretEntry()}},
	{"PARCELOT_ARTIFACT_S3_SESSION_TOKEN", TypeString, "", []entryOpt{secretEntry()}},
	{"PARCELOT_ARTIFACT_S3_KEY_PREFIX", TypeString, "", nil},
	{"PARCELOT_ARTIFACT_S3_PATH_STYLE", TypeBool, "true", nil},
	{"PARCELOT_ARTIFACT_S3_ALLOW_INSECURE_HTTP", TypeBool, "false", nil},
	{"PARCELOT_ARTIFACT_S3_REQUEST_TIMEOUT", TypeDuration, "30s", nil},

	// Vulnerability intelligence mirrors.
	{"PARCELOT_INTEL_KEV_URL", TypeURL, "", nil},
	{"PARCELOT_INTEL_EPSS_URL", TypeURL, "", nil},
	{"PARCELOT_INTEL_OSV_URL", TypeURL, "", nil},
	{"PARCELOT_INTEL_GHSA_URL", TypeURL, "", nil},
	{"PARCELOT_INTEL_GHSA_TOKEN", TypeString, "", []entryOpt{secretEntry()}},
	{"PARCELOT_INTEL_NVD_URL", TypeURL, "", nil},
	{"PARCELOT_INTEL_NVD_API_KEY", TypeString, "", []entryOpt{secretEntry()}},
	{"PARCELOT_INTEL_RUSTSEC_URL", TypeURL, "", nil},
	{"PARCELOT_INTEL_GOVULNDB_URL", TypeURL, "", nil},
	{"PARCELOT_INTEL_OPENSSF_MALICIOUS_URL", TypeURL, "", nil},
	{"PARCELOT_INTEL_PYPA_URL", TypeURL, "", nil},
	{"PARCELOT_INTEL_VULNRICHMENT_URL", TypeURL, "", nil},
	{"PARCELOT_INTEL_OSV_NPM_URL", TypeURL, "", nil},
	{"PARCELOT_INTEL_OSV_MAVEN_URL", TypeURL, "", nil},
	{"PARCELOT_INTEL_OSV_RUBYGEMS_URL", TypeURL, "", nil},
	{"PARCELOT_INTEL_OSV_NUGET_URL", TypeURL, "", nil},
	{"PARCELOT_INTEL_OSV_COMPOSER_URL", TypeURL, "", nil},
	{"PARCELOT_INTEL_OSV_PUB_URL", TypeURL, "", nil},
	{"PARCELOT_INTEL_RESEARCH_URL", TypeURL, "", nil},
	{"PARCELOT_INTEL_RESEARCH_TOKEN", TypeString, "", []entryOpt{secretEntry()}},
	{"PARCELOT_INTEL_CSAF_PROVIDERS", TypeJSON, "", nil},
	{"PARCELOT_INTEL_NEWS_FEEDS", TypeJSON, "", nil},
	{"PARCELOT_AUTO_SYNC_INTELLIGENCE", TypeBool, "false", []entryOpt{hotEntry(), secretEntryNoOp()}},
	{"PARCELOT_OSV_URL", TypeURL, "https://api.osv.dev", nil},
	{"PARCELOT_OSV_MIRROR_URL", TypeString, "", nil},
	{"PARCELOT_OSV_MIRROR_ECOSYSTEMS", TypeCSV, "", nil},
	{"PARCELOT_OSV_MIRROR_INTERVAL", TypeDuration, "1h", nil},
	{"PARCELOT_OSV_MIRROR_FULL_REFRESH", TypeDuration, "168h", nil},

	// Package registry mirrors and sovereignty.
	{"PARCELOT_NPM_REGISTRY_URL", TypeURL, "https://registry.npmjs.org", nil},
	{"PARCELOT_PYPI_URL", TypeURL, "https://pypi.org", nil},
	{"PARCELOT_GO_PROXY_URL", TypeURL, "https://proxy.golang.org", nil},
	{"PARCELOT_CRATES_IO_URL", TypeURL, "https://crates.io", nil},
	{"PARCELOT_RUBYGEMS_URL", TypeURL, "https://rubygems.org", nil},
	{"PARCELOT_PACKAGIST_URL", TypeURL, "https://repo.packagist.org", nil},
	{"PARCELOT_NUGET_URL", TypeURL, "https://api.nuget.org", nil},
	{"PARCELOT_PUB_URL", TypeURL, "https://pub.dev", nil},
	{"PARCELOT_MAVEN_URL", TypeURL, "https://search.maven.org", nil},
	{"PARCELOT_EOL_API_URL", TypeURL, "https://endoflife.date", nil},
	{"PARCELOT_OFFLINE_MODE", TypeBool, "false", []entryOpt{hotEntry()}},
	{"PARCELOT_CRYPTO_POLICY", TypeString, "hybrid_preferred", []entryOpt{hotEntry()}},
	{"PARCELOT_RETENTION_DAYS", TypeInt, "365", []entryOpt{hotEntry()}},
	{"PARCELOT_SECURITY_CONTACT", TypeString, "", []entryOpt{hotEntry()}},

	// Metrics, tracing, error reporting.
	{"PARCELOT_METRICS_TOKEN", TypeString, "", []entryOpt{secretEntry()}},
	{"PARCELOT_LOW_RESOURCE", TypeBool, "false", nil},
	{"PARCELOT_JOB_CONCURRENCY", TypeInt, "2", nil},
	{"PARCELOT_JOB_LEASE_TTL", TypeDuration, "2m", nil},
	{"PARCELOT_SCHEDULER_LEASE_TTL", TypeDuration, "15s", nil},
	{"PARCELOT_WORKER_STALE_AFTER", TypeDuration, "90s", nil},
	{"PARCELOT_AI_PRICES", TypeJSON, "[]", nil},
	{"PARCELOT_MODULE_TRUSTED_KEYS", TypeString, "", nil},
	{"OTEL_SERVICE_NAME", TypeString, "parcelot-api", nil},
	{"OTEL_EXPORTER_OTLP_ENDPOINT", TypeURL, "", nil},
	{"OTEL_EXPORTER_OTLP_TRACES_ENDPOINT", TypeURL, "", nil},
	{"OTEL_EXPORTER_OTLP_PROTOCOL", TypeString, "http/protobuf", nil},
	{"OTEL_EXPORTER_OTLP_HEADERS", TypeString, "", []entryOpt{secretEntry()}},
	{"OTEL_TRACES_SAMPLER_ARG", TypeFloat, "", nil},
	{"PARCELOT_OTEL_SAMPLE_RATIO", TypeFloat, "1.0", nil},
	{"PARCELOT_OTEL_FLUSH_INTERVAL", TypeDuration, "5s", nil},
	{"SENTRY_DSN", TypeURL, "", []entryOpt{secretEntry()}},
	{"PARCELOT_SENTRY_CONNECT_ORIGIN", TypeString, "", nil},
}

func secretEntryNoOp() entryOpt { return func(e *Entry) {} }

var (
	entries []Entry
	byKey   map[string]Entry
	byEnv   map[string]Entry
)

func init() {
	seenKey := map[string]bool{}
	seenEnv := map[string]bool{}
	entries = make([]Entry, 0, len(specs))
	byKey = make(map[string]Entry, len(specs))
	byEnv = make(map[string]Entry, len(specs))
	for _, sp := range specs {
		if seenEnv[sp.env] {
			panic("duplicate settings env spec: " + sp.env)
		}
		key := KeyForEnv(sp.env)
		if seenKey[key] {
			panic("duplicate settings key spec: " + key)
		}
		seenEnv[sp.env] = true
		seenKey[key] = true
		e := Entry{
			Key: key, Env: sp.env, Type: sp.typ, Default: sp.def, Scope: "instance",
			BootstrapOnly: BootstrapEnvs[sp.env],
		}
		if e.BootstrapOnly {
			e.RestartRequired = false
			e.HotReloadable = false
		}
		for _, opt := range sp.opts {
			opt(&e)
		}
		if e.BootstrapOnly {
			e.RestartRequired = false
			e.HotReloadable = false
		} else if !e.HotReloadable {
			e.RestartRequired = true
		}
		entries = append(entries, e)
		byKey[e.Key] = e
		byEnv[e.Env] = e
	}
}

// Entries returns registry metadata in declaration order.
func Entries() []Entry {
	out := make([]Entry, len(entries))
	copy(out, entries)
	for i := range out {
		if out[i].Secret {
			out[i].Default = ""
		}
	}
	return out
}

// Lookup finds a setting by key.
func Lookup(key string) (Entry, bool) {
	e, ok := byKey[strings.TrimSpace(key)]
	return e, ok
}

// LookupEnv finds a setting by env variable name.
func LookupEnv(env string) (Entry, bool) {
	e, ok := byEnv[env]
	return e, ok
}

// BootstrapKeys returns the env names excluded from settings writes.
func BootstrapKeys() []string {
	return []string{
		"PARCELOT_ENV", "PARCELOT_HTTP_ADDR", "PARCELOT_DATABASE_URL", "PARCELOT_SECRET_KEY",
		"PARCELOT_WEB_DIR", "PARCELOT_BOOTSTRAP_EMAIL", "PARCELOT_BOOTSTRAP_PASSWORD",
		"PARCELOT_BOOTSTRAP_ORG", "PARCELOT_ENV_FILE", "PARCELOT_WORKERS_ENV_FILE",
	}
}

var boolPattern = regexp.MustCompile(`^(true|false|1|0|t|f|TRUE|FALSE|T|F)$`)

// Validate checks a value against the entry's declared type and basic safety
// rules. It never returns or logs secret values.
func Validate(entry Entry, value string) error {
	if len(value) > 16<<10 {
		return fmt.Errorf("%s value exceeds 16 KiB", entry.Key)
	}
	if strings.ContainsAny(value, "\x00\r\n") {
		return fmt.Errorf("%s value contains a control character", entry.Key)
	}
	switch entry.Type {
	case TypeString, TypeCSV:
		return nil
	case TypeBool:
		if !boolPattern.MatchString(strings.TrimSpace(value)) {
			return fmt.Errorf("%s must be a boolean", entry.Key)
		}
	case TypeInt:
		if _, err := strconv.Atoi(strings.TrimSpace(value)); err != nil {
			return fmt.Errorf("%s must be an integer", entry.Key)
		}
	case TypeFloat:
		if _, err := strconv.ParseFloat(strings.TrimSpace(value), 64); err != nil {
			return fmt.Errorf("%s must be a number", entry.Key)
		}
	case TypeDuration:
		if _, err := time.ParseDuration(strings.TrimSpace(value)); err != nil {
			return fmt.Errorf("%s must be a duration", entry.Key)
		}
	case TypeJSON:
		if strings.TrimSpace(value) == "" || !json.Valid([]byte(value)) {
			return fmt.Errorf("%s must be valid JSON", entry.Key)
		}
	case TypeURL:
		if strings.TrimSpace(value) == "" {
			return nil
		}
		u, err := url.Parse(strings.TrimSpace(value))
		if err != nil || u.Hostname() == "" || (u.Scheme != "http" && u.Scheme != "https") {
			return fmt.Errorf("%s must be an http(s) URL", entry.Key)
		}
		if u.User != nil || u.RawQuery != "" || u.Fragment != "" {
			return fmt.Errorf("%s must not contain credentials, query or fragment", entry.Key)
		}
		if u.Scheme == "http" && !egress.IsLocalHost(u.Hostname()) {
			return fmt.Errorf("%s must use https unless the host is local", entry.Key)
		}
	default:
		return fmt.Errorf("%s has unsupported type %q", entry.Key, entry.Type)
	}
	return nil
}

// EffectiveEntry is one runtime setting resolved for the API/UI/CLI.
type EffectiveEntry struct {
	Key             string `json:"key"`
	Env             string `json:"env"`
	Type            string `json:"type"`
	Secret          bool   `json:"secret"`
	HasValue        bool   `json:"has_value"`
	Value           string `json:"value,omitempty"`
	Source          string `json:"source"`
	Scope           string `json:"scope"`
	HotReloadable   bool   `json:"hot_reloadable"`
	RestartRequired bool   `json:"restart_required"`
	BootstrapOnly   bool   `json:"bootstrap_only"`
	Default         string `json:"default,omitempty"`
}

// Resolve computes effective values with precedence persisted override > ENV >
// default. Secrets never place their value in the output, only HasValue.
func Resolve(env map[string]string, overrides map[string]string) []EffectiveEntry {
	out := make([]EffectiveEntry, 0, len(entries))
	for _, e := range entries {
		item := EffectiveEntry{
			Key: e.Key, Env: e.Env, Type: e.Type, Secret: e.Secret, Scope: e.Scope,
			HotReloadable: e.HotReloadable, RestartRequired: e.RestartRequired,
			BootstrapOnly: e.BootstrapOnly,
		}
		if !e.Secret {
			item.Default = e.Default
		}
		switch {
		case overrides[e.Key] != "":
			item.Source = SourceAppOverride
			item.HasValue = true
			if !e.Secret {
				item.Value = overrides[e.Key]
			}
		case env[e.Env] != "":
			item.Source = SourceEnvironment
			item.HasValue = true
			if !e.Secret {
				item.Value = env[e.Env]
			}
		default:
			item.Source = SourceDefault
			item.HasValue = e.Default != ""
			if !e.Secret {
				item.Value = e.Default
			}
		}
		out = append(out, item)
	}
	return out
}

// EffectiveValue returns the resolved plaintext value for one entry, used
// internally when applying overrides to config.
func EffectiveValue(entry Entry, env map[string]string, overrides map[string]string) string {
	if entry.BootstrapOnly {
		if v := env[entry.Env]; v != "" {
			return v
		}
		return entry.Default
	}
	if v := overrides[entry.Key]; v != "" {
		return v
	}
	if v := env[entry.Env]; v != "" {
		return v
	}
	return entry.Default
}

// IsValidationError helps callers distinguish validation failures.
func IsValidationError(err error) bool {
	return err != nil && (strings.Contains(err.Error(), " must be ") || strings.Contains(err.Error(), "unsupported type"))
}
