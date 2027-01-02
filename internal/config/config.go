// Package config loads Parcelot runtime configuration from the environment.
package config

import (
	"fmt"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"

	"github.com/dvorinka/parcelot/internal/ai"
	"github.com/dvorinka/parcelot/internal/egress"
	"github.com/dvorinka/parcelot/internal/intel"
	"github.com/dvorinka/parcelot/internal/module"
	"github.com/dvorinka/parcelot/internal/osvmirror"
)

const (
	devDefaultSecretKey         = "01234567890123456789012345678901"
	devDefaultBootstrapPassword = "parcelot-admin-password"
)

var (
	s3RegionPattern   = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}$`)
	s3BucketPattern   = regexp.MustCompile(`^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$`)
	instanceIDPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{1,95}$`)
)

// Config is the control-plane configuration.
type Config struct {
	AIPrices                    []ai.Pricing
	ModuleTrustedKeys           string
	Env                         string
	EnvFile                     string
	WorkersEnvFile              string
	HTTPAddr                    string
	DatabaseURL                 string
	DBMaxConns                  int
	SecretKey                   []byte
	BootstrapEmail              string
	BootstrapPass               string
	BootstrapOrg                string
	PublicBaseURL               string
	LandingURL                  string
	AllowedOrigins              []string
	GitHubAPIURL                string
	GitLabBaseURL               string
	GitLabClientID              string
	GitLabClientSecret          string
	GiteaBaseURL                string
	GiteaClientID               string
	GiteaClientSecret           string
	ForgejoBaseURL              string
	ForgejoClientID             string
	ForgejoClientSecret         string
	SessionTTL                  time.Duration
	JobPollInterval             time.Duration
	SIEMFlushInterval           time.Duration
	WebDir                      string
	ManifestMaxBytes            int64
	ArtifactStorage             string
	ArtifactDir                 string
	ArtifactS3Endpoint          string
	ArtifactS3Bucket            string
	ArtifactS3Region            string
	ArtifactS3AccessKeyID       string
	ArtifactS3SecretAccessKey   string
	ArtifactS3SessionToken      string
	ArtifactS3KeyPrefix         string
	ArtifactS3PathStyle         bool
	ArtifactS3AllowInsecureHTTP bool
	ArtifactS3Timeout           time.Duration
	IntelKEVURL                 string
	IntelEPSSURL                string
	IntelOSVURL                 string
	IntelGHSAURL                string
	IntelGHSAToken              string
	IntelNVDURL                 string
	IntelNVDAPIKey              string
	IntelRustSecURL             string
	IntelGoVulnDBURL            string
	IntelOpenSSFMaliciousURL    string
	IntelPyPAURL                string
	IntelVulnrichmentURL        string
	IntelOSVNPMURL              string
	IntelOSVMavenURL            string
	IntelOSVRubyGemsURL         string
	IntelOSVNuGetURL            string
	IntelOSVComposerURL         string
	IntelOSVPubURL              string
	IntelCSAFProviders          []intel.SourceDefinition
	IntelNewsFeeds              []intel.SourceDefinition
	IntelResearchURL            string
	IntelResearchToken          string
	OSVBaseURL                  string
	OSVMirrorURL                string
	OSVMirrorEcosystems         []string
	OSVMirrorInterval           time.Duration
	OSVMirrorFullRefresh        time.Duration
	AutoSyncIntelligence        bool
	OfflineMode                 bool
	CryptoPolicy                string
	RetentionDays               int
	SecurityContact             string
	NPMRegistryURL              string
	PyPIURL                     string
	GoProxyURL                  string
	CratesIOURL                 string
	RubyGemsURL                 string
	PackagistURL                string
	NuGetURL                    string
	PubURL                      string
	MavenURL                    string
	EOLAPIURL                   string
	MetricsToken                string
	InstanceID                  string
	Region                      string
	JobConcurrency              int
	LowResource                 bool
	JobLeaseTTL                 time.Duration
	SchedulerLeaseTTL           time.Duration
	WorkerStaleAfter            time.Duration
	OTELServiceName             string
	OTELEndpoint                string
	OTELTracesEndpoint          string
	OTELProtocol                string
	OTELHeaders                 string
	OTELSampleRatio             float64
	OTELFlushInterval           time.Duration
	SentryDSN                   string
	SentryConnectOrigin         string
}

var (
	overrideMu       sync.Mutex
	runtimeOverrides map[string]string // env name -> effective value
)

// Load reads Parcelot's environment, applies safe defaults for development,
// and enforces fail-closed production validation.
func Load() (*Config, error) {
	return load()
}

// LoadWithOverrides loads configuration with persisted runtime overrides taking
// precedence over ENV and defaults. The overrides map is keyed by ENV variable
// name (for example PARCELOT_INTEL_GHSA_TOKEN). An explicit empty value
// suppresses the ENV variable for this load. It is safe for startup and tests.
func LoadWithOverrides(overrides map[string]string) (*Config, error) {
	overrideMu.Lock()
	previous := runtimeOverrides
	runtimeOverrides = overrides
	overrideMu.Unlock()
	defer func() {
		overrideMu.Lock()
		runtimeOverrides = previous
		overrideMu.Unlock()
	}()
	return load()
}

func load() (*Config, error) {
	cfg := newDefaults()
	prices, err := ai.ParsePrices(os.Getenv("PARCELOT_AI_PRICES"))
	if err != nil {
		return nil, err
	}
	cfg.AIPrices = prices
	cfg.ModuleTrustedKeys = envString("PARCELOT_MODULE_TRUSTED_KEYS", "")
	if _, err := module.ParseTrustedKeys(cfg.ModuleTrustedKeys); err != nil {
		return nil, fmt.Errorf("PARCELOT_MODULE_TRUSTED_KEYS: %w", err)
	}
	if err := applyConnectionSettings(cfg); err != nil {
		return nil, err
	}
	applyArtifactSettings(cfg)
	if err := applyObservabilitySettings(cfg); err != nil {
		return nil, err
	}
	if err := validateSecretsAndOrigins(cfg); err != nil {
		return nil, err
	}
	if err := applyStorageOverrides(cfg); err != nil {
		return nil, err
	}
	if err := validateArtifactSettings(cfg); err != nil {
		return nil, err
	}
	if err := validateSchedulingSettings(cfg); err != nil {
		return nil, err
	}
	if err := loadSovereignSettings(cfg); err != nil {
		return nil, err
	}
	if err := applyOSVMirrorSettings(cfg); err != nil {
		return nil, err
	}
	cryptoPolicy, err := egress.ParseCryptoPolicy(getenv("PARCELOT_CRYPTO_POLICY"))
	if err != nil {
		return nil, fmt.Errorf("PARCELOT_CRYPTO_POLICY: %w", err)
	}
	cfg.CryptoPolicy = cryptoPolicy
	_ = egress.SetCryptoPolicy(cryptoPolicy)
	cfg.RetentionDays = envInt("PARCELOT_RETENTION_DAYS", 365)
	if cfg.RetentionDays < 0 {
		cfg.RetentionDays = 0
	}
	cfg.SecurityContact = envTrimmed("PARCELOT_SECURITY_CONTACT", "")
	return cfg, nil
}

func newDefaults() *Config {
	envName := envString("PARCELOT_ENV", "development")
	production := envName == "production"
	return &Config{
		Env:                  envName,
		EnvFile:              envString("PARCELOT_ENV_FILE", "/etc/parcelot/api.env"),
		WorkersEnvFile:       envString("PARCELOT_WORKERS_ENV_FILE", ""),
		HTTPAddr:             envString("PARCELOT_HTTP_ADDR", ":18080"),
		DatabaseURL:          envString("PARCELOT_DATABASE_URL", "postgres://parcelot:parcelot@localhost:15432/parcelot?sslmode=disable"),
		DBMaxConns:           clampDBMaxConns(envInt("PARCELOT_DB_MAX_CONNS", 16)),
		SecretKey:            []byte(envString("PARCELOT_SECRET_KEY", "")),
		BootstrapEmail:       envString("PARCELOT_BOOTSTRAP_EMAIL", "admin@parcelot.local"),
		BootstrapPass:        envString("PARCELOT_BOOTSTRAP_PASSWORD", devDefaultBootstrapPassword),
		BootstrapOrg:         envString("PARCELOT_BOOTSTRAP_ORG", "parcelot"),
		PublicBaseURL:        strings.TrimRight(envString("PARCELOT_PUBLIC_URL", "http://localhost:18080"), "/"),
		LandingURL:           strings.TrimRight(envString("PARCELOT_LANDING_URL", ""), "/"),
		AllowedOrigins:       splitCSV(envString("PARCELOT_ALLOWED_ORIGINS", "http://localhost:5173,http://localhost:18080")),
		SessionTTL:           envDuration("PARCELOT_SESSION_TTL", 14*24*time.Hour),
		JobPollInterval:      envDuration("PARCELOT_JOB_POLL_INTERVAL", 2*time.Second),
		SIEMFlushInterval:    envDuration("PARCELOT_SIEM_FLUSH_INTERVAL", 5*time.Minute),
		WebDir:               envString("PARCELOT_WEB_DIR", ""),
		ManifestMaxBytes:     int64(envInt("PARCELOT_MANIFEST_MAX_BYTES", 4*1024*1024)),
		ArtifactS3Region:     envTrimmed("PARCELOT_ARTIFACT_S3_REGION", "us-east-1"),
		ArtifactS3PathStyle:  true,
		ArtifactS3Timeout:    30 * time.Second,
		OSVBaseURL:           strings.TrimRight(envTrimmed("PARCELOT_OSV_URL", "https://api.osv.dev"), "/"),
		AutoSyncIntelligence: production,
		MetricsToken:         envString("PARCELOT_METRICS_TOKEN", ""),
		InstanceID:           strings.TrimSpace(envString("PARCELOT_INSTANCE_ID", defaultInstanceID())),
		Region:               strings.ToLower(envTrimmed("PARCELOT_REGION", "")),
		JobConcurrency:       2,
		JobLeaseTTL:          2 * time.Minute,
		SchedulerLeaseTTL:    15 * time.Second,
		WorkerStaleAfter:     90 * time.Second,
		OTELServiceName:      envString("OTEL_SERVICE_NAME", "parcelot-api"),
		OTELEndpoint:         envString("OTEL_EXPORTER_OTLP_ENDPOINT", ""),
		OTELTracesEndpoint:   envString("OTEL_EXPORTER_OTLP_TRACES_ENDPOINT", ""),
		OTELProtocol:         envTrimmedLower("OTEL_EXPORTER_OTLP_PROTOCOL", "http/protobuf"),
		OTELHeaders:          envString("OTEL_EXPORTER_OTLP_HEADERS", ""),
		OTELSampleRatio:      1.0,
		OTELFlushInterval:    envDuration("PARCELOT_OTEL_FLUSH_INTERVAL", 5*time.Second),
		SentryDSN:            envTrimmed("SENTRY_DSN", ""),
		SentryConnectOrigin:  envTrimmed("PARCELOT_SENTRY_CONNECT_ORIGIN", ""),
		CryptoPolicy:         egress.CryptoPolicyHybridPreferred,
		RetentionDays:        365,
	}
}

func applyConnectionSettings(cfg *Config) error {
	cfg.GitHubAPIURL = envString("PARCELOT_GITHUB_API_URL", "https://api.github.com")
	cfg.GitLabBaseURL = envTrimmedRight("PARCELOT_GITLAB_URL", "https://gitlab.com")
	cfg.GitLabClientID = envTrimmed("PARCELOT_GITLAB_CLIENT_ID", "")
	cfg.GitLabClientSecret = envTrimmed("PARCELOT_GITLAB_CLIENT_SECRET", "")
	cfg.GiteaBaseURL = envTrimmedRight("PARCELOT_GITEA_URL", "")
	cfg.GiteaClientID = envTrimmed("PARCELOT_GITEA_CLIENT_ID", "")
	cfg.GiteaClientSecret = envTrimmed("PARCELOT_GITEA_CLIENT_SECRET", "")
	cfg.ForgejoBaseURL = envTrimmedRight("PARCELOT_FORGEJO_URL", "")
	cfg.ForgejoClientID = envTrimmed("PARCELOT_FORGEJO_CLIENT_ID", "")
	cfg.ForgejoClientSecret = envTrimmed("PARCELOT_FORGEJO_CLIENT_SECRET", "")

	news, newsErr := intel.NewsDefinitions(getenv("PARCELOT_INTEL_NEWS_FEEDS"))
	if newsErr != nil {
		return newsErr
	}
	cfg.IntelNewsFeeds = news
	csafProviders, csafErr := intel.CSAFProviderDefinitions(getenv("PARCELOT_INTEL_CSAF_PROVIDERS"))
	if csafErr != nil {
		return csafErr
	}
	cfg.IntelCSAFProviders = csafProviders
	for _, item := range []struct {
		key   string
		value *string
	}{
		{"PARCELOT_INTEL_KEV_URL", &cfg.IntelKEVURL},
		{"PARCELOT_INTEL_EPSS_URL", &cfg.IntelEPSSURL},
		{"PARCELOT_INTEL_OSV_URL", &cfg.IntelOSVURL},
		{"PARCELOT_INTEL_GHSA_URL", &cfg.IntelGHSAURL},
		{"PARCELOT_INTEL_GHSA_TOKEN", &cfg.IntelGHSAToken},
		{"PARCELOT_INTEL_NVD_URL", &cfg.IntelNVDURL},
		{"PARCELOT_INTEL_NVD_API_KEY", &cfg.IntelNVDAPIKey},
		{"PARCELOT_INTEL_RUSTSEC_URL", &cfg.IntelRustSecURL},
		{"PARCELOT_INTEL_GOVULNDB_URL", &cfg.IntelGoVulnDBURL},
		{"PARCELOT_INTEL_OPENSSF_MALICIOUS_URL", &cfg.IntelOpenSSFMaliciousURL},
		{"PARCELOT_INTEL_PYPA_URL", &cfg.IntelPyPAURL},
		{"PARCELOT_INTEL_VULNRICHMENT_URL", &cfg.IntelVulnrichmentURL},
		{"PARCELOT_INTEL_OSV_NPM_URL", &cfg.IntelOSVNPMURL},
		{"PARCELOT_INTEL_OSV_MAVEN_URL", &cfg.IntelOSVMavenURL},
		{"PARCELOT_INTEL_OSV_RUBYGEMS_URL", &cfg.IntelOSVRubyGemsURL},
		{"PARCELOT_INTEL_OSV_NUGET_URL", &cfg.IntelOSVNuGetURL},
		{"PARCELOT_INTEL_OSV_COMPOSER_URL", &cfg.IntelOSVComposerURL},
		{"PARCELOT_INTEL_OSV_PUB_URL", &cfg.IntelOSVPubURL},
		{"PARCELOT_INTEL_RESEARCH_URL", &cfg.IntelResearchURL},
		{"PARCELOT_INTEL_RESEARCH_TOKEN", &cfg.IntelResearchToken},
	} {
		*item.value = envString(item.key, "")
	}
	return nil
}

func applyArtifactSettings(cfg *Config) {
	cfg.ArtifactStorage = envTrimmedLower("PARCELOT_ARTIFACT_STORAGE", "control-plane")
	cfg.ArtifactS3Endpoint = envTrimmed("PARCELOT_ARTIFACT_S3_ENDPOINT", "")
	cfg.ArtifactS3Bucket = envTrimmed("PARCELOT_ARTIFACT_S3_BUCKET", "")
	cfg.ArtifactS3AccessKeyID = envTrimmed("PARCELOT_ARTIFACT_S3_ACCESS_KEY_ID", "")
	cfg.ArtifactS3SecretAccessKey = envTrimmed("PARCELOT_ARTIFACT_S3_SECRET_ACCESS_KEY", "")
	cfg.ArtifactS3SessionToken = envTrimmed("PARCELOT_ARTIFACT_S3_SESSION_TOKEN", "")
	cfg.ArtifactS3KeyPrefix = envTrimmed("PARCELOT_ARTIFACT_S3_KEY_PREFIX", "")
}

func applyStorageOverrides(cfg *Config) error {
	if raw := strings.TrimSpace(getenv("PARCELOT_AUTO_SYNC_INTELLIGENCE")); raw != "" {
		parsed, err := strconv.ParseBool(raw)
		if err != nil {
			return fmt.Errorf("PARCELOT_AUTO_SYNC_INTELLIGENCE %q must be a boolean", raw)
		}
		cfg.AutoSyncIntelligence = parsed
	}
	if cfg.ArtifactStorage == "control-plane" {
		cfg.ArtifactDir = envString("PARCELOT_ARTIFACT_DIR", "./data/artifacts")
		if strings.TrimSpace(cfg.ArtifactDir) == "" || strings.Contains(cfg.ArtifactDir, "\x00") {
			return fmt.Errorf("PARCELOT_ARTIFACT_DIR must be a non-empty local directory path")
		}
	} else {
		cfg.ArtifactDir = getenv("PARCELOT_ARTIFACT_DIR")
		if strings.Contains(cfg.ArtifactDir, "\x00") {
			return fmt.Errorf("PARCELOT_ARTIFACT_DIR must not contain NUL bytes")
		}
	}
	if err := overrideBool("PARCELOT_ARTIFACT_S3_PATH_STYLE", &cfg.ArtifactS3PathStyle); err != nil {
		return err
	}
	if err := overrideBool("PARCELOT_ARTIFACT_S3_ALLOW_INSECURE_HTTP", &cfg.ArtifactS3AllowInsecureHTTP); err != nil {
		return err
	}
	if raw := strings.TrimSpace(getenv("PARCELOT_ARTIFACT_S3_REQUEST_TIMEOUT")); raw != "" {
		d, err := time.ParseDuration(raw)
		if err != nil {
			return fmt.Errorf("PARCELOT_ARTIFACT_S3_REQUEST_TIMEOUT %q must be a valid duration", raw)
		}
		cfg.ArtifactS3Timeout = d
	}
	return nil
}

func applyObservabilitySettings(cfg *Config) error {
	rawRatio := strings.TrimSpace(envString("PARCELOT_OTEL_SAMPLE_RATIO", envString("OTEL_TRACES_SAMPLER_ARG", "")))
	if rawRatio != "" {
		parsed, err := strconv.ParseFloat(rawRatio, 64)
		if err != nil || parsed < 0 || parsed > 1 {
			return fmt.Errorf("OTEL sample ratio %q must be a float between 0.0 and 1.0", rawRatio)
		}
		cfg.OTELSampleRatio = parsed
	}
	if cfg.OTELProtocol != "http/protobuf" && cfg.OTELProtocol != "http/json" {
		return fmt.Errorf("OTEL_EXPORTER_OTLP_PROTOCOL %q must be http/protobuf or http/json", cfg.OTELProtocol)
	}
	if cfg.OTELFlushInterval < 200*time.Millisecond || cfg.OTELFlushInterval > 60*time.Second {
		return fmt.Errorf("PARCELOT_OTEL_FLUSH_INTERVAL must be between 200ms and 60s")
	}
	return nil
}

func validateSecretsAndOrigins(cfg *Config) error {
	if len(cfg.SecretKey) != 32 {
		if cfg.Env != "development" {
			return fmt.Errorf("PARCELOT_SECRET_KEY must be exactly 32 bytes (AES-256)")
		}
		cfg.SecretKey = []byte(devDefaultSecretKey)
	}
	if cfg.Env != "development" && string(cfg.SecretKey) == devDefaultSecretKey {
		return fmt.Errorf("PARCELOT_SECRET_KEY must not use the development default outside development")
	}
	if len(cfg.BootstrapPass) < 8 {
		return fmt.Errorf("PARCELOT_BOOTSTRAP_PASSWORD must be at least 8 characters")
	}
	if cfg.Env != "development" && (cfg.BootstrapPass == devDefaultBootstrapPassword || len(cfg.BootstrapPass) < 12) {
		return fmt.Errorf("PARCELOT_BOOTSTRAP_PASSWORD must be at least 12 characters and not the development default outside development")
	}
	if cfg.LandingURL != "" {
		u, err := url.Parse(cfg.LandingURL)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
			return fmt.Errorf("PARCELOT_LANDING_URL %q must be an http(s) URL without userinfo, query, or fragment", cfg.LandingURL)
		}
	}
	if _, explicit := lookupEnv("PARCELOT_ALLOWED_ORIGINS"); !explicit && cfg.Env != "development" {
		cfg.AllowedOrigins = derivedOrigin(cfg.PublicBaseURL)
	}
	if cfg.ManifestMaxBytes < 16*1024 || cfg.ManifestMaxBytes > 8*1024*1024 {
		return fmt.Errorf("PARCELOT_MANIFEST_MAX_BYTES must be between 16 KiB and 8 MiB")
	}
	if cfg.ArtifactStorage != "control-plane" && cfg.ArtifactStorage != "object-store" {
		return fmt.Errorf("PARCELOT_ARTIFACT_STORAGE %q must be control-plane or object-store", cfg.ArtifactStorage)
	}
	return nil
}

func derivedOrigin(raw string) []string {
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return nil
	}
	return []string{strings.ToLower(u.Scheme) + "://" + u.Host}
}

func validateArtifactSettings(cfg *Config) error {
	s3Configured := cfg.ArtifactStorage == "object-store" ||
		cfg.ArtifactS3Bucket != "" || cfg.ArtifactS3Endpoint != ""
	if !s3Configured {
		return nil
	}
	if cfg.ArtifactS3Endpoint == "" {
		return fmt.Errorf("PARCELOT_ARTIFACT_S3_ENDPOINT is required when object-store storage is enabled")
	}
	u, err := url.Parse(cfg.ArtifactS3Endpoint)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || strings.TrimSpace(u.Host) == "" ||
		u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return fmt.Errorf("PARCELOT_ARTIFACT_S3_ENDPOINT %q must be a valid http(s) URL without userinfo, query, or fragment", cfg.ArtifactS3Endpoint)
	}
	if u.Scheme == "http" && cfg.Env != "development" && !cfg.ArtifactS3AllowInsecureHTTP {
		return fmt.Errorf("PARCELOT_ARTIFACT_S3_ENDPOINT %q must use https outside development unless PARCELOT_ARTIFACT_S3_ALLOW_INSECURE_HTTP=true", cfg.ArtifactS3Endpoint)
	}
	if !s3BucketPattern.MatchString(cfg.ArtifactS3Bucket) ||
		strings.Contains(cfg.ArtifactS3Bucket, "..") ||
		strings.Contains(cfg.ArtifactS3Bucket, ".-") ||
		strings.Contains(cfg.ArtifactS3Bucket, "-.") {
		return fmt.Errorf("PARCELOT_ARTIFACT_S3_BUCKET %q is invalid", cfg.ArtifactS3Bucket)
	}
	if !s3RegionPattern.MatchString(cfg.ArtifactS3Region) {
		return fmt.Errorf("PARCELOT_ARTIFACT_S3_REGION %q is invalid", cfg.ArtifactS3Region)
	}
	if cfg.ArtifactS3AccessKeyID == "" {
		return fmt.Errorf("PARCELOT_ARTIFACT_S3_ACCESS_KEY_ID is required when object-store storage is enabled")
	}
	if cfg.ArtifactS3SecretAccessKey == "" {
		return fmt.Errorf("PARCELOT_ARTIFACT_S3_SECRET_ACCESS_KEY is required when object-store storage is enabled")
	}
	if cfg.ArtifactS3Timeout < 2*time.Second || cfg.ArtifactS3Timeout > 5*time.Minute {
		return fmt.Errorf("PARCELOT_ARTIFACT_S3_REQUEST_TIMEOUT must be between 2s and 5m")
	}
	return nil
}

func validateSchedulingSettings(cfg *Config) error {
	if raw := strings.TrimSpace(getenv("PARCELOT_LOW_RESOURCE")); raw != "" {
		parsed, err := strconv.ParseBool(raw)
		if err != nil {
			return fmt.Errorf("PARCELOT_LOW_RESOURCE %q must be a boolean", raw)
		}
		cfg.LowResource = parsed
	}
	if cfg.LowResource && strings.TrimSpace(getenv("PARCELOT_JOB_CONCURRENCY")) == "" {
		cfg.JobConcurrency = 1
	}
	if cfg.LowResource && strings.TrimSpace(getenv("PARCELOT_DB_MAX_CONNS")) == "" && cfg.DBMaxConns > 8 {
		cfg.DBMaxConns = 8
	}
	if !instanceIDPattern.MatchString(cfg.InstanceID) {
		return fmt.Errorf("PARCELOT_INSTANCE_ID %q must be 2-96 alphanumeric, dot, underscore, or hyphen characters", cfg.InstanceID)
	}
	if cfg.Region != "" && !s3RegionPattern.MatchString(cfg.Region) {
		return fmt.Errorf("PARCELOT_REGION %q must be a valid lowercase region slug", cfg.Region)
	}
	if raw := strings.TrimSpace(getenv("PARCELOT_JOB_CONCURRENCY")); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil {
			return fmt.Errorf("PARCELOT_JOB_CONCURRENCY %q must be an integer", raw)
		}
		cfg.JobConcurrency = n
	}
	if cfg.JobConcurrency < 1 || cfg.JobConcurrency > 32 {
		return fmt.Errorf("PARCELOT_JOB_CONCURRENCY must be between 1 and 32")
	}
	if err := overrideDuration("PARCELOT_JOB_LEASE_TTL", &cfg.JobLeaseTTL); err != nil {
		return err
	}
	if cfg.JobLeaseTTL < 10*time.Second || cfg.JobLeaseTTL > 30*time.Minute {
		return fmt.Errorf("PARCELOT_JOB_LEASE_TTL must be between 10s and 30m")
	}
	if err := overrideDuration("PARCELOT_SCHEDULER_LEASE_TTL", &cfg.SchedulerLeaseTTL); err != nil {
		return err
	}
	if cfg.SchedulerLeaseTTL < 3*time.Second || cfg.SchedulerLeaseTTL > 5*time.Minute {
		return fmt.Errorf("PARCELOT_SCHEDULER_LEASE_TTL must be between 3s and 5m")
	}
	if err := overrideDuration("PARCELOT_WORKER_STALE_AFTER", &cfg.WorkerStaleAfter); err != nil {
		return err
	}
	if cfg.WorkerStaleAfter < 15*time.Second || cfg.WorkerStaleAfter > 30*time.Minute {
		return fmt.Errorf("PARCELOT_WORKER_STALE_AFTER must be between 15s and 30m")
	}
	return nil
}

// loadSovereignSettings reads offline mode, private package-registry mirror
// overrides, and the EOL metadata source URL. Registry URLs stay public by
// default and must be clean http(s) URLs without credentials, query, or
// fragment; plain http is accepted only for loopback/private hosts.
func loadSovereignSettings(cfg *Config) error {
	if raw := strings.TrimSpace(getenv("PARCELOT_OFFLINE_MODE")); raw != "" {
		parsed, err := strconv.ParseBool(raw)
		if err != nil {
			return fmt.Errorf("PARCELOT_OFFLINE_MODE %q must be a boolean", raw)
		}
		cfg.OfflineMode = parsed
	}
	overrides := []struct {
		key  string
		def  string
		into *string
	}{
		{"PARCELOT_NPM_REGISTRY_URL", "https://registry.npmjs.org", &cfg.NPMRegistryURL},
		{"PARCELOT_PYPI_URL", "https://pypi.org", &cfg.PyPIURL},
		{"PARCELOT_GO_PROXY_URL", "https://proxy.golang.org", &cfg.GoProxyURL},
		{"PARCELOT_CRATES_IO_URL", "https://crates.io", &cfg.CratesIOURL},
		{"PARCELOT_RUBYGEMS_URL", "https://rubygems.org", &cfg.RubyGemsURL},
		{"PARCELOT_PACKAGIST_URL", "https://repo.packagist.org", &cfg.PackagistURL},
		{"PARCELOT_NUGET_URL", "https://api.nuget.org", &cfg.NuGetURL},
		{"PARCELOT_PUB_URL", "https://pub.dev", &cfg.PubURL},
		{"PARCELOT_MAVEN_URL", "https://search.maven.org", &cfg.MavenURL},
		{"PARCELOT_EOL_API_URL", "https://endoflife.date", &cfg.EOLAPIURL},
	}
	for _, item := range overrides {
		raw := envString(item.key, item.def)
		normalized, err := validateExternalBaseURL(item.key, raw)
		if err != nil {
			return err
		}
		*item.into = normalized
	}
	return nil
}

// validateExternalBaseURL validates an operator-supplied http(s) base URL.
func validateExternalBaseURL(key, raw string) (string, error) {
	if strings.ContainsAny(raw, "\x00\r\n") {
		return "", fmt.Errorf("%s must not contain control characters", key)
	}
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", fmt.Errorf("%s must be a non-empty http(s) URL", key)
	}
	u, err := url.Parse(trimmed)
	if err != nil || u.Hostname() == "" {
		return "", fmt.Errorf("%s %q must be a valid http(s) URL", key, raw)
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return "", fmt.Errorf("%s %q must use http or https", key, raw)
	}
	if u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return "", fmt.Errorf("%s %q must not contain credentials, query, or fragment", key, raw)
	}
	if scheme == "http" && !egress.IsLocalHost(u.Hostname()) {
		return "", fmt.Errorf("%s %q must use https unless the host is loopback/private (plain http is allowed only for local mirrors)", key, raw)
	}
	u.Scheme = scheme
	u.Path = strings.TrimRight(u.Path, "/")
	return u.String(), nil
}

// OSVMirrorSyncAllowed reports whether background OSV mirror downloads may
// run. In offline mode only a local file:// mirror source is allowed; external
// HTTP(S) mirrors are disabled rather than silently attempted.
func (c *Config) OSVMirrorSyncAllowed() bool {
	if c == nil || len(c.OSVMirrorEcosystems) == 0 {
		return false
	}
	if !c.OfflineMode {
		return true
	}
	u, err := url.Parse(strings.TrimSpace(c.OSVMirrorURL))
	return err == nil && strings.EqualFold(u.Scheme, "file")
}

func applyOSVMirrorSettings(cfg *Config) error {
	ecosystems, err := osvmirror.ParseEcosystems(getenv("PARCELOT_OSV_MIRROR_ECOSYSTEMS"))
	if err != nil {
		return fmt.Errorf("PARCELOT_OSV_MIRROR_ECOSYSTEMS: %w", err)
	}
	cfg.OSVMirrorEcosystems = ecosystems
	cfg.OSVMirrorURL = strings.TrimRight(envTrimmed("PARCELOT_OSV_MIRROR_URL", osvmirror.DefaultURL), "/")
	cfg.OSVMirrorInterval = time.Hour
	cfg.OSVMirrorFullRefresh = 7 * 24 * time.Hour
	if err := overrideBoundedDuration("PARCELOT_OSV_MIRROR_INTERVAL", &cfg.OSVMirrorInterval, 5*time.Minute, 24*time.Hour); err != nil {
		return err
	}
	return overrideBoundedDuration("PARCELOT_OSV_MIRROR_FULL_REFRESH", &cfg.OSVMirrorFullRefresh, 24*time.Hour, 30*24*time.Hour)
}

func overrideBoundedDuration(key string, target *time.Duration, min, max time.Duration) error {
	if raw := strings.TrimSpace(getenv(key)); raw != "" {
		parsed, err := time.ParseDuration(raw)
		if err != nil {
			return fmt.Errorf("%s %q must be a valid duration", key, raw)
		}
		*target = parsed
	}
	if *target < min || *target > max {
		return fmt.Errorf("%s must be between %s and %s", key, min, max)
	}
	return nil
}

func overrideDuration(key string, target *time.Duration) error {
	raw := strings.TrimSpace(getenv(key))
	if raw == "" {
		return nil
	}
	parsed, err := time.ParseDuration(raw)
	if err != nil {
		return fmt.Errorf("%s %q must be a valid duration", key, raw)
	}
	*target = parsed
	return nil
}

func overrideBool(key string, target *bool) error {
	raw := strings.TrimSpace(getenv(key))
	if raw == "" {
		return nil
	}
	parsed, err := strconv.ParseBool(raw)
	if err != nil {
		return fmt.Errorf("%s %q must be a boolean", key, raw)
	}
	*target = parsed
	return nil
}

func defaultInstanceID() string {
	host, err := os.Hostname()
	if err != nil {
		host = "parcelot"
	}
	cleaned := strings.Map(func(r rune) rune {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9':
			return r
		case r == '.', r == '_', r == '-':
			return r
		default:
			return -1
		}
	}, host)
	prefix := strings.Trim(cleaned, "._-")
	if prefix == "" {
		prefix = "parcelot"
	}
	if len(prefix) > 64 {
		prefix = prefix[:64]
	}
	return prefix + "-" + uuid.NewString()[:8]
}

// clampDBMaxConns keeps PostgreSQL pools within 4..64 connections.
func clampDBMaxConns(n int) int {
	if n < 4 {
		return 4
	}
	if n > 64 {
		return 64
	}
	return n
}

// lookupEnv treats unset and empty values identically.
func lookupEnv(key string) (string, bool) {
	overrideMu.Lock()
	overrides := runtimeOverrides
	overrideMu.Unlock()
	if overrides != nil {
		if v, ok := overrides[key]; ok {
			if v == "" {
				return "", false
			}
			return v, true
		}
	}
	v, ok := os.LookupEnv(key)
	if !ok || v == "" {
		return "", false
	}
	return v, true
}

func getenv(key string) string {
	v, _ := lookupEnv(key)
	return v
}

func envString(key, def string) string {
	if v, ok := lookupEnv(key); ok {
		return v
	}
	return def
}

func envTrimmed(key, def string) string {
	return strings.TrimSpace(envString(key, def))
}

func envTrimmedRight(key, def string) string {
	return strings.TrimRight(strings.TrimSpace(envString(key, def)), "/")
}

func envTrimmedLower(key, def string) string {
	return strings.ToLower(envTrimmed(key, def))
}

func envDuration(key string, def time.Duration) time.Duration {
	if v, ok := lookupEnv(key); ok {
		if parsed, err := time.ParseDuration(v); err == nil {
			return parsed
		}
	}
	return def
}

func envInt(key string, def int) int {
	if v, ok := lookupEnv(key); ok {
		if n, err := strconv.Atoi(v); err == nil {
			return n
		}
	}
	return def
}

func splitCSV(v string) []string {
	if strings.TrimSpace(v) == "" {
		return nil
	}
	parts := strings.Split(v, ",")
	out := make([]string, 0, len(parts))
	for _, part := range parts {
		if part = strings.TrimSpace(part); part != "" {
			out = append(out, part)
		}
	}
	return out
}
