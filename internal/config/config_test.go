package config

import (
	"testing"
	"time"
)

func clearTestConfigEnv(t *testing.T) {
	t.Helper()
	for _, key := range []string{
		"PARCELOT_ENV",
		"PARCELOT_SECRET_KEY",
		"PARCELOT_BOOTSTRAP_PASSWORD",
		"PARCELOT_PUBLIC_URL",
		"PARCELOT_ALLOWED_ORIGINS",
		"PARCELOT_DB_MAX_CONNS",
		"PARCELOT_SESSION_TTL",
		"PARCELOT_OTEL_SAMPLE_RATIO",
		"OTEL_TRACES_SAMPLER_ARG",
		"OTEL_EXPORTER_OTLP_PROTOCOL",
		"PARCELOT_OTEL_FLUSH_INTERVAL",
		"PARCELOT_ARTIFACT_STORAGE",
		"PARCELOT_ARTIFACT_DIR",
		"PARCELOT_ARTIFACT_S3_ENDPOINT",
		"PARCELOT_ARTIFACT_S3_BUCKET",
		"PARCELOT_ARTIFACT_S3_REGION",
		"PARCELOT_ARTIFACT_S3_ACCESS_KEY_ID",
		"PARCELOT_ARTIFACT_S3_SECRET_ACCESS_KEY",
		"PARCELOT_ARTIFACT_S3_PATH_STYLE",
		"PARCELOT_ARTIFACT_S3_ALLOW_INSECURE_HTTP",
		"PARCELOT_ARTIFACT_S3_REQUEST_TIMEOUT",
		"PARCELOT_INSTANCE_ID",
		"PARCELOT_REGION",
		"PARCELOT_JOB_CONCURRENCY",
		"PARCELOT_LOW_RESOURCE",
		"PARCELOT_JOB_LEASE_TTL",
		"PARCELOT_SCHEDULER_LEASE_TTL",
		"PARCELOT_WORKER_STALE_AFTER",
		"PARCELOT_OSV_MIRROR_ECOSYSTEMS",
		"PARCELOT_OSV_MIRROR_URL",
		"PARCELOT_OSV_MIRROR_INTERVAL",
		"PARCELOT_OSV_MIRROR_FULL_REFRESH",
		"PARCELOT_AUTO_SYNC_INTELLIGENCE",
		"PARCELOT_INTEL_NEWS_FEEDS",
	} {
		t.Setenv(key, "")
	}
}

func TestLoadArtifactDefaults(t *testing.T) {
	clearTestConfigEnv(t)
	t.Setenv("PARCELOT_ENV", "development")

	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load defaults: %v", err)
	}
	if cfg.ArtifactStorage != "control-plane" {
		t.Fatalf("ArtifactStorage = %q, want control-plane", cfg.ArtifactStorage)
	}
	if cfg.ArtifactDir != "./data/artifacts" {
		t.Fatalf("ArtifactDir = %q, want ./data/artifacts", cfg.ArtifactDir)
	}
	if !cfg.ArtifactS3PathStyle || cfg.ArtifactS3Region != "us-east-1" || cfg.ArtifactS3Timeout != 30*time.Second {
		t.Fatalf("unexpected S3 defaults: pathStyle=%v region=%q timeout=%s", cfg.ArtifactS3PathStyle, cfg.ArtifactS3Region, cfg.ArtifactS3Timeout)
	}
}

func TestLoadLowResourceProfile(t *testing.T) {
	clearTestConfigEnv(t)
	t.Setenv("PARCELOT_ENV", "development")
	t.Setenv("PARCELOT_LOW_RESOURCE", "true")
	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load low resource: %v", err)
	}
	if !cfg.LowResource || cfg.JobConcurrency != 1 || cfg.DBMaxConns != 8 {
		t.Fatalf("low resource config = LowResource %v, JobConcurrency %d, DBMaxConns %d; want true, 1, 8", cfg.LowResource, cfg.JobConcurrency, cfg.DBMaxConns)
	}

	clearTestConfigEnv(t)
	t.Setenv("PARCELOT_ENV", "development")
	t.Setenv("PARCELOT_LOW_RESOURCE", "true")
	t.Setenv("PARCELOT_JOB_CONCURRENCY", "3")
	cfg, err = Load()
	if err != nil {
		t.Fatalf("Load low resource with explicit concurrency: %v", err)
	}
	if !cfg.LowResource || cfg.JobConcurrency != 3 || cfg.DBMaxConns != 8 {
		t.Fatalf("explicit concurrency must win: LowResource %v, JobConcurrency %d, DBMaxConns %d", cfg.LowResource, cfg.JobConcurrency, cfg.DBMaxConns)
	}
	clearTestConfigEnv(t)
	t.Setenv("PARCELOT_ENV", "development")
	t.Setenv("PARCELOT_LOW_RESOURCE", "true")
	t.Setenv("PARCELOT_DB_MAX_CONNS", "12")
	cfg, err = Load()
	if err != nil || cfg.DBMaxConns != 12 {
		t.Fatalf("explicit DB pool must win: cfg=%+v err=%v", cfg, err)
	}

	clearTestConfigEnv(t)
	t.Setenv("PARCELOT_ENV", "development")
	t.Setenv("PARCELOT_LOW_RESOURCE", "not-a-bool")
	if _, err := Load(); err == nil {
		t.Fatal("expected invalid PARCELOT_LOW_RESOURCE to fail")
	}
}

func TestLoadObjectStoreConfigAndValidation(t *testing.T) {
	setBaseObjectStore := func(t *testing.T) {
		t.Helper()
		clearTestConfigEnv(t)
		t.Setenv("PARCELOT_ENV", "production")
		t.Setenv("PARCELOT_SECRET_KEY", "prod-only-secret-key-32-bytes!!!")
		t.Setenv("PARCELOT_BOOTSTRAP_PASSWORD", "super-strong-pass-123")
		t.Setenv("PARCELOT_ARTIFACT_STORAGE", "object-store")
		t.Setenv("PARCELOT_ARTIFACT_S3_ENDPOINT", "https://s3.example.com")
		t.Setenv("PARCELOT_ARTIFACT_S3_BUCKET", "parcelot-prod-artifacts")
		t.Setenv("PARCELOT_ARTIFACT_S3_REGION", "eu-central-1")
		t.Setenv("PARCELOT_ARTIFACT_S3_ACCESS_KEY_ID", "AKIATEST")
		t.Setenv("PARCELOT_ARTIFACT_S3_SECRET_ACCESS_KEY", "secret-test-key")
		t.Setenv("PARCELOT_ARTIFACT_S3_PATH_STYLE", "false")
		t.Setenv("PARCELOT_ARTIFACT_S3_ALLOW_INSECURE_HTTP", "false")
		t.Setenv("PARCELOT_ARTIFACT_S3_REQUEST_TIMEOUT", "45s")
	}

	t.Run("stateless object-store production succeeds with empty ArtifactDir", func(t *testing.T) {
		setBaseObjectStore(t)
		cfg, err := Load()
		if err != nil {
			t.Fatalf("Load object-store: %v", err)
		}
		if cfg.ArtifactDir != "" {
			t.Fatalf("ArtifactDir = %q, want empty when unset for object-store", cfg.ArtifactDir)
		}
		if cfg.ArtifactS3PathStyle || cfg.ArtifactS3Timeout != 45*time.Second || cfg.ArtifactS3Region != "eu-central-1" {
			t.Fatalf("unexpected parsed config: %+v", cfg)
		}
	})

	t.Run("production rejects http endpoint unless explicitly allowed", func(t *testing.T) {
		setBaseObjectStore(t)
		t.Setenv("PARCELOT_ARTIFACT_S3_ENDPOINT", "http://minio.internal:9000")
		if _, err := Load(); err == nil {
			t.Fatal("expected http endpoint in production to fail closed")
		}
		t.Setenv("PARCELOT_ARTIFACT_S3_ALLOW_INSECURE_HTTP", "true")
		if _, err := Load(); err != nil {
			t.Fatalf("expected explicit allow insecure http to succeed: %v", err)
		}
	})

	t.Run("rejects missing S3 fields, invalid storage, bool, and timeout", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			key  string
			val  string
		}{
			{"invalid storage", "PARCELOT_ARTIFACT_STORAGE", "nfs"},
			{"missing endpoint", "PARCELOT_ARTIFACT_S3_ENDPOINT", ""},
			{"invalid bucket", "PARCELOT_ARTIFACT_S3_BUCKET", "BAD_BUCKET"},
			{"invalid region", "PARCELOT_ARTIFACT_S3_REGION", "US_EAST"},
			{"missing access key", "PARCELOT_ARTIFACT_S3_ACCESS_KEY_ID", ""},
			{"missing secret key", "PARCELOT_ARTIFACT_S3_SECRET_ACCESS_KEY", ""},
			{"invalid bool", "PARCELOT_ARTIFACT_S3_PATH_STYLE", "notabool"},
			{"out of range timeout", "PARCELOT_ARTIFACT_S3_REQUEST_TIMEOUT", "500ms"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				setBaseObjectStore(t)
				t.Setenv(tc.key, tc.val)
				if _, err := Load(); err == nil {
					t.Fatalf("%s: expected Load() error", tc.name)
				}
			})
		}
	})
}

func TestLoadHASchedulingConfigAndValidation(t *testing.T) {
	clearTestConfigEnv(t)
	t.Setenv("PARCELOT_ENV", "development")
	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load HA defaults: %v", err)
	}
	if cfg.InstanceID == "" || cfg.JobConcurrency != 2 || cfg.JobLeaseTTL != 2*time.Minute || cfg.SchedulerLeaseTTL != 15*time.Second || cfg.WorkerStaleAfter != 90*time.Second {
		t.Fatalf("unexpected HA defaults: %+v", cfg)
	}

	t.Setenv("PARCELOT_INSTANCE_ID", "api-eu-1")
	t.Setenv("PARCELOT_REGION", "eu-west-1")
	t.Setenv("PARCELOT_JOB_CONCURRENCY", "4")
	t.Setenv("PARCELOT_JOB_LEASE_TTL", "90s")
	t.Setenv("PARCELOT_SCHEDULER_LEASE_TTL", "5s")
	t.Setenv("PARCELOT_WORKER_STALE_AFTER", "45s")
	cfg, err = Load()
	if err != nil {
		t.Fatalf("Load custom HA settings: %v", err)
	}
	if cfg.InstanceID != "api-eu-1" || cfg.Region != "eu-west-1" || cfg.JobConcurrency != 4 || cfg.JobLeaseTTL != 90*time.Second || cfg.SchedulerLeaseTTL != 5*time.Second || cfg.WorkerStaleAfter != 45*time.Second {
		t.Fatalf("unexpected custom HA settings: %+v", cfg)
	}

	for _, tc := range []struct {
		name string
		key  string
		val  string
	}{
		{"invalid instance id", "PARCELOT_INSTANCE_ID", "bad id with spaces"},
		{"invalid region", "PARCELOT_REGION", "US_EAST_1"},
		{"zero job concurrency", "PARCELOT_JOB_CONCURRENCY", "0"},
		{"excessive job concurrency", "PARCELOT_JOB_CONCURRENCY", "99"},
		{"non-integer job concurrency", "PARCELOT_JOB_CONCURRENCY", "many"},
		{"short job lease ttl", "PARCELOT_JOB_LEASE_TTL", "2s"},
		{"malformed job lease ttl", "PARCELOT_JOB_LEASE_TTL", "soon"},
		{"short scheduler lease ttl", "PARCELOT_SCHEDULER_LEASE_TTL", "1s"},
		{"short worker stale after", "PARCELOT_WORKER_STALE_AFTER", "5s"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			clearTestConfigEnv(t)
			t.Setenv("PARCELOT_ENV", "development")
			t.Setenv(tc.key, tc.val)
			if _, err := Load(); err == nil {
				t.Fatalf("%s: expected Load() error", tc.name)
			}
		})
	}
}

func TestProductionRejectsDevDefaultsAndShortBootstrapPassword(t *testing.T) {
	t.Run("rejects dev secret key in production", func(t *testing.T) {
		clearTestConfigEnv(t)
		t.Setenv("PARCELOT_ENV", "production")
		t.Setenv("PARCELOT_SECRET_KEY", devDefaultSecretKey)
		t.Setenv("PARCELOT_BOOTSTRAP_PASSWORD", "super-strong-pass-123")
		if _, err := Load(); err == nil {
			t.Fatal("expected production to reject dev default secret key")
		}
	})
	t.Run("rejects dev bootstrap password in production", func(t *testing.T) {
		clearTestConfigEnv(t)
		t.Setenv("PARCELOT_ENV", "production")
		t.Setenv("PARCELOT_SECRET_KEY", "prod-only-secret-key-32-bytes!!!")
		t.Setenv("PARCELOT_BOOTSTRAP_PASSWORD", devDefaultBootstrapPassword)
		if _, err := Load(); err == nil {
			t.Fatal("expected production to reject dev default bootstrap password")
		}
	})
	t.Run("rejects short bootstrap password in production", func(t *testing.T) {
		clearTestConfigEnv(t)
		t.Setenv("PARCELOT_ENV", "production")
		t.Setenv("PARCELOT_SECRET_KEY", "prod-only-secret-key-32-bytes!!!")
		t.Setenv("PARCELOT_BOOTSTRAP_PASSWORD", "shortpw1")
		if _, err := Load(); err == nil {
			t.Fatal("expected production to reject 8-char bootstrap password")
		}
	})
	t.Run("accepts valid non-default secret and 12+ char bootstrap password in production", func(t *testing.T) {
		clearTestConfigEnv(t)
		t.Setenv("PARCELOT_ENV", "production")
		t.Setenv("PARCELOT_SECRET_KEY", "prod-only-secret-key-32-bytes!!!")
		t.Setenv("PARCELOT_BOOTSTRAP_PASSWORD", "strong-prod-pass!")
		t.Setenv("PARCELOT_PUBLIC_URL", "https://parcelot.tdvorak.dev/")
		cfg, err := Load()
		if err != nil {
			t.Fatalf("expected valid production config to load: %v", err)
		}
		if len(cfg.AllowedOrigins) != 1 || cfg.AllowedOrigins[0] != "https://parcelot.tdvorak.dev" {
			t.Fatalf("expected derived AllowedOrigins=[https://parcelot.tdvorak.dev], got %v", cfg.AllowedOrigins)
		}
		t.Setenv("PARCELOT_ALLOWED_ORIGINS", "https://alt.parcelot.example,https://parcelot.tdvorak.dev")
		cfg, err = Load()
		if err != nil || len(cfg.AllowedOrigins) != 2 {
			t.Fatalf("expected explicit PARCELOT_ALLOWED_ORIGINS override, got err=%v origins=%v", err, cfg.AllowedOrigins)
		}
	})
}

func TestLoadDBMaxConnsClamped(t *testing.T) {
	clearTestConfigEnv(t)
	t.Setenv("PARCELOT_ENV", "development")
	cfg, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	if cfg.DBMaxConns != 16 {
		t.Fatalf("default DBMaxConns=%d, want 16", cfg.DBMaxConns)
	}
	for value, want := range map[string]int{"1": 4, "4": 4, "32": 32, "64": 64, "500": 64} {
		t.Setenv("PARCELOT_DB_MAX_CONNS", value)
		cfg, err := Load()
		if err != nil {
			t.Fatal(err)
		}
		if cfg.DBMaxConns != want {
			t.Fatalf("PARCELOT_DB_MAX_CONNS=%s -> %d, want %d (clamped 4..64)", value, cfg.DBMaxConns, want)
		}
	}
}

func TestLoadIntelligenceNewsFeeds(t *testing.T) {
	t.Run("valid feeds", func(t *testing.T) {
		clearTestConfigEnv(t)
		t.Setenv("PARCELOT_ENV", "development")
		t.Setenv("PARCELOT_INTEL_NEWS_FEEDS", `{"example":"https://news.example/security/feed.xml"}`)
		cfg, err := Load()
		if err != nil {
			t.Fatalf("Load: %v", err)
		}
		if len(cfg.IntelNewsFeeds) != 1 || cfg.IntelNewsFeeds[0].Key != "news-example" || cfg.IntelNewsFeeds[0].UpstreamURL != "https://news.example/security/feed.xml" {
			t.Fatalf("IntelNewsFeeds = %+v", cfg.IntelNewsFeeds)
		}
	})

	t.Run("invalid feeds fail startup", func(t *testing.T) {
		clearTestConfigEnv(t)
		t.Setenv("PARCELOT_ENV", "development")
		t.Setenv("PARCELOT_INTEL_NEWS_FEEDS", `{"example":"http://news.example/feed?token=secret"}`)
		if _, err := Load(); err == nil {
			t.Fatal("Load accepted an insecure news feed URL")
		}
	})
}

func TestParcelotEnvVars(t *testing.T) {
	t.Run("PARCELOT_ duration and integer vars work", func(t *testing.T) {
		clearTestConfigEnv(t)
		t.Setenv("PARCELOT_ENV", "development")
		t.Setenv("PARCELOT_SESSION_TTL", "48h")
		t.Setenv("PARCELOT_DB_MAX_CONNS", "32")
		cfg, err := Load()
		if err != nil {
			t.Fatal(err)
		}
		if cfg.SessionTTL != 48*time.Hour {
			t.Fatalf("SessionTTL = %v, want 48h", cfg.SessionTTL)
		}
		if cfg.DBMaxConns != 32 {
			t.Fatalf("DBMaxConns = %d, want 32", cfg.DBMaxConns)
		}
	})

	t.Run("PARCELOT_ boolean and list vars work", func(t *testing.T) {
		clearTestConfigEnv(t)
		t.Setenv("PARCELOT_ENV", "development")
		t.Setenv("PARCELOT_AUTO_SYNC_INTELLIGENCE", "true")
		t.Setenv("PARCELOT_ALLOWED_ORIGINS", "https://a.example,https://b.example")
		cfg, err := Load()
		if err != nil {
			t.Fatal(err)
		}
		if !cfg.AutoSyncIntelligence {
			t.Fatal("AutoSyncIntelligence = false, want true")
		}
		if len(cfg.AllowedOrigins) != 2 {
			t.Fatalf("AllowedOrigins = %v, want 2 entries", cfg.AllowedOrigins)
		}
	})

	t.Run("non-PARCELOT vars (OTEL_*, SENTRY_*) are unaffected", func(t *testing.T) {
		clearTestConfigEnv(t)
		t.Setenv("PARCELOT_ENV", "development")
		t.Setenv("OTEL_SERVICE_NAME", "my-service")
		t.Setenv("SENTRY_DSN", "https://sentry.example/123")
		cfg, err := Load()
		if err != nil {
			t.Fatal(err)
		}
		if cfg.OTELServiceName != "my-service" {
			t.Fatalf("OTELServiceName = %q, want my-service", cfg.OTELServiceName)
		}
		if cfg.SentryDSN != "https://sentry.example/123" {
			t.Fatalf("SentryDSN = %q, want https://sentry.example/123", cfg.SentryDSN)
		}
	})

	t.Run("PARCELOT_ secret key accepted in production", func(t *testing.T) {
		clearTestConfigEnv(t)
		t.Setenv("PARCELOT_ENV", "production")
		t.Setenv("PARCELOT_SECRET_KEY", "prod-only-secret-key-32-bytes!!!")
		t.Setenv("PARCELOT_BOOTSTRAP_PASSWORD", "super-strong-pass-123")
		cfg, err := Load()
		if err != nil {
			t.Fatalf("Load with PARCELOT_ vars: %v", err)
		}
		if string(cfg.SecretKey) != "prod-only-secret-key-32-bytes!!!" {
			t.Fatalf("SecretKey mismatch")
		}
	})
}

func TestObservabilityConfigValidation(t *testing.T) {
	clearTestConfigEnv(t)
	t.Setenv("PARCELOT_ENV", "development")

	t.Run("sample ratio parse and fallback", func(t *testing.T) {
		clearTestConfigEnv(t)
		t.Setenv("PARCELOT_ENV", "development")
		t.Setenv("OTEL_TRACES_SAMPLER_ARG", "0.25")
		cfg, err := Load()
		if err != nil || cfg.OTELSampleRatio != 0.25 {
			t.Fatalf("fallback ratio = (%v, %v), want 0.25", cfg.OTELSampleRatio, err)
		}
		t.Setenv("PARCELOT_OTEL_SAMPLE_RATIO", "0.5")
		cfg, err = Load()
		if err != nil || cfg.OTELSampleRatio != 0.5 {
			t.Fatalf("PARCELOT ratio = (%v, %v), want 0.5", cfg.OTELSampleRatio, err)
		}
		for _, bad := range []string{"-0.1", "1.1", "abc"} {
			t.Setenv("PARCELOT_OTEL_SAMPLE_RATIO", bad)
			if _, err := Load(); err == nil {
				t.Fatalf("sample ratio %q accepted", bad)
			}
		}
	})

	t.Run("protocol and flush interval bounds", func(t *testing.T) {
		for _, tc := range []struct {
			key   string
			value string
		}{
			{"OTEL_EXPORTER_OTLP_PROTOCOL", "grpc"},
			{"PARCELOT_OTEL_FLUSH_INTERVAL", "100ms"},
			{"PARCELOT_OTEL_FLUSH_INTERVAL", "61s"},
		} {
			t.Run(tc.key+"="+tc.value, func(t *testing.T) {
				clearTestConfigEnv(t)
				t.Setenv("PARCELOT_ENV", "development")
				t.Setenv(tc.key, tc.value)
				if _, err := Load(); err == nil {
					t.Fatalf("%s=%q accepted", tc.key, tc.value)
				}
			})
		}
	})
}

func TestOSVMirrorValidation(t *testing.T) {
	clearTestConfigEnv(t)
	t.Setenv("PARCELOT_ENV", "development")
	t.Setenv("PARCELOT_OSV_MIRROR_ECOSYSTEMS", "npm,Go")
	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load OSV mirror defaults: %v", err)
	}
	if len(cfg.OSVMirrorEcosystems) != 2 || cfg.OSVMirrorInterval != time.Hour || cfg.OSVMirrorFullRefresh != 7*24*time.Hour {
		t.Fatalf("unexpected OSV mirror defaults: %+v", cfg)
	}
	for _, tc := range []struct{ key, value string }{
		{"PARCELOT_OSV_MIRROR_INTERVAL", "1m"},
		{"PARCELOT_OSV_MIRROR_FULL_REFRESH", "1h"},
		{"PARCELOT_OSV_MIRROR_INTERVAL", "not-a-duration"},
	} {
		t.Run(tc.key+"="+tc.value, func(t *testing.T) {
			clearTestConfigEnv(t)
			t.Setenv("PARCELOT_ENV", "development")
			t.Setenv(tc.key, tc.value)
			if _, err := Load(); err == nil {
				t.Fatalf("%s=%q accepted", tc.key, tc.value)
			}
		})
	}
}
