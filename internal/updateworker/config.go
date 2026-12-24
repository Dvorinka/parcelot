package updateworker

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// parcelotKey maps a HEXU_* environment key to its PARCELOT_* equivalent.
func parcelotKey(key string) string {
	if strings.HasPrefix(key, "HEXU_") {
		return "PARCELOT_" + strings.TrimPrefix(key, "HEXU_")
	}
	return key
}

// lookupEnv prefers the PARCELOT_* variant over the legacy HEXU_* variant.
func lookupEnv(key string) (string, bool) {
	if v, ok := os.LookupEnv(parcelotKey(key)); ok && v != "" {
		return v, true
	}
	if v, ok := os.LookupEnv(key); ok && v != "" {
		return v, true
	}
	return "", false
}

// getenv returns the value for key, preferring PARCELOT_* over HEXU_*, or "".
func getenv(key string) string {
	v, _ := lookupEnv(key)
	return v
}

// Config holds local execution settings for the external update worker.
// Secrets live only in environment variables or a mode-0600 JSON config file.
type Config struct {
	Server       string
	Token        string
	RenovatePath string
	// SandboxPath optionally wraps lockfile-regen commands via hexu-sandbox.
	SandboxPath  string
	WorkDir      string
	PollInterval time.Duration
	Once         bool
	AllowApply   bool
	// CommandRunner, when set, replaces real subprocess execution in tests.
	CommandRunner func(ctx context.Context, dir string, argv []string, env []string) ([]byte, error)
}

type fileConfig struct {
	Server string `json:"server"`
	Token  string `json:"token"`
}

func defaultConfigPath() string {
	home, err := os.UserHomeDir()
	if err != nil || strings.TrimSpace(home) == "" {
		return ""
	}
	return filepath.Join(home, ".config", "hexu-update-worker", "config.json")
}

func defaultWorkDir() string {
	home, err := os.UserHomeDir()
	if err == nil && strings.TrimSpace(home) != "" {
		return filepath.Join(home, ".cache", "hexu-update-worker")
	}
	return filepath.Join(os.TempDir(), "hexu-update-worker")
}

// LoadConfig reads environment variables first and optionally merges a mode-0600 JSON config.
func LoadConfig() (Config, error) {
	cfg := Config{
		Server:       env("HEXU_UPDATE_WORKER_SERVER", "http://localhost:18080"),
		Token:        getenv("HEXU_UPDATE_WORKER_TOKEN"),
		RenovatePath: env("HEXU_UPDATE_WORKER_RENOVATE", "renovate"),
		SandboxPath:  env("HEXU_UPDATE_WORKER_SANDBOX", ""),
		WorkDir:      env("HEXU_UPDATE_WORKER_WORK_DIR", defaultWorkDir()),
		PollInterval: durationEnv("HEXU_UPDATE_WORKER_POLL_INTERVAL", 5*time.Second),
		Once:         boolEnv("HEXU_UPDATE_WORKER_ONCE"),
		AllowApply:   boolEnv("HEXU_UPDATE_WORKER_ALLOW_APPLY"),
	}

	path := env("HEXU_UPDATE_WORKER_CONFIG", defaultConfigPath())
	if path != "" {
		info, err := os.Stat(path)
		if err == nil {
			if !info.Mode().IsRegular() {
				return Config{}, fmt.Errorf("update worker config %s must be a regular file", path)
			}
			if info.Mode().Perm()&0o077 != 0 {
				return Config{}, fmt.Errorf("update worker config %s must have mode 0600 or stricter", path)
			}
			data, readErr := os.ReadFile(path)
			if readErr != nil {
				return Config{}, readErr
			}
			var file fileConfig
			if decErr := json.Unmarshal(data, &file); decErr != nil {
				return Config{}, fmt.Errorf("decode update worker config: %w", decErr)
			}
			if cfg.Token == "" {
				cfg.Token = file.Token
			}
			if getenv("HEXU_UPDATE_WORKER_SERVER") == "" && file.Server != "" {
				cfg.Server = file.Server
			}
		} else if !os.IsNotExist(err) {
			return Config{}, err
		}
	}

	cfg.Server = strings.TrimRight(strings.TrimSpace(cfg.Server), "/")
	cfg.Token = strings.TrimSpace(cfg.Token)
	cfg.RenovatePath = strings.TrimSpace(cfg.RenovatePath)
	cfg.SandboxPath = strings.TrimSpace(cfg.SandboxPath)
	cfg.WorkDir = strings.TrimSpace(cfg.WorkDir)

	if cfg.Server == "" || strings.ContainsRune(cfg.Server, 0) {
		return Config{}, fmt.Errorf("update worker server is invalid")
	}
	if cfg.Token == "" || strings.ContainsRune(cfg.Token, 0) {
		return Config{}, fmt.Errorf("update worker token is required via HEXU_UPDATE_WORKER_TOKEN or mode-0600 config")
	}
	if cfg.RenovatePath == "" || strings.ContainsRune(cfg.RenovatePath, 0) {
		return Config{}, fmt.Errorf("renovate executable path is invalid")
	}
	if cfg.WorkDir == "" || strings.ContainsRune(cfg.WorkDir, 0) {
		return Config{}, fmt.Errorf("update worker work directory is invalid")
	}
	if cfg.PollInterval < time.Second || cfg.PollInterval > time.Minute {
		return Config{}, fmt.Errorf("update worker poll interval must be between 1s and 60s")
	}
	return cfg, nil
}

func env(key, def string) string {
	if v, ok := lookupEnv(key); ok {
		return v
	}
	return def
}

func durationEnv(key string, def time.Duration) time.Duration {
	if v, ok := lookupEnv(key); ok {
		if parsed, err := time.ParseDuration(v); err == nil {
			return parsed
		}
	}
	return def
}

func boolEnv(key string) bool {
	value := strings.ToLower(strings.TrimSpace(getenv(key)))
	return value == "1" || value == "true" || value == "yes"
}
