package agentworker

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/dvorinka/parcelot/internal/agentcontract"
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

const maxTokenFileBytes = 4096

// Config holds local execution settings for the external isolated agent worker.
// Secrets come only from environment variables or a mode-0600 token file.
type Config struct {
	Server          string
	Token           string
	Provider        agentcontract.Provider
	ProviderCommand string
	ProviderModel   string
	AllowApply      bool
	WorkDir         string
	PollInterval    time.Duration
	Once            bool
}

func defaultWorkDir() string {
	home, err := os.UserHomeDir()
	if err == nil && strings.TrimSpace(home) != "" {
		return filepath.Join(home, ".cache", "hexu-agent-worker")
	}
	return filepath.Join(os.TempDir(), "hexu-agent-worker")
}

// LoadConfig reads agent worker configuration and validates mode-0600 token files.
func LoadConfig() (Config, error) {
	provider, err := agentcontract.NormalizeProvider(getenv("HEXU_AGENT_PROVIDER"))
	if err != nil {
		return Config{}, err
	}
	cfg := Config{
		Server:          env("HEXU_AGENT_WORKER_SERVER", "http://localhost:18080"),
		Token:           getenv("HEXU_AGENT_WORKER_TOKEN"),
		Provider:        provider,
		ProviderCommand: getenv("HEXU_AGENT_PROVIDER_COMMAND"),
		ProviderModel:   getenv("HEXU_AGENT_PROVIDER_MODEL"),
		AllowApply:      boolEnv("HEXU_AGENT_WORKER_ALLOW_APPLY"),
		WorkDir:         env("HEXU_AGENT_WORKER_WORK_DIR", defaultWorkDir()),
		PollInterval:    durationEnv("HEXU_AGENT_WORKER_POLL_INTERVAL", 5*time.Second),
		Once:            boolEnv("HEXU_AGENT_WORKER_ONCE"),
	}
	if cfg.Token == "" {
		if tokenFile := strings.TrimSpace(getenv("HEXU_AGENT_WORKER_TOKEN_FILE")); tokenFile != "" {
			info, statErr := os.Stat(tokenFile)
			if statErr != nil {
				return Config{}, statErr
			}
			if !info.Mode().IsRegular() {
				return Config{}, fmt.Errorf("agent worker token file %s must be a regular file", tokenFile)
			}
			if info.Mode().Perm()&0o077 != 0 {
				return Config{}, fmt.Errorf("agent worker token file %s must have mode 0600 or stricter", tokenFile)
			}
			if info.Size() > maxTokenFileBytes {
				return Config{}, fmt.Errorf("agent worker token file exceeds %d bytes", maxTokenFileBytes)
			}
			raw, readErr := os.ReadFile(tokenFile)
			if readErr != nil {
				return Config{}, readErr
			}
			cfg.Token = string(raw)
		}
	}

	cfg.Server = strings.TrimRight(strings.TrimSpace(cfg.Server), "/")
	cfg.Token = strings.TrimSpace(cfg.Token)
	cfg.ProviderCommand = strings.TrimSpace(cfg.ProviderCommand)
	cfg.ProviderModel = strings.TrimSpace(cfg.ProviderModel)
	cfg.WorkDir = strings.TrimSpace(cfg.WorkDir)

	if cfg.Server == "" || strings.ContainsRune(cfg.Server, 0) {
		return Config{}, fmt.Errorf("agent worker server is invalid")
	}
	if cfg.Token == "" || (!strings.HasPrefix(cfg.Token, "parcelot_agentworker_") && !strings.HasPrefix(cfg.Token, "hexu_agentworker_")) || strings.ContainsAny(cfg.Token, "\r\n\x00 ") {
		return Config{}, fmt.Errorf("agent worker token must start with parcelot_agentworker_ (or legacy hexu_agentworker_) via PARCELOT_AGENT_WORKER_TOKEN or PARCELOT_AGENT_WORKER_TOKEN_FILE")
	}
	switch cfg.Provider {
	case agentcontract.ProviderCommand:
		if cfg.ProviderCommand == "" || strings.ContainsRune(cfg.ProviderCommand, 0) {
			return Config{}, fmt.Errorf("HEXU_AGENT_PROVIDER_COMMAND is required for the command provider")
		}
	case agentcontract.ProviderClaudeCode:
		if cfg.ProviderCommand == "" {
			cfg.ProviderCommand = "claude"
		}
	case agentcontract.ProviderCodex:
		if cfg.ProviderCommand == "" {
			cfg.ProviderCommand = "codex"
		}
	}
	if strings.ContainsRune(cfg.ProviderCommand, 0) || strings.ContainsRune(cfg.ProviderModel, 0) {
		return Config{}, fmt.Errorf("provider command or model contains invalid null byte")
	}
	if cfg.WorkDir == "" || strings.ContainsRune(cfg.WorkDir, 0) {
		return Config{}, fmt.Errorf("agent worker work directory is invalid")
	}
	if cfg.PollInterval < time.Second || cfg.PollInterval > time.Minute {
		return Config{}, fmt.Errorf("agent worker poll interval must be between 1s and 60s")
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
