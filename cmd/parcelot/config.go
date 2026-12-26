package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/dvorinka/parcelot/internal/egress"
)

func lookupEnv(key string) (string, bool) {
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

type cliProfile struct {
	URL   string `json:"url"`
	Token string `json:"token"`
}

type cliConfig struct {
	CurrentProfile string                `json:"current_profile,omitempty"`
	Profiles       map[string]cliProfile `json:"profiles,omitempty"`
	URL            string                `json:"url,omitempty"`
	Token          string                `json:"token,omitempty"`
}

type apiErrorEnvelope struct {
	Error struct {
		Code    string `json:"code"`
		Message string `json:"message"`
	} `json:"error"`
}

type apiHTTPError struct {
	StatusCode int
	Code       string
	Message    string
	Body       string
}

func (e *apiHTTPError) Error() string {
	if e.Message != "" {
		return fmt.Sprintf("HTTP %d (%s): %s", e.StatusCode, e.Code, e.Message)
	}
	return fmt.Sprintf("HTTP %d: %s", e.StatusCode, e.Body)
}

type client struct {
	base  string
	token string
	http  *http.Client
}

const defaultCLIBaseURL = "http://localhost:18080"

func configFilePath() (string, error) {
	if xdg := strings.TrimSpace(os.Getenv("XDG_CONFIG_HOME")); xdg != "" {
		return filepath.Join(xdg, "parcelot", "config.json"), nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(home, ".config", "parcelot", "config.json"), nil
}

func loadCLIConfig() cliConfig {
	path, err := configFilePath()
	if err != nil {
		return cliConfig{}
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return cliConfig{}
	}
	var cfg cliConfig
	_ = json.Unmarshal(raw, &cfg)
	return cfg
}

func writeCLIConfig(cfg cliConfig) error {
	path, err := configFilePath()
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	raw, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return err
	}
	return writeFileAtomic(path, append(raw, '\n'), 0o600)
}

func saveProfileConfig(profileName, url, token string) error {
	profileName = strings.TrimSpace(profileName)
	if profileName == "" {
		profileName = "default"
	}
	cfg := loadCLIConfig()
	if cfg.Profiles == nil {
		cfg.Profiles = map[string]cliProfile{}
	}
	normalizedURL := strings.TrimRight(strings.TrimSpace(url), "/")
	normalizedToken := strings.TrimSpace(token)
	cfg.Profiles[profileName] = cliProfile{URL: normalizedURL, Token: normalizedToken}
	cfg.CurrentProfile = profileName
	if profileName == "default" {
		cfg.URL = normalizedURL
		cfg.Token = normalizedToken
	}
	return writeCLIConfig(cfg)
}

func selectCLIProfile(cfg cliConfig, override string) string {
	for _, candidate := range []string{override, getenv("PARCELOT_PROFILE"), cfg.CurrentProfile} {
		if trimmed := strings.TrimSpace(candidate); trimmed != "" {
			return trimmed
		}
	}
	return "default"
}

func resolveClient(profileOverride, urlOverride, tokenOverride string) client {
	cfg := loadCLIConfig()
	profile := selectCLIProfile(cfg, profileOverride)
	var base, token string
	if entry, ok := cfg.Profiles[profile]; ok {
		base, token = entry.URL, entry.Token
	} else if profile == "default" {
		base, token = cfg.URL, cfg.Token
	}
	if envURL := strings.TrimSpace(getenv("PARCELOT_URL")); envURL != "" {
		base = envURL
	}
	if envToken := strings.TrimSpace(getenv("PARCELOT_TOKEN")); envToken != "" {
		token = envToken
	}
	if override := strings.TrimSpace(urlOverride); override != "" {
		base = override
	}
	if override := strings.TrimSpace(tokenOverride); override != "" {
		token = override
	}
	if base == "" {
		base = defaultCLIBaseURL
	}
	return client{
		base:  strings.TrimRight(base, "/"),
		token: strings.TrimSpace(token),
		http:  egress.WrapClient(&http.Client{Timeout: 30 * time.Second}),
	}
}

func (c client) doJSON(ctx context.Context, method, path string, reqBody any, useAuth bool, out any) (int, []byte, error) {
	httpClient := c.http
	if httpClient == nil {
		httpClient = egress.WrapClient(&http.Client{Timeout: 30 * time.Second})
	}
	var bodyReader io.Reader
	if reqBody != nil {
		encoded, err := json.Marshal(reqBody)
		if err != nil {
			return 0, nil, err
		}
		bodyReader = bytes.NewReader(encoded)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.base+path, bodyReader)
	if err != nil {
		return 0, nil, err
	}
	req.Header.Set("Accept", "application/json")
	if reqBody != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if useAuth {
		if c.token == "" {
			return 0, nil, fmt.Errorf("no Parcelot API token configured; run `parcelot connect --url %s` or set PARCELOT_TOKEN", c.base)
		}
		req.Header.Set("Authorization", "Bearer "+c.token)
	}
	resp, err := httpClient.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 16<<20))
	if err != nil {
		return resp.StatusCode, nil, err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		var envelope apiErrorEnvelope
		_ = json.Unmarshal(body, &envelope)
		return resp.StatusCode, body, &apiHTTPError{
			StatusCode: resp.StatusCode,
			Code:       envelope.Error.Code,
			Message:    envelope.Error.Message,
			Body:       strings.TrimSpace(string(body)),
		}
	}
	if out != nil && len(bytes.TrimSpace(body)) > 0 {
		if err := json.Unmarshal(body, out); err != nil {
			return resp.StatusCode, body, fmt.Errorf("decode response: %w", err)
		}
	}
	return resp.StatusCode, body, nil
}
