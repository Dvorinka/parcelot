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

func configFilePath() (string, error) {
	if xdg := strings.TrimSpace(os.Getenv("XDG_CONFIG_HOME")); xdg != "" {
		return filepath.Join(xdg, "hexu", "config.json"), nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(home, ".config", "hexu", "config.json"), nil
}

func loadCLIConfig() cliConfig {
	p, err := configFilePath()
	if err != nil {
		return cliConfig{}
	}
	raw, err := os.ReadFile(p)
	if err != nil {
		return cliConfig{}
	}
	var cfg cliConfig
	_ = json.Unmarshal(raw, &cfg)
	return cfg
}

func saveProfileConfig(profileName, url, token string) error {
	if strings.TrimSpace(profileName) == "" {
		profileName = "default"
	}
	p, err := configFilePath()
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		return err
	}
	cfg := loadCLIConfig()
	if cfg.Profiles == nil {
		cfg.Profiles = map[string]cliProfile{}
	}
	normURL := strings.TrimRight(strings.TrimSpace(url), "/")
	cfg.Profiles[profileName] = cliProfile{URL: normURL, Token: strings.TrimSpace(token)}
	cfg.CurrentProfile = profileName
	if profileName == "default" {
		cfg.URL = normURL
		cfg.Token = strings.TrimSpace(token)
	}
	raw, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(p, append(raw, '\n'), 0o600)
}

func resolveClient(profileOverride, urlOverride, tokenOverride string) client {
	cfg := loadCLIConfig()
	profile := strings.TrimSpace(profileOverride)
	if profile == "" {
		profile = strings.TrimSpace(getenv("HEXU_PROFILE"))
	}
	if profile == "" {
		profile = strings.TrimSpace(cfg.CurrentProfile)
	}
	if profile == "" {
		profile = "default"
	}

	var base, token string
	if p, ok := cfg.Profiles[profile]; ok {
		base = p.URL
		token = p.Token
	} else if profile == "default" {
		base = cfg.URL
		token = cfg.Token
	}

	if v := strings.TrimSpace(getenv("HEXU_URL")); v != "" {
		base = v
	}
	if v := strings.TrimSpace(getenv("HEXU_TOKEN")); v != "" {
		token = v
	}
	if strings.TrimSpace(urlOverride) != "" {
		base = urlOverride
	}
	if strings.TrimSpace(tokenOverride) != "" {
		token = tokenOverride
	}
	if base == "" {
		base = "http://localhost:18080"
	}

	return client{
		base:  strings.TrimRight(base, "/"),
		token: strings.TrimSpace(token),
		http:  &http.Client{Timeout: 30 * time.Second},
	}
}

func (c client) doJSON(ctx context.Context, method, path string, reqBody any, useAuth bool, out any) (int, []byte, error) {
	if c.http == nil {
		c.http = &http.Client{Timeout: 30 * time.Second}
	}
	var bodyReader io.Reader
	if reqBody != nil {
		raw, err := json.Marshal(reqBody)
		if err != nil {
			return 0, nil, err
		}
		bodyReader = bytes.NewReader(raw)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.base+path, bodyReader)
	if err != nil {
		return 0, nil, err
	}
	if reqBody != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set("Accept", "application/json")
	if useAuth {
		if c.token == "" {
			return 0, nil, fmt.Errorf("no Parcelot API token configured; run `parcelot connect --url %s` or set PARCELOT_TOKEN (legacy HEXU_TOKEN)", c.base)
		}
		req.Header.Set("Authorization", "Bearer "+c.token)
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	rawResp, err := io.ReadAll(io.LimitReader(resp.Body, 16<<20))
	if err != nil {
		return resp.StatusCode, nil, err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		var apiErr apiErrorEnvelope
		_ = json.Unmarshal(rawResp, &apiErr)
		return resp.StatusCode, rawResp, &apiHTTPError{
			StatusCode: resp.StatusCode,
			Code:       apiErr.Error.Code,
			Message:    apiErr.Error.Message,
			Body:       strings.TrimSpace(string(rawResp)),
		}
	}
	if out != nil && len(bytes.TrimSpace(rawResp)) > 0 {
		if err := json.Unmarshal(rawResp, out); err != nil {
			return resp.StatusCode, rawResp, fmt.Errorf("decode response: %w", err)
		}
	}
	return resp.StatusCode, rawResp, nil
}
