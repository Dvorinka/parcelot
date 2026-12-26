package github

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"
)

const (
	appTokenRefreshMargin = time.Minute
	scopedRepoNameLimit   = 128
)

// App authenticates as a GitHub App and mints installation tokens.
type App struct {
	appID              string
	privateKey         *rsa.PrivateKey
	apiBaseURL         string
	tokenMu            sync.Mutex
	installationTokens map[int64]installationToken
}

type installationToken struct {
	value     string
	expiresAt time.Time
}

// NewApp parses a PEM RSA private key.
func NewApp(id, privateKeyPEM, apiBase string) (*App, error) {
	key, err := decodeAppPrivateKey(privateKeyPEM)
	if err != nil {
		return nil, err
	}
	return &App{
		appID:              id,
		privateKey:         key,
		apiBaseURL:         normalizeAPIBase(apiBase),
		installationTokens: make(map[int64]installationToken),
	}, nil
}

func decodeAppPrivateKey(pemText string) (*rsa.PrivateKey, error) {
	block, _ := pem.Decode([]byte(pemText))
	if block == nil {
		return nil, fmt.Errorf("github app private key is not PEM")
	}
	if key, err := x509.ParsePKCS1PrivateKey(block.Bytes); err == nil {
		return key, nil
	}
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("parse github app private key: %w", err)
	}
	key, ok := parsed.(*rsa.PrivateKey)
	if !ok {
		return nil, fmt.Errorf("github app private key is not RSA")
	}
	return key, nil
}

type appJWTHeader struct {
	Algorithm string `json:"alg"`
	Type      string `json:"typ"`
}

type appJWTClaims struct {
	IssuedAt  int64  `json:"iat"`
	ExpiresAt int64  `json:"exp"`
	Issuer    string `json:"iss"`
}

func (a *App) signAppJWT(now time.Time) (string, error) {
	headerJSON, err := json.Marshal(appJWTHeader{Algorithm: "RS256", Type: "JWT"})
	if err != nil {
		return "", err
	}
	claimsJSON, err := json.Marshal(appJWTClaims{
		IssuedAt:  now.Add(-time.Minute).Unix(),
		ExpiresAt: now.Add(9 * time.Minute).Unix(),
		Issuer:    a.appID,
	})
	if err != nil {
		return "", err
	}
	unsigned := base64.RawURLEncoding.EncodeToString(headerJSON) + "." +
		base64.RawURLEncoding.EncodeToString(claimsJSON)
	digest := sha256.Sum256([]byte(unsigned))
	signature, err := rsa.SignPKCS1v15(rand.Reader, a.privateKey, crypto.SHA256, digest[:])
	if err != nil {
		return "", err
	}
	return unsigned + "." + base64.RawURLEncoding.EncodeToString(signature), nil
}

func (a *App) callAsApp(ctx context.Context, method, path string, body, out any) error {
	assertion, err := a.signAppJWT(time.Now())
	if err != nil {
		return err
	}
	return New(a.apiBaseURL, assertion).api(ctx, method, path, body, out)
}

// InstallationToken mints or reuses an installation access token.
func (a *App) InstallationToken(ctx context.Context, installationID int64) (string, error) {
	if cached, ok := a.cachedToken(installationID); ok {
		return cached, nil
	}
	var response struct {
		Token     string    `json:"token"`
		ExpiresAt time.Time `json:"expires_at"`
	}
	path := fmt.Sprintf("/app/installations/%d/access_tokens", installationID)
	if err := a.callAsApp(ctx, http.MethodPost, path, map[string]any{}, &response); err != nil {
		return "", err
	}
	a.tokenMu.Lock()
	a.installationTokens[installationID] = installationToken{value: response.Token, expiresAt: response.ExpiresAt}
	a.tokenMu.Unlock()
	return response.Token, nil
}

func (a *App) cachedToken(installationID int64) (string, bool) {
	a.tokenMu.Lock()
	defer a.tokenMu.Unlock()
	entry, ok := a.installationTokens[installationID]
	if !ok || time.Until(entry.expiresAt) <= appTokenRefreshMargin {
		return "", false
	}
	return entry.value, true
}

// ScopedInstallationToken is a single-repository, narrowly scoped GitHub App token.
type ScopedInstallationToken struct {
	Token        string            `json:"token"`
	ExpiresAt    time.Time         `json:"expires_at"`
	Permissions  map[string]string `json:"permissions"`
	Repositories []string          `json:"repositories"`
}

var prohibitedScopedPermissions = map[string]struct{}{
	"workflows":            {},
	"actions":              {},
	"administration":       {},
	"secrets":              {},
	"organization_secrets": {},
	"environments":         {},
}

func validateScopedRepository(repoName string) (string, error) {
	trimmed := strings.TrimSpace(repoName)
	if trimmed == "" || len(trimmed) > scopedRepoNameLimit || trimmed == "." || trimmed == ".." ||
		strings.ContainsAny(trimmed, "/ \t\r\n\x00") {
		return "", fmt.Errorf("scoped installation token requires a single valid repository name")
	}
	return trimmed, nil
}

func normalizeScopedPermissions(permissions map[string]string) (map[string]string, error) {
	if len(permissions) == 0 {
		return nil, fmt.Errorf("scoped installation token requires explicit permissions")
	}
	normalized := make(map[string]string, len(permissions))
	for rawKey, rawValue := range permissions {
		key := strings.ToLower(strings.TrimSpace(rawKey))
		value := strings.ToLower(strings.TrimSpace(rawValue))
		if key == "" || value == "" || strings.ContainsAny(key+value, "\x00\r\n") {
			return nil, fmt.Errorf("scoped installation token contains invalid permission entry")
		}
		if _, forbidden := prohibitedScopedPermissions[key]; forbidden {
			return nil, fmt.Errorf("scoped installation token forbids privilege %q", key)
		}
		normalized[key] = value
	}
	return normalized, nil
}

// CreateScopedInstallationToken mints an uncached single-repository GitHub App
// installation token with least-privilege permissions and rejects workflow/admin
// scopes fail-closed before calling GitHub.
func (a *App) CreateScopedInstallationToken(ctx context.Context, installationID int64, repoName string, permissions map[string]string) (ScopedInstallationToken, error) {
	repo, err := validateScopedRepository(repoName)
	if err != nil {
		return ScopedInstallationToken{}, err
	}
	normalized, err := normalizeScopedPermissions(permissions)
	if err != nil {
		return ScopedInstallationToken{}, err
	}
	var response struct {
		Token     string    `json:"token"`
		ExpiresAt time.Time `json:"expires_at"`
	}
	path := fmt.Sprintf("/app/installations/%d/access_tokens", installationID)
	requestBody := map[string]any{
		"repositories": []string{repo},
		"permissions":  normalized,
	}
	if err := a.callAsApp(ctx, http.MethodPost, path, requestBody, &response); err != nil {
		return ScopedInstallationToken{}, err
	}
	if strings.TrimSpace(response.Token) == "" || response.ExpiresAt.IsZero() {
		return ScopedInstallationToken{}, fmt.Errorf("github installation token response missing token or expires_at")
	}
	return ScopedInstallationToken{
		Token:        response.Token,
		ExpiresAt:    response.ExpiresAt,
		Permissions:  normalized,
		Repositories: []string{repo},
	}, nil
}

// RevokeInstallationToken revokes an active GitHub App installation token using
// DELETE /installation/token authenticated with that token itself.
func RevokeInstallationToken(ctx context.Context, apiBase, token string) error {
	if strings.TrimSpace(token) == "" {
		return fmt.Errorf("installation token is required for revocation")
	}
	return New(apiBase, token).api(ctx, http.MethodDelete, "/installation/token", nil, nil)
}

// InstallationClient returns an installation-token client.
func (a *App) InstallationClient(ctx context.Context, installationID int64) (*Client, error) {
	token, err := a.InstallationToken(ctx, installationID)
	if err != nil {
		return nil, err
	}
	return New(a.apiBaseURL, token), nil
}
