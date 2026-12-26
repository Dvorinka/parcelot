package github

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

func testAppPEM(t *testing.T) (*rsa.PrivateKey, string) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	encoded := pem.EncodeToMemory(&pem.Block{
		Type:  "RSA PRIVATE KEY",
		Bytes: x509.MarshalPKCS1PrivateKey(key),
	})
	return key, string(encoded)
}

func TestNewAppParsesKeysAndSignsAppJWT(t *testing.T) {
	key, pkcs1PEM := testAppPEM(t)
	pkcs8DER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatalf("MarshalPKCS8PrivateKey: %v", err)
	}
	pkcs8PEM := string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pkcs8DER}))

	for name, keyPEM := range map[string]string{
		"pkcs1": pkcs1PEM,
		"pkcs8": pkcs8PEM,
	} {
		t.Run(name, func(t *testing.T) {
			app, err := NewApp("4242", keyPEM, "")
			if err != nil {
				t.Fatalf("NewApp: %v", err)
			}
			if app.apiBaseURL != "https://api.github.com" {
				t.Fatalf("default api base = %q", app.apiBaseURL)
			}
			issuedAt := time.Unix(1_800_000_000, 0)
			token, err := app.signAppJWT(issuedAt)
			if err != nil {
				t.Fatalf("signAppJWT: %v", err)
			}
			parts := strings.Split(token, ".")
			if len(parts) != 3 {
				t.Fatalf("token has %d parts", len(parts))
			}
			headerBytes, err := base64.RawURLEncoding.DecodeString(parts[0])
			if err != nil {
				t.Fatalf("decode header: %v", err)
			}
			var header struct {
				Algorithm string `json:"alg"`
				Type      string `json:"typ"`
			}
			if err := json.Unmarshal(headerBytes, &header); err != nil {
				t.Fatalf("unmarshal header: %v", err)
			}
			if header.Algorithm != "RS256" || header.Type != "JWT" {
				t.Fatalf("unexpected JWT header: %+v", header)
			}
			claimBytes, err := base64.RawURLEncoding.DecodeString(parts[1])
			if err != nil {
				t.Fatalf("decode claims: %v", err)
			}
			var claims struct {
				IssuedAt  int64  `json:"iat"`
				ExpiresAt int64  `json:"exp"`
				Issuer    string `json:"iss"`
			}
			if err := json.Unmarshal(claimBytes, &claims); err != nil {
				t.Fatalf("unmarshal claims: %v", err)
			}
			if claims.Issuer != "4242" {
				t.Fatalf("iss = %q, want 4242", claims.Issuer)
			}
			if claims.IssuedAt != issuedAt.Add(-time.Minute).Unix() {
				t.Fatalf("iat = %d, want %d", claims.IssuedAt, issuedAt.Add(-time.Minute).Unix())
			}
			if claims.ExpiresAt != issuedAt.Add(9*time.Minute).Unix() {
				t.Fatalf("exp = %d, want %d", claims.ExpiresAt, issuedAt.Add(9*time.Minute).Unix())
			}
			signature, err := base64.RawURLEncoding.DecodeString(parts[2])
			if err != nil {
				t.Fatalf("decode signature: %v", err)
			}
			digest := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
			if err := rsa.VerifyPKCS1v15(&key.PublicKey, crypto.Hash(0), digest[:], signature); err == nil {
				t.Fatal("RS256 signature verified with hash identifier 0")
			}
			if err := rsa.VerifyPKCS1v15(&key.PublicKey, crypto.SHA256, digest[:], signature); err != nil {
				t.Fatalf("JWT signature did not verify: %v", err)
			}
		})
	}

	if _, err := NewApp("1", "not-a-pem", ""); err == nil {
		t.Fatal("invalid PEM accepted")
	}
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("ecdsa.GenerateKey: %v", err)
	}
	ecDER, err := x509.MarshalPKCS8PrivateKey(ecKey)
	if err != nil {
		t.Fatalf("marshal EC key: %v", err)
	}
	ecPEM := string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: ecDER}))
	if _, err := NewApp("1", ecPEM, ""); err == nil {
		t.Fatal("non-RSA key accepted")
	}
}

func TestInstallationTokenCacheRefreshAndIsolation(t *testing.T) {
	_, pemText := testAppPEM(t)
	var mu sync.Mutex
	mints := map[int64]int{}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			t.Fatalf("unexpected method %s", r.Method)
		}
		if !strings.HasPrefix(r.Header.Get("Authorization"), "Bearer ") {
			t.Fatalf("missing app JWT")
		}
		var installationID int64
		if _, err := fmt.Sscanf(r.URL.Path, "/app/installations/%d/access_tokens", &installationID); err != nil {
			t.Fatalf("unexpected path %q", r.URL.Path)
		}
		mu.Lock()
		mints[installationID]++
		call := mints[installationID]
		mu.Unlock()
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"token":      fmt.Sprintf("ghs_install_%d_%d", installationID, call),
			"expires_at": time.Now().UTC().Add(time.Hour).Format(time.RFC3339),
		})
	}))
	defer server.Close()

	app, err := NewApp("9", pemText, server.URL)
	if err != nil {
		t.Fatalf("NewApp: %v", err)
	}
	ctx := context.Background()
	first, err := app.InstallationToken(ctx, 10)
	if err != nil {
		t.Fatalf("InstallationToken #1: %v", err)
	}
	second, err := app.InstallationToken(ctx, 10)
	if err != nil || second != first {
		t.Fatalf("InstallationToken cache miss: %q/%q err=%v", first, second, err)
	}
	other, err := app.InstallationToken(ctx, 20)
	if err != nil {
		t.Fatalf("InstallationToken other: %v", err)
	}
	if other == first {
		t.Fatalf("installation token shared across installations: %q", other)
	}
	mu.Lock()
	if mints[10] != 1 || mints[20] != 1 {
		t.Fatalf("mint counts = %+v", mints)
	}
	mu.Unlock()

	app.tokenMu.Lock()
	app.installationTokens[10] = installationToken{value: first, expiresAt: time.Now().Add(30 * time.Second)}
	app.tokenMu.Unlock()
	refreshed, err := app.InstallationToken(ctx, 10)
	if err != nil || refreshed == first {
		t.Fatalf("near-expiry token was not refreshed: %q (old %q) err=%v", refreshed, first, err)
	}
	mu.Lock()
	if mints[10] != 2 {
		t.Fatalf("mints after refresh = %d, want 2", mints[10])
	}
	mu.Unlock()
}

func TestListInstallationsPaginationGuard(t *testing.T) {
	_, pemText := testAppPEM(t)
	requests := 0
	page := make([]map[string]any, 100)
	for i := range page {
		page[i] = map[string]any{"id": 1000 + i}
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests++
		_ = json.NewEncoder(w).Encode(page)
	}))
	defer server.Close()

	app, err := NewApp("9", pemText, server.URL)
	if err != nil {
		t.Fatalf("NewApp: %v", err)
	}
	_, err = app.ListInstallations(context.Background())
	if err == nil || !strings.Contains(err.Error(), "20 pages") {
		t.Fatalf("ListInstallations error = %v, want pagination guard", err)
	}
	if requests != 20 {
		t.Fatalf("requests = %d, want 20", requests)
	}
}

func TestScopedInstallationTokenRequiresCompleteResponse(t *testing.T) {
	_, pemText := testAppPEM(t)
	calls := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		switch calls {
		case 1:
			_ = json.NewEncoder(w).Encode(map[string]any{
				"token":      "",
				"expires_at": time.Now().UTC().Add(time.Hour).Format(time.RFC3339),
			})
		default:
			_ = json.NewEncoder(w).Encode(map[string]any{"token": "ghs_without_expiry"})
		}
	}))
	defer server.Close()

	app, err := NewApp("9", pemText, server.URL)
	if err != nil {
		t.Fatalf("NewApp: %v", err)
	}
	if _, err := app.CreateScopedInstallationToken(context.Background(), 77, "repo", nil); err == nil {
		t.Fatal("empty permission set accepted")
	}
	if calls != 0 {
		t.Fatalf("validation error performed %d HTTP calls", calls)
	}
	if _, err := app.CreateScopedInstallationToken(context.Background(), 77, "repo", map[string]string{"contents": "read"}); err == nil {
		t.Fatal("response missing token accepted")
	}
	if _, err := app.CreateScopedInstallationToken(context.Background(), 77, "repo", map[string]string{"contents": "read"}); err == nil {
		t.Fatal("response missing expires_at accepted")
	}
	if err := RevokeInstallationToken(context.Background(), server.URL, "   "); err == nil {
		t.Fatal("blank installation token accepted for revocation")
	}
}
