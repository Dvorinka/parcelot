package api

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"

	"github.com/dvorinka/parcelot/internal/config"
	"github.com/dvorinka/parcelot/internal/store"
)

func TestGitHubAppStateRoundTripAndFailClosed(t *testing.T) {
	secret := []byte("01234567890123456789012345678901")
	now := time.Unix(1_800_000_000, 0)
	orgID := uuid.New()
	userID := uuid.New()
	appID := uuid.New()

	token, err := signGitHubAppState(secret, githubAppFlowState{
		Kind: "install", OrgID: orgID, UserID: userID, AppID: appID, Shared: true, Public: true,
		IssuedAt: now.Unix(),
	})
	if err != nil {
		t.Fatalf("signGitHubAppState: %v", err)
	}
	state, err := verifyGitHubAppState(secret, token, "install", orgID, userID, now)
	if err != nil {
		t.Fatalf("verifyGitHubAppState: %v", err)
	}
	if state.Kind != "install" || state.OrgID != orgID || state.UserID != userID ||
		state.AppID != appID || !state.Shared || !state.Public || state.Nonce == "" || state.IssuedAt != now.Unix() {
		t.Fatalf("unexpected state: %+v", state)
	}

	second, err := signGitHubAppState(secret, githubAppFlowState{
		Kind: "install", OrgID: orgID, UserID: userID, AppID: appID, Shared: true, Public: true,
		IssuedAt: now.Unix(),
	})
	if err != nil {
		t.Fatalf("second sign: %v", err)
	}
	if second == token {
		t.Fatal("signed state tokens reused nonce")
	}

	expired, err := signGitHubAppState(secret, githubAppFlowState{
		Kind: "install", OrgID: orgID, UserID: userID, AppID: appID,
		IssuedAt: now.Add(-ghAppStateTTL - time.Second).Unix(),
	})
	if err != nil {
		t.Fatalf("sign expired: %v", err)
	}

	rejections := []struct {
		name      string
		secret    []byte
		token     string
		kind      string
		orgID     uuid.UUID
		userID    uuid.UUID
		now       time.Time
		wantError string
	}{
		{"empty secret", nil, token, "install", orgID, userID, now, "not configured"},
		{"empty token", secret, "", "install", orgID, userID, now, "malformed"},
		{"malformed token", secret, "not-a-token", "install", orgID, userID, now, "malformed"},
		{"bad signature encoding", secret, strings.Split(token, ".")[0] + ".%%%", "install", orgID, userID, now, "invalid state signature"},
		{"wrong secret", []byte("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"), token, "install", orgID, userID, now, "signature mismatch"},
		{"tampered payload", secret, "e30." + strings.Split(token, ".")[1], "install", orgID, userID, now, "signature mismatch"},
		{"wrong kind", secret, token, "manifest", orgID, userID, now, "binding mismatch"},
		{"wrong org", secret, token, "install", uuid.New(), userID, now, "binding mismatch"},
		{"wrong user", secret, token, "install", orgID, uuid.New(), now, "binding mismatch"},
		{"expired", secret, expired, "install", orgID, userID, now, "expired"},
	}
	for _, tc := range rejections {
		t.Run(tc.name, func(t *testing.T) {
			_, err := verifyGitHubAppState(tc.secret, tc.token, tc.kind, tc.orgID, tc.userID, tc.now)
			if err == nil || !strings.Contains(err.Error(), tc.wantError) {
				t.Fatalf("verify error = %v, want %q", err, tc.wantError)
			}
		})
	}
	if _, err := signGitHubAppState(nil, githubAppFlowState{Kind: "manifest"}); err == nil {
		t.Fatal("sign accepted empty secret")
	}
}

func TestGitHubAppURLDerivationAndView(t *testing.T) {
	cases := []struct {
		name string
		cfg  *config.Config
		want string
	}{
		{"nil config", nil, "https://github.com"},
		{"default api", &config.Config{GitHubAPIURL: "https://api.github.com/"}, "https://github.com"},
		{"ghes", &config.Config{GitHubAPIURL: "https://ghe.example.com/api/v3"}, "https://ghe.example.com"},
		{"ghes port", &config.Config{GitHubAPIURL: "http://ghe.local:8080/api/v3/"}, "http://ghe.local:8080"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			server := &Server{Cfg: tc.cfg}
			if got := server.githubHTMLBase(); got != tc.want {
				t.Fatalf("githubHTMLBase = %q, want %q", got, tc.want)
			}
		})
	}

	server := &Server{Cfg: &config.Config{
		GitHubAPIURL:  "https://ghe.example.com/api/v3",
		PublicBaseURL: "https://parcelot.example/",
	}}
	viewer := uuid.New()
	app := store.GitHubApp{
		ID: uuid.New(), OrgID: viewer, AppID: 77, Slug: "parcelot-app", Name: "Parcelot",
		SecretCiphertext: []byte("cipher"), HTMLURL: "https://ghe.example.com/apps/parcelot-app",
	}
	if got := server.githubAppHTMLBase(app); got != "https://ghe.example.com" {
		t.Fatalf("githubAppHTMLBase = %q", got)
	}
	view := server.githubAppView(app, viewer)
	if view["install_url"] != "https://ghe.example.com/apps/parcelot-app/installations/new" ||
		view["settings_url"] != "https://ghe.example.com/settings/apps/parcelot-app" ||
		view["webhook_url"] != "https://parcelot.example/api/v1/webhooks/github" ||
		view["has_webhook_secret"] != true || view["owned_by_org"] != true {
		t.Fatalf("unexpected app view: %+v", view)
	}
	app.Slug = ""
	deleteView := server.githubAppView(app, uuid.New())
	if _, ok := deleteView["install_url"]; ok {
		t.Fatalf("slugless app exposed install_url: %+v", deleteView)
	}
	if _, ok := deleteView["settings_url"]; ok {
		t.Fatalf("slugless app exposed settings_url: %+v", deleteView)
	}
}

func TestGitHubWebhookRejectsBeforeDatabaseAccess(t *testing.T) {
	gin.SetMode(gin.TestMode)
	server := &Server{}
	router := gin.New()
	router.POST("/api/v1/webhooks/github", server.githubWebhook)

	missingSignature := httptest.NewRequest(http.MethodPost, "/api/v1/webhooks/github", strings.NewReader(`{}`))
	recorder := httptest.NewRecorder()
	router.ServeHTTP(recorder, missingSignature)
	if recorder.Code != http.StatusUnauthorized || !strings.Contains(recorder.Body.String(), "invalid_signature") {
		t.Fatalf("missing signature = %d %s", recorder.Code, recorder.Body.String())
	}

	nonSHA256 := httptest.NewRequest(http.MethodPost, "/api/v1/webhooks/github", strings.NewReader(`{}`))
	nonSHA256.Header.Set("X-Hub-Signature-256", "sha1=deadbeef")
	recorder = httptest.NewRecorder()
	router.ServeHTTP(recorder, nonSHA256)
	if recorder.Code != http.StatusUnauthorized || !strings.Contains(recorder.Body.String(), "invalid_signature") {
		t.Fatalf("non-sha256 signature = %d %s", recorder.Code, recorder.Body.String())
	}

	oversized := httptest.NewRequest(http.MethodPost, "/api/v1/webhooks/github",
		strings.NewReader(strings.Repeat("x", (2<<20)+1)))
	oversized.Header.Set("X-Hub-Signature-256", "sha256=deadbeef")
	recorder = httptest.NewRecorder()
	router.ServeHTTP(recorder, oversized)
	if recorder.Code != http.StatusRequestEntityTooLarge || !strings.Contains(recorder.Body.String(), "payload_too_large") {
		t.Fatalf("oversized payload = %d %s", recorder.Code, recorder.Body.String())
	}
}
