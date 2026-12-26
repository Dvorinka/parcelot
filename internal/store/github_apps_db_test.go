//go:build dbtest

package store

import (
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"
)

func TestGitHubAppStoreLifecycleSharingAndAccess(t *testing.T) {
	st, ctx := openDBTestStore(t)
	orgA, userA := newDBTestOrgAndUser(t, st, ctx)
	orgB, _ := newDBTestOrgAndUser(t, st, ctx)
	appNumID := time.Now().UnixNano()

	created, err := st.PutGitHubApp(ctx, GitHubApp{
		OrgID: orgA, AppID: appNumID, Slug: "app-a", Name: "App A",
		PEMCiphertext: []byte("pem-1"), PEMNonce: []byte("nonce-1"),
		SecretCiphertext: []byte("secret-1"), SecretNonce: []byte("secret-nonce-1"),
		ClientID: "client-a", ClientSecretCiphertext: []byte("client-secret-1"), ClientSecretNonce: []byte("client-nonce-1"),
		HTMLURL: "https://github.com/apps/app-a", CreatedBy: userA,
	})
	if err != nil {
		t.Fatalf("PutGitHubApp create: %v", err)
	}
	if created.ID == uuid.Nil || created.OrgID != orgA || created.AppID != appNumID ||
		created.CreatedBy != userA || string(created.PEMCiphertext) != "pem-1" {
		t.Fatalf("unexpected created app: %+v", created)
	}

	refreshed, err := st.PutGitHubApp(ctx, GitHubApp{
		OrgID: orgA, AppID: appNumID, Slug: "app-a2", Name: "App A2",
		PEMCiphertext: []byte("pem-2"), PEMNonce: []byte("nonce-2"),
		SecretCiphertext: []byte("secret-2"), SecretNonce: []byte("secret-nonce-2"),
		HTMLURL: "https://github.com/apps/app-a2", CreatedBy: userA,
	})
	if err != nil {
		t.Fatalf("PutGitHubApp refresh: %v", err)
	}
	if refreshed.ID != created.ID || string(refreshed.PEMCiphertext) != "pem-2" ||
		refreshed.ClientID != "client-a" || string(refreshed.ClientSecretCiphertext) != "client-secret-1" {
		t.Fatalf("credential refresh lost retained fields: %+v", refreshed)
	}

	owned, err := st.GitHubApps(ctx, orgA)
	if err != nil || len(owned) != 1 || owned[0].ID != created.ID {
		t.Fatalf("GitHubApps(orgA) = (%+v, %v)", owned, err)
	}
	otherOwned, err := st.GitHubApps(ctx, orgB)
	if err != nil || len(otherOwned) != 0 {
		t.Fatalf("GitHubApps(orgB) = (%+v, %v)", otherOwned, err)
	}
	if _, err := st.GitHubAppByID(ctx, orgB, created.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("GitHubAppByID cross-org err = %v, want ErrNotFound", err)
	}
	if _, err := st.GitHubAppForOrgAccess(ctx, orgB, created.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("GitHubAppForOrgAccess unshared err = %v, want ErrNotFound", err)
	}

	shared, err := st.UpdateGitHubAppSettings(ctx, orgA, created.ID, "client-a", []byte("client-secret-1"), []byte("client-nonce-1"), true, true)
	if err != nil || !shared.IsShared || !shared.Public {
		t.Fatalf("UpdateGitHubAppSettings = (%+v, %v)", shared, err)
	}
	availableB, err := st.AvailableGitHubApps(ctx, orgB)
	if err != nil || len(availableB) != 1 || availableB[0].ID != created.ID {
		t.Fatalf("AvailableGitHubApps(orgB) = (%+v, %v)", availableB, err)
	}
	if accessed, err := st.GitHubAppForOrgAccess(ctx, orgB, created.ID); err != nil || accessed.ID != created.ID {
		t.Fatalf("GitHubAppForOrgAccess shared = (%+v, %v)", accessed, err)
	}
	if _, err := st.UpdateGitHubAppSettings(ctx, orgB, created.ID, "x", nil, nil, false, false); !errors.Is(err, ErrNotFound) {
		t.Fatalf("non-owner UpdateGitHubAppSettings err = %v, want ErrNotFound", err)
	}

	renamed, err := st.UpdateGitHubAppMetadata(ctx, orgA, created.ID, "app-a3", "App A3", "https://github.com/apps/app-a3")
	if err != nil || renamed.Slug != "app-a3" || renamed.Name != "App A3" || renamed.HTMLURL != "https://github.com/apps/app-a3" {
		t.Fatalf("UpdateGitHubAppMetadata = (%+v, %v)", renamed, err)
	}
	all, err := st.AllGitHubApps(ctx)
	if err != nil {
		t.Fatalf("AllGitHubApps: %v", err)
	}
	foundInAll := false
	for _, app := range all {
		if app.ID == created.ID {
			foundInAll = true
			break
		}
	}
	if !foundInAll {
		t.Fatal("AllGitHubApps did not include stored app")
	}

	installationID := time.Now().UnixNano() + 1
	conn, err := st.UpsertInstallationConnection(ctx, orgA, created.ID, installationID, "acme", "Organization", "selected", []byte(`{}`))
	if err != nil {
		t.Fatalf("UpsertInstallationConnection: %v", err)
	}
	resolved, err := st.ConnectionByAppInstallation(ctx, created.ID, installationID)
	if err != nil || resolved.ID != conn.ID {
		t.Fatalf("ConnectionByAppInstallation = (%+v, %v)", resolved, err)
	}
	if err := st.DisconnectConnection(ctx, orgA, conn.ID); err != nil {
		t.Fatalf("DisconnectConnection: %v", err)
	}
	if _, err := st.ConnectionByAppInstallation(ctx, created.ID, installationID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("disconnected ConnectionByAppInstallation err = %v, want ErrNotFound", err)
	}

	if err := st.DeleteGitHubApp(ctx, orgB, created.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("non-owner DeleteGitHubApp err = %v, want ErrNotFound", err)
	}
	if err := st.DeleteGitHubApp(ctx, orgA, created.ID); err != nil {
		t.Fatalf("owner DeleteGitHubApp: %v", err)
	}
	if err := st.DeleteGitHubApp(ctx, orgA, created.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("second DeleteGitHubApp err = %v, want ErrNotFound", err)
	}
}
