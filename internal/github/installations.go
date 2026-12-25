package github

import (
	"context"
	"fmt"
	"net/http"
	"time"
)

const installationPageLimit = 20

// AppMetadata describes a registered GitHub App fetched via GET /app.
type AppMetadata struct {
	ID                 int64             `json:"id"`
	Slug               string            `json:"slug"`
	Name               string            `json:"name"`
	Description        string            `json:"description"`
	HTMLURL            string            `json:"html_url"`
	ExternalURL        string            `json:"external_url"`
	Permissions        map[string]string `json:"permissions"`
	Events             []string          `json:"events"`
	InstallationsCount int               `json:"installations_count"`
}

// AppInstallation describes one GitHub App installation returned by GET /app/installations.
type AppInstallation struct {
	ID                  int64             `json:"id"`
	RepositorySelection string            `json:"repository_selection"`
	Permissions         map[string]string `json:"permissions"`
	Events              []string          `json:"events"`
	SuspendedAt         *time.Time        `json:"suspended_at"`
	HTMLURL             string            `json:"html_url"`
	Account             struct {
		Login string `json:"login"`
		Type  string `json:"type"`
	} `json:"account"`
}

// GetMetadata verifies App JWT authentication and retrieves live GitHub App metadata.
func (a *App) GetMetadata(ctx context.Context) (AppMetadata, error) {
	var metadata AppMetadata
	if err := a.callAsApp(ctx, http.MethodGet, "/app", nil, &metadata); err != nil {
		return AppMetadata{}, err
	}
	return metadata, nil
}

// GetInstallation loads one live installation via GET /app/installations/{installation_id}.
func (a *App) GetInstallation(ctx context.Context, installationID int64) (AppInstallation, error) {
	var installation AppInstallation
	path := fmt.Sprintf("/app/installations/%d", installationID)
	if err := a.callAsApp(ctx, http.MethodGet, path, nil, &installation); err != nil {
		return AppInstallation{}, err
	}
	return installation, nil
}

// ListInstallations lists all installations of this GitHub App via GET /app/installations.
func (a *App) ListInstallations(ctx context.Context) ([]AppInstallation, error) {
	installations := make([]AppInstallation, 0)
	for page := 1; page <= installationPageLimit; page++ {
		var batch []AppInstallation
		path := fmt.Sprintf("/app/installations?per_page=100&page=%d", page)
		if err := a.callAsApp(ctx, http.MethodGet, path, nil, &batch); err != nil {
			return nil, err
		}
		installations = append(installations, batch...)
		if len(batch) < 100 {
			return installations, nil
		}
	}
	return installations, fmt.Errorf("app installation pagination exceeded %d pages", installationPageLimit)
}
