package github

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
)

// ManifestConversion is the credential bundle returned by the manifest flow.
type ManifestConversion struct {
	ID            int64  `json:"id"`
	Slug          string `json:"slug"`
	Name          string `json:"name"`
	PEM           string `json:"pem"`
	WebhookSecret string `json:"webhook_secret"`
	ClientID      string `json:"client_id"`
	ClientSecret  string `json:"client_secret"`
	HTMLURL       string `json:"html_url"`
}

// ConvertManifestCode exchanges GitHub's one-time manifest code for app credentials.
func (c *Client) ConvertManifestCode(ctx context.Context, code string) (ManifestConversion, error) {
	var conversion ManifestConversion
	path := "/app-manifests/" + url.PathEscape(code) + "/conversions"
	if err := c.api(ctx, http.MethodPost, path, map[string]any{}, &conversion); err != nil {
		return ManifestConversion{}, fmt.Errorf("convert GitHub App manifest: %w", err)
	}
	return conversion, nil
}
