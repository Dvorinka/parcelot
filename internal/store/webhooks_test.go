package store

import (
	"testing"

	"github.com/google/uuid"
)

func TestWebhookScopeKey(t *testing.T) {
	orgID := uuid.New()
	cases := []struct {
		name     string
		delivery WebhookDelivery
		want     string
	}{
		{"explicit scope trimmed", WebhookDelivery{ScopeKey: "  app-scope  ", OrgID: &orgID}, "app-scope"},
		{"org fallback", WebhookDelivery{OrgID: &orgID}, orgID.String()},
		{"unscoped", WebhookDelivery{}, ""},
		{"blank scope falls back to org", WebhookDelivery{ScopeKey: "   ", OrgID: &orgID}, orgID.String()},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := WebhookScopeKey(tc.delivery); got != tc.want {
				t.Fatalf("WebhookScopeKey = %q, want %q", got, tc.want)
			}
		})
	}
}
