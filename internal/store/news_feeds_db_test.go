//go:build dbtest

package store

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/dvorinka/parcelot/internal/intel"
)

func ensureNewsTestSource(t *testing.T, st *Store, ctx context.Context, orgID uuid.UUID, key, feedURL string) {
	t.Helper()
	if _, err := st.EnsureIntelligenceSource(ctx, IntelligenceSource{
		OrgID: orgID, Key: key, Name: "Security news / " + key, UpstreamURL: feedURL,
		License: "Publisher terms apply", Attribution: "news.example",
		RedistributionClass: "restricted_review", Transformer: "parcelot-intel-news", NormalizationVersion: 1,
	}); err != nil {
		t.Fatalf("EnsureIntelligenceSource(%s): %v", key, err)
	}
}

func TestIntelligenceNewsFeedLifecycleAndDueSelectionDB(t *testing.T) {
	st, ctx := openDBTestStore(t)
	orgID, userID := newDBTestOrgAndUser(t, st, ctx)

	enabled, err := st.CreateIntelligenceNewsFeed(ctx, IntelligenceNewsFeed{
		OrgID: orgID, Key: intel.NewsPrefix + "enabled", Name: "Enabled Feed",
		FeedURL: "https://news.example/enabled.xml", SiteURL: "https://news.example/", Enabled: true, CreatedBy: &userID,
	})
	if err != nil {
		t.Fatalf("CreateIntelligenceNewsFeed enabled: %v", err)
	}
	disabled, err := st.CreateIntelligenceNewsFeed(ctx, IntelligenceNewsFeed{
		OrgID: orgID, Key: intel.NewsPrefix + "disabled", Name: "Disabled Feed",
		FeedURL: "https://news.example/disabled.xml", Enabled: false,
	})
	if err != nil {
		t.Fatalf("CreateIntelligenceNewsFeed disabled: %v", err)
	}
	ensureNewsTestSource(t, st, ctx, orgID, enabled.Key, enabled.FeedURL)
	ensureNewsTestSource(t, st, ctx, orgID, disabled.Key, disabled.FeedURL)
	const envKey = "news-env"
	ensureNewsTestSource(t, st, ctx, orgID, envKey, "https://news.example/env.xml")

	feeds, err := st.IntelligenceNewsFeeds(ctx, orgID)
	if err != nil || len(feeds) != 2 {
		t.Fatalf("IntelligenceNewsFeeds = %d, err=%v", len(feeds), err)
	}
	byKey, err := st.IntelligenceNewsFeedByKey(ctx, orgID, enabled.Key)
	if err != nil || byKey.ID != enabled.ID || !byKey.Enabled {
		t.Fatalf("IntelligenceNewsFeedByKey = %+v, %v", byKey, err)
	}
	byURL, err := st.IntelligenceNewsFeedByURL(ctx, orgID, enabled.FeedURL)
	if err != nil || byURL.ID != enabled.ID {
		t.Fatalf("IntelligenceNewsFeedByURL = %+v, %v", byURL, err)
	}

	// Enabled custom feed and configured environment feed are due; a disabled
	// custom feed must not be scheduled.
	due, err := st.DueNewsIntelligenceSources(ctx, []string{envKey}, time.Now().UTC().Add(time.Hour), 10)
	if err != nil {
		t.Fatalf("DueNewsIntelligenceSources: %v", err)
	}
	dueKeys := map[string]bool{}
	for _, src := range due {
		dueKeys[src.Key] = true
	}
	if !dueKeys[enabled.Key] || !dueKeys[envKey] || dueKeys[disabled.Key] {
		t.Fatalf("due keys = %v, want enabled+env and not disabled", dueKeys)
	}

	// Disabling removes the custom feed from automatic refresh selection.
	updated, err := st.UpdateIntelligenceNewsFeed(ctx, orgID, enabled.ID, IntelligenceNewsFeedUpdate{
		Name: "Enabled Feed Renamed", FeedURL: enabled.FeedURL, SiteURL: enabled.SiteURL, Enabled: false,
	})
	if err != nil || updated.Enabled || updated.Name != "Enabled Feed Renamed" {
		t.Fatalf("UpdateIntelligenceNewsFeed = %+v, %v", updated, err)
	}
	due, err = st.DueNewsIntelligenceSources(ctx, []string{envKey}, time.Now().UTC().Add(time.Hour), 10)
	if err != nil {
		t.Fatalf("DueNewsIntelligenceSources after disable: %v", err)
	}
	if len(due) != 1 || due[0].Key != envKey {
		t.Fatalf("due after disable = %+v, want only %s", due, envKey)
	}

	// Duplicate URL update is rejected as ErrExists.
	if _, err := st.UpdateIntelligenceNewsFeed(ctx, orgID, disabled.ID, IntelligenceNewsFeedUpdate{
		Name: disabled.Name, FeedURL: enabled.FeedURL, SiteURL: "", Enabled: true,
	}); !errors.Is(err, ErrExists) {
		t.Fatalf("duplicate URL update error = %v, want ErrExists", err)
	}

	// Deleting the feed also removes its local mirror source row.
	if _, err := st.DeleteIntelligenceNewsFeed(ctx, orgID, enabled.ID); err != nil {
		t.Fatalf("DeleteIntelligenceNewsFeed: %v", err)
	}
	if _, err := st.IntelligenceSourceByKey(ctx, orgID, enabled.Key); !errors.Is(err, ErrNotFound) {
		t.Fatalf("source after feed delete error = %v, want ErrNotFound", err)
	}
	if _, err := st.IntelligenceNewsFeedByID(ctx, orgID, enabled.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("feed after delete error = %v, want ErrNotFound", err)
	}
}
