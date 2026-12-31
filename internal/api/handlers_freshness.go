package api

import (
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/dvorinka/parcelot/internal/intel"
	"github.com/dvorinka/parcelot/internal/store"
)

type externalFreshnessEntry struct {
	Key                 string     `json:"key"`
	Name                string     `json:"name"`
	Category            string     `json:"category"`
	Required            bool       `json:"required"`
	LastSuccessAt       *time.Time `json:"last_success_at"`
	Stale               bool       `json:"stale"`
	StaleAfterSecs      int64      `json:"stale_after_seconds"`
	Owner               string     `json:"owner"`
	FreshnessSLO        string     `json:"freshness_slo"`
	License             string     `json:"license"`
	Attribution         string     `json:"attribution"`
	RedistributionClass string     `json:"redistribution_class"`
	Detail              string     `json:"detail"`
}

func freshnessEntry(key, name, category string, required bool, last *time.Time, staleAfter time.Duration, detail string) externalFreshnessEntry {
	if staleAfter <= 0 {
		staleAfter = 24 * time.Hour
	}
	stale := last == nil && required
	if last != nil && time.Since(*last) > staleAfter {
		stale = true
	}
	return externalFreshnessEntry{
		Key:            key,
		Name:           name,
		Category:       category,
		Required:       required,
		LastSuccessAt:  last,
		Stale:          stale,
		StaleAfterSecs: int64(staleAfter.Seconds()),
		Owner:          freshnessOwner(key),
		FreshnessSLO:   staleAfter.String(),
		Detail:         detail,
	}
}

func applySourceDefinition(entry externalFreshnessEntry, def intel.SourceDefinition) externalFreshnessEntry {
	entry.Owner = def.Owner
	entry.License = def.License
	entry.Attribution = def.Attribution
	entry.RedistributionClass = def.RedistributionClass
	entry.FreshnessSLO = (time.Duration(def.FreshnessSLOHours) * time.Hour).String()
	return entry
}

func freshnessOwner(key string) string {
	switch {
	case strings.HasPrefix(key, "feed-"):
		return "Parcelot intelligence / upstream publisher"
	case key == "osv-mirror":
		return "OSV.dev / Parcelot maintainers"
	case key == "eol":
		return "endoflife.date / Parcelot maintainers"
	case key == "scorecard":
		return "OpenSSF Scorecard / Parcelot maintainers"
	case key == "registries":
		return "Upstream package registries / Parcelot maintainers"
	case key == "renovate":
		return "Renovate upstream / Parcelot release"
	case strings.HasPrefix(key, "forge-"):
		return "Customer provider connection owner"
	case key == "notifications":
		return "Customer notification operator"
	default:
		return "Parcelot maintainers"
	}
}

// buildExternalFreshness returns one honest freshness row per external data
// source, feed, mirror, forge and notification channel so stale data never
// looks current in the console.
func (s *Server) buildExternalFreshness(signals store.FreshnessSignals) []externalFreshnessEntry {
	entries := make([]externalFreshnessEntry, 0, 24)
	for _, def := range s.activeIntelligenceDefinitions() {
		var last *time.Time
		if at, ok := signals.IntelligenceLastSuccess[def.Key]; ok {
			t := at.UTC()
			last = &t
		}
		detail := "Mirrored locally in PostgreSQL; never fetched"
		if last != nil {
			detail = "Mirrored locally in PostgreSQL"
		}
		slo := intelFreshnessWindow
		if def.FreshnessSLOHours > 0 {
			slo = time.Duration(def.FreshnessSLOHours) * time.Hour
		}
		entry := freshnessEntry("feed-"+def.Key, def.Name, "feed", true, last, slo, detail)
		entries = append(entries, applySourceDefinition(entry, def))
	}

	osvLast := signals.OSVMirrorLastSync
	osvDetail := "No local OSV mirror; quick scans query the configured OSV URL unless offline"
	if signals.OSVMirrorRecords > 0 {
		osvDetail = fmt.Sprintf("%d OSV records cached in the local PostgreSQL mirror", signals.OSVMirrorRecords)
	} else if at, ok := signals.IntelligenceLastSuccess["osv"]; ok {
		t := at.UTC()
		osvLast = &t
		osvDetail = "Latest upstream OSV bundle mirrored into PostgreSQL"
	}
	entries = append(entries, freshnessEntry("osv-mirror", "OSV vulnerability data", "feed", true, osvLast, intelFreshnessWindow, osvDetail))

	eolDetail := "EOL checks run on demand per project from the configured EOL source with a built-in offline table"
	eolDef := intel.EOLDefinition(s.Cfg.EOLAPIURL)
	eolEntry := freshnessEntry("eol", "endoflife.date", "feed", false, signals.EOLObservedAt, 7*24*time.Hour, eolDetail)
	entries = append(entries, applySourceDefinition(eolEntry, eolDef))
	scorecardDetail := "OpenSSF Scorecard is fetched only when explicitly requested for a project refresh"
	if signals.ScorecardObservedAt == nil {
		scorecardDetail = "OpenSSF Scorecard has not been requested yet (opt-in per project refresh)"
	}
	scorecardEntry := freshnessEntry("scorecard", "OpenSSF Scorecard", "feed", false, signals.ScorecardObservedAt, 7*24*time.Hour, scorecardDetail)
	entries = append(entries, applySourceDefinition(scorecardEntry, intel.ScorecardDefinition()))

	registryDetail := fmt.Sprintf("%d release timestamps cached in package_release_meta; fetched on demand from configured registry mirrors", signals.ReleaseMetaCount)
	entries = append(entries, freshnessEntry("registries", "Package registries (npm, PyPI, Go, crates.io, RubyGems, Packagist, NuGet, pub.dev, Maven)", "registry", true, signals.ReleaseMetaLastFetchedAt, 7*24*time.Hour, registryDetail))

	updateDetail := "Renovate image renovate/renovate:39.0.0 and MIT lockfile-regen run only in isolated update workers"
	entries = append(entries, freshnessEntry("renovate", "Renovate update worker image", "worker", false, signals.UpdateLastSuccess, 7*24*time.Hour, updateDetail))

	forgeLabels := map[string]string{
		"github":      "GitHub",
		"github-pat":  "GitHub PAT",
		"gitlab":      "GitLab",
		"gitea":       "Gitea",
		"forgejo":     "Forgejo",
		"git":         "Generic Git",
		"bitbucket":   "Bitbucket",
		"azuredevops": "Azure DevOps",
	}
	providers := make([]string, 0, len(signals.ForgeLastSync))
	for p := range signals.ForgeLastSync {
		providers = append(providers, p)
	}
	sort.Strings(providers)
	for _, provider := range providers {
		label := forgeLabels[provider]
		if label == "" {
			label = provider
		}
		last := signals.ForgeLastSync[provider]
		detail := "Active provider connection; repository sync runs on demand and on webhooks"
		if last == nil {
			detail = "Connection configured but no successful repository sync recorded yet"
		}
		entries = append(entries, freshnessEntry("forge-"+provider, label+" forge", "forge", false, last, 24*time.Hour, detail))
	}

	notifDetail := "No enabled notification destinations"
	if signals.NotificationDestinations > 0 {
		notifDetail = fmt.Sprintf("%d enabled destinations (Slack, Discord, Teams, PagerDuty, generic webhooks)", signals.NotificationDestinations)
	}
	entries = append(entries, freshnessEntry("notifications", "Notifications (Slack, Discord, Teams, PagerDuty, webhooks)", "notification", false, signals.NotificationLastSuccess, 7*24*time.Hour, notifDetail))

	sort.SliceStable(entries, func(i, j int) bool {
		if entries[i].Category != entries[j].Category {
			return categoryOrder(entries[i].Category) < categoryOrder(entries[j].Category)
		}
		return strings.ToLower(entries[i].Name) < strings.ToLower(entries[j].Name)
	})
	return entries
}

func categoryOrder(category string) int {
	switch category {
	case "feed":
		return 0
	case "registry":
		return 1
	case "worker":
		return 2
	case "forge":
		return 3
	case "notification":
		return 4
	default:
		return 5
	}
}

type freshnessAlert struct {
	Key      string `json:"key"`
	Name     string `json:"name"`
	Severity string `json:"severity"`
	Message  string `json:"message"`
	Owner    string `json:"owner"`
	SLO      string `json:"freshness_slo"`
}

func freshnessAlerts(entries []externalFreshnessEntry) []freshnessAlert {
	alerts := []freshnessAlert{}
	for _, entry := range entries {
		if !entry.Stale {
			continue
		}
		alerts = append(alerts, freshnessAlert{
			Key: entry.Key, Name: entry.Name, Severity: "warn", Owner: entry.Owner, SLO: entry.FreshnessSLO,
			Message: entry.Name + " is stale: no successful sync within " + entry.FreshnessSLO,
		})
	}
	return alerts
}
