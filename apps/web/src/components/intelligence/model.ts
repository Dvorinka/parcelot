import type { ResponseOf } from "../../lib/api";

export type Sources = ResponseOf<"/intelligence/sources", "get">;
export type OSVMirror = ResponseOf<"/intelligence/osv-mirror", "get">;
export type Matches = ResponseOf<"/intelligence/matches", "get">;
export type ItemsResponse = ResponseOf<"/intelligence/items", "get">;
export type PolicyResponse = ResponseOf<"/intelligence/policy", "get">;
export type NewsFeedsResponse = ResponseOf<"/intelligence/feeds", "get">;
export type NewsFeedView = NewsFeedsResponse["feeds"][number];
export type NewsFeedLimits = NewsFeedsResponse["limits"];
export type NewsPresetsResponse = ResponseOf<"/intelligence/feeds/presets", "get">;
export type NewsPreset = NewsPresetsResponse["presets"][number];
export type NewsDiscovery = ResponseOf<"/intelligence/feeds/discover", "post">;
export type DiscoveredNewsFeed = NewsDiscovery["candidates"][number];
export type NewsPresetSkip = ResponseOf<
	"/intelligence/feeds/apply-presets",
	"post"
>["skipped"][number];
export type CreateNewsFeedBody = {
	preset_key?: string;
	feed_url?: string;
	name?: string;
	site_url?: string;
	slug?: string;
};
export type UpdateNewsFeedBody = {
	name?: string;
	feed_url?: string;
	site_url?: string;
	enabled?: boolean;
};
export type SeverityPolicy = PolicyResponse["policy"];
export type SeverityFloor = SeverityPolicy["kev_min_severity"];
export type Source = Sources["sources"][number];
export type Match = Matches["matches"][number];
export type FeedItem = ItemsResponse["items"][number];
export type IntelligenceTab = "matches" | "feed" | "news" | "mirrors" | "policy";
export type FeedKind = "advisories" | "all" | "kev" | "malware" | "scores";
export type FeedSort = "recent" | "impact" | "due_date" | "epss" | "id";
export type MatchSort = "priority" | "epss" | "severity" | "recent";
export const DEFAULT_PAGE = 25;
export const PAGE_OPTIONS = [25, 50, 100];

/** One-line pitch per feed, from the approved prototype. Shown when a feed has no items yet. */
export const FEED_DESCRIPTIONS: Record<string, string> = {
	"cisa-kev": "Which advisories are being exploited right now",
	"first-epss": "How likely each one is to be exploited in 30 days",
	osv: "Match advisories without calling out, for closed networks",
	"openssf-malicious": "Packages published to steal or damage",
};

/** Display order for the getting-started feed cards, matching the prototype. */
export const FEED_ORDER = ["cisa-kev", "first-epss", "osv", "openssf-malicious"];

/** One-line description for any source, including operator-configured news feeds. */
export function feedDescription(key: string): string | undefined {
	if (key.startsWith("news-")) {
		return "Security headlines mentioning CVE or GHSA IDs";
	}
	return FEED_DESCRIPTIONS[key];
}

export function likelihoodLabel(value: string): string {
	switch (value) {
		case "observed_exploitation":
			return "observed exploit";
		case "high_probability":
			return "high probability";
		case "elevated_probability":
			return "elevated EPSS";
		case "advisory_corroborated":
			return "corroborated";
		case "low_modeled_probability":
			return "low probability";
		default:
			return value.replaceAll("_", " ");
	}
}

export const FLOOR_OPTIONS: { value: SeverityFloor; label: string }[] = [
	{ value: "", label: "No escalation floor" },
	{ value: "CRITICAL", label: "CRITICAL" },
	{ value: "HIGH", label: "HIGH" },
	{ value: "MEDIUM", label: "MEDIUM" },
	{ value: "LOW", label: "LOW" },
];

export function likelihoodTone(value: string) {
	if (value === "observed_exploitation") return "err" as const;
	if (value === "high_probability" || value === "elevated_probability") return "warn" as const;
	if (value === "advisory_corroborated") return "live" as const;
	return "outline" as const;
}

export function distributionTone(cls: string): "ok" | "live" | "warn" {
	if (cls === "green") return "ok";
	if (cls === "attribution") return "live";
	return "warn";
}

export function sourceDefaultKind(key: string): FeedKind {
	if (key === "first-epss") return "scores";
	if (key === "cisa-kev") return "kev";
	if (key === "openssf-malicious") return "malware";
	return "advisories";
}

export function safeHttpURL(value?: string | null): string | null {
	if (!value) return null;
	try {
		const parsed = new URL(value);
		if (parsed.protocol !== "https:" && parsed.protocol !== "http:") {
			return null;
		}
		return parsed.toString();
	} catch {
		return null;
	}
}

export function hostLabel(url: string): string {
	try {
		return new URL(url).hostname.replace(/^www\./, "");
	} catch {
		return "evidence";
	}
}

export function formatOriginLabel(url: string): string {
	try {
		const parsed = new URL(url);
		const path = parsed.pathname && parsed.pathname !== "/" ? parsed.pathname : "";
		const combined = `${parsed.hostname.replace(/^www\./, "")}${path}`;
		return combined.length > 44 ? `${combined.slice(0, 41)}…` : combined;
	} catch {
		return url;
	}
}
