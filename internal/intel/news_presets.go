package intel

// NewsPreset is a curated security-news source offered for one-click setup.
// Presets are metadata only: nothing is fetched or stored until an
// administrator adds the feed for their organization.
type NewsPreset struct {
	Key         string `json:"key"`
	Name        string `json:"name"`
	Description string `json:"description"`
	FeedURL     string `json:"feed_url"`
	SiteURL     string `json:"site_url"`
	Category    string `json:"category"`
}

var newsPresets = []NewsPreset{
	{
		Key: "news-bleepingcomputer", Name: "BleepingComputer",
		Description: "Malware, breaches, and vulnerability reporting.",
		FeedURL:     "https://www.bleepingcomputer.com/feed/", SiteURL: "https://www.bleepingcomputer.com/", Category: "news",
	},
	{
		Key: "news-the-hacker-news", Name: "The Hacker News",
		Description: "Daily cybersecurity news and vulnerability coverage.",
		FeedURL:     "https://thehackernews.com/feeds/posts/default", SiteURL: "https://thehackernews.com/", Category: "news",
	},
	{
		Key: "news-krebs", Name: "Krebs on Security",
		Description: "Investigative security reporting and incident analysis.",
		FeedURL:     "https://krebsonsecurity.com/feed/", SiteURL: "https://krebsonsecurity.com/", Category: "research",
	},
	{
		Key: "news-the-register", Name: "The Register Security",
		Description: "Enterprise security headlines and analysis.",
		FeedURL:     "https://www.theregister.com/security/headlines.atom", SiteURL: "https://www.theregister.com/security/", Category: "news",
	},
	{
		Key: "news-github-security", Name: "GitHub Security Blog",
		Description: "GitHub advisory, supply-chain, and security research updates.",
		FeedURL:     "https://github.blog/category/security/feed/", SiteURL: "https://github.blog/category/security/", Category: "vendor",
	},
	{
		Key: "news-project-zero", Name: "Google Project Zero",
		Description: "Vulnerability research and disclosure notes.",
		FeedURL:     "https://googleprojectzero.blogspot.com/feeds/posts/default", SiteURL: "https://googleprojectzero.blogspot.com/", Category: "research",
	},
	{
		Key: "news-cisa-advisories", Name: "CISA Cybersecurity Advisories",
		Description: "Official CISA advisories and alerts.",
		FeedURL:     "https://www.cisa.gov/cybersecurity-advisories/all.xml", SiteURL: "https://www.cisa.gov/news-events/cybersecurity-advisories", Category: "advisory",
	},
	{
		Key: "news-unit42", Name: "Palo Alto Unit 42",
		Description: "Threat research and incident analysis.",
		FeedURL:     "https://unit42.paloaltonetworks.com/feed/", SiteURL: "https://unit42.paloaltonetworks.com/", Category: "research",
	},
	{
		Key: "news-microsoft-security", Name: "Microsoft Security Blog",
		Description: "Microsoft security guidance and vulnerability updates.",
		FeedURL:     "https://www.microsoft.com/security/blog/feed/", SiteURL: "https://www.microsoft.com/security/blog/", Category: "vendor",
	},
	{
		Key: "news-help-net-security", Name: "Help Net Security",
		Description: "Security industry news and analysis.",
		FeedURL:     "https://www.helpnetsecurity.com/feed/", SiteURL: "https://www.helpnetsecurity.com/", Category: "news",
	},
}

// NewsPresets returns a copy of the curated preset list.
func NewsPresets() []NewsPreset {
	return append([]NewsPreset(nil), newsPresets...)
}

// NewsPresetByKey finds one curated preset by its full news-* source key.
func NewsPresetByKey(key string) (NewsPreset, bool) {
	for _, preset := range newsPresets {
		if preset.Key == key {
			return preset, true
		}
	}
	return NewsPreset{}, false
}
