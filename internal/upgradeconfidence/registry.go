package upgradeconfidence

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/dvorinka/parcelot/internal/egress"
)

// ReleaseInfo is the factual release timestamp of one package version as
// reported by its ecosystem registry. ReleasedAt is nil when the registry did
// not report a timestamp or the ecosystem is unsupported.
type ReleaseInfo struct {
	Ecosystem   string     `json:"ecosystem"`
	PackageName string     `json:"package_name"`
	Version     string     `json:"version"`
	ReleasedAt  *time.Time `json:"released_at"`
	Source      string     `json:"source"` // registry host that answered, or ""
}

// RegistryURLs are the base URLs of the package registries used for release
// timestamp lookups. Empty fields fall back to the public defaults. Private
// mirrors can be configured with PARCELOT_*_URL environment variables.
type RegistryURLs struct {
	NPM       string
	PyPI      string
	Go        string
	CratesIO  string
	RubyGems  string
	Packagist string
	NuGet     string
	Pub       string
	Maven     string
}

// DefaultRegistryURLs returns the public default base URL for each registry.
func DefaultRegistryURLs() RegistryURLs {
	return RegistryURLs{
		NPM:       "https://registry.npmjs.org",
		PyPI:      "https://pypi.org",
		Go:        "https://proxy.golang.org",
		CratesIO:  "https://crates.io",
		RubyGems:  "https://rubygems.org",
		Packagist: "https://repo.packagist.org",
		NuGet:     "https://api.nuget.org",
		Pub:       "https://pub.dev",
		Maven:     "https://search.maven.org",
	}
}

func (r RegistryURLs) withDefaults() RegistryURLs {
	d := DefaultRegistryURLs()
	pick := func(v, def string) string {
		v = strings.TrimRight(strings.TrimSpace(v), "/")
		if v == "" {
			return def
		}
		return v
	}
	return RegistryURLs{
		NPM:       pick(r.NPM, d.NPM),
		PyPI:      pick(r.PyPI, d.PyPI),
		Go:        pick(r.Go, d.Go),
		CratesIO:  pick(r.CratesIO, d.CratesIO),
		RubyGems:  pick(r.RubyGems, d.RubyGems),
		Packagist: pick(r.Packagist, d.Packagist),
		NuGet:     pick(r.NuGet, d.NuGet),
		Pub:       pick(r.Pub, d.Pub),
		Maven:     pick(r.Maven, d.Maven),
	}
}

// registryFetcher fetches release timestamps from package registries with a
// bounded timeout and response size. It performs no authentication and sends
// no credentials.
type registryFetcher struct {
	client  *http.Client
	maxBody int64
	urls    RegistryURLs
}

// NewRegistryFetcher returns a fetcher with a 10s timeout, 4MiB body cap, and
// public registry defaults.
func NewRegistryFetcher() *registryFetcher {
	return NewRegistryFetcherWithURLs(DefaultRegistryURLs())
}

// NewRegistryFetcherWithURLs returns a fetcher using the supplied registry
// base URLs. Empty fields use public defaults. The HTTP client carries the
// offline-mode egress guard.
func NewRegistryFetcherWithURLs(urls RegistryURLs) *registryFetcher {
	return &registryFetcher{
		client: egress.WrapClient(&http.Client{
			Timeout: 10 * time.Second,
			CheckRedirect: func(req *http.Request, via []*http.Request) error {
				if len(via) >= 3 {
					return fmt.Errorf("too many redirects")
				}
				// Only follow redirects to the same host.
				if len(via) > 0 && req.URL.Host != via[0].URL.Host {
					return fmt.Errorf("redirect to different host refused")
				}
				return nil
			},
		}),
		maxBody: 4 << 20,
		urls:    urls.withDefaults(),
	}
}

// fetchGET performs a bounded GET and decodes the JSON body into out.
func (f *registryFetcher) fetchGET(ctx context.Context, rawURL string, out any) (string, error) {
	parsed, err := url.Parse(rawURL)
	if err != nil {
		return "", fmt.Errorf("invalid registry url: %w", err)
	}
	if parsed.Hostname() == "" || parsed.User != nil || parsed.Fragment != "" {
		return "", fmt.Errorf("registry url must be an http(s) URL without credentials or fragment")
	}
	switch strings.ToLower(parsed.Scheme) {
	case "https":
	case "http":
		if !egress.IsLocalHost(parsed.Hostname()) {
			return "", fmt.Errorf("registry url must use https unless the host is a loopback or private mirror")
		}
	default:
		return "", fmt.Errorf("registry url must use http or https")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, parsed.String(), nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("User-Agent", "Parcelot/1.0 upgrade-confidence")
	req.Header.Set("Accept", "application/json")
	resp, err := f.client.Do(req)
	if err != nil {
		return "", err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("registry returned %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, f.maxBody+1))
	if err != nil {
		return "", err
	}
	if int64(len(body)) > f.maxBody {
		return "", fmt.Errorf("registry response exceeds %d bytes", f.maxBody)
	}
	if err := json.Unmarshal(body, out); err != nil {
		return "", fmt.Errorf("decode registry response: %w", err)
	}
	return parsed.Host, nil
}

// FetchReleaseInfo returns the release timestamp for one package version from
// the ecosystem's public registry. Unsupported ecosystems and lookup failures
// return a zero ReleaseInfo with Source "" (honest unknown), never an error --
// the caller treats a missing timestamp as "unknown".
func (f *registryFetcher) FetchReleaseInfo(ctx context.Context, ecosystem, packageName, version string) ReleaseInfo {
	info := ReleaseInfo{
		Ecosystem:   ecosystem,
		PackageName: packageName,
		Version:     version,
	}
	eco := strings.ToLower(strings.TrimSpace(ecosystem))
	name := strings.TrimSpace(packageName)
	ver := strings.TrimSpace(version)
	if name == "" || ver == "" {
		return info
	}

	var host string
	var err error
	var releasedAt *time.Time

	switch eco {
	case "npm", "pnpm", "yarn", "bun":
		releasedAt, host, err = f.fetchNPM(ctx, name, ver)
	case "pypi", "pip", "uv", "poetry", "pdm":
		releasedAt, host, err = f.fetchPyPI(ctx, name, ver)
	case "go", "golang":
		releasedAt, host, err = f.fetchGo(ctx, name, ver)
	case "cargo", "crates.io":
		releasedAt, host, err = f.fetchCratesIO(ctx, name, ver)
	case "rubygems", "gem", "bundler":
		releasedAt, host, err = f.fetchRubyGems(ctx, name, ver)
	case "packagist", "composer":
		releasedAt, host, err = f.fetchPackagist(ctx, name, ver)
	case "nuget":
		releasedAt, host, err = f.fetchNuGet(ctx, name, ver)
	case "pub", "dart":
		releasedAt, host, err = f.fetchPub(ctx, name, ver)
	case "maven":
		releasedAt, host, err = f.fetchMaven(ctx, name, ver)
	default:
		// GitHub Actions, Docker, etc have no package release timestamp
		// endpoint; leave the release age unknown rather than guess.
		return info
	}
	if err == nil && releasedAt != nil {
		info.ReleasedAt = releasedAt
		info.Source = host
	}
	return info
}

// fetchNPM reads the time map from the npm registry packument.
func (f *registryFetcher) fetchNPM(ctx context.Context, name, version string) (*time.Time, string, error) {
	// Scoped packages need the @scope%2fname encoding.
	escaped := url.PathEscape(name)
	rawURL := f.urls.NPM + "/" + escaped
	var doc struct {
		Time map[string]string `json:"time"`
	}
	host, err := f.fetchGET(ctx, rawURL, &doc)
	if err != nil {
		return nil, "", err
	}
	ts, ok := doc.Time[version]
	if !ok {
		return nil, host, fmt.Errorf("version %s not in time map", version)
	}
	t, err := time.Parse(time.RFC3339, ts)
	if err != nil {
		return nil, host, err
	}
	return &t, host, nil
}

// fetchPyPI reads the upload time from the PyPI JSON API for one release.
func (f *registryFetcher) fetchPyPI(ctx context.Context, name, version string) (*time.Time, string, error) {
	rawURL := f.urls.PyPI + "/pypi/" + url.PathEscape(name) + "/" + url.PathEscape(version) + "/json"
	var doc struct {
		URLs []struct {
			UploadTimeISO8601 string `json:"upload_time_iso_8601"`
		} `json:"urls"`
	}
	host, err := f.fetchGET(ctx, rawURL, &doc)
	if err != nil {
		return nil, "", err
	}
	for _, u := range doc.URLs {
		if u.UploadTimeISO8601 == "" {
			continue
		}
		t, err := time.Parse(time.RFC3339, u.UploadTimeISO8601)
		if err == nil {
			return &t, host, nil
		}
	}
	return nil, host, fmt.Errorf("no upload_time_iso_8601 in response")
}

// escapeGoModulePath implements the Go module proxy's case encoding: every
// uppercase ASCII letter becomes ! followed by its lowercase letter, while
// slashes remain path separators. Lowercasing a module path would address a
// different module (for example github.com/BurntSushi/toml).
func escapeGoModulePath(name string) string {
	segments := strings.Split(name, "/")
	for i, segment := range segments {
		var escaped strings.Builder
		for _, r := range segment {
			if r >= 'A' && r <= 'Z' {
				escaped.WriteByte('!')
				escaped.WriteRune(r + ('a' - 'A'))
				continue
			}
			escaped.WriteRune(r)
		}
		segments[i] = url.PathEscape(escaped.String())
	}
	return strings.Join(segments, "/")
}

// fetchGo reads the version info from the Go module proxy.
func (f *registryFetcher) fetchGo(ctx context.Context, name, version string) (*time.Time, string, error) {
	rawURL := f.urls.Go + "/" + escapeGoModulePath(name) + "/@v/" + url.PathEscape(version) + ".info"
	var doc struct {
		Time time.Time `json:"Time"`
	}
	host, err := f.fetchGET(ctx, rawURL, &doc)
	if err != nil {
		return nil, "", err
	}
	if doc.Time.IsZero() {
		return nil, host, fmt.Errorf("empty Time in proxy response")
	}
	return &doc.Time, host, nil
}

// fetchCratesIO reads the creation time from the crates.io API.
func (f *registryFetcher) fetchCratesIO(ctx context.Context, name, version string) (*time.Time, string, error) {
	rawURL := f.urls.CratesIO + "/api/v1/crates/" + url.PathEscape(name) + "/" + url.PathEscape(version)
	var doc struct {
		Version struct {
			CreatedAt string `json:"created_at"`
		} `json:"version"`
	}
	host, err := f.fetchGET(ctx, rawURL, &doc)
	if err != nil {
		return nil, "", err
	}
	t, err := time.Parse(time.RFC3339, doc.Version.CreatedAt)
	if err != nil {
		return nil, host, err
	}
	return &t, host, nil
}

// fetchRubyGems reads the created_at time from the RubyGems versions API, falling
// back to built_at only when created_at is absent (reproducible builds pin built_at to 1980-01-02).
func (f *registryFetcher) fetchRubyGems(ctx context.Context, name, version string) (*time.Time, string, error) {
	rawURL := f.urls.RubyGems + "/api/v1/versions/" + url.PathEscape(name) + ".json"
	var doc []struct {
		Number    string `json:"number"`
		BuiltAt   string `json:"built_at"`
		CreatedAt string `json:"created_at"`
	}
	host, err := f.fetchGET(ctx, rawURL, &doc)
	if err != nil {
		return nil, "", err
	}
	for _, v := range doc {
		if v.Number != version {
			continue
		}
		for _, raw := range []string{v.CreatedAt, v.BuiltAt} {
			if raw == "" {
				continue
			}
			t, err := time.Parse(time.RFC3339, raw)
			if err == nil {
				return &t, host, nil
			}
		}
	}
	return nil, host, fmt.Errorf("version %s not found", version)
}

// fetchPackagist reads the release time from the Packagist p2 metadata.
func (f *registryFetcher) fetchPackagist(ctx context.Context, name, version string) (*time.Time, string, error) {
	segments := strings.Split(name, "/")
	for i := range segments {
		segments[i] = url.PathEscape(segments[i])
	}
	rawURL := f.urls.Packagist + "/p2/" + strings.Join(segments, "/") + ".json"
	var doc struct {
		Packages map[string][]struct {
			Version string `json:"version"`
			Time    string `json:"time"`
		} `json:"packages"`
	}
	host, err := f.fetchGET(ctx, rawURL, &doc)
	if err != nil {
		return nil, "", err
	}
	for _, releases := range doc.Packages {
		for _, r := range releases {
			if r.Version != version && strings.TrimPrefix(r.Version, "v") != strings.TrimPrefix(version, "v") {
				continue
			}
			if r.Time == "" {
				continue
			}
			t, err := time.Parse(time.RFC3339, r.Time)
			if err == nil {
				return &t, host, nil
			}
		}
	}
	return nil, host, fmt.Errorf("version %s not found", version)
}

// fetchNuGet reads the published time from the NuGet registration API.
func (f *registryFetcher) fetchNuGet(ctx context.Context, name, version string) (*time.Time, string, error) {
	lower := strings.ToLower(name)
	rawURL := f.urls.NuGet + "/v3/registration5-gz-semver2/" + url.PathEscape(lower) + "/" + url.PathEscape(strings.ToLower(version)) + ".json"
	var doc struct {
		CatalogEntry struct {
			Published string `json:"published"`
		} `json:"catalogEntry"`
	}
	host, err := f.fetchGET(ctx, rawURL, &doc)
	if err != nil {
		return nil, "", err
	}
	if doc.CatalogEntry.Published == "" {
		return nil, host, fmt.Errorf("no published field")
	}
	t, err := time.Parse(time.RFC3339, doc.CatalogEntry.Published)
	if err != nil {
		return nil, host, err
	}
	return &t, host, nil
}

// fetchPub reads the published time for one version from the pub.dev package API.
func (f *registryFetcher) fetchPub(ctx context.Context, name, version string) (*time.Time, string, error) {
	rawURL := f.urls.Pub + "/api/packages/" + url.PathEscape(name)
	var doc struct {
		Versions []struct {
			Version   string `json:"version"`
			Published string `json:"published"`
		} `json:"versions"`
	}
	host, err := f.fetchGET(ctx, rawURL, &doc)
	if err != nil {
		return nil, "", err
	}
	for _, release := range doc.Versions {
		if release.Version != version || release.Published == "" {
			continue
		}
		t, err := time.Parse(time.RFC3339, release.Published)
		if err == nil {
			return &t, host, nil
		}
	}
	return nil, host, fmt.Errorf("version %s not found", version)
}

// fetchMaven reads the release timestamp from Maven Central's search API.
// Parcelot stores Maven packages as group/artifact (or group:artifact).
func (f *registryFetcher) fetchMaven(ctx context.Context, name, version string) (*time.Time, string, error) {
	group, artifact := "", ""
	for _, sep := range []string{"/", ":"} {
		if idx := strings.Index(name, sep); idx > 0 && idx < len(name)-1 {
			group, artifact = name[:idx], name[idx+1:]
			break
		}
	}
	if group == "" || artifact == "" {
		return nil, "", fmt.Errorf("maven package name must be group/artifact")
	}
	q := url.Values{}
	q.Set("q", fmt.Sprintf(`g:"%s" AND a:"%s" AND v:"%s"`, group, artifact, version))
	q.Set("rows", "20")
	q.Set("wt", "json")
	rawURL := f.urls.Maven + "/solrsearch/select?" + q.Encode()
	var doc struct {
		Response struct {
			Docs []struct {
				Timestamp int64 `json:"timestamp"`
			} `json:"docs"`
		} `json:"response"`
	}
	host, err := f.fetchGET(ctx, rawURL, &doc)
	if err != nil {
		return nil, "", err
	}
	for _, d := range doc.Response.Docs {
		if d.Timestamp > 0 {
			t := time.UnixMilli(d.Timestamp).UTC()
			return &t, host, nil
		}
	}
	return nil, host, fmt.Errorf("version %s timestamp not found", version)
}
