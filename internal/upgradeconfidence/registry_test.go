package upgradeconfidence

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/dvorinka/parcelot/internal/egress"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func fakeRegistryFetcher(t *testing.T, inspect func(*http.Request), body string) *registryFetcher {
	t.Helper()
	return &registryFetcher{
		urls: DefaultRegistryURLs(),
		client: &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			inspect(r)
			return &http.Response{
				StatusCode: http.StatusOK,
				Header:     http.Header{"Content-Type": []string{"application/json"}},
				Body:       io.NopCloser(strings.NewReader(body)),
				Request:    r,
			}, nil
		})},
		maxBody: 1 << 20,
	}
}

func TestFetchReleaseInfoAcrossRegistries(t *testing.T) {
	const wantTime = "2025-02-03T04:05:06Z"
	want, err := time.Parse(time.RFC3339, wantTime)
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name       string
		ecosystem  string
		pkg        string
		version    string
		wantPath   string
		wantQuery  string
		body       string
		wantSource string
	}{
		{
			name: "npm scoped", ecosystem: "npm", pkg: "@types/node", version: "20.0.0",
			wantPath: "/@types/node", body: fmt.Sprintf(`{"time":{"20.0.0":%q}}`, wantTime), wantSource: "registry.npmjs.org",
		},
		{
			name: "pypi", ecosystem: "pypi", pkg: "requests", version: "2.31.0",
			wantPath: "/pypi/requests/2.31.0/json", body: fmt.Sprintf(`{"urls":[{"upload_time_iso_8601":%q}]}`, wantTime), wantSource: "pypi.org",
		},
		{
			name: "go uppercase path", ecosystem: "go", pkg: "github.com/BurntSushi/toml", version: "v1.4.0",
			wantPath: "/github.com/!burnt!sushi/toml/@v/v1.4.0.info", body: fmt.Sprintf(`{"Time":%q}`, wantTime), wantSource: "proxy.golang.org",
		},
		{
			name: "cargo", ecosystem: "cargo", pkg: "serde", version: "1.0.0",
			wantPath: "/api/v1/crates/serde/1.0.0", body: fmt.Sprintf(`{"version":{"created_at":%q}}`, wantTime), wantSource: "crates.io",
		},
		{
			name: "rubygems", ecosystem: "gem", pkg: "rack", version: "2.2.3",
			wantPath: "/api/v1/versions/rack.json", body: fmt.Sprintf(`[{"number":"2.2.3","built_at":%q}]`, wantTime), wantSource: "rubygems.org",
		},
		{
			name: "rubygems prefers created_at over reproducible built_at", ecosystem: "gem", pkg: "nokogiri", version: "1.19.5",
			wantPath: "/api/v1/versions/nokogiri.json",
			body:     fmt.Sprintf(`[{"number":"1.19.5","built_at":"1980-01-02T00:00:00.000Z","created_at":%q}]`, wantTime), wantSource: "rubygems.org",
		},
		{
			name: "composer vendor slash", ecosystem: "composer", pkg: "vendor/pkg", version: "1.0.0",
			wantPath: "/p2/vendor/pkg.json", body: fmt.Sprintf(`{"packages":{"vendor/pkg":[{"version":"1.0.0","time":%q}]}}`, wantTime), wantSource: "repo.packagist.org",
		},
		{
			name: "nuget", ecosystem: "nuget", pkg: "Newtonsoft.Json", version: "13.0.1",
			wantPath: "/v3/registration5-gz-semver2/newtonsoft.json/13.0.1.json",
			body:     fmt.Sprintf(`{"catalogEntry":{"published":%q}}`, wantTime), wantSource: "api.nuget.org",
		},
		{
			name: "pub", ecosystem: "pub", pkg: "http", version: "1.2.0",
			wantPath: "/api/packages/http", body: fmt.Sprintf(`{"versions":[{"version":"1.2.0","published":%q}]}`, wantTime), wantSource: "pub.dev",
		},
		{
			name: "maven", ecosystem: "maven", pkg: "com.google.inject/guice", version: "4.2.3",
			wantPath: "/solrsearch/select", wantQuery: `g:"com.google.inject" AND a:"guice" AND v:"4.2.3"`,
			body: fmt.Sprintf(`{"response":{"docs":[{"timestamp":%d}]}}`, want.UnixMilli()), wantSource: "search.maven.org",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := fakeRegistryFetcher(t, func(r *http.Request) {
				if r.URL.Path != tc.wantPath {
					t.Errorf("request path = %q, want %q", r.URL.Path, tc.wantPath)
				}
				if tc.wantQuery != "" && r.URL.Query().Get("q") != tc.wantQuery {
					t.Errorf("request query q = %q, want %q", r.URL.Query().Get("q"), tc.wantQuery)
				}
				if r.URL.Scheme != "https" {
					t.Errorf("request scheme = %q, want https", r.URL.Scheme)
				}
			}, tc.body)
			info := f.FetchReleaseInfo(context.Background(), tc.ecosystem, tc.pkg, tc.version)
			if info.ReleasedAt == nil || !info.ReleasedAt.Equal(want) {
				t.Fatalf("ReleasedAt = %v, want %v (info=%+v)", info.ReleasedAt, want, info)
			}
			if info.Source != tc.wantSource {
				t.Errorf("Source = %q, want %q", info.Source, tc.wantSource)
			}
		})
	}
}

func TestFetchReleaseInfoUnsupportedIsUnknownWithoutRequest(t *testing.T) {
	called := false
	f := fakeRegistryFetcher(t, func(*http.Request) { called = true }, `{}`)
	info := f.FetchReleaseInfo(context.Background(), "github-actions", "actions/checkout", "v4")
	if called {
		t.Fatal("unsupported ecosystem made an HTTP request")
	}
	if info.ReleasedAt != nil || info.Source != "" {
		t.Fatalf("unsupported ecosystem = %+v, want unknown", info)
	}
}

func TestFetchReleaseInfoCapsResponseBody(t *testing.T) {
	f := fakeRegistryFetcher(t, func(*http.Request) {}, strings.Repeat("x", 64))
	f.maxBody = 32
	info := f.FetchReleaseInfo(context.Background(), "npm", "express", "4.21.0")
	if info.ReleasedAt != nil || info.Source != "" {
		t.Fatalf("oversize registry response should be unknown, got %+v", info)
	}
}

func TestFetchReleaseInfoMissingVersionIsUnknown(t *testing.T) {
	f := fakeRegistryFetcher(t, func(*http.Request) {}, `{"time":{"1.0.0":"2025-01-01T00:00:00Z"}}`)
	info := f.FetchReleaseInfo(context.Background(), "npm", "express", "9.9.9")
	if info.ReleasedAt != nil || info.Source != "" {
		t.Fatalf("missing version should be unknown, got %+v", info)
	}
}

func TestFetchReleaseInfoUsesPrivateMirrorOverrides(t *testing.T) {
	mirrors := RegistryURLs{
		NPM:       "http://127.0.0.1:4873/npm-mirror",
		PyPI:      "https://mirror.internal/pypi-mirror",
		Go:        "https://mirror.internal/go-mirror",
		CratesIO:  "https://mirror.internal/crates-mirror",
		RubyGems:  "https://mirror.internal/gems-mirror",
		Packagist: "https://mirror.internal/packagist-mirror",
		NuGet:     "https://mirror.internal/nuget-mirror",
		Pub:       "https://mirror.internal/pub-mirror",
		Maven:     "https://mirror.internal/maven-mirror",
	}
	const stamp = "2025-02-03T04:05:06Z"
	wantTime, _ := time.Parse(time.RFC3339, stamp)
	cases := []struct {
		ecosystem  string
		pkg        string
		version    string
		wantScheme string
		wantHost   string
		wantPath   string
		wantQuery  string
		body       string
	}{
		{"npm", "@scope/pkg", "1.2.3", "http", "127.0.0.1:4873", "/npm-mirror/@scope/pkg", "", fmt.Sprintf(`{"time":{"1.2.3":%q}}`, stamp)},
		{"pypi", "requests", "2.31.0", "https", "mirror.internal", "/pypi-mirror/pypi/requests/2.31.0/json", "", fmt.Sprintf(`{"urls":[{"upload_time_iso_8601":%q}]}`, stamp)},
		{"go", "github.com/BurntSushi/toml", "v1.4.0", "https", "mirror.internal", "/go-mirror/github.com/!burnt!sushi/toml/@v/v1.4.0.info", "", fmt.Sprintf(`{"Time":%q}`, stamp)},
		{"cargo", "serde", "1.0.0", "https", "mirror.internal", "/crates-mirror/api/v1/crates/serde/1.0.0", "", fmt.Sprintf(`{"version":{"created_at":%q}}`, stamp)},
		{"gem", "rack", "2.2.3", "https", "mirror.internal", "/gems-mirror/api/v1/versions/rack.json", "", fmt.Sprintf(`[{"number":"2.2.3","created_at":%q}]`, stamp)},
		{"composer", "vendor/pkg", "1.0.0", "https", "mirror.internal", "/packagist-mirror/p2/vendor/pkg.json", "", fmt.Sprintf(`{"packages":{"vendor/pkg":[{"version":"1.0.0","time":%q}]}}`, stamp)},
		{"nuget", "Newtonsoft.Json", "13.0.1", "https", "mirror.internal", "/nuget-mirror/v3/registration5-gz-semver2/newtonsoft.json/13.0.1.json", "", fmt.Sprintf(`{"catalogEntry":{"published":%q}}`, stamp)},
		{"pub", "http", "1.2.0", "https", "mirror.internal", "/pub-mirror/api/packages/http", "", fmt.Sprintf(`{"versions":[{"version":"1.2.0","published":%q}]}`, stamp)},
		{"maven", "com.google.inject/guice", "4.2.3", "https", "mirror.internal", "/maven-mirror/solrsearch/select", `g:"com.google.inject" AND a:"guice" AND v:"4.2.3"`, fmt.Sprintf(`{"response":{"docs":[{"timestamp":%d}]}}`, wantTime.UnixMilli())},
	}
	for _, tc := range cases {
		t.Run(tc.ecosystem, func(t *testing.T) {
			f := &registryFetcher{
				urls: mirrors,
				client: &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
					if r.URL.Scheme != tc.wantScheme || r.URL.Host != tc.wantHost {
						t.Errorf("request origin = %s://%s, want %s://%s", r.URL.Scheme, r.URL.Host, tc.wantScheme, tc.wantHost)
					}
					if r.URL.Path != tc.wantPath {
						t.Errorf("request path = %q, want %q", r.URL.Path, tc.wantPath)
					}
					if tc.wantQuery != "" && r.URL.Query().Get("q") != tc.wantQuery {
						t.Errorf("request query q = %q, want %q", r.URL.Query().Get("q"), tc.wantQuery)
					}
					return &http.Response{
						StatusCode: http.StatusOK,
						Header:     http.Header{"Content-Type": []string{"application/json"}},
						Body:       io.NopCloser(strings.NewReader(tc.body)),
						Request:    r,
					}, nil
				})},
				maxBody: 1 << 20,
			}
			info := f.FetchReleaseInfo(context.Background(), tc.ecosystem, tc.pkg, tc.version)
			if info.ReleasedAt == nil || !info.ReleasedAt.Equal(wantTime) {
				t.Fatalf("ReleasedAt = %v, want %v (info=%+v)", info.ReleasedAt, wantTime, info)
			}
			if info.Source != tc.wantHost {
				t.Errorf("Source = %q, want %q", info.Source, tc.wantHost)
			}
		})
	}
}

func TestFetchReleaseInfoRejectsInsecureNonLocalMirror(t *testing.T) {
	called := false
	f := &registryFetcher{
		urls: RegistryURLs{NPM: "http://registry.npmjs.org"},
		client: &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			called = true
			return nil, fmt.Errorf("unexpected")
		})},
		maxBody: 1 << 20,
	}
	info := f.FetchReleaseInfo(context.Background(), "npm", "lodash", "4.17.21")
	if called {
		t.Fatal("insecure public mirror URL was requested")
	}
	if info.ReleasedAt != nil || info.Source != "" {
		t.Fatalf("info = %+v, want honest unknown", info)
	}
}

func TestRegistryFetcherHonorsOfflineMode(t *testing.T) {
	t.Cleanup(func() { egress.Install(false) })
	egress.Install(true)

	// Public IP literal through the real constructor must be blocked before dial.
	f := NewRegistryFetcherWithURLs(RegistryURLs{NPM: "https://93.184.216.34"})
	info := f.FetchReleaseInfo(context.Background(), "npm", "lodash", "4.17.21")
	if info.ReleasedAt != nil || info.Source != "" {
		t.Fatalf("offline public fetch info = %+v, want unknown", info)
	}
	// ValidateRegistry base URL with public host over http is rejected as well.
	if _, err := f.fetchGET(context.Background(), "http://registry.npmjs.org/lodash", &struct{}{}); err == nil {
		t.Fatal("http public registry URL accepted")
	}
	if _, err := f.fetchGET(context.Background(), "https://registry.npmjs.org/lodash", &struct{}{}); err == nil || !strings.Contains(err.Error(), "egress blocked in offline mode") {
		t.Fatalf("offline fetchGET error = %v, want egress block", err)
	}
}
