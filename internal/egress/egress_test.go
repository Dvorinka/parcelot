package egress

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
	"testing"
	"time"
)

func TestInstallLifecycleAndParseEnv(t *testing.T) {
	t.Cleanup(func() { Install(false) })
	original := http.DefaultTransport

	t.Setenv("PARCELOT_OFFLINE_MODE", "")
	if enabled, err := ParseOfflineEnv(); err != nil || enabled {
		t.Fatalf("empty env = (%v, %v), want (false, nil)", enabled, err)
	}
	t.Setenv("PARCELOT_OFFLINE_MODE", "true")
	if enabled, err := ParseOfflineEnv(); err != nil || !enabled {
		t.Fatalf("true env = (%v, %v), want (true, nil)", enabled, err)
	}
	t.Setenv("PARCELOT_OFFLINE_MODE", "not-a-bool")
	if _, err := ParseOfflineEnv(); err == nil || !strings.Contains(err.Error(), "PARCELOT_OFFLINE_MODE") {
		t.Fatalf("invalid env error = %v", err)
	}
	t.Setenv("PARCELOT_OFFLINE_MODE", "true")
	if err := InstallFromEnv(); err != nil {
		t.Fatalf("InstallFromEnv: %v", err)
	}
	if !Offline() {
		t.Fatal("Offline() = false after InstallFromEnv true")
	}
	if http.DefaultTransport == original {
		t.Fatal("Install(true) did not wrap http.DefaultTransport")
	}
	first := http.DefaultTransport
	Install(true)
	if http.DefaultTransport != first {
		t.Fatal("Install(true) wrapped http.DefaultTransport twice")
	}
	Install(false)
	if Offline() || http.DefaultTransport != original {
		t.Fatalf("Install(false) did not restore: offline=%v", Offline())
	}
}

func TestAllowedIP(t *testing.T) {
	cases := []struct {
		ip   string
		want bool
	}{
		{"127.0.0.1", true},
		{"::1", true},
		{"10.1.2.3", true},
		{"172.16.0.1", true},
		{"192.168.1.5", true},
		{"100.64.0.1", true},
		{"169.254.1.1", true},
		{"fe80::1", true},
		{"fd00::1", true},
		{"::ffff:127.0.0.1", true},
		{"8.8.8.8", false},
		{"93.184.216.34", false},
		{"2606:2800:220:1:248:1893:25c8:1946", false},
	}
	for _, tc := range cases {
		addr := netip.MustParseAddr(tc.ip)
		if got := AllowedIP(addr); got != tc.want {
			t.Errorf("AllowedIP(%s) = %v, want %v", tc.ip, got, tc.want)
		}
	}
	if AllowedIP(netip.Addr{}) {
		t.Error("AllowedIP(invalid) = true")
	}
}

func TestIsLocalHost(t *testing.T) {
	for _, host := range []string{"localhost", "app.local", "db.internal", "127.0.0.1", "10.0.0.5", "::1"} {
		if !IsLocalHost(host) {
			t.Errorf("IsLocalHost(%q) = false, want true", host)
		}
	}
	for _, host := range []string{"", "evil-localhost.example", "example.com", "8.8.8.8"} {
		if IsLocalHost(host) {
			t.Errorf("IsLocalHost(%q) = true, want false", host)
		}
	}
}

func TestOfflineBlocksPublicDestinations(t *testing.T) {
	t.Cleanup(func() { Install(false) })
	Install(true)

	// IP-literal public destinations are rejected before any dial.
	for _, rawURL := range []string{"https://93.184.216.34/", "http://8.8.8.8:80/", "https://[2606:2800:220:1:248:1893:25c8:1946]/"} {
		req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, rawURL, nil)
		if err != nil {
			t.Fatal(err)
		}
		client := &http.Client{Transport: WrapTransport(nil), Timeout: 2 * time.Second}
		resp, err := client.Do(req)
		if err == nil {
			_ = resp.Body.Close()
			t.Fatalf("GET %s succeeded in offline mode", rawURL)
		}
		if !errors.Is(err, ErrOfflineBlocked) {
			t.Errorf("GET %s error = %v, want ErrOfflineBlocked", rawURL, err)
		}
		if !strings.Contains(err.Error(), "egress blocked in offline mode") {
			t.Errorf("GET %s error not clear: %v", rawURL, err)
		}
	}

	// Domain names that resolve to public addresses are blocked too. Use a
	// resolver-independent example via a host known to resolve publicly.
	err := CheckURL(context.Background(), "https://example.com/feed")
	if err == nil {
		// If the environment has no DNS, resolution failure is also a block.
		t.Fatal("CheckURL(example.com) succeeded in offline mode")
	}
	if !errors.Is(err, ErrOfflineBlocked) && !strings.Contains(err.Error(), "blocked") && !strings.Contains(err.Error(), "resolve") {
		t.Errorf("CheckURL error = %v, want clear offline block", err)
	}
}

func TestOfflineAllowsLoopbackAndPrivate(t *testing.T) {
	t.Cleanup(func() { Install(false) })
	Install(true)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "ok")
	}))
	defer srv.Close()

	// Default transport was wrapped by Install.
	resp, err := http.Get(srv.URL)
	if err != nil {
		t.Fatalf("offline GET loopback failed: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if string(body) != "ok" {
		t.Fatalf("body = %q, want ok", body)
	}

	// Explicitly wrapped custom transport works for loopback too.
	custom := WrapTransport(&http.Transport{})
	client := &http.Client{Transport: custom, Timeout: 2 * time.Second}
	resp, err = client.Get(srv.URL)
	if err != nil {
		t.Fatalf("wrapped custom transport GET loopback failed: %v", err)
	}
	_ = resp.Body.Close()

	// Toggling offline mode off unblocks public IP-literal check.
	Install(false)
	if err := CheckURL(context.Background(), "https://93.184.216.34/"); err != nil {
		t.Fatalf("CheckURL when offline disabled = %v", err)
	}
}

func TestOfflineBlocksPublicProxyHost(t *testing.T) {
	t.Cleanup(func() { Install(false) })
	Install(true)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "should not happen")
	}))
	defer srv.Close()

	tr := &http.Transport{Proxy: http.ProxyURL(mustParseURL(t, "http://93.184.216.34:8080"))}
	client := &http.Client{Transport: WrapTransport(tr), Timeout: 2 * time.Second}
	_, err := client.Get(srv.URL)
	if err == nil {
		t.Fatal("request through public proxy succeeded in offline mode")
	}
	if !errors.Is(err, ErrOfflineBlocked) {
		t.Fatalf("public proxy error = %v, want ErrOfflineBlocked", err)
	}
}

func TestWrapTransportKeepsHTTP2EnabledWithGuardedDial(t *testing.T) {
	tr := WrapTransport(&http.Transport{})
	if tr.DialContext == nil {
		t.Fatal("wrapped transport must install guarded DialContext")
	}
	if !tr.ForceAttemptHTTP2 {
		t.Fatal("wrapped transport must keep HTTP/2 enabled alongside guarded DialContext")
	}
}

func TestOfflineBlocksCustomRoundTripper(t *testing.T) {
	t.Cleanup(func() { Install(false) })
	Install(true)
	called := false
	c := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		called = true
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader("ok")), Request: r}, nil
	})}
	WrapClient(c)
	req, _ := http.NewRequest(http.MethodGet, "http://93.184.216.34/", nil)
	if _, err := c.Do(req); !errors.Is(err, ErrOfflineBlocked) {
		t.Fatalf("custom round tripper error = %v, want ErrOfflineBlocked", err)
	}
	if called {
		t.Fatal("base round tripper was called for blocked destination")
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func mustParseURL(t *testing.T, raw string) *url.URL {
	t.Helper()
	u, err := url.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	return u
}
