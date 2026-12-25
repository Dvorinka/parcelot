// Package egress enforces Parcelot's hard offline-mode outbound HTTP(S) guard.
//
// When PARCELOT_OFFLINE_MODE is enabled, requests whose dial destination
// resolves to a public internet address are rejected before any connection is
// made, including public proxy hosts reached through HTTP(S)_PROXY. Loopback,
// RFC1918, IPv6 ULA, link-local, CGNAT and unspecified local addresses remain
// reachable so the control plane can talk to itself, PostgreSQL, self-hosted
// services and local test servers.
package egress

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// ErrOfflineBlocked is wrapped by every offline-mode egress rejection.
var ErrOfflineBlocked = errors.New("egress blocked in offline mode")

var (
	offlineFlag atomic.Bool

	defaultMu       sync.Mutex
	defaultOriginal http.RoundTripper

	wrappedMu         sync.Mutex
	wrappedTransports = map[*http.Transport]bool{}
)

var cgnatPrefix = netip.MustParsePrefix("100.64.0.0/10")

// Offline reports whether offline mode is currently enabled.
func Offline() bool { return offlineFlag.Load() }

// OfflineRequested reports whether offline mode is enabled or requested by
// PARCELOT_OFFLINE_MODE. It lets embedded scanners honor the documented
// environment switch even if the caller has not called Install yet.
func OfflineRequested() bool {
	if Offline() {
		return true
	}
	enabled, err := ParseOfflineEnv()
	return err == nil && enabled
}

// ParseOfflineEnv reads and validates PARCELOT_OFFLINE_MODE. Empty means false.
func ParseOfflineEnv() (bool, error) {
	raw := strings.TrimSpace(os.Getenv("PARCELOT_OFFLINE_MODE"))
	if raw == "" {
		return false, nil
	}
	parsed, err := strconv.ParseBool(raw)
	if err != nil {
		return false, fmt.Errorf("PARCELOT_OFFLINE_MODE %q must be a boolean", raw)
	}
	return parsed, nil
}

// InstallFromEnv parses PARCELOT_OFFLINE_MODE and installs the guard.
func InstallFromEnv() error {
	enabled, err := ParseOfflineEnv()
	if err != nil {
		return err
	}
	Install(enabled)
	return nil
}

// Install enables or disables offline mode process-wide and wraps
// http.DefaultTransport while enabled. Calling Install(false) restores the
// default transport that was present before the first Install(true).
func Install(offline bool) {
	defaultMu.Lock()
	defer defaultMu.Unlock()
	offlineFlag.Store(offline)
	if offline {
		base := http.DefaultTransport
		if tr, ok := base.(*http.Transport); ok {
			if defaultOriginal == nil {
				defaultOriginal = base
			}
			http.DefaultTransport = WrapTransport(tr)
		} else {
			if defaultOriginal == nil {
				defaultOriginal = base
			}
			wrapped := &guardedRoundTripper{base: base}
			if _, already := base.(*guardedRoundTripper); !already {
				http.DefaultTransport = wrapped
			}
		}
		return
	}
	if defaultOriginal != nil {
		http.DefaultTransport = defaultOriginal
		defaultOriginal = nil
	}
}

// AllowedIP reports whether addr is reachable in offline mode. Loopback,
// RFC1918/ULA private, link-local, CGNAT (100.64.0.0/10), unspecified and
// local ranges are allowed; public internet addresses are not.
func AllowedIP(addr netip.Addr) bool {
	if !addr.IsValid() {
		return false
	}
	addr = addr.Unmap()
	if addr.IsLoopback() || addr.IsPrivate() || addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast() || addr.IsUnspecified() {
		return true
	}
	if addr.Is4() && cgnatPrefix.Contains(addr) {
		return true
	}
	return false
}

// IsLocalHost reports whether host is a loopback/private literal or an
// explicit local hostname. It performs no DNS lookup and is intended for
// configuration validation.
func IsLocalHost(host string) bool {
	h := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
	h = strings.Trim(h, "[]")
	if h == "" {
		return false
	}
	if h == "localhost" || strings.HasSuffix(h, ".localhost") || strings.HasSuffix(h, ".local") || strings.HasSuffix(h, ".internal") {
		return true
	}
	if addr, err := netip.ParseAddr(h); err == nil {
		return AllowedIP(addr)
	}
	return false
}

type guardedRoundTripper struct {
	base http.RoundTripper
}

// RoundTrip implements http.RoundTripper and checks the destination before
// delegating to a custom round tripper when offline mode is enabled.
func (g *guardedRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	if !Offline() {
		return g.base.RoundTrip(req)
	}
	if req == nil || req.URL == nil {
		return nil, fmt.Errorf("%w: request has no URL", ErrOfflineBlocked)
	}
	if err := CheckHost(req.Context(), req.URL.Hostname()); err != nil {
		return nil, err
	}
	return g.base.RoundTrip(req)
}

// WrapTransport returns a clone of t whose dialer rejects public internet
// destinations whenever offline mode is enabled. The original transport is
// left untouched. A nil t uses a default transport configuration.
func WrapTransport(t *http.Transport) *http.Transport {
	wrappedMu.Lock()
	defer wrappedMu.Unlock()
	if t == nil {
		t = &http.Transport{}
	}
	if wrappedTransports[t] {
		return t
	}
	var clone *http.Transport
	if t.DialContext == nil && t.Dial == nil {
		// Clone of a zero-value transport is safe; Clone of DefaultTransport
		// also returns a usable independent copy.
		clone = t.Clone()
	} else {
		clone = t.Clone()
	}
	prev := t.DialContext
	if clone.DialContext != nil {
		prev = clone.DialContext
	}
	if prev == nil && t.Dial != nil {
		dialFn := t.Dial
		prev = func(_ context.Context, network, address string) (net.Conn, error) {
			return dialFn(network, address)
		}
	}
	if prev == nil {
		d := &net.Dialer{Timeout: 30 * time.Second, KeepAlive: 30 * time.Second}
		prev = d.DialContext
	}
	clone.DialContext = guardedDialContext(prev)
	clone.Dial = nil
	wrappedTransports[clone] = true
	return clone
}

// WrapClient installs the offline-mode guard on c. A nil transport uses the
// guarded http.DefaultTransport; *http.Transport transports are cloned and
// wrapped; other RoundTrippers are wrapped with a host check.
func WrapClient(c *http.Client) *http.Client {
	if c == nil {
		return nil
	}
	switch t := c.Transport.(type) {
	case nil:
		return c
	case *http.Transport:
		c.Transport = WrapTransport(t)
	default:
		if _, already := t.(*guardedRoundTripper); !already {
			c.Transport = &guardedRoundTripper{base: t}
		}
	}
	return c
}

func guardedDialContext(base func(ctx context.Context, network, addr string) (net.Conn, error)) func(context.Context, string, string) (net.Conn, error) {
	return func(ctx context.Context, network, address string) (net.Conn, error) {
		if !Offline() {
			return base(ctx, network, address)
		}
		host, port, err := net.SplitHostPort(address)
		if err != nil {
			return nil, fmt.Errorf("%w: invalid dial address %q: %v", ErrOfflineBlocked, address, err)
		}
		ips, err := resolveAllowedHost(ctx, host)
		if err != nil {
			return nil, err
		}
		var lastErr error
		for _, ip := range ips {
			conn, dialErr := base(ctx, network, net.JoinHostPort(ip.String(), port))
			if dialErr == nil {
				return conn, nil
			}
			lastErr = dialErr
		}
		if lastErr == nil {
			lastErr = errors.New("no addresses resolved")
		}
		return nil, lastErr
	}
}

// CheckHost validates a host or IP literal against offline mode. When offline
// mode is disabled it returns nil without resolving.
func CheckHost(ctx context.Context, host string) error {
	if !Offline() {
		return nil
	}
	_, err := resolveAllowedHost(ctx, host)
	return err
}

// CheckURL validates an http(s) URL destination against offline mode.
func CheckURL(ctx context.Context, rawURL string) error {
	if !Offline() {
		return nil
	}
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil || u.Hostname() == "" {
		return fmt.Errorf("%w: invalid URL destination", ErrOfflineBlocked)
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return fmt.Errorf("%w: scheme %q is not http(s)", ErrOfflineBlocked, u.Scheme)
	}
	return CheckHost(ctx, u.Hostname())
}

func resolveAllowedHost(ctx context.Context, host string) ([]netip.Addr, error) {
	host = strings.Trim(strings.TrimSpace(host), "[]")
	host = strings.TrimSuffix(host, ".")
	if host == "" {
		return nil, fmt.Errorf("%w: destination host is missing", ErrOfflineBlocked)
	}
	if addr, err := netip.ParseAddr(host); err == nil {
		addr = addr.Unmap()
		if !AllowedIP(addr) {
			return nil, fmt.Errorf("%w: public destination %q is blocked (resolved %s)", ErrOfflineBlocked, host, addr)
		}
		return []netip.Addr{addr}, nil
	}
	lookupCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	ips, err := net.DefaultResolver.LookupIPAddr(lookupCtx, host)
	if err != nil {
		return nil, fmt.Errorf("%w: cannot resolve destination %q: %v", ErrOfflineBlocked, host, err)
	}
	if len(ips) == 0 {
		return nil, fmt.Errorf("%w: destination %q resolved no addresses", ErrOfflineBlocked, host)
	}
	out := make([]netip.Addr, 0, len(ips))
	for _, ip := range ips {
		addr, ok := netip.AddrFromSlice(ip.IP)
		if !ok {
			return nil, fmt.Errorf("%w: destination %q resolved an invalid address", ErrOfflineBlocked, host)
		}
		addr = addr.Unmap()
		if !AllowedIP(addr) {
			return nil, fmt.Errorf("%w: public destination %q is blocked (resolved %s)", ErrOfflineBlocked, host, addr)
		}
		out = append(out, addr)
	}
	return out, nil
}
