package ai

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"strings"
	"time"

	"github.com/dvorinka/parcelot/internal/egress"
	"github.com/google/uuid"
)

// Rates are installation-specific. Never infer prices from a preset name,
// since even a hosted preset can be pointed at a different gateway.
func ParsePrices(raw string) ([]Pricing, error) {
	if strings.TrimSpace(raw) == "" {
		return nil, nil
	}
	var entries []struct {
		Pricing
		Input  *float64 `json:"input_usd_per_million"`
		Output *float64 `json:"output_usd_per_million"`
	}
	if err := json.Unmarshal([]byte(raw), &entries); err != nil {
		return nil, errors.New("invalid PARCELOT_AI_PRICES JSON")
	}
	seen := map[[2]string]bool{}
	prices := make([]Pricing, len(entries))
	for i, entry := range entries {
		if entry.Input == nil || entry.Output == nil {
			return nil, fmt.Errorf("missing rate at PARCELOT_AI_PRICES entry %d", i)
		}
		p := entry.Pricing
		p.InputUSDPerMillion = *entry.Input
		p.OutputUSDPerMillion = *entry.Output
		_, dateErr := time.Parse(time.DateOnly, p.EffectiveDate)
		id, err := uuid.Parse(p.Provider)
		key := [2]string{id.String(), p.Model}
		if err != nil || p.Provider != id.String() || p.Model == "" || len(p.Model) > 200 || dateErr != nil || p.Source == "" || len(p.Source) > 240 || p.Version == "" || len(p.Version) > 80 || seen[key] || strings.ContainsAny(p.Source+p.Version, "\x00\r\n") {
			return nil, fmt.Errorf("invalid or duplicate PARCELOT_AI_PRICES entry %d", i)
		}
		for _, v := range []float64{p.InputUSDPerMillion, p.OutputUSDPerMillion, p.CachedInputUSDPerMillion} {
			if v < 0 || v > 1e6 {
				return nil, fmt.Errorf("invalid rate at PARCELOT_AI_PRICES entry %d", i)
			}
		}
		seen[key] = true
		p.Known = true
		prices[i] = p
	}
	return prices, nil
}

// Bind each connection to the validated IP. Do not follow redirects, forward
// keys through proxies or resolve a public provider name onto a private network.
func providerDial(ctx context.Context, network, address string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		return nil, err
	}
	local := egress.IsLocalHost(host)
	if !local && egress.OfflineRequested() {
		return nil, egress.ErrOfflineBlocked
	}
	ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
	if err != nil {
		return nil, err
	}
	var d net.Dialer
	for _, ip := range ips {
		ip = ip.Unmap()
		if !validDestination(ip, local) {
			continue
		}
		conn, dialErr := d.DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
		if dialErr == nil {
			return conn, nil
		}
		err = dialErr
	}
	if err != nil {
		return nil, err
	}
	return nil, errors.New("AI provider destination blocked")
}

func validDestination(ip netip.Addr, local bool) bool {
	if ip.Zone() != "" {
		return false
	}
	if local {
		return ip.IsLoopback() || ip.IsPrivate()
	}
	return ip.IsGlobalUnicast() && !egress.AllowedIP(ip)
}

func CheckOffline(raw string) error {
	u, err := url.Parse(raw)
	if err != nil {
		return errors.New("invalid AI provider URL")
	}
	if egress.OfflineRequested() && !egress.IsLocalHost(u.Hostname()) {
		return egress.ErrOfflineBlocked
	}
	return nil
}
