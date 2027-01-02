// Package threatioc extracts canonicalized domains, URLs, IP addresses, and
// SHA-256 hashes from repository/artifact files and matches them strictly by
// exact value against tenant-local threat indicator feeds.
package threatioc

import (
	"io/fs"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

const (
	TypeDomain = "domain"
	TypeURL    = "url"
	TypeIP     = "ip"
	TypeSHA256 = "sha256"

	MaxFiles     = 5000
	MaxFileBytes = 1 << 20
)

var (
	urlRe    = regexp.MustCompile(`https?://[A-Za-z0-9._~:/?#\[\]@!$&'()*+,;=%-]+`)
	sha256Re = regexp.MustCompile(`\b[0-9a-fA-F]{64}\b`)
	ipv4Re   = regexp.MustCompile(`\b(?:\d{1,3}\.){3}\d{1,3}\b`)
	domainRe = regexp.MustCompile(`\b(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+(?:[a-zA-Z]{2,24})\b`)
)

var benignDomains = map[string]bool{
	"localhost":       true,
	"example.com":     true,
	"example.org":     true,
	"example.net":     true,
	"w3.org":          true,
	"json-schema.org": true,
	"spdx.org":        true,
}

var benignTLDs = map[string]bool{
	"local":    true,
	"internal": true,
	"invalid":  true,
	"test":     true,
	"go":       true,
	"js":       true,
	"ts":       true,
	"py":       true,
	"rs":       true,
	"md":       true,
	"json":     true,
	"yaml":     true,
	"yml":      true,
	"toml":     true,
	"txt":      true,
	"sql":      true,
	"sh":       true,
	"css":      true,
	"html":     true,
}

// ExtractedIndicator is one canonicalized indicator observed in scanned input.
type ExtractedIndicator struct {
	Type       string `json:"indicator_type"`
	Value      string `json:"value"`
	FilePath   string `json:"file_path"`
	LineNumber int    `json:"line_number"`
}

// IndicatorEntry is one tenant-local feed record used for exact matching.
type IndicatorEntry struct {
	ID          string         `json:"id"`
	FeedID      string         `json:"feed_id"`
	FeedName    string         `json:"feed_name"`
	License     string         `json:"license"`
	Attribution string         `json:"attribution"`
	Type        string         `json:"indicator_type"`
	Value       string         `json:"value"`
	Confidence  string         `json:"confidence"` // high | medium | low
	Severity    string         `json:"severity"`
	Description string         `json:"description,omitempty"`
	ExpiresAt   *time.Time     `json:"expires_at,omitempty"`
	Provenance  map[string]any `json:"provenance,omitempty"`
}

// MatchRecord is one exact indicator hit with feed provenance and staleness.
type MatchRecord struct {
	IndicatorID string         `json:"indicator_id"`
	FeedID      string         `json:"feed_id"`
	FeedName    string         `json:"feed_name"`
	License     string         `json:"license"`
	Attribution string         `json:"attribution"`
	Type        string         `json:"indicator_type"`
	Value       string         `json:"value"`
	FilePath    string         `json:"file_path"`
	LineNumber  int            `json:"line_number"`
	Severity    string         `json:"severity"`
	Confidence  string         `json:"confidence"`
	Stale       bool           `json:"stale"`
	ExpiresAt   *time.Time     `json:"expires_at,omitempty"`
	FindingKind string         `json:"finding_kind"`
	Evidence    map[string]any `json:"evidence"`
}

// Canonicalize normalizes an indicator value according to its type.
func Canonicalize(kind, raw string) (string, bool) {
	k := strings.ToLower(strings.TrimSpace(kind))
	v := strings.TrimSpace(raw)
	switch k {
	case TypeDomain:
		d := strings.TrimSuffix(strings.ToLower(v), ".")
		if d == "" || isBenignDomain(d) {
			return "", false
		}
		return d, true
	case TypeURL:
		u, err := url.Parse(strings.TrimRight(v, ".,;)\"'"))
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" {
			return "", false
		}
		if isBenignDomain(strings.ToLower(u.Hostname())) {
			return "", false
		}
		if addr, err := netip.ParseAddr(u.Hostname()); err == nil && isIgnoredIP(addr) {
			return "", false
		}
		u.Scheme = strings.ToLower(u.Scheme)
		u.Host = strings.ToLower(u.Host)
		u.Fragment = ""
		return u.String(), true
	case TypeIP:
		addr, err := netip.ParseAddr(v)
		if err != nil || isIgnoredIP(addr) {
			return "", false
		}
		return addr.Unmap().String(), true
	case TypeSHA256:
		h := strings.ToLower(v)
		if len(h) != 64 || !sha256Re.MatchString(h) {
			return "", false
		}
		return h, true
	default:
		return "", false
	}
}

func isBenignDomain(d string) bool {
	if benignDomains[d] {
		return true
	}
	for b := range benignDomains {
		if strings.HasSuffix(d, "."+b) {
			return true
		}
	}
	parts := strings.Split(d, ".")
	if len(parts) < 2 {
		return true
	}
	return benignTLDs[parts[len(parts)-1]]
}

func isIgnoredIP(addr netip.Addr) bool {
	a := addr.Unmap()
	return a.IsLoopback() || a.IsPrivate() || a.IsLinkLocalUnicast() || a.IsLinkLocalMulticast() || a.IsMulticast() || a.IsUnspecified()
}

// ExtractIndicators scans an in-memory map of relative path -> bytes.
func ExtractIndicators(files map[string][]byte) []ExtractedIndicator {
	seen := map[string]bool{}
	var out []ExtractedIndicator
	add := func(kind, raw, filePath string, line int) {
		val, ok := Canonicalize(kind, raw)
		if !ok {
			return
		}
		key := kind + "\x00" + val + "\x00" + filePath + "\x00" + strconv.Itoa(line)
		if seen[key] {
			return
		}
		seen[key] = true
		out = append(out, ExtractedIndicator{
			Type:       kind,
			Value:      val,
			FilePath:   filepath.ToSlash(filePath),
			LineNumber: line,
		})
	}
	paths := make([]string, 0, len(files))
	for p := range files {
		paths = append(paths, p)
	}
	sort.Strings(paths)
	for _, p := range paths {
		data := files[p]
		if len(data) > MaxFileBytes {
			data = data[:MaxFileBytes]
		}
		lines := strings.Split(string(data), "\n")
		for idx, line := range lines {
			ln := idx + 1
			for _, u := range urlRe.FindAllString(line, -1) {
				add(TypeURL, u, p, ln)
				if parsed, err := url.Parse(strings.TrimRight(u, ".,;)\"'")); err == nil && parsed.Hostname() != "" {
					if _, err := netip.ParseAddr(parsed.Hostname()); err == nil {
						add(TypeIP, parsed.Hostname(), p, ln)
					} else {
						add(TypeDomain, parsed.Hostname(), p, ln)
					}
				}
			}
			for _, ip := range ipv4Re.FindAllString(line, -1) {
				add(TypeIP, ip, p, ln)
			}
			for _, h := range sha256Re.FindAllString(line, -1) {
				add(TypeSHA256, h, p, ln)
			}
			for _, d := range domainRe.FindAllString(line, -1) {
				add(TypeDomain, d, p, ln)
			}
		}
	}
	return out
}

// ExtractDir walks root with strict file/byte bounds and extracts indicators.
func ExtractDir(root string) ([]ExtractedIndicator, error) {
	files := map[string][]byte{}
	count := 0
	err := filepath.WalkDir(root, func(path string, entry fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if entry.IsDir() {
			if entry.Name() == ".git" || entry.Name() == "node_modules" {
				return filepath.SkipDir
			}
			return nil
		}
		if !entry.Type().IsRegular() || count >= MaxFiles {
			return nil
		}
		info, err := entry.Info()
		if err != nil || info.Size() > MaxFileBytes {
			return nil
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return nil
		}
		rel, err := filepath.Rel(root, path)
		if err != nil {
			rel = entry.Name()
		}
		files[filepath.ToSlash(rel)] = data
		count++
		return nil
	})
	if err != nil {
		return nil, err
	}
	return ExtractIndicators(files), nil
}

// Match performs exact canonicalized indicator matching against feed entries.
// Expired entries still match with Stale=true so freshness stays explicit.
func Match(extracted []ExtractedIndicator, entries []IndicatorEntry, now time.Time) []MatchRecord {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	index := map[string][]IndicatorEntry{}
	for _, e := range entries {
		k := strings.ToLower(strings.TrimSpace(e.Type))
		val, ok := Canonicalize(k, e.Value)
		if !ok {
			val = strings.ToLower(strings.TrimSpace(e.Value))
		}
		if k == "" || val == "" {
			continue
		}
		index[k+"\x00"+val] = append(index[k+"\x00"+val], e)
	}
	var matches []MatchRecord
	seen := map[string]bool{}
	for _, ex := range extracted {
		val, ok := Canonicalize(ex.Type, ex.Value)
		if !ok {
			continue
		}
		for _, entry := range index[ex.Type+"\x00"+val] {
			key := entry.ID + "\x00" + ex.FilePath + "\x00" + ex.Type + "\x00" + val
			if seen[key] {
				continue
			}
			seen[key] = true
			stale := entry.ExpiresAt != nil && now.After(*entry.ExpiresAt)
			sev := strings.ToUpper(strings.TrimSpace(entry.Severity))
			if sev == "" {
				sev = "HIGH"
			}
			conf := strings.ToLower(strings.TrimSpace(entry.Confidence))
			if conf == "" {
				conf = "medium"
			}
			ev := map[string]any{
				"feed_name":   entry.FeedName,
				"license":     entry.License,
				"attribution": entry.Attribution,
				"stale":       stale,
				"description": entry.Description,
			}
			for k, v := range entry.Provenance {
				ev[k] = v
			}
			matches = append(matches, MatchRecord{
				IndicatorID: entry.ID,
				FeedID:      entry.FeedID,
				FeedName:    entry.FeedName,
				License:     entry.License,
				Attribution: entry.Attribution,
				Type:        ex.Type,
				Value:       val,
				FilePath:    ex.FilePath,
				LineNumber:  ex.LineNumber,
				Severity:    sev,
				Confidence:  conf,
				Stale:       stale,
				ExpiresAt:   entry.ExpiresAt,
				FindingKind: "threat_indicator",
				Evidence:    ev,
			})
		}
	}
	return matches
}
