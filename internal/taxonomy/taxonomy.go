// Package taxonomy embeds Parcelot's versioned, offline reference catalogs.
//
// The CWE pack is generated from MITRE's CWE 1000 CSV export and carries its
// source URL, retrieval date, SHA-256 digests and license notice alongside the
// data. Lookups never require network access.
package taxonomy

import (
	"embed"
	"encoding/json"
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

//go:embed data/cwe.json data/sources.json data/LICENSE-CWE.txt
var dataFS embed.FS

// Source is the provenance record for one embedded taxonomy pack.
type Source struct {
	Source      string `json:"source"`
	Title       string `json:"title"`
	License     string `json:"license"`
	LicenseURL  string `json:"license_url"`
	SourceURL   string `json:"source_url"`
	RetrievedAt string `json:"retrieved_at"`
	SHA256      string `json:"sha256"`
	CSVSHA256   string `json:"csv_sha256,omitempty"`
	Entries     int    `json:"entries"`
	DataFile    string `json:"data_file"`
}

type sourceDocument struct {
	GeneratedAt string   `json:"generated_at"`
	Sources     []Source `json:"sources"`
}

// Entry is one normalized CWE record.
type Entry struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	Abstraction string `json:"abstraction,omitempty"`
	Status      string `json:"status,omitempty"`
	Description string `json:"description,omitempty"`
	URL         string `json:"url"`
}

type pack struct {
	sources []Source
	entries []Entry
	byID    map[string]int
}

var loaded = mustLoad()

var cwePattern = regexp.MustCompile(`(?i)\bCWE[-_ ]?(\d{1,5})\b`)

func mustLoad() *pack {
	sourceRaw, err := dataFS.ReadFile("data/sources.json")
	if err != nil {
		panic(fmt.Sprintf("read taxonomy sources: %v", err))
	}
	var doc sourceDocument
	if err := json.Unmarshal(sourceRaw, &doc); err != nil {
		panic(fmt.Sprintf("decode taxonomy sources: %v", err))
	}
	entryRaw, err := dataFS.ReadFile("data/cwe.json")
	if err != nil {
		panic(fmt.Sprintf("read cwe pack: %v", err))
	}
	var entries []Entry
	if err := json.Unmarshal(entryRaw, &entries); err != nil {
		panic(fmt.Sprintf("decode cwe pack: %v", err))
	}
	byID := make(map[string]int, len(entries))
	for i, entry := range entries {
		byID[entry.ID] = i
	}
	return &pack{sources: doc.Sources, entries: entries, byID: byID}
}

// Sources returns a copy of the embedded pack provenance records.
func Sources() []Source {
	out := append([]Source(nil), loaded.sources...)
	return out
}

// LicenseText returns the embedded MITRE CWE license notice.
func LicenseText() string {
	raw, err := dataFS.ReadFile("data/LICENSE-CWE.txt")
	if err != nil {
		return ""
	}
	return string(raw)
}

// Count returns the number of embedded CWE entries.
func Count() int { return len(loaded.entries) }

// NormalizeCWE canonicalizes a raw weakness identifier (for example "cwe 79",
// "CWE_79" or "CWE-0079") to "CWE-79". Invalid values return "".
func NormalizeCWE(raw string) string {
	match := cwePattern.FindStringSubmatch(raw)
	if len(match) != 2 {
		// Accept bare numeric ids as a convenience when callers already know
		// the value is a CWE number.
		if n, err := strconv.Atoi(strings.TrimSpace(raw)); err == nil && n > 0 {
			return fmt.Sprintf("CWE-%d", n)
		}
		return ""
	}
	n, err := strconv.Atoi(match[1])
	if err != nil || n <= 0 {
		return ""
	}
	return fmt.Sprintf("CWE-%d", n)
}

// NormalizeCWEs extracts, canonicalizes and deduplicates all CWE IDs from raw
// upstream values. The result is sorted for stable digests and responses.
func NormalizeCWEs(raw []string) []string {
	seen := map[string]bool{}
	out := make([]string, 0, len(raw))
	for _, value := range raw {
		for _, match := range cwePattern.FindAllStringSubmatch(value, -1) {
			if len(match) != 2 {
				continue
			}
			n, err := strconv.Atoi(match[1])
			if err != nil || n <= 0 {
				continue
			}
			id := fmt.Sprintf("CWE-%d", n)
			if !seen[id] {
				seen[id] = true
				out = append(out, id)
			}
		}
	}
	sort.Slice(out, func(i, j int) bool { return cweNumber(out[i]) < cweNumber(out[j]) })
	return out
}

func cweNumber(id string) int {
	n, _ := strconv.Atoi(strings.TrimPrefix(id, "CWE-"))
	return n
}

// Get returns one canonical entry by ID.
func Get(id string) (Entry, bool) {
	canonical := NormalizeCWE(id)
	if canonical == "" {
		return Entry{}, false
	}
	idx, ok := loaded.byID[canonical]
	if !ok {
		return Entry{}, false
	}
	return loaded.entries[idx], true
}

// Lookup searches the embedded CWE catalog by exact ID, ID prefix, name or
// description. Results are ranked deterministically: exact ID, ID prefix,
// name match, then description match. Limit is clamped to [1, 200].
func Lookup(query string, limit int) []Entry {
	if limit <= 0 {
		limit = 50
	} else if limit > 200 {
		limit = 200
	}
	trimmed := strings.TrimSpace(query)
	if trimmed == "" {
		out := loaded.entries
		if len(out) > limit {
			out = out[:limit]
		}
		return append([]Entry(nil), out...)
	}
	canonical := NormalizeCWE(trimmed)
	needle := strings.ToLower(trimmed)
	type scored struct {
		entry Entry
		rank  int
		num   int
	}
	matches := make([]scored, 0, 32)
	for _, entry := range loaded.entries {
		lowerID := strings.ToLower(entry.ID)
		lowerName := strings.ToLower(entry.Name)
		lowerDesc := strings.ToLower(entry.Description)
		rank := 0
		switch {
		case canonical != "" && entry.ID == canonical:
			rank = 1
		case strings.HasPrefix(lowerID, needle):
			rank = 2
		case strings.Contains(lowerName, needle):
			rank = 3
		case strings.Contains(lowerDesc, needle):
			rank = 4
		}
		if rank > 0 {
			matches = append(matches, scored{entry: entry, rank: rank, num: cweNumber(entry.ID)})
		}
	}
	sort.SliceStable(matches, func(i, j int) bool {
		if matches[i].rank != matches[j].rank {
			return matches[i].rank < matches[j].rank
		}
		return matches[i].num < matches[j].num
	})
	if len(matches) > limit {
		matches = matches[:limit]
	}
	out := make([]Entry, 0, len(matches))
	for _, match := range matches {
		out = append(out, match.entry)
	}
	return out
}
