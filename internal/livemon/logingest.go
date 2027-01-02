package livemon

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"strings"
)

// NormalizedLogEvent is one deduplicated alert ingested from syslog/CEF/LEEF/Suricata/Zeek.
type NormalizedLogEvent struct {
	DedupeKey string `json:"dedupe_key"`
	Format    string `json:"format"`
	Severity  string `json:"severity"`
	Title     string `json:"title"`
	SourceIP  string `json:"source_ip,omitempty"`
	DestIP    string `json:"dest_ip,omitempty"`
	RawLine   string `json:"raw_line"`
}

func makeDedupeKey(format, title, src, dst string) string {
	sum := sha256.Sum256([]byte(format + "\x00" + title + "\x00" + src + "\x00" + dst))
	return hex.EncodeToString(sum[:16])
}

func sevFromCEF(raw string) string {
	switch strings.TrimSpace(raw) {
	case "9", "10":
		return "CRITICAL"
	case "7", "8":
		return "HIGH"
	case "4", "5", "6":
		return "MEDIUM"
	default:
		return "LOW"
	}
}

// NormalizeLogs parses bounded syslog, CEF, LEEF, Suricata EVE JSON, or Zeek JSON lines.
func NormalizeLogs(lines []string) []NormalizedLogEvent {
	seen := map[string]bool{}
	out := []NormalizedLogEvent{}
	for _, raw := range lines {
		line := strings.TrimSpace(raw)
		if line == "" {
			continue
		}
		if len(line) > 4096 {
			line = line[:4096]
		}
		var ev NormalizedLogEvent
		switch {
		case strings.Contains(line, "CEF:"):
			parts := strings.Split(line[strings.Index(line, "CEF:"):], "|")
			title := "CEF event"
			sev := "MEDIUM"
			if len(parts) >= 7 {
				title = strings.TrimSpace(parts[5])
				sev = sevFromCEF(parts[6])
			}
			ev = NormalizedLogEvent{Format: "cef", Severity: sev, Title: title, RawLine: line}
		case strings.Contains(line, "LEEF:"):
			parts := strings.Split(line[strings.Index(line, "LEEF:"):], "|")
			title := "LEEF event"
			if len(parts) >= 5 {
				title = strings.TrimSpace(parts[4])
			}
			ev = NormalizedLogEvent{Format: "leef", Severity: "MEDIUM", Title: title, RawLine: line}
		case strings.HasPrefix(line, "{"):
			var m map[string]any
			if err := json.Unmarshal([]byte(line), &m); err != nil {
				continue
			}
			if alertObj, ok := m["alert"].(map[string]any); ok {
				title, _ := alertObj["signature"].(string)
				src, _ := m["src_ip"].(string)
				dst, _ := m["dest_ip"].(string)
				ev = NormalizedLogEvent{Format: "suricata", Severity: "HIGH", Title: title, SourceIP: src, DestIP: dst, RawLine: line}
			} else {
				title, _ := m["note"].(string)
				if title == "" {
					title, _ = m["msg"].(string)
				}
				if title == "" {
					title = "zeek event"
				}
				src, _ := m["id.orig_h"].(string)
				dst, _ := m["id.resp_h"].(string)
				ev = NormalizedLogEvent{Format: "zeek", Severity: "MEDIUM", Title: title, SourceIP: src, DestIP: dst, RawLine: line}
			}
		default:
			sev := "LOW"
			lower := strings.ToLower(line)
			if strings.Contains(lower, "critical") || strings.Contains(lower, "emerg") {
				sev = "CRITICAL"
			} else if strings.Contains(lower, "error") || strings.Contains(lower, "alert") || strings.Contains(lower, "deny") {
				sev = "HIGH"
			}
			ev = NormalizedLogEvent{Format: "syslog", Severity: sev, Title: line, RawLine: line}
		}
		if ev.Title == "" {
			ev.Title = ev.Format + " alert"
		}
		ev.DedupeKey = makeDedupeKey(ev.Format, ev.Title, ev.SourceIP, ev.DestIP)
		if seen[ev.DedupeKey] {
			continue
		}
		seen[ev.DedupeKey] = true
		out = append(out, ev)
		if len(out) >= 500 {
			break
		}
	}
	return out
}
