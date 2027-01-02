package aibom

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"path/filepath"
	"strings"
)

// ModelScanFinding reports a static deserialization or provenance risk in an ML model artifact.
type ModelScanFinding struct {
	RuleID   string `json:"rule_id"`
	Severity string `json:"severity"`
	Title    string `json:"title"`
	Detail   string `json:"detail"`
}

var dangerousPickleMarkers = []string{
	"posix\nsystem",
	"os\nsystem",
	"subprocess\nPopen",
	"subprocess\ncheck_output",
	"builtins\neval",
	"builtins\nexec",
	"__builtin__\neval",
	"socket\nsocket",
}

// ScanModelArtifact statically inspects model bytes without executing any code (P30-05).
func ScanModelArtifact(filename string, data []byte, hasSignature bool) []ModelScanFinding {
	findings := []ModelScanFinding{}
	ext := strings.ToLower(filepath.Ext(filename))
	if !hasSignature {
		findings = append(findings, ModelScanFinding{
			RuleID: "PARCELOT-MODEL-001", Severity: "MEDIUM",
			Title:  "Model artifact lacks signature or provenance",
			Detail: "Supply a verified Sigstore/Cosign or checksum attestation before loading model weights.",
		})
	}
	switch ext {
	case ".pkl", ".pt", ".pth", ".bin":
		// Check raw bytes for unsafe pickle GLOBAL/REDUCE module references.
		for _, marker := range dangerousPickleMarkers {
			if bytes.Contains(data, []byte(marker)) {
				findings = append(findings, ModelScanFinding{
					RuleID: "PARCELOT-MODEL-002", Severity: "CRITICAL",
					Title:  "Unsafe Python pickle executable reference detected",
					Detail: "Found dangerous module reference (" + strings.ReplaceAll(marker, "\n", ".") + ") inside pickle-capable model artifact.",
				})
				break
			}
		}
		if len(data) > 0 && data[0] == 0x80 && bytes.Contains(data, []byte("R")) && len(findings) == 1 {
			findings = append(findings, ModelScanFinding{
				RuleID: "PARCELOT-MODEL-003", Severity: "HIGH",
				Title:  "Binary pickle format detected (code execution capable on load)",
				Detail: "Prefer safetensors or GGUF formats over Python pickle weights.",
			})
		}
	case ".safetensors":
		if len(data) < 8 {
			findings = append(findings, ModelScanFinding{
				RuleID: "PARCELOT-MODEL-004", Severity: "MEDIUM",
				Title:  "Truncated safetensors header",
				Detail: "File is shorter than the 8-byte little-endian header length prefix.",
			})
			return findings
		}
		hdrLen := binary.LittleEndian.Uint64(data[:8])
		if hdrLen == 0 || hdrLen > 16<<20 || uint64(len(data)-8) < hdrLen {
			findings = append(findings, ModelScanFinding{
				RuleID: "PARCELOT-MODEL-004", Severity: "MEDIUM",
				Title:  "Malformed safetensors header length",
				Detail: "Declared header length exceeds bounds or file length.",
			})
			return findings
		}
		var header map[string]any
		if err := json.Unmarshal(data[8:8+hdrLen], &header); err != nil {
			findings = append(findings, ModelScanFinding{
				RuleID: "PARCELOT-MODEL-004", Severity: "MEDIUM",
				Title:  "Invalid safetensors JSON header",
				Detail: err.Error(),
			})
		}
	}
	return findings
}
