package aibom

import (
	"crypto/sha256"
	"encoding/hex"
	"path/filepath"
	"sort"
	"strings"
)

// EmbeddedAIArtifact flags a package/archive tree that ships skills, MCP
// server configs, or ML model files alongside trust/signature evidence.
type EmbeddedAIArtifact struct {
	Path      string `json:"path"`
	Kind      string `json:"kind"` // skill | mcp_config | model_artifact
	Signed    bool   `json:"signed"`
	SHA256    string `json:"sha256"`
	RiskLevel string `json:"risk_level"` // low | medium | high
	Note      string `json:"note"`
}

// DetectEmbeddedAIArtifacts scans a package or repository file map for
// embedded skills, MCP definitions, and model artifacts (P25-05). A sibling
// .sig/.asc/.bundle file marks Signed=true (presence check; full cryptographic
// verification happens through internal/attestation).
func DetectEmbeddedAIArtifacts(files map[string][]byte) []EmbeddedAIArtifact {
	paths := make([]string, 0, len(files))
	lowerSet := make(map[string]bool, len(files))
	for p := range files {
		paths = append(paths, p)
		lowerSet[strings.ToLower(p)] = true
	}
	sort.Strings(paths)
	hasSig := func(p string) bool {
		lp := strings.ToLower(p)
		return lowerSet[lp+".sig"] || lowerSet[lp+".asc"] || lowerSet[lp+".bundle"] || lowerSet[lp+".sha256"]
	}
	out := []EmbeddedAIArtifact{}
	for _, p := range paths {
		lp := strings.ToLower(filepath.ToSlash(p))
		ext := strings.ToLower(filepath.Ext(lp))
		var kind, risk, note string
		switch {
		case isSkillFile(lp):
			kind, risk, note = "skill", "medium", "embedded agent skill manifest; inspect hooks and capability declarations before enabling"
		case isMCPConfigFile(lp):
			kind, risk, note = "mcp_config", "medium", "embedded MCP server config; verify pinned commands and absence of hardcoded secrets"
		case ext == ".pkl" || ext == ".pt" || ext == ".pth" || ext == ".bin":
			kind, risk, note = "model_artifact", "high", "binary/pickle-capable model format; verify provenance and scan for unsafe deserialization"
		case ext == ".safetensors" || ext == ".gguf" || ext == ".onnx":
			kind, risk, note = "model_artifact", "low", "non-pickle model artifact; verify digest and license provenance"
		default:
			continue
		}
		signed := hasSig(p)
		if !signed && risk == "medium" {
			risk = "high"
		}
		sum := sha256.Sum256(files[p])
		out = append(out, EmbeddedAIArtifact{
			Path:      p,
			Kind:      kind,
			Signed:    signed,
			SHA256:    hex.EncodeToString(sum[:]),
			RiskLevel: risk,
			Note:      note,
		})
	}
	return out
}
