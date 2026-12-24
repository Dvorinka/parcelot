package ciscan

import (
	"crypto/sha256"
	"encoding/hex"
	"path"
	"strings"
)

// computeFileDigest returns the SHA-256 hex digest of one file's content.
// Used by incremental scans to detect whether a dependency file
// changed since a prior scan.
func computeFileDigest(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

// workspaceDir returns the workspace (source directory) for a repository-
// relative dependency file path. "." denotes the repository root. Dependency
// files in the same directory form one workspace for reuse reporting: a
// workspace is counted rescanned when any of its dependency files was
// reparsed, and reused only when all of them reused prior results.
func workspaceDir(rel string) string {
	cleaned := path.Clean(strings.TrimPrefix(strings.ReplaceAll(strings.TrimSpace(rel), "\\", "/"), "/"))
	if cleaned == "." || cleaned == "" {
		return "."
	}
	dir := path.Dir(cleaned)
	if dir == "" {
		return "."
	}
	return dir
}

// incrementalWorkspaceStats tracks dependency files reused or rescanned in
// one workspace directory for IncrementalInfo workspace counts.
type incrementalWorkspaceStats struct {
	reusedFiles    int
	rescannedFiles int
}
