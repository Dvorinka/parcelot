package api

import (
	"context"
	"errors"
	"strings"

	"github.com/google/uuid"
	"go.uber.org/zap"

	"github.com/dvorinka/parcelot/internal/github"
	"github.com/dvorinka/parcelot/internal/ownership"
	"github.com/dvorinka/parcelot/internal/provider"
	"github.com/dvorinka/parcelot/internal/store"
)

// readRepoTextFile reads one text file through whichever file-content surface
// the provider client exposes. found=false means the provider reported 404.
func readRepoTextFile(ctx context.Context, client provider.RepoClient, owner, repo, path, ref string) (string, bool, error) {
	if reader, ok := client.(provider.FileContentReader); ok {
		content, err := reader.GetFileContent(ctx, owner, repo, path, ref)
		if err == nil {
			return content, true, nil
		}
		if provider.IsHTTPStatus(err, 404) {
			return "", false, nil
		}
		if github.IsHTTPStatus(err, 404) {
			return "", false, nil
		}
		return "", false, err
	}
	if gh, ok := client.(*github.Client); ok {
		fc, err := gh.GetFileContent(ctx, owner, repo, path, ref)
		if err == nil {
			return fc.DecodedText, true, nil
		}
		if github.IsHTTPStatus(err, 404) {
			return "", false, nil
		}
		return "", false, err
	}
	return "", false, provisionUnsupportedFileReader{}
}

type provisionUnsupportedFileReader struct{}

func (provisionUnsupportedFileReader) Error() string {
	return "provider does not expose file content reads"
}

func isUnsupportedFileReader(err error) bool {
	var unsupported provisionUnsupportedFileReader
	return errors.As(err, &unsupported)
}

// captureProjectCodeowners records CODEOWNERS from the repository at the given
// commit. Missing files or unsupported readers leave an empty rule set and
// never fail inventory; the commit marker prevents repeated lookups.
func (s *Server) captureProjectCodeowners(ctx context.Context, orgID uuid.UUID, project store.Project, client provider.RepoClient, owner, repo, commitSHA string) {
	existing, err := s.Store.ProjectCodeowners(ctx, orgID, project.ID)
	if err == nil && existing.CommitSHA == commitSHA {
		return
	}
	candidates := []string{".github/CODEOWNERS", "CODEOWNERS", "docs/CODEOWNERS"}
	for _, path := range candidates {
		content, found, readErr := readRepoTextFile(ctx, client, owner, repo, path, commitSHA)
		if readErr != nil {
			if !isUnsupportedFileReader(readErr) && s.Log != nil {
				s.Log.Warn("capture CODEOWNERS failed", zap.String("path", path), zap.Error(readErr))
			}
			continue
		}
		if !found {
			continue
		}
		rules := ownership.Parse(content)
		if err := s.Store.UpsertProjectCodeowners(ctx, orgID, project.ID, path, commitSHA, rules); err != nil && s.Log != nil {
			s.Log.Warn("store CODEOWNERS failed", zap.String("path", path), zap.Error(err))
		}
		return
	}
	if err := s.Store.UpsertProjectCodeowners(ctx, orgID, project.ID, "", commitSHA, nil); err != nil && s.Log != nil {
		s.Log.Warn("store empty CODEOWNERS failed", zap.Error(err))
	}
}

// enrichFindingOwners sets owner on scan findings using the project CODEOWNERS.
func (s *Server) enrichFindingOwners(ctx context.Context, orgID uuid.UUID, project store.Project, rows []store.ScanFinding) {
	if len(rows) == 0 {
		return
	}
	rec, err := s.Store.ProjectCodeowners(ctx, orgID, project.ID)
	if err != nil {
		return
	}
	fallback := ownership.FallbackOwner(project.RepoFullName)
	for i := range rows {
		rows[i].Owner = ownership.OwnerForPath(rec.Rules, rows[i].SourcePath, fallback)
	}
}

// scanOwnerTokens resolves the distinct owner tokens of a scan's findings, or
// the repository fallback owner when the scan has no dependency findings.
func (s *Server) scanOwnerTokens(ctx context.Context, orgID uuid.UUID, project store.Project, scanType string) []string {
	resolver, err := s.Store.NewOwnerResolver(ctx, orgID)
	if err != nil {
		return []string{ownership.FallbackOwner(project.RepoFullName)}
	}
	ev, err := s.Store.LatestScanEvidence(ctx, orgID, project.ID, scanType)
	if err != nil {
		return []string{ownership.FallbackOwner(project.RepoFullName)}
	}
	paths, err := s.Store.ScanFindingSourcePaths(ctx, orgID, ev.ScanRunID)
	if err != nil || len(paths) == 0 {
		return []string{ownership.FallbackOwner(project.RepoFullName)}
	}
	seen := map[string]bool{}
	out := []string{}
	for _, p := range paths {
		for _, owner := range resolver.Owners(project.ID, p) {
			key := ownership.Normalize(owner)
			if key == "" || seen[key] {
				continue
			}
			seen[key] = true
			out = append(out, owner)
		}
	}
	if len(out) == 0 {
		return []string{ownership.FallbackOwner(project.RepoFullName)}
	}
	return out
}

func splitOwnerDisplay(display string) []string {
	parts := strings.Split(display, ",")
	out := make([]string, 0, len(parts))
	for _, part := range parts {
		if trimmed := strings.TrimSpace(part); trimmed != "" {
			out = append(out, trimmed)
		}
	}
	return out
}
