package store

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// ScanInventoryFallback derives a read-only inventory view from the latest
// default-branch CI dependency scan for a project that has no repository
// snapshot yet. Nothing is written; IDs are deterministic per scan run so
// repeated reads stay stable.
type ScanInventoryFallback struct {
	Evidence     ScanEvidence
	Entries      []RepositoryFileEntry
	Ingestions   []ManifestIngestionView
	Dependencies []DependencyOccurrence
}

func fallbackUUID(seed string) uuid.UUID {
	return uuid.NewSHA1(uuid.NameSpaceOID, []byte(seed))
}

func scanScope(groups []string) string {
	has := func(want string) bool {
		for _, g := range groups {
			if strings.EqualFold(strings.TrimSpace(g), want) {
				return true
			}
		}
		return false
	}
	switch {
	case has("runtime"):
		return "runtime"
	case has("development") || has("dev"):
		return "development"
	case has("optional"):
		return "optional"
	case has("peer"):
		return "peer"
	case has("test"):
		return "test"
	case has("build"):
		return "build"
	default:
		return "unknown"
	}
}

// ScanInventoryFallback returns the derived inventory for the project's latest
// default-branch dependency CI scan. It returns ErrNotFound when no such scan
// exists.
func (s *Store) ScanInventoryFallback(ctx context.Context, orgID, projectID uuid.UUID) (ScanInventoryFallback, error) {
	var evidence ScanEvidence
	// Reuse the evidence lookup so the branch/commit metadata matches scans.
	evidence, err := s.LatestScanEvidence(ctx, orgID, projectID, "dependency-vulnerabilities")
	if err != nil {
		if errors.Is(err, ErrNotFound) || errors.Is(err, pgx.ErrNoRows) {
			return ScanInventoryFallback{}, ErrNotFound
		}
		return ScanInventoryFallback{}, err
	}
	packages, err := s.ScanPackages(ctx, orgID, evidence.ScanRunID, 20000, 0)
	if err != nil {
		return ScanInventoryFallback{}, fmt.Errorf("scan inventory packages: %w", err)
	}
	if len(packages) == 0 {
		return ScanInventoryFallback{}, ErrNotFound
	}

	entriesByPath := map[string]RepositoryFileEntry{}
	ingestionIDByEntry := map[uuid.UUID]uuid.UUID{}
	createdAt := evidence.FinishedAt
	if createdAt.IsZero() {
		createdAt = time.Now().UTC()
	}
	deps := make([]DependencyOccurrence, 0, len(packages))
	pkgByPURL := map[string]DependencyPackage{}

	for _, p := range packages {
		path := strings.TrimSpace(p.SourcePath)
		if path == "" {
			path = "unknown"
		}
		entryID := fallbackUUID(evidence.ScanRunID.String() + ":file:" + path)
		entry, ok := entriesByPath[path]
		if !ok {
			kind := "manifest"
			lowerSource := strings.ToLower(p.SourceType)
			if strings.Contains(lowerSource, "lock") {
				kind = "lockfile"
			}
			entry = RepositoryFileEntry{
				ID:         entryID,
				SnapshotID: evidence.ScanRunID,
				Path:       path,
				EntryType:  "file",
				Ecosystem:  p.Ecosystem,
				FileKind:   kind,
				CreatedAt:  createdAt,
			}
			entriesByPath[path] = entry
			ingestionIDByEntry[entryID] = fallbackUUID(evidence.ScanRunID.String() + ":ingest:" + path)
		}

		pkgID := fallbackUUID(orgID.String() + ":pkg:" + p.PURL)
		pkg, ok := pkgByPURL[p.PURL]
		if !ok {
			pkg = DependencyPackage{
				ID:        pkgID,
				OrgID:     orgID,
				Ecosystem: p.Ecosystem,
				Name:      p.Name,
				Version:   p.Version,
				PURL:      p.PURL,
				CreatedAt: createdAt,
				UpdatedAt: createdAt,
			}
			pkgByPURL[p.PURL] = pkg
		}
		deps = append(deps, DependencyOccurrence{
			ID:                  fallbackUUID(evidence.ScanRunID.String() + ":dep:" + p.PURL + ":" + path),
			OrgID:               orgID,
			ProjectID:           projectID,
			SnapshotID:          evidence.ScanRunID,
			FileEntryID:         entryID,
			ManifestIngestionID: ingestionIDByEntry[entryID],
			DependencyPackageID: pkg.ID,
			Relationship:        "unknown",
			Scope:               scanScope(p.DependencyGroups),
			ResolvedVersion:     p.Version,
			Parser:              "ci-upload",
			Evidence:            []byte(`{}`),
			Package:             pkg,
			CreatedAt:           createdAt,
			UpdatedAt:           createdAt,
		})
	}

	entries := make([]RepositoryFileEntry, 0, len(entriesByPath))
	for _, e := range entriesByPath {
		entries = append(entries, e)
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].Path < entries[j].Path })

	ingestions := make([]ManifestIngestionView, 0, len(entries))
	for _, e := range entries {
		ingestionID := ingestionIDByEntry[e.ID]
		ingestions = append(ingestions, ManifestIngestionView{
			ManifestFileIngestion: ManifestFileIngestion{
				ID:           ingestionID,
				OrgID:        orgID,
				SnapshotID:   evidence.ScanRunID,
				FileEntryID:  e.ID,
				Status:       "fetched",
				ParserStatus: "parsed",
				CreatedAt:    createdAt,
				UpdatedAt:    createdAt,
			},
		})
	}
	sort.Slice(deps, func(i, j int) bool {
		if deps[i].Package.PURL != deps[j].Package.PURL {
			return deps[i].Package.PURL < deps[j].Package.PURL
		}
		return deps[i].FileEntryID.String() < deps[j].FileEntryID.String()
	})
	return ScanInventoryFallback{
		Evidence:     evidence,
		Entries:      entries,
		Ingestions:   ingestions,
		Dependencies: deps,
	}, nil
}
