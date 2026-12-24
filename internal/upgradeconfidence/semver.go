// Package upgradeconfidence computes factual upgrade-confidence signals:
// semver distance between two versions and package registry release
// timestamps (cached). Facts only; no invented score. Unknown inputs yield
// zero-value (honest) results.
package upgradeconfidence

import (
	"strings"

	"golang.org/x/mod/semver"
)

// SemverDistance describes the factual distance between a current and a target
// version. Fields are zero when the versions cannot be parsed as semver.
type SemverDistance struct {
	UpdateType    string `json:"update_type"` // major, minor, patch, or unknown
	FromVersion   string `json:"from_version"`
	ToVersion     string `json:"to_version"`
	FromMajor     int    `json:"from_major"`
	FromMinor     int    `json:"from_minor"`
	FromPatch     int    `json:"from_patch"`
	ToMajor       int    `json:"to_major"`
	ToMinor       int    `json:"to_minor"`
	ToPatch       int    `json:"to_patch"`
	MajorsBehind  int    `json:"majors_behind"`
	MinorsBehind  int    `json:"minors_behind"`
	PatchesBehind int    `json:"patches_behind"`
	Parseable     bool   `json:"parseable"`
}

// normalizeVersion converts a bare version like "1.2.3" into the canonical
// form golang.org/x/mod/semver expects ("v1.2.3"). Returns "" when invalid.
func normalizeVersion(v string) string {
	v = strings.TrimSpace(v)
	if v == "" {
		return ""
	}
	if !strings.HasPrefix(v, "v") {
		v = "v" + v
	}
	if !semver.IsValid(v) {
		return ""
	}
	return v
}

// parseParts extracts major/minor/patch integers from a canonical semver.
func parseParts(v string) (major, minor, patch int) {
	v = strings.TrimPrefix(v, "v")
	// Strip prerelease/build metadata.
	if idx := strings.IndexAny(v, "-+"); idx >= 0 {
		v = v[:idx]
	}
	parts := strings.Split(v, ".")
	if len(parts) > 0 {
		major = atoi(parts[0])
	}
	if len(parts) > 1 {
		minor = atoi(parts[1])
	}
	if len(parts) > 2 {
		patch = atoi(parts[2])
	}
	return major, minor, patch
}

func atoi(s string) int {
	n := 0
	for _, c := range s {
		if c < '0' || c > '9' {
			break
		}
		n = n*10 + int(c-'0')
	}
	return n
}

// ComputeSemverDistance returns the factual semver distance from -> to.
// When either version is not parseable as semver, Parseable is false and the
// numeric fields are zero; UpdateType is "unknown".
func ComputeSemverDistance(from, to string) SemverDistance {
	d := SemverDistance{
		FromVersion: from,
		ToVersion:   to,
		UpdateType:  "unknown",
	}
	fromNorm := normalizeVersion(from)
	toNorm := normalizeVersion(to)
	if fromNorm == "" || toNorm == "" {
		return d
	}
	d.Parseable = true
	d.FromMajor, d.FromMinor, d.FromPatch = parseParts(fromNorm)
	d.ToMajor, d.ToMinor, d.ToPatch = parseParts(toNorm)

	switch {
	case d.ToMajor > d.FromMajor:
		d.UpdateType = "major"
		d.MajorsBehind = d.ToMajor - d.FromMajor
	case d.ToMajor < d.FromMajor:
		d.UpdateType = "downgrade"
	case d.ToMinor > d.FromMinor:
		d.UpdateType = "minor"
		d.MinorsBehind = d.ToMinor - d.FromMinor
	case d.ToMinor < d.FromMinor:
		d.UpdateType = "downgrade"
	case d.ToPatch > d.FromPatch:
		d.UpdateType = "patch"
		d.PatchesBehind = d.ToPatch - d.FromPatch
	case d.ToPatch < d.FromPatch:
		d.UpdateType = "downgrade"
	default:
		// Same major/minor/patch; only prerelease/build metadata may differ.
		cmp := semver.Compare(fromNorm, toNorm)
		switch {
		case cmp < 0:
			d.UpdateType = "patch"
		case cmp == 0:
			d.UpdateType = "none"
		default:
			d.UpdateType = "downgrade"
		}
	}
	// Below 1.0, a minor bump may carry breaking changes; report it honestly.
	if d.UpdateType == "minor" && d.FromMajor == 0 {
		d.UpdateType = "major"
	}
	return d
}
