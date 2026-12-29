package remediation

import (
	"path"
	"slices"
	"strings"

	"golang.org/x/mod/semver"
)

// LockfileGate reports the lockfile that a manifest-only bump of a dependency
// found at sourcePath would leave stale, and the command that regenerates it.
// Parcelot cannot run package managers in the control plane, so a pull request
// that edits only the manifest either fails frozen installs (npm ci, pnpm,
// yarn --immutable, go build -mod=readonly, cargo --locked) or keeps the
// vulnerable version installed.
func LockfileGate(sourcePath string) (lockfile, regenerate string, stale bool) {
	clean := path.Clean(strings.TrimPrefix(strings.TrimSpace(sourcePath), "/"))
	if clean == "" || clean == "." {
		return "", "", false
	}
	dir := path.Dir(clean)
	sibling := func(name string) string {
		if dir == "." {
			return name
		}
		return dir + "/" + name
	}
	switch strings.ToLower(path.Base(clean)) {
	case "package-lock.json", "npm-shrinkwrap.json":
		return clean, "npm install", true
	case "pnpm-lock.yaml":
		return clean, "pnpm install", true
	case "yarn.lock":
		return clean, "yarn install", true
	case "bun.lock", "bun.lockb":
		return clean, "bun install", true
	case "go.mod", "go.sum", "go.work.sum":
		return sibling("go.sum"), "go get <module>@<version> && go mod tidy", true
	case "cargo.lock":
		return clean, "cargo update -p <crate> --precise <version>", true
	case "poetry.lock":
		return clean, "poetry lock", true
	case "uv.lock":
		return clean, "uv lock", true
	case "pdm.lock":
		return clean, "pdm lock", true
	case "pipfile.lock":
		return clean, "pipenv lock", true
	case "gradle.lockfile":
		return clean, "gradle dependencies --write-locks", true
	case "gemfile.lock":
		return clean, "bundle lock --update", true
	case "composer.lock":
		return clean, "composer update --with-dependencies --no-install --no-scripts", true
	case "pubspec.lock":
		return clean, "dart pub upgrade", true
	case "packages.lock.json", "paket.lock":
		return clean, "dotnet restore --force-evaluate", true
	}
	return "", "", false
}

// RegenCommands maps an ecosystem/lockfile to its deterministic,
// script-disabled lockfile regeneration argv sequence. Selection is by
// lockfile basename first, then ecosystem, so callers that only know the
// ecosystem still get one command. It executes nothing.
func RegenCommands(ecosystem, sourcePath, packageName, targetVersion string) ([][]string, string, bool) {
	base := strings.ToLower(path.Base(strings.TrimSpace(sourcePath)))
	eco := strings.ToLower(strings.TrimSpace(ecosystem))
	pkg := strings.TrimSpace(packageName)
	ver := strings.TrimSpace(targetVersion)
	switch {
	case base == "package-lock.json" || base == "npm-shrinkwrap.json" || eco == "npm":
		lockName := "package-lock.json"
		if base == "package-lock.json" || base == "npm-shrinkwrap.json" {
			lockName = base
		}
		return [][]string{{"npm", "install", "--package-lock-only", "--ignore-scripts"}}, lockfileSibling(sourcePath, lockName), true
	case base == "pnpm-lock.yaml" || eco == "pnpm":
		return [][]string{{"pnpm", "install", "--lockfile-only", "--ignore-scripts"}}, lockfileSibling(sourcePath, "pnpm-lock.yaml"), true
	case base == "yarn.lock" || eco == "yarn":
		return [][]string{{"yarn", "install", "--mode=update-lockfile"}}, lockfileSibling(sourcePath, "yarn.lock"), true
	case base == "bun.lock" || base == "bun.lockb" || eco == "bun":
		lockName := "bun.lock"
		if base == "bun.lock" || base == "bun.lockb" {
			lockName = base
		}
		return [][]string{{"bun", "install", "--lockfile-only"}}, lockfileSibling(sourcePath, lockName), true
	case base == "go.mod" || base == "go.sum" || base == "go.work.sum" || eco == "golang" || eco == "go":
		if pkg == "" || ver == "" {
			return nil, "", false
		}
		v := ver
		if !strings.HasPrefix(v, "v") {
			v = "v" + v
		}
		return [][]string{{"go", "get", pkg + "@" + v}, {"go", "mod", "tidy"}}, lockfileSibling(sourcePath, "go.sum"), true
	case base == "cargo.lock" || eco == "cargo":
		if pkg == "" || ver == "" {
			return nil, "", false
		}
		return [][]string{{"cargo", "update", "-p", pkg, "--precise", strings.TrimPrefix(ver, "v")}}, lockfileSibling(sourcePath, "Cargo.lock"), true
	case base == "uv.lock" || eco == "uv":
		return [][]string{{"uv", "lock"}}, lockfileSibling(sourcePath, "uv.lock"), true
	case base == "poetry.lock" || eco == "poetry":
		return [][]string{{"poetry", "lock", "--no-update"}}, lockfileSibling(sourcePath, "poetry.lock"), true
	case base == "pdm.lock" || eco == "pdm":
		return [][]string{{"pdm", "lock"}}, lockfileSibling(sourcePath, "pdm.lock"), true
	case base == "pipfile.lock":
		return [][]string{{"pipenv", "lock"}}, lockfileSibling(sourcePath, "Pipfile.lock"), true
	case base == "gemfile.lock" || base == "gemfile" || eco == "rubygems" || eco == "gem" || eco == "bundler":
		return [][]string{{"bundle", "lock", "--update"}}, lockfileSibling(sourcePath, "Gemfile.lock"), true
	case base == "composer.lock" || base == "composer.json" || eco == "composer" || eco == "packagist":
		return [][]string{{"composer", "update", "--with-dependencies", "--no-install", "--no-scripts"}}, lockfileSibling(sourcePath, "composer.lock"), true
	case base == "pubspec.lock" || base == "pubspec.yaml" || eco == "pub":
		return [][]string{{"dart", "pub", "upgrade"}}, lockfileSibling(sourcePath, "pubspec.lock"), true
	case base == "packages.lock.json" || base == "paket.lock" || eco == "nuget" ||
		strings.HasSuffix(base, ".csproj") || strings.HasSuffix(base, ".fsproj") || strings.HasSuffix(base, ".vbproj"):
		return [][]string{{"dotnet", "restore", "--force-evaluate"}}, lockfileSibling(sourcePath, "packages.lock.json"), true
	}
	return nil, "", false
}

func lockfileSibling(sourcePath, name string) string {
	dir := path.Dir(path.Clean(strings.TrimPrefix(strings.TrimSpace(sourcePath), "/")))
	if dir == "" || dir == "." {
		return name
	}
	return dir + "/" + name
}

// DirectPatchBasenames are the manifest basenames a manifest-only pull request
// can patch without regenerating a lockfile. PRBlocker allows exactly these
// plus requirements*.txt files; reports.go reuses the list for its pr_ready
// approximation.
var DirectPatchBasenames = []string{
	"package.json", "cargo.toml", "pyproject.toml", "pom.xml",
	"libs.versions.toml", "build.gradle", "build.gradle.kts", "requirements.in",
	"gemfile", "composer.json", "pubspec.yaml",
}

// PRBlocker describes known limitations visible in the scan source alone.
// An empty result still needs a live manifest and lockfile check.
func PRBlocker(sourcePath string) string {
	lockfile, regenerate, stale := LockfileGate(sourcePath)
	if stale {
		return lockfile + " needs regeneration or verification (" + regenerate + ")"
	}
	base := strings.ToLower(path.Base(strings.TrimSpace(sourcePath)))
	if slices.Contains(DirectPatchBasenames, base) ||
		(strings.HasPrefix(base, "requirements") && strings.HasSuffix(base, ".txt")) ||
		strings.HasSuffix(base, ".csproj") || strings.HasSuffix(base, ".fsproj") || strings.HasSuffix(base, ".vbproj") {
		return ""
	}
	return "Parcelot does not patch this dependency file directly"
}

// IsGoModuleSource reports whether sourcePath is a Go module manifest or
// checksum file, where go.sum may already hold the target's hashes.
func IsGoModuleSource(sourcePath string) bool {
	switch strings.ToLower(path.Base(strings.TrimSpace(sourcePath))) {
	case "go.mod", "go.sum", "go.work.sum":
		return true
	}
	return false
}

// GoSumHasVersion reports whether goSum already records both checksums that a
// go.mod bump of module to version needs: the module zip and its go.mod.
func GoSumHasVersion(goSum, module, version string) bool {
	module = strings.TrimSpace(module)
	version = strings.TrimSpace(version)
	if module == "" || version == "" {
		return false
	}
	if !strings.HasPrefix(version, "v") {
		version = "v" + version
	}
	var hasZip, hasMod bool
	for _, line := range strings.Split(goSum, "\n") {
		fields := strings.Fields(line)
		if len(fields) != 3 || fields[0] != module || !strings.HasPrefix(fields[2], "h1:") {
			continue
		}
		switch fields[1] {
		case version:
			hasZip = true
		case version + "/go.mod":
			hasMod = true
		}
	}
	return hasZip && hasMod
}

// PURLWithVersion returns purl with its version replaced by version, keeping
// qualifiers and subpath. Go module versions keep their "v" prefix.
func PURLWithVersion(purl, version string) string {
	base, suffix := purl, ""
	if i := strings.IndexAny(base, "?#"); i >= 0 {
		base, suffix = base[:i], base[i:]
	}
	at := strings.LastIndex(base, "@")
	if at < 0 || at < strings.LastIndex(base, "/") {
		return base + "@" + version + suffix
	}
	if strings.HasPrefix(base, "pkg:golang/") && strings.HasPrefix(base[at+1:], "v") && !strings.HasPrefix(version, "v") {
		version = "v" + version
	}
	return base[:at+1] + version + suffix
}

// InstalledMajor returns the semver major of version ("v1"), or "" when the
// version is not semver.
func InstalledMajor(version string) string {
	sem, ok := toSemver(version)
	if !ok {
		return ""
	}
	return semver.Major(sem)
}

// VersionGreater reports whether a is a strictly greater semver than b.
func VersionGreater(a, b string) bool {
	aSem, aOK := toSemver(a)
	bSem, bOK := toSemver(b)
	return aOK && bOK && semver.Compare(aSem, bSem) > 0
}
