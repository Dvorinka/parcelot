package updateworker

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/dvorinka/parcelot/internal/egress"
	"github.com/dvorinka/parcelot/internal/remediation"
	"github.com/dvorinka/parcelot/internal/updatecontract"
)

// lockfileRegenEnv builds the explicit script-blocking environment for regen
// subprocesses. No parent Parcelot credentials are inherited.
func lockfileRegenEnv(workDir, tmpDir string) []string {
	pathEnv := os.Getenv("PATH")
	if strings.TrimSpace(pathEnv) == "" {
		pathEnv = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
	}
	env := []string{
		"PATH=" + pathEnv,
		"HOME=" + workDir,
		"TMPDIR=" + tmpDir,
		"LANG=C.UTF-8",
		"LC_ALL=C.UTF-8",
		"NO_COLOR=1",
		"npm_config_ignore_scripts=true",
		"NPM_CONFIG_IGNORE_SCRIPTS=true",
		"COREPACK_ENABLE_DOWNLOAD_PROMPT=0",
		"YARN_ENABLE_SCRIPTS=false",
		"CARGO_NET_OFFLINE=false",
		"CI=true",
	}
	for _, tlsKey := range []string{"SSL_CERT_FILE", "SSL_CERT_DIR", "NODE_EXTRA_CA_CERTS", "HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY"} {
		if value := strings.TrimSpace(os.Getenv(tlsKey)); value != "" {
			env = append(env, tlsKey+"="+value)
		}
	}
	return env
}

// wrapSandboxArgv optionally wraps a regen argv via the parcelot-sandbox
// supervisor when cfg.SandboxPath is configured. Lockfile regen uses the
// supervisor's writable-work copy mode so package managers run against the
// bounded tmpfs copy and changed or created regular files are copied back to
// the workspace only after a successful exit.
func wrapSandboxArgv(cfg Config, workspaceRoot string, argv []string, maxDiskMiB int) []string {
	if strings.TrimSpace(cfg.SandboxPath) == "" || len(argv) == 0 {
		return argv
	}
	engine := argv[0]
	if resolved, err := exec.LookPath(engine); err == nil {
		engine = resolved
	}
	if abs, err := filepath.Abs(engine); err == nil {
		engine = abs
	}
	if maxDiskMiB <= 0 {
		maxDiskMiB = 512
	}
	out := []string{
		cfg.SandboxPath,
		"--workspace=" + workspaceRoot,
		"--engine=" + engine,
		"--proxy-port=0",
		"--max-disk-mib=" + fmt.Sprint(maxDiskMiB),
		"--work-mode=copy",
		"--",
	}
	return append(out, argv...)
}

func defaultExecCommand(ctx context.Context, dir string, argv []string, env []string) ([]byte, error) {
	if len(argv) == 0 {
		return nil, fmt.Errorf("empty command")
	}
	cmd := exec.CommandContext(ctx, argv[0], argv[1:]...)
	cmd.Dir = dir
	cmd.Env = env
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	out, err := cmd.CombinedOutput()
	if err != nil {
		return out, fmt.Errorf("%s: %w", argv[0], err)
	}
	return out, nil
}

func (r *Runner) runRegenCommand(ctx context.Context, dir string, argv []string, env []string) ([]byte, error) {
	if r.cfg.CommandRunner != nil {
		return r.cfg.CommandRunner(ctx, dir, argv, env)
	}
	return defaultExecCommand(ctx, dir, argv, env)
}

// extractCurrentVersion best-effort reads the currently pinned version of a
// package from manifest content for candidate evidence. Falls back to
// "unknown" so plan digests stay deterministic across plan/apply.
func extractCurrentVersion(manifestPath, content, pkg string) string {
	base := strings.ToLower(path.Base(manifestPath))
	switch {
	case base == "package.json":
		re := regexp.MustCompile(`"` + regexp.QuoteMeta(pkg) + `"\s*:\s*"([^"]+)"`)
		if m := re.FindStringSubmatch(content); len(m) == 2 {
			return strings.Trim(m[1], "^~>=< ")
		}
	case base == "go.mod":
		for _, line := range strings.Split(content, "\n") {
			f := strings.Fields(strings.TrimSpace(line))
			for i, tok := range f {
				if tok == pkg && i+1 < len(f) {
					return f[i+1]
				}
			}
		}
	case base == "cargo.toml", base == "pyproject.toml":
		re := regexp.MustCompile(`(?mi)^\s*` + regexp.QuoteMeta(pkg) + `\s*(?:=\s*\{[^}]*version\s*=|=)\s*"([^"]+)"`)
		if m := re.FindStringSubmatch(content); len(m) == 2 {
			return m[1]
		}
		re2 := regexp.MustCompile(`(?i)["']` + regexp.QuoteMeta(pkg) + `\s*(?:==|>=|~=)\s*([^\s;"']+)["']`)
		if m := re2.FindStringSubmatch(content); len(m) == 2 {
			return m[1]
		}
	case strings.HasSuffix(base, ".txt") || base == "requirements.in":
		re := regexp.MustCompile(`(?im)^\s*` + regexp.QuoteMeta(pkg) + `\s*(?:==|>=|~=)\s*([^\s;#]+)`)
		if m := re.FindStringSubmatch(content); len(m) == 2 {
			return m[1]
		}
	case base == "pom.xml":
		if m := regexp.MustCompile(`(?s)<artifactId>` + regexp.QuoteMeta(pkg) + `</artifactId>\s*<version>\s*([^<\s]+)`).FindStringSubmatch(content); len(m) == 2 {
			return m[1]
		}
	case base == "gemfile":
		re := regexp.MustCompile(`(?m)^\s*gem\s+["']` + regexp.QuoteMeta(pkg) + `["']\s*(?:,\s*["']([^"']+)["'])?`)
		if m := re.FindStringSubmatch(content); len(m) == 2 && m[1] != "" {
			return strings.TrimLeft(m[1], "~>=< ")
		}
	case base == "composer.json":
		var parsed map[string]map[string]string
		if json.Unmarshal([]byte(content), &parsed) == nil {
			for _, sec := range []string{"require", "require-dev"} {
				if req, ok := parsed[sec][pkg]; ok {
					return strings.TrimLeft(req, "^~>=< ")
				}
			}
		}
	case base == "pubspec.yaml":
		re := regexp.MustCompile(`(?m)^\s+` + regexp.QuoteMeta(pkg) + `\s*:\s*["']?([^"'\s]+)`)
		if m := re.FindStringSubmatch(content); len(m) == 2 {
			return strings.TrimLeft(m[1], "^~>=< ")
		}
	case strings.HasSuffix(base, ".csproj") || strings.HasSuffix(base, ".fsproj") || strings.HasSuffix(base, ".vbproj"):
		blockRe := regexp.MustCompile(`(?s)<PackageReference\b[^>]*Include\s*=\s*["']` + regexp.QuoteMeta(pkg) + `["'][^>]*>.*?</PackageReference>|<PackageReference\b[^>]*Include\s*=\s*["']` + regexp.QuoteMeta(pkg) + `["'][^>]*/>`)
		if block := blockRe.FindString(content); block != "" {
			if m := regexp.MustCompile(`Version\s*=\s*["']([^"']+)["']`).FindStringSubmatch(block); len(m) == 2 {
				return m[1]
			}
			if m := regexp.MustCompile(`<Version>\s*([^<\s]+)\s*</Version>`).FindStringSubmatch(block); len(m) == 2 {
				return m[1]
			}
		}
	}
	return "unknown"
}

type patchOutcome struct {
	patch        updatecontract.TargetPatch
	manifestPath string // repo-relative
	fromVersion  string
}

// applyTargetPatches patches manifest files in repoDir for each target patch.
// Transitive dependencies that are not declared directly are left to the
// regen command (`go get`, `cargo update`) to resolve.
func applyTargetPatches(repoDir string, patches []updatecontract.TargetPatch) ([]patchOutcome, error) {
	normalized, err := updatecontract.NormalizeTargetPatches(patches)
	if err != nil {
		return nil, err
	}
	outcomes := make([]patchOutcome, 0, len(normalized))
	for _, p := range normalized {
		candidates := remediation.ResolvePatchCandidates(p.Ecosystem, p.SourcePath)
		if len(candidates) == 0 {
			candidates = []string{p.SourcePath}
		}
		// If source_path itself is a manifest, try it first.
		base := strings.ToLower(path.Base(p.SourcePath))
		if base == "package.json" || base == "go.mod" || base == "cargo.toml" || base == "pyproject.toml" || base == "pom.xml" ||
			base == "gemfile" || base == "composer.json" || base == "pubspec.yaml" ||
			strings.HasSuffix(base, ".txt") || strings.HasSuffix(base, ".csproj") ||
			strings.HasSuffix(base, ".fsproj") || strings.HasSuffix(base, ".vbproj") {
			candidates = append([]string{p.SourcePath}, candidates...)
		}
		// For NuGet lockfile sources, discover the .csproj in the same directory.
		if base == "packages.lock.json" || base == "paket.lock" {
			dir := path.Dir(path.Clean(strings.TrimPrefix(p.SourcePath, "./")))
			absDir := filepath.Join(repoDir, filepath.FromSlash(dir))
			if entries, readErr := os.ReadDir(absDir); readErr == nil {
				for _, entry := range entries {
					name := strings.ToLower(entry.Name())
					if strings.HasSuffix(name, ".csproj") || strings.HasSuffix(name, ".fsproj") || strings.HasSuffix(name, ".vbproj") {
						rel := entry.Name()
						if dir != "." && dir != "" {
							rel = dir + "/" + entry.Name()
						}
						candidates = append(candidates, rel)
					}
				}
			}
		}
		resolved := false
		var lastMsg string
		seen := map[string]bool{}
		for _, rel := range candidates {
			rel = path.Clean(strings.TrimPrefix(rel, "./"))
			if seen[rel] {
				continue
			}
			seen[rel] = true
			abs := filepath.Join(repoDir, filepath.FromSlash(rel))
			data, readErr := os.ReadFile(abs)
			if readErr != nil {
				continue
			}
			from := extractCurrentVersion(rel, string(data), p.PackageName)
			updated, changed, msg, patchErr := remediation.PatchManifest(rel, string(data), p.PackageName, "", p.TargetVersion, p.SourcePath)
			if patchErr != nil {
				return nil, fmt.Errorf("patch %s in %s: %w", p.PackageName, rel, patchErr)
			}
			lastMsg = msg
			if changed {
				if info, statErr := os.Stat(abs); statErr == nil && info.Mode().Perm()&0o200 == 0 {
					// Materialized files are 0600; keep writable in disposable workspace.
					_ = os.Chmod(abs, 0o600)
				}
				if writeErr := os.WriteFile(abs, []byte(updated), 0o600); writeErr != nil {
					return nil, fmt.Errorf("write patched %s: %w", rel, writeErr)
				}
				outcomes = append(outcomes, patchOutcome{patch: p, manifestPath: rel, fromVersion: from})
				resolved = true
				break
			}
			if strings.Contains(strings.ToLower(msg), "already") {
				outcomes = append(outcomes, patchOutcome{patch: p, manifestPath: rel, fromVersion: from})
				resolved = true
				break
			}
		}
		if !resolved {
			// Transitive-only patches (go get / cargo update) are resolved by
			// the regen command; other ecosystems need a direct declaration.
			eco := strings.ToLower(p.Ecosystem)
			base := strings.ToLower(path.Base(p.SourcePath))
			transitiveOK := eco == "golang" || eco == "go" || eco == "cargo" || base == "go.mod" || base == "go.sum" || base == "cargo.lock" || base == "cargo.toml"
			if _, _, ok := remediation.RegenCommands(p.Ecosystem, p.SourcePath, p.PackageName, p.TargetVersion); ok && transitiveOK {
				manifest := p.SourcePath
				if cands := remediation.ResolvePatchCandidates(p.Ecosystem, p.SourcePath); len(cands) > 0 {
					manifest = cands[0]
				}
				outcomes = append(outcomes, patchOutcome{patch: p, manifestPath: manifest, fromVersion: "unknown"})
				continue
			}
			return nil, fmt.Errorf("could not patch %s (%s) from %s: %s", p.PackageName, p.Ecosystem, p.SourcePath, lastMsg)
		}
	}
	return outcomes, nil
}

// regenKey groups identical regen commands per workspace directory.
type regenJob struct {
	dir      string // repo-relative dir
	lockfile string // repo-relative
	argv     [][]string
}

func planRegenJobs(patches []updatecontract.TargetPatch) ([]regenJob, error) {
	normalized, err := updatecontract.NormalizeTargetPatches(patches)
	if err != nil {
		return nil, err
	}
	seen := map[string]bool{}
	var jobs []regenJob
	for _, p := range normalized {
		cmds, lockfile, ok := remediation.RegenCommands(p.Ecosystem, p.SourcePath, p.PackageName, p.TargetVersion)
		if !ok {
			return nil, fmt.Errorf("no lockfile regeneration command for ecosystem %q source %q", p.Ecosystem, p.SourcePath)
		}
		dir := path.Dir(lockfile)
		key := dir + "|" + strings.Join(cmds[0], " ") + "|" + lockfile
		// go/cargo commands embed package+version: keep them distinct.
		for _, c := range cmds {
			key += "|" + strings.Join(c, " ")
		}
		if seen[key] {
			continue
		}
		seen[key] = true
		jobs = append(jobs, regenJob{dir: dir, lockfile: lockfile, argv: cmds})
	}
	sort.Slice(jobs, func(i, j int) bool {
		if jobs[i].dir != jobs[j].dir {
			return jobs[i].dir < jobs[j].dir
		}
		return jobs[i].lockfile < jobs[j].lockfile
	})
	return jobs, nil
}

func branchNameForPatches(patches []updatecontract.TargetPatch) string {
	sanitize := func(s string) string {
		s = strings.ToLower(s)
		s = regexp.MustCompile(`[^a-z0-9]+`).ReplaceAllString(s, "-")
		return strings.Trim(s, "-")
	}
	if len(patches) == 1 {
		p := patches[0]
		name := fmt.Sprintf("parcelot/lockfile-regen/%s-%s-%s", sanitize(p.Ecosystem), sanitize(p.PackageName), sanitize(p.TargetVersion))
		if len(name) > 240 {
			name = name[:240]
		}
		return name
	}
	h := sha256.Sum256([]byte(fmt.Sprintf("%v", patches)))
	return "parcelot/lockfile-regen/" + hex.EncodeToString(h[:])[:12]
}

func candidatesFromOutcomes(outcomes []patchOutcome) []updatecontract.PlanCandidate {
	cands := make([]updatecontract.PlanCandidate, 0, len(outcomes))
	for _, o := range outcomes {
		cands = append(cands, updatecontract.PlanCandidate{
			PackageName: o.patch.PackageName,
			Ecosystem:   o.patch.Ecosystem,
			FromVersion: o.fromVersion,
			ToVersion:   o.patch.TargetVersion,
			UpdateType:  "pin",
			Branch:      branchNameForPatches([]updatecontract.TargetPatch{o.patch}),
			SourcePath:  o.manifestPath,
		})
	}
	// Multi-patch plans share one branch.
	if len(cands) > 1 {
		branch := branchNameForPatches(mustNormalizePatches(outcomes))
		for i := range cands {
			cands[i].Branch = branch
		}
	}
	sort.Slice(cands, func(i, j int) bool {
		if cands[i].SourcePath != cands[j].SourcePath {
			return cands[i].SourcePath < cands[j].SourcePath
		}
		return cands[i].PackageName < cands[j].PackageName
	})
	return cands
}

func mustNormalizePatches(outcomes []patchOutcome) []updatecontract.TargetPatch {
	patches := make([]updatecontract.TargetPatch, 0, len(outcomes))
	for _, o := range outcomes {
		patches = append(patches, o.patch)
	}
	return patches
}

// gitInitBaseline snapshots repoDir into a fresh disposable git history so
// `git diff` capture works even though materialization strips .git.
func (r *Runner) gitInitBaseline(ctx context.Context, repoDir string) bool {
	env := lockfileRegenEnv(repoDir, repoDir)
	steps := [][]string{
		{"git", "init", "-q"},
		{"git", "config", "user.email", "parcelot@localhost"},
		{"git", "config", "user.name", "parcelot lockfile-regen"},
		{"git", "add", "-A"},
		{"git", "-c", "commit.gpgsign=false", "commit", "-qm", "parcelot baseline"},
	}
	for _, argv := range steps {
		_, _ = r.runRegenCommand(ctx, repoDir, argv, env)
	}
	_, err := r.runRegenCommand(ctx, repoDir, []string{"git", "rev-parse", "HEAD"}, env)
	return err == nil
}

func (r *Runner) gitDiffCapture(ctx context.Context, repoDir string) (string, error) {
	env := lockfileRegenEnv(repoDir, repoDir)
	if _, err := r.runRegenCommand(ctx, repoDir, []string{"git", "add", "-A"}, env); err != nil {
		return "", err
	}
	out, err := r.runRegenCommand(ctx, repoDir, []string{"git", "diff", "--cached", "--no-color"}, env)
	if err != nil {
		return "", err
	}
	return updatecontract.TruncatePlanDiff(string(out)), nil
}

// runLockfileRegen patches manifests, regenerates lockfiles in repoDir, and
// returns the plan artifact (candidates + unified diff). It never mutates
// anything outside the disposable workspace.
func (r *Runner) runLockfileRegen(ctx context.Context, repoDir, workDir string, work updatecontract.WorkEnvelope) (updatecontract.PlanArtifact, error) {
	jobs, err := planRegenJobs(work.TargetPatches)
	if err != nil {
		return updatecontract.PlanArtifact{}, err
	}
	hasGit := r.gitInitBaseline(ctx, repoDir)
	outcomes, err := applyTargetPatches(repoDir, work.TargetPatches)
	if err != nil {
		return updatecontract.PlanArtifact{}, err
	}
	env := lockfileRegenEnv(workDir, filepath.Join(workDir, "tmp"))
	for _, job := range jobs {
		dir := repoDir
		if job.dir != "." && job.dir != "" {
			dir = filepath.Join(repoDir, filepath.FromSlash(job.dir))
		}
		for _, argv := range job.argv {
			finalArgv := wrapSandboxArgv(r.cfg, repoDir, argv, work.Isolation.MaxDiskMiB)
			out, runErr := r.runRegenCommand(ctx, dir, finalArgv, env)
			if runErr != nil {
				return updatecontract.PlanArtifact{}, fmt.Errorf("lockfile regeneration %q failed: %v: %s", strings.Join(argv, " "), runErr, tailString(string(out), 500))
			}
		}
	}
	diff := ""
	if hasGit {
		d, diffErr := r.gitDiffCapture(ctx, repoDir)
		if diffErr != nil {
			return updatecontract.PlanArtifact{}, fmt.Errorf("capture plan diff: %w", diffErr)
		}
		diff = d
	}
	plan := updatecontract.PlanArtifact{
		Schema:     updatecontract.PlanArtifactSchema,
		Candidates: candidatesFromOutcomes(outcomes),
		PlanDiff:   diff,
	}
	if err := plan.Validate(); err != nil {
		return updatecontract.PlanArtifact{}, err
	}
	return plan, nil
}

// lockfileRegenCloneURL builds the credentialed clone URL for the apply
// phase. It is a var so fixture tests can point the clone at a local forge
// remote instead of github.com.
var lockfileRegenCloneURL = func(cred BrokeredCredential) string {
	return fmt.Sprintf("https://x-access-token:%s@github.com/%s.git", cred.Token, cred.Repository)
}

func (r *Runner) executeLockfileRegenWork(runCtx context.Context, work updatecontract.WorkEnvelope, repoDir, workDir, tmpDir string, brokeredCred BrokeredCredential, hasCredential *bool, secrets []string, cause *cancellationCause, cancelRun context.CancelFunc, wg *sync.WaitGroup, completeWith func(updatecontract.ResultEnvelope) error) error {
	targetRepoDir := repoDir
	if work.Phase == updatecontract.PhaseApply {
		cloneDir := filepath.Join(workDir, "clone")
		cloneURL := lockfileRegenCloneURL(brokeredCred)
		out, err := r.runRegenCommand(runCtx, workDir, []string{"git", "clone", cloneURL, cloneDir}, lockfileRegenEnv(workDir, tmpDir))
		if err != nil {
			return completeWith(r.failureOrCancel(runCtx, cause, "clone_failed", fmt.Errorf("%s", redactSecrets(tailString(string(out), 500), secrets...)), true, secrets...))
		}
		targetRepoDir = cloneDir
	}
	plan, regenErr := r.runLockfileRegen(runCtx, targetRepoDir, workDir, work)
	if regenErr != nil {
		return completeWith(r.failureOrCancel(runCtx, cause, "lockfile_regen_failed", regenErr, false, secrets...))
	}
	digest, err := plan.ComputePlanDigest()
	if err != nil {
		return completeWith(r.failureOrCancel(runCtx, cause, "plan_parse_failed", err, false, secrets...))
	}
	// Apply credentials stay valid until after push/PR creation; the
	// caller's deferred revocation runs once this function returns.
	_ = hasCredential
	finishLease := func() string {
		cancelRun()
		wg.Wait()
		return cause.get()
	}
	if reason := cause.get(); reason != "" {
		_ = finishLease()
		return completeWith(updatecontract.ResultEnvelope{
			Status:             updatecontract.ResultCancelled,
			CancellationReason: boundedReason(reason, secrets...),
		})
	}
	if work.Phase == updatecontract.PhasePlan {
		_ = finishLease()
		return completeWith(updatecontract.ResultEnvelope{
			Status:     updatecontract.ResultSucceeded,
			PlanDigest: digest,
			Plan:       &plan,
			PlanDiff:   plan.PlanDiff,
		})
	}
	if digest != work.ApprovedPlanDigest {
		_ = finishLease()
		return completeWith(updatecontract.ResultEnvelope{
			Status: updatecontract.ResultFailed,
			Errors: []updatecontract.UpdateError{boundedUpdateError("plan_digest_mismatch", fmt.Errorf("regenerated plan digest %s does not match approved %s", digest, work.ApprovedPlanDigest), false, secrets...)},
		})
	}
	prEvidence, prErr := r.pushAndOpenLockfilePR(runCtx, targetRepoDir, workDir, brokeredCred, work)
	_ = finishLease()
	if prErr != nil {
		return completeWith(updatecontract.ResultEnvelope{
			Status: updatecontract.ResultFailed,
			Errors: []updatecontract.UpdateError{boundedUpdateError("pr_open_failed", prErr, true, secrets...)},
		})
	}
	return completeWith(updatecontract.ResultEnvelope{
		Status:      updatecontract.ResultSucceeded,
		PlanDigest:  work.ApprovedPlanDigest,
		PullRequest: prEvidence,
		PlanDiff:    plan.PlanDiff,
	})
}

// pushAndOpenLockfilePR commits the regenerated workspace in cloneDir on a
// fresh branch, pushes it with the brokered credential (already embedded in
// the clone remote URL), and opens a pull request via the GitHub API.
func (r *Runner) pushAndOpenLockfilePR(ctx context.Context, cloneDir, workDir string, cred BrokeredCredential, work updatecontract.WorkEnvelope) (*updatecontract.PullRequestEvidence, error) {
	env := lockfileRegenEnv(workDir, filepath.Join(workDir, "tmp"))
	branch := branchNameForPatches(work.TargetPatches)
	run := func(argv ...string) ([]byte, error) {
		out, err := r.runRegenCommand(ctx, cloneDir, argv, env)
		if err != nil {
			return out, fmt.Errorf("%s failed: %v: %s", strings.Join(argv[:min(3, len(argv))], " "), err, redactSecrets(tailString(string(out), 400), cred.Token))
		}
		return out, nil
	}
	if _, err := run("git", "checkout", "-qb", branch); err != nil {
		return nil, err
	}
	if _, err := run("git", "add", "-A"); err != nil {
		return nil, err
	}
	if _, err := run("git", "-c", "commit.gpgsign=false", "commit", "-qm", "parcelot: lockfile-regen security fix"); err != nil {
		return nil, err
	}
	headOut, err := run("git", "rev-parse", "HEAD")
	if err != nil {
		return nil, err
	}
	headSHA := strings.TrimSpace(string(headOut))
	if _, err := run("git", "push", "-q", "origin", branch); err != nil {
		return nil, err
	}
	pr, err := createGitHubPullRequest(ctx, cred, branch, work)
	if err != nil {
		return nil, err
	}
	pr.Branch = branch
	pr.HeadSHA = headSHA
	if err := pr.Validate(); err != nil {
		return nil, err
	}
	return pr, nil
}

func createGitHubPullRequest(ctx context.Context, cred BrokeredCredential, branch string, work updatecontract.WorkEnvelope) (*updatecontract.PullRequestEvidence, error) {
	client := egress.WrapClient(&http.Client{Timeout: 30 * time.Second})
	base := githubAPIBase + "/repos/" + cred.Repository
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, base, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+cred.Token)
	req.Header.Set("Accept", "application/vnd.github+json")
	res, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = res.Body.Close() }()
	baseBranch := "main"
	if res.StatusCode == http.StatusOK {
		var repoInfo struct {
			DefaultBranch string `json:"default_branch"`
		}
		_ = json.NewDecoder(io.LimitReader(res.Body, 1<<20)).Decode(&repoInfo)
		if strings.TrimSpace(repoInfo.DefaultBranch) != "" {
			baseBranch = repoInfo.DefaultBranch
		}
	}
	var patchLines []string
	for _, p := range work.TargetPatches {
		patchLines = append(patchLines, fmt.Sprintf("- %s (%s) -> %s in %s", p.PackageName, p.Ecosystem, p.TargetVersion, p.SourcePath))
	}
	bodyBytes, err := json.Marshal(map[string]any{
		"title": "parcelot: lockfile-regen security fix",
		"body":  "Generated by the MIT parcelot lockfile-regen worker. Scripts were disabled during regeneration.\n\n" + strings.Join(patchLines, "\n"),
		"head":  branch,
		"base":  baseBranch,
		// Roadmap T-20: lockfile-regen apply opens a draft pull request so
		// automated fix branches never request review or merge by default.
		"draft": true,
	})
	if err != nil {
		return nil, err
	}
	req2, err := http.NewRequestWithContext(ctx, http.MethodPost, base+"/pulls", bytes.NewReader(bodyBytes))
	if err != nil {
		return nil, err
	}
	req2.Header.Set("Authorization", "Bearer "+cred.Token)
	req2.Header.Set("Accept", "application/vnd.github+json")
	req2.Header.Set("Content-Type", "application/json")
	res2, err := client.Do(req2)
	if err != nil {
		return nil, err
	}
	defer func() { _ = res2.Body.Close() }()
	data, _ := io.ReadAll(io.LimitReader(res2.Body, 1<<20))
	if res2.StatusCode != http.StatusCreated && res2.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("create pull request: api status %d: %s", res2.StatusCode, redactSecrets(string(data), cred.Token))
	}
	var pr struct {
		Number  int    `json:"number"`
		HTMLURL string `json:"html_url"`
		Head    struct {
			SHA string `json:"sha"`
		} `json:"head"`
	}
	if err := json.Unmarshal(data, &pr); err != nil {
		return nil, err
	}
	return &updatecontract.PullRequestEvidence{Number: pr.Number, URL: pr.HTMLURL, HeadSHA: pr.Head.SHA, Branch: branch}, nil
}
