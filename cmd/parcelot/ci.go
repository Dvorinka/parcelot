package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/dvorinka/parcelot/internal/ciscan"
)

type ciUploadResponse struct {
	Project struct {
		ID           string `json:"id"`
		Name         string `json:"name"`
		RepoFullName string `json:"repo_full_name"`
	} `json:"project"`
	ProjectCreated bool `json:"project_created"`
	Summary        struct {
		SuppressedByVEX int            `json:"suppressed_by_vex"`
		ActiveFindings  int            `json:"active_findings"`
		Severity        map[string]int `json:"severity"`
	} `json:"summary"`
	Gate struct {
		FailOn            string `json:"fail_on"`
		Passed            bool   `json:"passed"`
		BlockingCount     int    `json:"blocking_count"`
		SuppressedByVEX   int    `json:"suppressed_by_vex"`
		IncompleteFiles   int    `json:"incomplete_files"`
		IncompleteBlocked bool   `json:"incomplete_blocked"`
	} `json:"gate"`
	Posture struct {
		CountsTowardPosture bool   `json:"counts_toward_posture"`
		Branch              string `json:"branch"`
		DefaultBranch       string `json:"default_branch"`
		Notice              string `json:"notice"`
	} `json:"posture"`
	ProjectURL string `json:"project_url"`
	ScanURL    string `json:"scan_url"`
}

func runCI(args []string) error {
	if len(args) > 0 && args[0] == "scan" && wantsHelp(args[1:]) {
		return runCIScan([]string{"--help"})
	}
	if wantsHelp(args) {
		fmt.Print(specialUsage("ci"))
		return nil
	}
	if len(args) == 0 {
		return fmt.Errorf("usage: parcelot ci scan [path] [flags]")
	}
	sub := args[0]
	if sub != "scan" {
		return fmt.Errorf("unknown ci subcommand %q (expected scan)", sub)
	}
	return runCIScan(args[1:])
}

func runCIScan(args []string) error {
	// Support passing path either before or after flags (`parcelot ci scan . --offline` or `parcelot ci scan --offline .`).
	pathArg := "."
	var flagArgs []string
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if !strings.HasPrefix(arg, "-") && pathArg == "." && (i == 0 || !takesFlagValue(args[i-1])) {
			pathArg = arg
			continue
		}
		flagArgs = append(flagArgs, arg)
	}

	fs := flag.NewFlagSet("ci scan", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	if wantsHelp(flagArgs) {
		fmt.Println("Usage: parcelot ci scan [path] [flags]")
		fs.SetOutput(os.Stdout)
	}
	runtimePath := fs.String("runtime-evidence", "", "parcelot.runtime.v1 observations (relative to scan root)")
	govPath := fs.String("govulncheck", "", "captured govulncheck -json stream (relative to scan root)")
	offline := fs.Bool("offline", false, "skip live OSV network queries")
	osvURL := fs.String("osv-url", "", "custom OSV API base URL (default https://api.osv.dev)")
	failOn := fs.String("fail-on", "", "fail CI gate at severity (critical|high|medium|low)")
	cfgPath := fs.String("config", "", "path to .parcelot.yml policy config")
	vexPath := fs.String("vex", "", "path to OpenVEX JSON suppressions file")
	baselinePath := fs.String("baseline", "", "path to previous Parcelot JSON report or SARIF baseline")
	incrementalPath := fs.String("incremental", "", "path to prior Parcelot JSON report for incremental rescan: unchanged files reuse prior results")
	onlyNew := fs.Bool("only-new", false, "report and gate only findings absent from baseline")
	sarifOut := fs.String("sarif", "", "write SARIF 2.1.0 report to file")
	sbomOut := fs.String("sbom", "", "write SBOM JSON to file")
	sbomFormat := fs.String("sbom-format", "cyclonedx", "SBOM format (cyclonedx|spdx)")
	jsonOut := fs.String("json", "", "write canonical JSON scan report to file")
	mdOut := fs.String("markdown", "", "write Markdown summary to file")
	stepSummary := fs.Bool("step-summary", true, "append Markdown summary to $GITHUB_STEP_SUMMARY or $PARCELOT_CI_STEP_SUMMARY when set")
	noVulns := fs.Bool("no-vulns", false, "disable dependency vulnerability scanning")
	noSecrets := fs.Bool("no-secrets", false, "disable secret detection")
	noMisconfig := fs.Bool("no-misconfig", false, "disable Dockerfile/Actions/Kubernetes misconfiguration rules")
	blockInstallScripts := fs.Bool("block-install-scripts", false, "fail the CI gate when suspicious package install scripts are detected")
	upload := fs.Bool("upload", false, "upload normalized evidence and redacted findings to connected Parcelot server")
	urlFlag := fs.String("url", "", "Parcelot control-plane base URL")
	profileFlag := fs.String("profile", "", "saved CLI profile name")
	repoFlag := fs.String("repo", "", "repository full name (owner/repo)")
	projectIDFlag := fs.String("project-id", "", "target Parcelot project UUID for --upload")
	providerFlag := fs.String("provider", "", "repository provider override (github|gitlab|ci)")
	branchFlag := fs.String("branch", "", "git branch override")
	commitFlag := fs.String("commit", "", "40-hex git commit SHA override (defaults to the CI commit or git rev-parse HEAD)")
	quiet := fs.Bool("quiet", false, "suppress stdout Markdown summary")

	if err := fs.Parse(flagArgs); err == flag.ErrHelp {
		return nil
	} else if err != nil {
		return err
	}
	if fs.NArg() > 0 && pathArg == "." {
		pathArg = fs.Arg(0)
	}

	absTarget, err := filepath.Abs(pathArg)
	if err != nil {
		return err
	}
	fileCfg, err := ciscan.LoadConfig(absTarget, *cfgPath)
	if err != nil {
		return err
	}

	meta := detectCIMetadata(absTarget, *repoFlag, *providerFlag, *branchFlag, *commitFlag)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()

	// Load prior report for incremental rescan when requested.
	var priorReport *ciscan.Report
	if path := strings.TrimSpace(*incrementalPath); path != "" {
		raw, err := os.ReadFile(path)
		if err != nil {
			return fmt.Errorf("read incremental prior report %s: %w", path, err)
		}
		var prior ciscan.Report
		if err := json.Unmarshal(raw, &prior); err != nil {
			return fmt.Errorf("parse incremental prior report %s: %w", path, err)
		}
		priorReport = &prior
	}

	report, err := ciscan.ScanDirectory(ctx, ciscan.Options{
		Root:                absTarget,
		ConfigPath:          *cfgPath,
		VEXPath:             *vexPath,
		BaselinePath:        *baselinePath,
		OnlyNew:             *onlyNew,
		OSVURL:              *osvURL,
		Offline:             *offline,
		FailOn:              *failOn,
		ScanVulns:           !*noVulns,
		ScanSecrets:         !*noSecrets,
		ScanMisconfig:       !*noMisconfig,
		BlockInstallScripts: *blockInstallScripts,
		Reachability:        true,
		RuntimeEvidencePath: *runtimePath,
		GovulncheckPath:     *govPath,
		Repo:                meta.RepoFullName,
		Provider:            meta.Provider,
		Branch:              meta.Branch,
		CommitSHA:           meta.CommitSHA,
		PriorReport:         priorReport,
	})
	if err != nil {
		return err
	}

	if report.Incremental != nil {
		if report.Incremental.FallbackReason != "" {
			fmt.Fprintf(os.Stderr, "Parcelot: incremental rescan unavailable (%s); ran full scan\n", report.Incremental.FallbackReason)
		} else {
			fmt.Fprintf(os.Stderr, "Parcelot: incremental rescan reused %d/%d workspaces (%d files reused, %d rescanned)\n",
				report.Incremental.ReusedWorkspaces,
				report.Incremental.ReusedWorkspaces+report.Incremental.RescannedWorkspaces,
				report.Incremental.ReusedFiles,
				report.Incremental.RescannedFiles,
			)
		}
	}

	shouldUpload := *upload || fileCfg.Upload
	if shouldUpload {
		cl := resolveClient(*profileFlag, *urlFlag, "")
		if cl.token == "" {
			return fmt.Errorf("--upload requires Parcelot authentication; set PARCELOT_TOKEN or run `parcelot connect` or run `parcelot connect --url %s`", cl.base)
		}
		scanTypes := []string{}
		if !*noVulns {
			scanTypes = append(scanTypes, "dependency-vulnerabilities")
		}
		if !*noSecrets {
			scanTypes = append(scanTypes, "secret-detection")
		}
		if !*noMisconfig {
			scanTypes = append(scanTypes, "misconfiguration-detection")
		}

		// Re-enforce [redacted] defensively before building upload payload.
		secretsPayload := append([]ciscan.Observation(nil), report.Secrets...)
		for i := range secretsPayload {
			secretsPayload[i].RedactedMatch = "[redacted]"
		}
		misconfigPayload := append([]ciscan.Observation(nil), report.Misconfigs...)
		for i := range misconfigPayload {
			misconfigPayload[i].RedactedMatch = "[redacted]"
		}

		body := map[string]any{
			"provider":         meta.Provider,
			"repo_full_name":   meta.RepoFullName,
			"repo_url":         meta.RepoURL,
			"default_branch":   meta.DefaultBranch,
			"commit_sha":       meta.CommitSHA,
			"branch":           meta.Branch,
			"pr_number":        meta.PRNumber,
			"ci_source":        meta.CISource,
			"run_url":          meta.RunURL,
			"idempotency_key":  meta.IdempotencyKey,
			"fail_on":          report.Gate.FailOn,
			"scan_types":       scanTypes,
			"engine_name":      "parcelot-ci",
			"engine_version":   "0.1.0",
			"packages":         report.Packages,
			"findings":         report.Findings,
			"secrets":          secretsPayload,
			"misconfigs":       misconfigPayload,
			"warnings":         report.Warnings,
			"coverage":         report.Coverage,
			"allow_incomplete": fileCfg.AllowIncomplete,
		}
		if strings.TrimSpace(*projectIDFlag) != "" {
			body["project_id"] = strings.TrimSpace(*projectIDFlag)
		}

		var uploaded ciUploadResponse
		if _, _, err := cl.doJSON(ctx, http.MethodPost, "/api/v1/ci/ingest", body, true, &uploaded); err != nil {
			return fmt.Errorf("upload CI scan to %s: %w", cl.base, err)
		}
		report.DashboardURL = uploaded.ProjectURL
		report.Summary.SuppressedByVEX += uploaded.Gate.SuppressedByVEX
		if uploaded.Posture.Notice != "" {
			report.PostureNotice = uploaded.Posture.Notice
		}
		installBlocked := report.Gate.InstallScriptsBlocked
		if uploaded.Gate.FailOn != "" || uploaded.Gate.IncompleteBlocked {
			report.Gate.Passed = uploaded.Gate.Passed
			report.Gate.BlockingCount = uploaded.Gate.BlockingCount
			report.Gate.IncompleteFiles = uploaded.Gate.IncompleteFiles
			report.Gate.IncompleteBlocked = uploaded.Gate.IncompleteBlocked
			if uploaded.Gate.Passed && !installBlocked {
				report.Gate.ExitCode = 0
			} else {
				report.Gate.ExitCode = 2
			}
		}
		if installBlocked {
			report.Gate.Passed = false
			report.Gate.ExitCode = 2
		}
		fmt.Fprintf(os.Stderr, "Parcelot dashboard: %s (suppressed_by_vex=%d, gate=%t)\n",
			uploaded.ProjectURL, uploaded.Gate.SuppressedByVEX, uploaded.Gate.Passed)
		if uploaded.Posture.Notice != "" {
			fmt.Fprintf(os.Stderr, "Parcelot: %s\n", uploaded.Posture.Notice)
		}
	}

	if *jsonOut != "" {
		rawJSON, err := ciscan.RenderJSON(report)
		if err != nil {
			return err
		}
		if err := writeArtifactFile(*jsonOut, append(rawJSON, '\n')); err != nil {
			return err
		}
	}
	if *sarifOut != "" {
		rawSARIF, err := ciscan.RenderSARIF(report)
		if err != nil {
			return err
		}
		if err := writeArtifactFile(*sarifOut, append(rawSARIF, '\n')); err != nil {
			return err
		}
	}
	if *sbomOut != "" {
		rawSBOM, err := ciscan.RenderSBOM(report, *sbomFormat)
		if err != nil {
			return err
		}
		if err := writeArtifactFile(*sbomOut, append(rawSBOM, '\n')); err != nil {
			return err
		}
	}

	md := ciscan.RenderMarkdownSummary(report)
	if *mdOut != "" {
		if err := writeArtifactFile(*mdOut, []byte(md)); err != nil {
			return err
		}
	}
	if *stepSummary {
		written := map[string]bool{}
		for _, envKey := range []string{"GITHUB_STEP_SUMMARY", "PARCELOT_CI_STEP_SUMMARY"} {
			target := strings.TrimSpace(os.Getenv(envKey))
			if target == "" || written[target] {
				continue
			}
			written[target] = true
			f, err := os.OpenFile(target, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
			if err == nil {
				_, _ = f.WriteString(md + "\n")
				_ = f.Close()
			}
		}
	}

	if !*quiet {
		if *jsonOut != "" && !shouldUpload {
			fmt.Fprint(os.Stderr, md)
		} else {
			fmt.Print(md)
		}
	}

	if report.Gate.ExitCode != 0 {
		msg := fmt.Sprintf("security gate failed: %d finding(s) at %s+ threshold", report.Gate.BlockingCount, strings.ToUpper(report.Gate.FailOn))
		if report.Gate.InstallScriptsBlocked {
			msg = fmt.Sprintf("security gate failed: %d suspicious install-script finding(s) blocked by block_install_scripts", len(report.InstallScripts))
		}
		if report.Gate.IncompleteBlocked {
			files := make([]string, 0, len(report.Coverage.Failed)+len(report.Coverage.Skipped))
			for _, f := range report.Coverage.Failed {
				files = append(files, f.Path)
			}
			for _, f := range report.Coverage.Skipped {
				if f.Kind == "lockfile" {
					files = append(files, f.Path)
				}
			}
			msg = fmt.Sprintf("security gate failed: incomplete scan: %d file(s) could not be read or parsed (%s)", report.Gate.IncompleteFiles, strings.Join(files, ", "))
		}
		return &exitError{code: report.Gate.ExitCode, msg: msg}
	}
	return nil
}

func takesFlagValue(flagName string) bool {
	switch flagName {
	case "--runtime-evidence", "--govulncheck", "--osv-url", "--fail-on", "--config", "--vex", "--baseline", "--incremental", "--sarif", "--sbom", "--sbom-format",
		"--json", "--markdown", "--url", "--profile", "--repo", "--project-id", "--provider",
		"--branch", "--commit":
		return true
	default:
		return false
	}
}

func writeArtifactFile(target string, data []byte) error {
	if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
		return err
	}
	return os.WriteFile(target, data, 0o644)
}

type ciMetadata struct {
	Provider       string
	RepoFullName   string
	RepoURL        string
	DefaultBranch  string
	Branch         string
	CommitSHA      string
	PRNumber       int
	CISource       string
	RunURL         string
	IdempotencyKey string
}

func detectCIMetadata(root, repoOverride, providerOverride, branchOverride, commitOverride string) ciMetadata {
	meta := ciMetadata{Provider: "ci", DefaultBranch: "main"}

	switch {
	case os.Getenv("GITHUB_ACTIONS") == "true":
		meta.CISource = "github-actions"
		meta.Provider = "github"
		meta.RepoFullName = os.Getenv("GITHUB_REPOSITORY")
		meta.Branch = os.Getenv("GITHUB_REF_NAME")
		meta.CommitSHA = os.Getenv("GITHUB_SHA")
		server := strings.TrimRight(envOr("GITHUB_SERVER_URL", "https://github.com"), "/")
		if meta.RepoFullName != "" {
			meta.RepoURL = server + "/" + meta.RepoFullName
			if runID := os.Getenv("GITHUB_RUN_ID"); runID != "" {
				meta.RunURL = meta.RepoURL + "/actions/runs/" + runID
				meta.IdempotencyKey = "gha-" + runID + "-" + envOr("GITHUB_RUN_ATTEMPT", "1")
			}
		}
		if ref := os.Getenv("GITHUB_REF"); strings.HasPrefix(ref, "refs/pull/") {
			parts := strings.Split(ref, "/")
			if len(parts) >= 3 {
				meta.PRNumber, _ = strconv.Atoi(parts[2])
			}
		}
	case os.Getenv("GITLAB_CI") == "true":
		meta.CISource = "gitlab-ci"
		meta.Provider = "gitlab"
		meta.RepoFullName = os.Getenv("CI_PROJECT_PATH")
		meta.RepoURL = os.Getenv("CI_PROJECT_URL")
		meta.Branch = os.Getenv("CI_COMMIT_REF_NAME")
		meta.CommitSHA = os.Getenv("CI_COMMIT_SHA")
		meta.RunURL = os.Getenv("CI_PIPELINE_URL")
		if pid := os.Getenv("CI_JOB_ID"); pid != "" {
			meta.IdempotencyKey = "gitlab-" + pid
		}
	}

	applyParcelotCIContract(&meta)

	if meta.CommitSHA == "" {
		meta.CommitSHA = gitCommand(root, "rev-parse", "HEAD")
	}
	if meta.Branch == "" {
		meta.Branch = gitCommand(root, "rev-parse", "--abbrev-ref", "HEAD")
		if meta.Branch == "HEAD" {
			// Detached tag checkouts have no branch; name the tag when possible
			// so posture notices explain which ref was scanned.
			if tag := gitCommand(root, "describe", "--tags", "--exact-match", "HEAD"); tag != "" {
				meta.Branch = tag
			}
		}
	}
	if meta.RepoFullName == "" {
		if remote := gitCommand(root, "remote", "get-url", "origin"); remote != "" {
			if prov, slug, repoURL := parseGitRemote(remote); slug != "" {
				if meta.Provider == "ci" && prov != "" {
					meta.Provider = prov
				}
				meta.RepoFullName = slug
				if meta.RepoURL == "" {
					meta.RepoURL = repoURL
				}
			}
		}
	}
	if meta.RepoFullName == "" {
		meta.RepoFullName = "local/" + filepath.Base(root)
	}
	if providerOverride != "" {
		meta.Provider = strings.ToLower(strings.TrimSpace(providerOverride))
	}
	if repoOverride != "" {
		meta.RepoFullName = strings.TrimSpace(repoOverride)
	}
	if branchOverride != "" {
		meta.Branch = strings.TrimSpace(branchOverride)
	}
	if commitOverride != "" {
		meta.CommitSHA = strings.TrimSpace(commitOverride)
	}
	if meta.CISource == "" {
		meta.CISource = "parcelot-cli"
	}
	return meta
}

// applyParcelotCIContract fills CI metadata from Parcelot-owned PARCELOT_CI_*
// environment variables. Detection still runs first, and explicit CLI flags
// still override these values.
func applyParcelotCIContract(meta *ciMetadata) {
	source := strings.TrimSpace(os.Getenv("PARCELOT_CI_SOURCE"))
	repo := strings.TrimSpace(os.Getenv("PARCELOT_CI_REPOSITORY"))
	branch := strings.TrimSpace(os.Getenv("PARCELOT_CI_BRANCH"))
	commit := strings.TrimSpace(os.Getenv("PARCELOT_CI_COMMIT_SHA"))
	runID := strings.TrimSpace(os.Getenv("PARCELOT_CI_RUN_ID"))
	runURL := strings.TrimSpace(os.Getenv("PARCELOT_CI_RUN_URL"))
	prRaw := strings.TrimSpace(os.Getenv("PARCELOT_CI_PR_NUMBER"))

	if source != "" {
		meta.CISource = source
	}
	if repo != "" {
		meta.RepoFullName = repo
	}
	if branch != "" {
		meta.Branch = branch
	}
	if commit != "" {
		meta.CommitSHA = commit
	}
	if runID != "" {
		meta.IdempotencyKey = "parcelot-ci-" + runID
	}
	if runURL != "" {
		meta.RunURL = runURL
	}
	if prRaw != "" {
		if n, err := strconv.Atoi(prRaw); err == nil && n >= 0 {
			meta.PRNumber = n
		}
	}
	if meta.CISource == "" && (repo != "" || branch != "" || commit != "" || runID != "" || runURL != "" || prRaw != "") {
		meta.CISource = "parcelot-ci"
	}
}

func envOr(key, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return fallback
}

func gitCommand(dir string, args ...string) string {
	cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
	out, err := cmd.Output()
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(out))
}

func parseGitRemote(raw string) (provider, fullName, webURL string) {
	s := strings.TrimSpace(raw)
	s = strings.TrimSuffix(s, ".git")
	switch {
	case strings.HasPrefix(s, "git@github.com:"):
		slug := strings.TrimPrefix(s, "git@github.com:")
		return "github", slug, "https://github.com/" + slug
	case strings.HasPrefix(s, "https://github.com/"):
		slug := strings.TrimPrefix(s, "https://github.com/")
		return "github", slug, "https://github.com/" + slug
	case strings.HasPrefix(s, "git@gitlab.com:"):
		slug := strings.TrimPrefix(s, "git@gitlab.com:")
		return "gitlab", slug, "https://gitlab.com/" + slug
	case strings.HasPrefix(s, "https://gitlab.com/"):
		slug := strings.TrimPrefix(s, "https://gitlab.com/")
		return "gitlab", slug, "https://gitlab.com/" + slug
	}
	return "", "", ""
}
