package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/dvorinka/parcelot/internal/buildinfo"
	"github.com/dvorinka/parcelot/internal/shield"
)

const exitShieldBlocked = 6

func shieldUsage() string {
	return `Usage:
  parcelot shield [flags] <manager> [manager args...]
  parcelot shield proxy --dir <shim-dir> [--force]
  parcelot shield events [--limit N] [--q TEXT] [--json]

Wrapper flags (before the package manager):
  --offline            never call the control plane; use local policy/feeds/signed cache
  --fail-open          allow continuation when offline/API lookup has no decision (default fail-closed)
  --fail-closed        block continuation when offline/API lookup has no decision (default)
  --policy FILE        local shield policy JSON (default .parcelot-shield.json or profile config)
  --feed FILE          additional local malicious-package feed JSON
  --cache FILE         signed offline decision cache path
  --cache-key FILE     Ed25519 cache signing key path
  --audit-file FILE    local JSONL audit log path
  --allow PURLS        comma-separated one-off audited override package keys/PURLs
  --dry-run            evaluate and print decisions without executing the package manager
  --quiet              suppress allow messages

Managers: npm, pnpm, yarn, bun, pip, uv, poetry, cargo, go, gem, composer, dotnet, pub.
Blocked installs exit with code 6 before the package manager runs.
`
}

func runShield(args []string) error {
	if len(args) == 0 || args[0] == "help" || args[0] == "-h" || args[0] == "--help" {
		fmt.Print(shieldUsage())
		return nil
	}
	switch args[0] {
	case "proxy":
		return runShieldProxy(args[1:])
	case "events":
		return runShieldEvents(args[1:])
	}
	return runShieldWrapper(args)
}

func shieldConfigDir() (string, error) {
	if xdg := strings.TrimSpace(os.Getenv("XDG_CONFIG_HOME")); xdg != "" {
		return filepath.Join(xdg, "parcelot", "shield"), nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(home, ".config", "parcelot", "shield"), nil
}

func shieldDefaultPolicyPath() string {
	if env := strings.TrimSpace(getenv("PARCELOT_SHIELD_POLICY")); env != "" {
		return env
	}
	for _, candidate := range []string{".parcelot-shield.json", ".parcelot-shield.yaml"} {
		_ = candidate
	}
	if _, err := os.Stat(".parcelot-shield.json"); err == nil {
		return ".parcelot-shield.json"
	}
	if dir, err := shieldConfigDir(); err == nil {
		path := filepath.Join(dir, "policy.json")
		if _, statErr := os.Stat(path); statErr == nil {
			return path
		}
	}
	return ""
}

func envBool(name string) bool {
	switch strings.ToLower(strings.TrimSpace(getenv(name))) {
	case "1", "true", "yes", "on":
		return true
	default:
		return false
	}
}

func runShieldWrapper(args []string) error {
	fs := flag.NewFlagSet("shield", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	offlineDefault := envBool("PARCELOT_SHIELD_OFFLINE") || envBool("PARCELOT_OFFLINE_MODE")
	offline := fs.Bool("offline", offlineDefault, "never call the control plane")
	failOpen := fs.Bool("fail-open", false, "allow continuation when no decision is available")
	failClosed := fs.Bool("fail-closed", false, "block continuation when no decision is available")
	policyFlag := fs.String("policy", shieldDefaultPolicyPath(), "shield policy JSON path")
	feedFlag := fs.String("feed", "", "additional local feed JSON path")
	var cacheFlag, cacheKeyFlag, auditFlag string
	if dir, err := shieldConfigDir(); err == nil {
		cacheFlag = filepath.Join(dir, "decision-cache.json")
		cacheKeyFlag = filepath.Join(dir, "decision-cache-key.pem")
		auditFlag = filepath.Join(dir, "audit.jsonl")
	}
	fs.StringVar(&cacheFlag, "cache", cacheFlag, "signed decision cache path")
	fs.StringVar(&cacheKeyFlag, "cache-key", cacheKeyFlag, "cache signing key path")
	fs.StringVar(&auditFlag, "audit-file", auditFlag, "local audit JSONL path")
	allowFlag := fs.String("allow", "", "comma-separated audited override package keys")
	dryRun := fs.Bool("dry-run", false, "evaluate without executing")
	quiet := fs.Bool("quiet", false, "suppress allow messages")
	if err := fs.Parse(args); err != nil {
		return &exitError{code: exitUsage, msg: err.Error()}
	}
	if *failOpen && *failClosed {
		return &exitError{code: exitUsage, msg: "--fail-open and --fail-closed are mutually exclusive"}
	}
	if fs.NArg() < 1 {
		fmt.Print(shieldUsage())
		return &exitError{code: exitUsage, msg: "package manager is required"}
	}
	manager := fs.Arg(0)
	managerArgs := fs.Args()[1:]
	inv := shield.ParseInvocation(manager, managerArgs)
	if inv.Ecosystem == "" {
		return &exitError{code: exitUsage, msg: fmt.Sprintf("parcelot shield does not wrap manager %q", manager)}
	}
	policy := shield.DefaultPolicy()
	if strings.TrimSpace(*policyFlag) != "" {
		loaded, err := shield.LoadPolicy(*policyFlag)
		if err != nil {
			return &exitError{code: exitUsage, msg: err.Error()}
		}
		policy = loaded
	} else if _, err := os.Stat(".parcelot-shield.json"); err == nil {
		loaded, err := shield.LoadPolicy(".parcelot-shield.json")
		if err != nil {
			return &exitError{code: exitUsage, msg: err.Error()}
		}
		policy = loaded
	}
	feedPaths := append([]string{}, policy.Feeds...)
	if strings.TrimSpace(*feedFlag) != "" {
		feedPaths = append(feedPaths, *feedFlag)
	}
	feeds := []shield.Feed{}
	for _, path := range feedPaths {
		resolved := path
		if !filepath.IsAbs(path) && strings.TrimSpace(*policyFlag) != "" {
			candidate := filepath.Join(filepath.Dir(*policyFlag), path)
			if _, err := os.Stat(candidate); err == nil {
				resolved = candidate
			}
		}
		feed, err := shield.LoadFeed(resolved)
		if err != nil {
			return &exitError{code: exitUsage, msg: err.Error()}
		}
		feeds = append(feeds, feed)
	}
	if *failOpen {
		policy.FailOpen = true
	}
	if *failClosed {
		policy.FailOpen = false
	}
	allowOverrides := []string{}
	for _, value := range strings.Split(*allowFlag, ",") {
		if trimmed := strings.TrimSpace(value); trimmed != "" {
			allowOverrides = append(allowOverrides, trimmed)
		}
	}
	c := resolveClient("", "", "")
	httpClient := c.http
	if httpClient == nil {
		httpClient = egressHTTPClient()
	}
	gate, err := shield.NewGate(shield.Options{
		Policy: policy, PolicyFile: *policyFlag, Feeds: feeds,
		Cache:   shield.DecisionCache{Path: cacheFlag, KeyPath: cacheKeyFlag},
		Offline: *offline || envBool("PARCELOT_OFFLINE_MODE"),
		Allow:   allowOverrides, BaseURL: c.base, Token: c.token, HTTPClient: httpClient,
		AuditFile: auditFlag, SyncAudit: !*offline && c.token != "",
		ClientVersion: buildinfo.Current().Display(),
	})
	if err != nil {
		return &exitError{code: exitGeneric, msg: err.Error()}
	}
	if !inv.Install || len(inv.Packages) == 0 {
		if *dryRun {
			fmt.Printf("parcelot shield: no install package targets in `%s %s`; would delegate to %s\n", manager, strings.Join(managerArgs, " "), manager)
			return nil
		}
		return runRealManager(manager, managerArgs)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	decisions := make([]shield.Decision, 0, len(inv.Packages))
	warning := "" // reserved for aggregate diagnostics
	_ = warning
	for _, pkg := range inv.Packages {
		decision, err := gate.Decide(ctx, pkg)
		if err != nil {
			return &exitError{code: exitGeneric, msg: err.Error()}
		}
		decisions = append(decisions, decision)
		ev := shield.Event{
			OccurredAt: time.Now().UTC(), Manager: inv.Manager, Ecosystem: pkg.Ecosystem,
			PackageName: pkg.Name, PackageVersion: pkg.Version, PURL: pkg.PURL,
			Decision: decision.Decision, Reason: decision.Reason, Signals: decision.Signals,
			Source: decision.Source, Override: decision.Override, PolicyFile: decision.PolicyFile,
		}
		if auditErr := gate.RecordAudit(ctx, ev); auditErr != nil {
			fmt.Fprintf(os.Stderr, "parcelot shield: warning: audit event not recorded: %v\n", auditErr)
		}
	}
	blocked := false
	warned := false
	for _, decision := range decisions {
		switch decision.Decision {
		case shield.DecisionBlock:
			blocked = true
			fmt.Fprintf(os.Stderr, "parcelot shield: BLOCKED %s %s@%s (%s)\n", decision.Package.Manager, decision.Package.Name, decision.Package.Version, decision.Package.PURL)
			fmt.Fprintf(os.Stderr, "  reason: %s\n", decision.Reason)
			if len(decision.Signals) > 0 {
				fmt.Fprintf(os.Stderr, "  signals: %s\n", strings.Join(decision.Signals, ", "))
			}
			fmt.Fprintf(os.Stderr, "  source: %s\n", decision.Source)
			fmt.Fprintf(os.Stderr, "  override: add %q to \"allow\" in .parcelot-shield.json (or pass --allow %q) and re-run; overrides are audited.\n", decision.Package.PURL, decision.Package.PURL)
		case shield.DecisionWarn:
			warned = true
			fmt.Fprintf(os.Stderr, "parcelot shield: WARNING %s %s@%s (%s)\n", decision.Package.Manager, decision.Package.Name, decision.Package.Version, decision.Package.PURL)
			fmt.Fprintf(os.Stderr, "  reason: %s\n", decision.Reason)
			if len(decision.Signals) > 0 {
				fmt.Fprintf(os.Stderr, "  signals: %s\n", strings.Join(decision.Signals, ", "))
			}
			fmt.Fprintf(os.Stderr, "  override/policy: add %q to \"allow\" in .parcelot-shield.json to silence this warning.\n", decision.Package.PURL)
		default:
			if !*quiet {
				fmt.Printf("parcelot shield: allowed %s %s@%s (%s)\n", decision.Package.Manager, decision.Package.Name, decision.Package.Version, decision.Source)
			}
		}
	}
	if blocked {
		return &exitError{code: exitShieldBlocked, msg: "parcelot shield blocked this install"}
	}
	if *dryRun {
		return nil
	}
	_ = warned
	return runRealManager(manager, managerArgs)
}

func runRealManager(manager string, args []string) error {
	exe, err := shield.ResolveExecutable(manager, "")
	if err != nil {
		return &exitError{code: exitGeneric, msg: err.Error()}
	}
	cmd := exec.Command(exe, args...)
	cmd.Stdin = os.Stdin
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	if err := cmd.Run(); err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			return &exitError{code: exitErr.ExitCode(), msg: ""}
		}
		return &exitError{code: exitGeneric, msg: err.Error()}
	}
	return nil
}

func runShieldProxy(args []string) error {
	fs := flag.NewFlagSet("shield proxy", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	dir := fs.String("dir", "", "directory to write manager shims into")
	force := fs.Bool("force", false, "overwrite non-shield files")
	if err := fs.Parse(args); err != nil {
		return &exitError{code: exitUsage, msg: err.Error()}
	}
	if strings.TrimSpace(*dir) == "" {
		return &exitError{code: exitUsage, msg: "--dir is required"}
	}
	exe, err := os.Executable()
	if err != nil {
		return &exitError{code: exitGeneric, msg: err.Error()}
	}
	written, err := shield.WriteProxyShims(*dir, exe, *force)
	if err != nil {
		return &exitError{code: exitGeneric, msg: err.Error()}
	}
	fmt.Printf("Wrote %d parcelot shield proxy shims in %s\n", len(written), *dir)
	fmt.Printf("Prepend that directory to PATH (for example: export PATH=%q:$PATH) and run package managers normally.\n", *dir)
	return nil
}

func runShieldEvents(args []string) error {
	fs := flag.NewFlagSet("shield events", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	limit := fs.Int("limit", 50, "max events")
	q := fs.String("q", "", "search query")
	subject := fs.String("subject", "", "exact package subject")
	decision := fs.String("decision", "", "filter by decision (allow|warn|block)")
	jsonOut := fs.Bool("json", false, "print raw json")
	if err := fs.Parse(args); err != nil {
		return &exitError{code: exitUsage, msg: err.Error()}
	}
	decisionValue := strings.ToLower(strings.TrimSpace(*decision))
	switch decisionValue {
	case "", "allow", "warn", "block":
	default:
		return &exitError{code: exitUsage, msg: "decision must be allow, warn or block"}
	}
	c := resolveClient("", "", "")
	query := url.Values{}
	query.Set("limit", strconv.Itoa(*limit))
	if strings.TrimSpace(*q) != "" {
		query.Set("q", *q)
	}
	if strings.TrimSpace(*subject) != "" {
		query.Set("subject", *subject)
	}
	if decisionValue != "" {
		query.Set("decision", decisionValue)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	var out struct {
		Events  []map[string]any `json:"events"`
		Summary map[string]any   `json:"summary"`
		Page    map[string]any   `json:"page"`
	}
	if _, _, err := c.doJSON(ctx, "GET", "/api/v1/shield/events?"+query.Encode(), nil, true, &out); err != nil {
		return wrapCLIClientError(err)
	}
	if *jsonOut {
		raw, _ := json.MarshalIndent(out, "", "  ")
		fmt.Println(string(raw))
		return nil
	}
	total := out.Summary["total"]
	fmt.Printf("Shield decisions: %v total, %v blocked, %v warned, %v allowed (showing %d)\n",
		total, out.Summary["block"], out.Summary["warn"], out.Summary["allow"], len(out.Events))
	for _, event := range out.Events {
		meta, _ := event["metadata"].(map[string]any)
		metaString := func(key string) string {
			if meta == nil {
				return ""
			}
			if value, ok := meta[key]; ok && value != nil {
				return fmt.Sprint(value)
			}
			return ""
		}
		fmt.Printf("%v  %-5s  %v  %s@%s  manager=%s source=%s\n",
			event["created_at"], metaString("decision"), event["subject"],
			metaString("package_name"), metaString("package_version"),
			metaString("manager"), metaString("source"))
		if reason := metaString("reason"); reason != "" {
			fmt.Printf("    %s\n", reason)
		}
	}
	return nil
}
