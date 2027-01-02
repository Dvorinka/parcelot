// Command parcelot provides the official dual-mode CLI for standalone CI/CD
// scanning and connected Parcelot control-plane operations.
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"net/http"
	"os"
	"strings"

	"golang.org/x/term"

	"github.com/dvorinka/parcelot/internal/agentsurface"
	"github.com/dvorinka/parcelot/internal/buildinfo"
	"github.com/dvorinka/parcelot/internal/egress"
)

type exitError struct {
	code int
	msg  string
}

func (e *exitError) Error() string { return e.msg }

func main() {
	if err := run(os.Args[1:]); err != nil {
		var exit *exitError
		if errors.As(err, &exit) {
			fmt.Fprintln(os.Stderr, exit.msg)
			os.Exit(exit.code)
		}
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run(args []string) error {
	if err := egress.InstallFromEnv(); err != nil {
		return err
	}
	if len(args) == 0 {
		usage()
		return nil
	}
	command, rest := args[0], args[1:]
	// Help must short-circuit special commands before they prompt, call the API
	// or mutate local profile config.
	if specialHelpCommands[command] && wantsHelp(rest) {
		if command == "ci" && rest[0] == "scan" {
			return runCI(rest)
		}
		fmt.Print(specialUsage(command))
		return nil
	}
	// Special commands and lint-safe local workflows.
	switch command {
	case "connect":
		return runConnect(rest)
	case "login":
		return login(rest)
	case "logout":
		return logout(rest)
	case "whoami":
		if op, ok := agentsurface.LookupCLI("whoami", "get"); ok {
			_ = op
		}
		return authed("/auth/me")
	case "doctor":
		return runDoctor(rest)
	case "profile":
		return runProfile(rest)
	case "completion":
		return runCompletion(rest)
	case "mcp":
		return runMCP(rest)
	case "mcp-config":
		return printMCPConfig()
	case "ci":
		return runCI(rest)
	case "airgap":
		return runAirgap(rest)
	case "shield":
		return runShield(rest)
	case "risk":
		return runRisk(rest)
	case "agent-guard":
		return runAgentGuard(rest)
	case "fix":
		return runFix(rest)
	case "scan":
		if len(rest) > 0 && (rest[0] == "security" || rest[0] == "malware" || rest[0] == "threat") {
			return runScanSecuritySubcommand(rest)
		}
	case "module":
		if len(rest) > 0 && (rest[0] == "search" || rest[0] == "verify-index" || rest[0] == "install-index") {
			return runModuleRegistrySubcommand(rest)
		}
	case "github-app", "app":
		return runGitHubApp(rest)
	case "version", "-v", "--version":
		printVersion()
		return nil
	case "help", "-h", "--help":
		if len(rest) >= 1 {
			if printOperationHelp(rest[0], strings.Join(rest[1:], " ")) {
				return nil
			}
		}
		usage()
		return nil
	}
	// Consistent <noun> <verb> catalog commands take precedence.
	if len(rest) > 0 {
		if op, ok := agentsurface.LookupCLI(command, rest[0]); ok {
			if len(rest) > 1 && (rest[1] == "-h" || rest[1] == "--help" || rest[1] == "help") {
				printOperationHelp(command, rest[0])
				return nil
			}
			return runOperationCLI(op, rest[1:])
		}
		if len(rest) == 1 && (rest[0] == "-h" || rest[0] == "--help" || rest[0] == "help") {
			if verbs := agentsurface.CLINouns()[command]; len(verbs) > 0 {
				fmt.Printf("Usage: parcelot %s <%s> [flags]\n", command, strings.Join(verbs, "|"))
				return nil
			}
		}
	}
	// Legacy top-level aliases kept for one release.
	switch command {
	case "status":
		return authed("/overview")
	case "projects":
		return runCatalogCommand("project", append([]string{"list"}, rest...))
	case "scans":
		return runCatalogCommand("scan", append([]string{"list"}, rest...))
	case "fix-week":
		return runFixWeekCLI(rest)
	case "autonomy":
		return runOperationCLI(mustOperation("getSystemAutonomy"), rest)
	case "health":
		return printJSON("/healthz", false)
	case "jobs":
		return runCatalogCommand("job", append([]string{"list"}, rest...))
	case "connections":
		return runCatalogCommand("connection", append([]string{"list"}, rest...))
	case "fleet":
		return runOperationCLI(mustOperation("getFleetStatus"), rest)
	case "intel":
		return runCatalogCommand("intelligence", append([]string{"match-list"}, rest...))
	case "findings":
		return runFindingsCLI(rest)
	case "quick-scan":
		return runQuickScanCLI(rest)
	case "automation":
		return runAutomationCLI(rest)
	case "cluster-sync":
		return runClusterSyncCLI(rest)
	case "sbom":
		return authed("/scan-requests/" + strings.TrimSpace(strings.Join(rest, "")) + "/sbom")
	case "vex":
		return authed("/projects/" + strings.TrimSpace(strings.Join(rest, "")) + "/vex")
	}
	if verbs := agentsurface.CLINouns()[command]; len(verbs) > 0 {
		return runCatalogCommand(command, rest)
	}
	return &exitError{code: exitUsage, msg: fmt.Sprintf("unknown command %q; run `parcelot --help`", command)}
}

var specialHelpCommands = map[string]bool{
	"connect": true, "login": true, "logout": true, "whoami": true,
	"doctor": true, "profile": true, "completion": true, "mcp": true,
	"mcp-config": true, "ci": true, "airgap": true, "shield": true, "github-app": true,
	"app": true, "version": true,
	// Legacy top-level aliases kept for one release.
	"status": true, "projects": true, "scans": true, "fix-week": true,
	"autonomy": true, "health": true, "jobs": true, "connections": true,
	"fleet": true, "intel": true, "findings": true, "quick-scan": true,
	"automation": true, "cluster-sync": true, "sbom": true, "vex": true,
}

func wantsHelp(args []string) bool {
	if len(args) > 0 && args[0] == "help" {
		return true
	}
	for _, arg := range args {
		if arg == "-h" || arg == "--help" {
			return true
		}
	}
	return false
}

func specialUsage(command string) string {
	switch command {
	case "shield":
		return shieldUsage()
	case "connect":
		return "Usage: parcelot connect [--url URL] [--profile NAME] [--token-stdin]\n\nConnect this workstation with device authorization, PARCELOT_TOKEN or a token read from stdin.\n"
	case "login":
		return "Usage: parcelot login [--url URL] [--email EMAIL] [--name NAME] [--profile NAME]\n\nExchange email and password (PARCELOT_PASSWORD or stdin) for an API token and save it to a profile.\n"
	case "logout":
		return "Usage: parcelot logout [--profile NAME]\n\nCall logout and clear the stored profile token locally.\n"
	case "whoami":
		return "Usage: parcelot whoami\n\nShow the authenticated identity for the active profile or PARCELOT_TOKEN.\n"
	case "doctor":
		return "Usage: parcelot doctor [--json]\n\nCheck config permissions, active profile, server reachability, readiness, auth and token scopes.\n"
	case "profile":
		return "Usage: parcelot profile <list|use|show|delete|current> [name] [--json]\n\nManage multiple server profiles in the mode-0600 CLI config.\n"
	case "completion":
		return "Usage: parcelot completion <bash|zsh|fish>\n\nPrint shell completion for top-level commands, nouns and verbs.\n"
	case "mcp":
		return "Usage: parcelot mcp <install|config> [flags]\n\nInstall MCP client configuration with a preview diff, or print a client configuration snippet.\n"
	case "mcp-config":
		return "Usage: parcelot mcp-config [--client C] [--http]\n\nPrint the MCP client configuration snippet.\n"
	case "ci":
		return "Usage: parcelot ci <subcommand> [flags]\n\nSubcommands:\n  scan [path]    Standalone secret/misconfig/OSV scan or --upload to the control plane\n\nRun `parcelot ci scan --help` for scan flags.\n"
	case "airgap":
		return "Usage: parcelot airgap <keygen|export|verify|import>\n\nLocal Ed25519 airgap bundle tooling.\n"
	case "github-app", "app":
		return "Usage: parcelot github-app <status|reconcile|sync|disconnect|connect>\n\nManage the GitHub App connection and reconciliation workflows.\n"
	case "version":
		return "Usage: parcelot version\n\nPrint CLI version, commit and build timestamp.\n"
	case "status":
		return "Usage: parcelot status\n\nShow the control-plane overview. Legacy alias for `parcelot overview`.\n"
	case "health":
		return "Usage: parcelot health\n\nShow API health. Legacy alias.\n"
	case "projects":
		return "Usage: parcelot projects [--json]\n\nLegacy alias for `parcelot project list`.\n"
	case "scans":
		return "Usage: parcelot scans [--json]\n\nLegacy alias for `parcelot scan list`.\n"
	case "jobs":
		return "Usage: parcelot jobs [--json]\n\nLegacy alias for `parcelot job list`.\n"
	case "connections":
		return "Usage: parcelot connections [--json]\n\nLegacy alias for `parcelot connection list`.\n"
	case "intel":
		return "Usage: parcelot intel [--json]\n\nLegacy alias for `parcelot intelligence match-list`.\n"
	case "fix-week":
		return "Usage: parcelot fix-week [--limit N]\n\nShow the ranked Fix this week findings (limit 1-10).\n"
	case "autonomy":
		return "Usage: parcelot autonomy\n\nShow system autonomy status. Legacy alias.\n"
	case "fleet":
		return "Usage: parcelot fleet\n\nShow HA fleet status. Legacy alias.\n"
	case "findings":
		return "Usage: parcelot findings [--project ID] [--severity LIST] [--ecosystem ECO] [--q TEXT] [--fixable] [--kev] [--unassessed] [--include-suppressed] [--range-evaluation VERDICT,...] [--assessment-state STATE,...] [--limit N] [--offset N]\n\nSearch active portfolio findings. Output includes range_evaluation, assessment_state, and active. Not-affected-range verdicts and live not_affected/fixed assessments are excluded by default; pass --include-suppressed to include them. Legacy alias for `parcelot finding list`.\n"
	case "quick-scan":
		return "Usage: parcelot quick-scan <project-id> | --all\n\nQueue quick OSV scans for one project or the portfolio. Legacy alias.\n"
	case "automation":
		return automationUsageText()
	case "cluster-sync":
		return "Usage: parcelot cluster-sync [--profile NAME] [--url URL] [--cluster NAME] [--namespace NS] [--source LABEL] [--dry-run]\n\nSync Kubernetes cluster workloads to the control plane. Legacy alias.\n"
	case "sbom":
		return "Usage: parcelot sbom <scan-id>\n\nDownload the persisted SBOM for a scan request. Legacy alias.\n"
	case "vex":
		return "Usage: parcelot vex <project-id>\n\nDownload the project OpenVEX document. Legacy alias.\n"
	default:
		return "Usage: parcelot --help\n"
	}
}

func automationUsageText() string {
	return "Usage: parcelot automation <items|sync|open-pr|open-issue|reconcile|policies|apply-policy> [flags]\n\nManage GitHub security automation items, policies and actions.\n"
}

func mustOperation(id string) agentsurface.Operation {
	op, ok := agentsurface.ByID(id)
	if !ok {
		panic("missing operation " + id)
	}
	return op
}

func printMCPConfig() error {
	resolved := resolveClient("", "", "")
	cfg := map[string]any{
		"mcpServers": map[string]any{
			"parcelot": map[string]any{
				"command": "parcelot-mcp",
				"env": map[string]string{
					"PARCELOT_SERVER":    resolved.base,
					"PARCELOT_API_TOKEN": "${PARCELOT_TOKEN}",
				},
			},
		},
	}
	encoded, _ := json.MarshalIndent(cfg, "", "  ")
	fmt.Println(string(encoded))
	return nil
}

func printVersion() {
	info := buildinfo.Current()
	fmt.Printf("parcelot %s", info.Display())
	if info.BuildTime != "" {
		fmt.Printf(" built %s", info.BuildTime)
	}
	fmt.Println()
}

func usage() {
	fmt.Print(`parcelot - Parcelot dual-mode CLI, control-plane client and CI security scanner

Every Parcelot API operation is available as ` + "`parcelot <noun> <verb>`" + `:
run ` + "`parcelot <noun> --help`" + ` or see docs/cli.md for the complete table.

Getting started:
  parcelot connect [--url URL] [--profile NAME]  Connect with device authorization, PARCELOT_TOKEN or stdin token
  parcelot login [--url URL] [--email EMAIL] [--profile NAME]
  parcelot logout                               Sign out and clear the active profile token
  parcelot whoami                               Show current authenticated identity
  parcelot doctor [--json]                      Check config, profile, server and token health
  parcelot profile <list|use|show|delete>       Manage saved server profiles
  parcelot completion <bash|zsh|fish>           Print shell completion script
  parcelot mcp install <claude|codex|cursor|opencode|vscode> [--dry-run]
  parcelot mcp config [--json]                  Print MCP client configuration snippet
  parcelot version                              Print CLI version, commit and build timestamp

Control plane:
  parcelot <noun> <verb> [args] [flags]         All non-excluded API operations (--json, --dry-run, --yes, --watch)
  parcelot ci scan [path] [flags]               Standalone or --upload repository security scan
  parcelot airgap <keygen|export|verify|import|remote-export|remote-import>
  parcelot job get <id> --watch                 Stream job status until terminal
  parcelot scan get <id> --watch                Stream scan status until terminal

Triage & assessments:
  parcelot finding list [--project ID] [--range-evaluation VERDICT,...] [--assessment-state STATE,...] [--include-suppressed]
  parcelot findings [flags]                     Legacy alias for parcelot finding list
  parcelot project-finding list <project-id>    Latest scan findings with range_evaluation and assessment
  parcelot project-assessment list|set <project-id>  Read or write OpenVEX finding assessments
  parcelot risk-acceptance list|get|create|cancel|revoke  Governed risk-acceptance / suppression workflow
  parcelot project vex <project-id>             Export OpenVEX findings document
Run parcelot <noun> --help to list every verb for a noun.
`)
}

// flagVal returns the value following the first occurrence of name.
func flagVal(args []string, name, def string) string {
	for i := 0; i < len(args); i++ {
		if args[i] == name && i+1 < len(args) {
			return args[i+1]
		}
	}
	return def
}

func login(args []string) error {
	base := strings.TrimRight(flagVal(args, "--url", env("PARCELOT_URL", defaultCLIBaseURL)), "/")
	email := flagVal(args, "--email", env("PARCELOT_EMAIL", ""))
	name := flagVal(args, "--name", "parcelot-cli")
	profile := flagVal(args, "--profile", env("PARCELOT_PROFILE", "default"))
	password := env("PARCELOT_PASSWORD", "")
	if email == "" {
		if !isTerminal(os.Stdin) {
			return &exitError{code: exitUsage, msg: "email is required in non-interactive mode: pass --email or set PARCELOT_EMAIL"}
		}
		fmt.Print("Email: ")
		_, _ = fmt.Scanln(&email)
	}
	if password == "" {
		if isTerminal(os.Stdin) {
			fmt.Print("Password: ")
			raw, err := term.ReadPassword(int(os.Stdin.Fd()))
			fmt.Println()
			if err != nil {
				return err
			}
			password = string(raw)
		} else {
			line, err := readFirstLine()
			if err != nil {
				return &exitError{code: exitUsage, msg: "password is required in non-interactive mode: set PARCELOT_PASSWORD or pipe it on stdin"}
			}
			password = line
		}
	}
	cl := client{base: base}
	var response struct {
		Token string `json:"token"`
	}
	if _, _, err := cl.doJSON(context.Background(), http.MethodPost, "/api/v1/auth/token", map[string]string{
		"email": email, "password": password, "name": name,
	}, false, &response); err != nil {
		return wrapCLIClientError(err)
	}
	if err := saveProfileConfig(profile, base, response.Token); err != nil {
		return err
	}
	path, _ := configFilePath()
	fmt.Printf("Logged in (%s) and stored API token in %s\n", profile, path)
	return nil
}

func readFirstLine() (string, error) {
	var b strings.Builder
	buf := make([]byte, 1)
	for {
		n, err := os.Stdin.Read(buf)
		if n > 0 {
			if buf[0] == '\n' || buf[0] == '\r' {
				break
			}
			b.WriteByte(buf[0])
			if b.Len() > 512 {
				break
			}
		}
		if err != nil {
			break
		}
	}
	value := strings.TrimSpace(b.String())
	if value == "" {
		return "", errors.New("empty input")
	}
	return value, nil
}

func logout(args []string) error {
	cl := resolveClient("", "", "")
	if cl.token != "" {
		_, _, _ = cl.doJSON(context.Background(), http.MethodPost, "/api/v1/auth/logout", nil, true, nil)
	}
	cfg := loadCLIConfig()
	profile := selectCLIProfile(cfg, "")
	if entry, ok := cfg.Profiles[profile]; ok {
		entry.Token = ""
		cfg.Profiles[profile] = entry
	}
	if profile == "default" {
		cfg.Token = ""
	}
	if err := writeCLIConfig(cfg); err != nil {
		return err
	}
	fmt.Printf("Signed out profile %q and cleared its stored token. Server-side tokens can be revoked with `parcelot token revoke <id>`.\n", profile)
	return nil
}

func env(key, def string) string {
	if value, ok := lookupEnv(key); ok {
		return value
	}
	return def
}

func printJSON(path string, auth bool) error {
	cl := resolveClient("", "", "")
	_, body, err := cl.doJSON(context.Background(), http.MethodGet, path, nil, auth, nil)
	if err != nil {
		return wrapCLIClientError(err)
	}
	var pretty bytes.Buffer
	if json.Indent(&pretty, body, "", "  ") == nil {
		fmt.Println(pretty.String())
		return nil
	}
	fmt.Println(string(body))
	return nil
}

func authed(path string) error { return printJSON("/api/v1"+path, true) }

func wrapCLIClientError(err error) error {
	var httpErr *apiHTTPError
	if errors.As(err, &httpErr) {
		return apiErrorToCLI("", httpErr.StatusCode, []byte(httpErr.Body))
	}
	var exit *exitError
	if errors.As(err, &exit) {
		return err
	}
	return &exitError{code: exitGeneric, msg: err.Error()}
}

var _ = flag.CommandLine
