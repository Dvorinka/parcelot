// Command parcelot provides the official dual-mode CLI for standalone CI/CD
// scanning and connected Parcelot control-plane operations.
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"strings"

	"golang.org/x/term"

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
	switch command {
	case "connect":
		return runConnect(rest)
	case "login":
		return login(rest)
	case "ci":
		return runCI(rest)
	case "github-app", "app":
		return runGitHubApp(rest)
	case "whoami":
		return authed("/auth/me")
	case "status":
		return authed("/overview")
	case "autonomy":
		return runAutonomyCLI(args[1:])
	case "health":
		return printJSON("/healthz", false)
	case "projects":
		return authed("/projects")
	case "scans":
		return authed("/scan-requests")
	case "airgap":
		return runAirgap(rest)
	case "findings":
		return runFindingsCLI(rest)
	case "quick-scan":
		return runQuickScanCLI(rest)
	case "automation":
		return runAutomationCLI(rest)
	case "cluster-sync":
		return runClusterSyncCLI(rest)
	case "fix-week":
		return runFixWeekCLI(rest)
	case "sbom":
		if len(rest) < 1 {
			return fmt.Errorf("usage: parcelot sbom <scan-id>")
		}
		return printRaw("/api/v1/scan-requests/" + strings.TrimSpace(rest[0]) + "/sbom")
	case "vex":
		if len(rest) < 1 {
			return fmt.Errorf("usage: parcelot vex <project-id>")
		}
		return printRaw("/api/v1/projects/" + strings.TrimSpace(rest[0]) + "/vex")
	case "intel":
		return authed("/intelligence/matches")
	case "fleet":
		return authed("/fleet/status")
	case "jobs":
		return authed("/jobs")
	case "connections":
		return authed("/connections")
	case "mcp-config":
		return printMCPConfig()
	case "version", "-v", "--version":
		printVersion()
		return nil
	case "help", "-h", "--help":
		usage()
		return nil
	default:
		usage()
		return fmt.Errorf("unknown command %q", command)
	}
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
	fmt.Print(`parcelot - Parcelot dual-mode CLI & serverless CI security scanner

Usage:
  parcelot ci scan [path] [flags]      Scan manifests, OSV vulns, secrets, Dockerfile/Actions/K8s (standalone or --upload)
  parcelot connect [flags]             Authorize CLI via browser device flow, --token, --token-file, or PARCELOT_TOKEN
  parcelot github-app <subcmd>         Manage registered GitHub Apps (status, connect, reconcile, sync, disconnect)
  parcelot login [--url u] [--email e] [--profile p]
                                   Exchange password for an API token
  parcelot whoami                      Show current authenticated identity
  parcelot status                      Show control-plane overview JSON
  parcelot autonomy [--json]           Show live self-hosted vs external dependency boundaries
  parcelot health                      Check /healthz
  parcelot projects                    List tracked repositories
  parcelot scans                       List recent scan requests
  parcelot quick-scan <id|--all>      Trigger built-in server-side OSV quick scan (project or all active repos)
  parcelot findings [project-id|flags] Show portfolio findings (or one project's latest findings)
  parcelot airgap <subcmd>             Signed offline bundles (keygen, export, verify, import)
  parcelot automation <subcmd>         Manage GitHub security PRs & issues (items, sync, open-pr, open-issue, reconcile)
  parcelot fix-week [--limit n]        Short ranked list of exploited, reachable, fixable findings with safe actions
  parcelot cluster-sync [flags]        Discover running Kubernetes workloads and push a digested cluster snapshot
  parcelot sbom <scan-id>              Print CycloneDX SBOM JSON for one scan
  parcelot vex <project-id>            Print OpenVEX JSON document for one project
  parcelot intel                       List intelligence matches
  parcelot fleet                       Show HA fleet & worker pool status
  parcelot jobs                        List background jobs
  parcelot connections                 List GitHub/provider connections
  parcelot mcp-config                  Print ready MCP client configuration snippet
  parcelot version                     Print CLI version, commit, and build timestamp
`)
}

// flagVal returns the value following the first occurrence of name. It is used
// by the small login flow; richer commands use flag.FlagSet.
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
	email := flagVal(args, "--email", "")
	name := flagVal(args, "--name", "parcelot-cli")
	profile := flagVal(args, "--profile", env("PARCELOT_PROFILE", "default"))
	password := env("PARCELOT_PASSWORD", "")
	if email == "" {
		fmt.Print("Email: ")
		_, _ = fmt.Scanln(&email)
	}
	if password == "" {
		fmt.Print("Password: ")
		raw, err := term.ReadPassword(int(os.Stdin.Fd()))
		fmt.Println()
		if err != nil {
			return err
		}
		password = string(raw)
	}
	cl := client{base: base}
	var response struct {
		Token string `json:"token"`
	}
	if _, _, err := cl.doJSON(context.Background(), http.MethodPost, "/api/v1/auth/token", map[string]string{
		"email": email, "password": password, "name": name,
	}, false, &response); err != nil {
		return err
	}
	if err := saveProfileConfig(profile, base, response.Token); err != nil {
		return err
	}
	path, _ := configFilePath()
	fmt.Printf("Logged in (%s) and stored API token in %s\n", profile, path)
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
		return err
	}
	var pretty bytes.Buffer
	if json.Indent(&pretty, body, "", "  ") == nil {
		fmt.Println(pretty.String())
		return nil
	}
	fmt.Println(string(body))
	return nil
}

func printRaw(path string) error {
	cl := resolveClient("", "", "")
	_, body, err := cl.doJSON(context.Background(), http.MethodGet, path, nil, true, nil)
	if err != nil {
		return err
	}
	fmt.Println(string(body))
	return nil
}

func authed(path string) error { return printJSON("/api/v1"+path, true) }
