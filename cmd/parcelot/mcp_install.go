package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

type mcpClient int

const (
	clientClaude mcpClient = iota
	clientCodex
	clientCursor
	clientOpenCode
	clientVSCode
)

func parseMCPClient(name string) (mcpClient, bool) {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "claude", "claude-code":
		return clientClaude, true
	case "codex":
		return clientCodex, true
	case "cursor":
		return clientCursor, true
	case "opencode":
		return clientOpenCode, true
	case "vscode", "vs-code", "vs_code":
		return clientVSCode, true
	default:
		return 0, false
	}
}

func runMCP(args []string) error {
	if len(args) == 0 {
		return &exitError{code: exitUsage, msg: "usage: parcelot mcp <install|config> ..."}
	}
	switch args[0] {
	case "install":
		return runMCPInstall(args[1:])
	case "config":
		return runMCPConfig(args[1:])
	default:
		return &exitError{code: exitUsage, msg: "unknown mcp subcommand " + args[0] + " (expected install or config)"}
	}
}

func defaultMCPServerURL() string {
	return resolveClient("", "", "").base
}

func stdioEntry(server string, write bool) map[string]any {
	env := map[string]any{
		"PARCELOT_SERVER":    server,
		"PARCELOT_API_TOKEN": "${PARCELOT_TOKEN}",
	}
	if write {
		env["PARCELOT_MCP_ENABLE_WRITE"] = "true"
	}
	return map[string]any{
		"command": "parcelot-mcp",
		"env":     env,
	}
}

func httpEntry(server string) map[string]any {
	return map[string]any{
		"type": "http",
		"url":  strings.TrimRight(server, "/") + "/api/v1/mcp",
		"headers": map[string]any{
			"Authorization": "Bearer ${PARCELOT_TOKEN}",
		},
	}
}

func runMCPConfig(args []string) error {
	fs := flag.NewFlagSet("mcp config", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	clientName := fs.String("client", "claude", "client: claude, codex, cursor, opencode, vscode")
	server := fs.String("server", "", "Parcelot API server URL")
	write := fs.Bool("write", false, "include opt-in write tools env")
	httpTransport := fs.Bool("http", false, "emit streamable HTTP transport config")
	asJSON := fs.Bool("json", false, "print JSON")
	if err := fs.Parse(args); err != nil {
		return &exitError{code: exitUsage, msg: err.Error()}
	}
	client, ok := parseMCPClient(*clientName)
	if !ok {
		return &exitError{code: exitUsage, msg: "unsupported MCP client " + *clientName + " (supported: claude, codex, cursor, opencode, vscode)"}
	}
	base := strings.TrimSpace(*server)
	if base == "" {
		base = defaultMCPServerURL()
	}
	entry, err := clientConfigEntry(client, base, *write, *httpTransport)
	if err != nil {
		return &exitError{code: exitUsage, msg: err.Error()}
	}
	if *asJSON {
		printPrettyJSON(entry)
		return nil
	}
	switch client {
	case clientCodex:
		fmt.Print(renderCodexBlock(base, *write))
	case clientOpenCode:
		doc := map[string]any{"mcp": map[string]any{"parcelot": entry}}
		out, _ := json.MarshalIndent(doc, "", "  ")
		fmt.Println(string(out))
	default:
		doc := map[string]any{"mcpServers": map[string]any{"parcelot": entry}}
		out, _ := json.MarshalIndent(doc, "", "  ")
		fmt.Println(string(out))
	}
	return nil
}

func clientConfigEntry(client mcpClient, server string, write, httpTransport bool) (map[string]any, error) {
	if httpTransport {
		switch client {
		case clientCodex:
			return nil, fmt.Errorf("codex config uses stdio for parcelot-mcp; streamable HTTP is supported by claude, cursor, opencode and vscode clients")
		case clientOpenCode:
			return map[string]any{
				"type":    "remote",
				"url":     strings.TrimRight(server, "/") + "/api/v1/mcp",
				"enabled": true,
				"headers": map[string]any{"Authorization": "Bearer {env:PARCELOT_TOKEN}"},
			}, nil
		case clientVSCode:
			return map[string]any{
				"type":    "http",
				"url":     strings.TrimRight(server, "/") + "/api/v1/mcp",
				"headers": map[string]any{"Authorization": "Bearer ${PARCELOT_TOKEN}"},
			}, nil
		default:
			return httpEntry(server), nil
		}
	}
	switch client {
	case clientCodex:
		return map[string]any{"command": "parcelot-mcp", "env": stdioEntry(server, write)["env"]}, nil
	case clientOpenCode:
		env := map[string]any{
			"PARCELOT_SERVER":    server,
			"PARCELOT_API_TOKEN": "{env:PARCELOT_TOKEN}",
		}
		if write {
			env["PARCELOT_MCP_ENABLE_WRITE"] = "true"
		}
		return map[string]any{
			"type":        "local",
			"command":     []string{"parcelot-mcp"},
			"enabled":     true,
			"environment": env,
		}, nil
	default:
		return stdioEntry(server, write), nil
	}
}

func renderCodexBlock(server string, write bool) string {
	env := fmt.Sprintf(`env = { PARCELOT_SERVER = %q, PARCELOT_API_TOKEN = "${PARCELOT_TOKEN}"`, server)
	if write {
		env += `, PARCELOT_MCP_ENABLE_WRITE = "true"`
	}
	env += " }"
	return fmt.Sprintf(`[mcp_servers.parcelot]
command = "parcelot-mcp"
args = []
%s
`, env)
}

func mcpConfigPath(client mcpClient, overridePath string) (string, error) {
	if overridePath != "" {
		return overridePath, nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	cwd, err := os.Getwd()
	if err != nil {
		return "", err
	}
	xdg := strings.TrimSpace(os.Getenv("XDG_CONFIG_HOME"))
	if xdg == "" {
		xdg = filepath.Join(home, ".config")
	}
	switch client {
	case clientClaude:
		return filepath.Join(home, ".claude.json"), nil
	case clientCodex:
		return filepath.Join(home, ".codex", "config.toml"), nil
	case clientCursor:
		return filepath.Join(home, ".cursor", "mcp.json"), nil
	case clientOpenCode:
		return filepath.Join(xdg, "opencode", "opencode.json"), nil
	case clientVSCode:
		return filepath.Join(cwd, ".vscode", "mcp.json"), nil
	default:
		return "", fmt.Errorf("unknown client")
	}
}

func mergeJSONClientConfig(client mcpClient, existing []byte, server string, write, httpTransport bool) ([]byte, error) {
	doc := map[string]any{}
	if len(strings.TrimSpace(string(existing))) > 0 {
		if err := json.Unmarshal(existing, &doc); err != nil {
			return nil, fmt.Errorf("existing config is not valid JSON: %w", err)
		}
	}
	entry, err := clientConfigEntry(client, server, write, httpTransport)
	if err != nil {
		return nil, err
	}
	switch client {
	case clientOpenCode:
		mcpBlock, _ := doc["mcp"].(map[string]any)
		if mcpBlock == nil {
			mcpBlock = map[string]any{}
		}
		mcpBlock["parcelot"] = entry
		doc["mcp"] = mcpBlock
	case clientVSCode:
		servers, _ := doc["servers"].(map[string]any)
		if servers == nil {
			servers = map[string]any{}
		}
		servers["parcelot"] = entry
		doc["servers"] = servers
	default:
		servers, _ := doc["mcpServers"].(map[string]any)
		if servers == nil {
			servers = map[string]any{}
		}
		servers["parcelot"] = entry
		doc["mcpServers"] = servers
	}
	encoded, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(encoded, '\n'), nil
}

func mergeCodexConfig(existing []byte, server string, write bool) []byte {
	block := renderCodexBlock(server, write)
	lines := strings.Split(strings.ReplaceAll(string(existing), "\r\n", "\n"), "\n")
	var out []string
	skipping := false
	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "[") {
			if strings.HasPrefix(trimmed, "[mcp_servers.parcelot") {
				skipping = true
				continue
			}
			skipping = false
		}
		if skipping {
			continue
		}
		out = append(out, line)
	}
	// Trim trailing blank lines so the new block is separated cleanly.
	for len(out) > 0 && strings.TrimSpace(out[len(out)-1]) == "" {
		out = out[:len(out)-1]
	}
	text := strings.Join(out, "\n")
	if text != "" {
		text += "\n\n"
	}
	return []byte(text + block)
}

func runMCPInstall(args []string) error {
	if len(args) == 0 {
		return &exitError{code: exitUsage, msg: "usage: parcelot mcp install <claude|codex|cursor|opencode|vscode> [--dry-run] [--server URL] [--write] [--http] [--config PATH]"}
	}
	clientName := args[0]
	client, ok := parseMCPClient(clientName)
	if !ok {
		return &exitError{code: exitUsage, msg: "unsupported MCP client " + clientName + " (supported: claude, codex, cursor, opencode, vscode)"}
	}
	fs := flag.NewFlagSet("mcp install", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	server := fs.String("server", "", "Parcelot API server URL")
	write := fs.Bool("write", false, "include opt-in write tools env")
	httpTransport := fs.Bool("http", false, "configure streamable HTTP transport instead of stdio")
	dryRun := fs.Bool("dry-run", false, "show the config diff without writing")
	configOverride := fs.String("config", "", "path to the client config file (defaults to the client's standard location)")
	if err := fs.Parse(args[1:]); err != nil {
		return &exitError{code: exitUsage, msg: err.Error()}
	}
	if *httpTransport && client == clientCodex {
		return &exitError{code: exitUsage, msg: "codex config uses stdio for parcelot-mcp; streamable HTTP is supported by claude, cursor, opencode and vscode clients"}
	}
	base := strings.TrimSpace(*server)
	if base == "" {
		base = defaultMCPServerURL()
	}
	path, err := mcpConfigPath(client, *configOverride)
	if err != nil {
		return &exitError{code: exitGeneric, msg: err.Error()}
	}
	existing, err := os.ReadFile(path)
	exists := true
	if err != nil {
		if !os.IsNotExist(err) {
			return &exitError{code: exitGeneric, msg: "read " + path + ": " + err.Error()}
		}
		exists = false
		existing = nil
	}
	var updated []byte
	if client == clientCodex {
		updated = mergeCodexConfig(existing, base, *write)
	} else {
		updated, err = mergeJSONClientConfig(client, existing, base, *write, *httpTransport)
		if err != nil {
			return &exitError{code: exitUsage, msg: err.Error()}
		}
	}
	if string(existing) == string(updated) {
		fmt.Printf("MCP server %q is already configured for %s at %s; no change.\n", "parcelot", clientName, path)
		return nil
	}
	fmt.Printf("MCP client: %s\nConfig file: %s (%s)\n\n", clientName, path, map[bool]string{true: "existing", false: "new"}[exists])
	fmt.Println(renderDiff(string(existing), string(updated)))
	if *dryRun {
		fmt.Println("Dry run: no file written. Re-run without --dry-run to apply.")
		return nil
	}
	mode := os.FileMode(0o600)
	if info, err := os.Stat(path); err == nil {
		mode = info.Mode().Perm()
	} else if client == clientVSCode {
		mode = 0o644
	}
	if err := writeFileAtomic(path, updated, mode); err != nil {
		return &exitError{code: exitGeneric, msg: "write " + path + ": " + err.Error()}
	}
	fmt.Printf("Updated %s; existing configuration preserved.\n", path)
	fmt.Println("Set PARCELOT_TOKEN in your environment (or your client's secret store) before starting the client; the token is never written here.")
	return nil
}

// renderDiff is a compact line diff for config previews.
func renderDiff(before, after string) string {
	oldLines := strings.Split(strings.TrimSuffix(before, "\n"), "\n")
	newLines := strings.Split(strings.TrimSuffix(after, "\n"), "\n")
	if before == "" {
		oldLines = nil
	}
	if after == "" {
		newLines = nil
	}
	var out strings.Builder
	out.WriteString("--- existing\n+++ proposed\n")
	// Longest common subsequence table keeps real removals/additions visible.
	n, m := len(oldLines), len(newLines)
	dp := make([][]int, n+1)
	for i := range dp {
		dp[i] = make([]int, m+1)
	}
	for i := n - 1; i >= 0; i-- {
		for j := m - 1; j >= 0; j-- {
			if oldLines[i] == newLines[j] {
				dp[i][j] = dp[i+1][j+1] + 1
			} else if dp[i+1][j] >= dp[i][j+1] {
				dp[i][j] = dp[i+1][j]
			} else {
				dp[i][j] = dp[i][j+1]
			}
		}
	}
	i, j := 0, 0
	for i < n || j < m {
		switch {
		case i < n && j < m && oldLines[i] == newLines[j]:
			fmt.Fprintf(&out, " %s\n", oldLines[i])
			i++
			j++
		case j < m && (i == n || dp[i][j+1] >= dp[i+1][j]):
			fmt.Fprintf(&out, "+%s\n", newLines[j])
			j++
		default:
			fmt.Fprintf(&out, "-%s\n", oldLines[i])
			i++
		}
	}
	return out.String()
}
