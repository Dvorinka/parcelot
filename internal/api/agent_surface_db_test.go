//go:build dbtest

package api

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"go.uber.org/zap"

	"github.com/dvorinka/parcelot/internal/artifacts"
	"github.com/dvorinka/parcelot/internal/config"
	"github.com/dvorinka/parcelot/internal/secrets"
	"github.com/dvorinka/parcelot/internal/store"
)

var (
	agentSurfaceBinOnce sync.Once
	agentSurfaceCLI     string
	agentSurfaceMCP     string
	agentSurfaceBinErr  error
)

func buildAgentSurfaceBinaries(t *testing.T) (string, string) {
	t.Helper()
	agentSurfaceBinOnce.Do(func() {
		wd, err := os.Getwd()
		if err != nil {
			agentSurfaceBinErr = err
			return
		}
		root, err := filepath.Abs(filepath.Join(wd, "..", ".."))
		if err != nil {
			agentSurfaceBinErr = err
			return
		}
		cacheRoot, err := os.UserCacheDir()
		if err != nil {
			agentSurfaceBinErr = err
			return
		}
		dir := filepath.Join(cacheRoot, "parcelot-work", "agent-surface-test-bin")
		if err := os.MkdirAll(dir, 0o755); err != nil {
			agentSurfaceBinErr = err
			return
		}
		build := func(name, pkg string) (string, error) {
			out := filepath.Join(dir, name)
			cmd := exec.Command("go", "build", "-o", out, pkg)
			cmd.Dir = root
			cmd.Env = os.Environ()
			data, err := cmd.CombinedOutput()
			if err != nil {
				return "", fmt.Errorf("go build %s: %v: %s", pkg, err, data)
			}
			return out, nil
		}
		agentSurfaceCLI, err = build("parcelot", "./cmd/parcelot")
		if err != nil {
			agentSurfaceBinErr = err
			return
		}
		agentSurfaceMCP, err = build("parcelot-mcp", "./cmd/parcelot-mcp")
		if err != nil {
			agentSurfaceBinErr = err
			return
		}
	})
	if agentSurfaceBinErr != nil {
		t.Fatal(agentSurfaceBinErr)
	}
	return agentSurfaceCLI, agentSurfaceMCP
}

func runAgentCLI(t *testing.T, bin string, args []string, env map[string]string) (string, string, int) {
	t.Helper()
	cmd := exec.Command(bin, args...)
	cmd.Dir = os.TempDir()
	merged := map[string]string{
		"PATH":             os.Getenv("PATH"),
		"HOME":             t.TempDir(),
		"XDG_CONFIG_HOME":  t.TempDir(),
		"PARCELOT_PROFILE": "",
	}
	for k, v := range env {
		merged[k] = v
	}
	for k, v := range merged {
		cmd.Env = append(cmd.Env, k+"="+v)
	}
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err := cmd.Run()
	code := 0
	if err != nil {
		if exitErr, ok := err.(*exec.ExitError); ok {
			code = exitErr.ExitCode()
		} else {
			t.Fatalf("run CLI %v: %v", args, err)
		}
	}
	return stdout.String(), stderr.String(), code
}

type stdioMCPClient struct {
	t      *testing.T
	cmd    *exec.Cmd
	stdin  ioWriteCloser
	pipe   chan map[string]any
	nextID int
}

type ioWriteCloser interface {
	Write([]byte) (int, error)
	Close() error
}

func startStdioMCP(t *testing.T, bin string, env map[string]string) *stdioMCPClient {
	t.Helper()
	cmd := exec.Command(bin)
	cmd.Env = []string{
		"PATH=" + os.Getenv("PATH"),
	}
	for k, v := range env {
		cmd.Env = append(cmd.Env, k+"="+v)
	}
	stdin, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	client := &stdioMCPClient{t: t, cmd: cmd}
	decoder := json.NewDecoder(stdout)
	responses := make(chan map[string]any, 16)
	go func() {
		for {
			var msg map[string]any
			if err := decoder.Decode(&msg); err != nil {
				close(responses)
				return
			}
			responses <- msg
		}
	}()
	t.Cleanup(func() {
		_ = stdin.Close()
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		if stderr.Len() > 0 && strings.Contains(stderr.String(), "panic") {
			t.Errorf("mcp stderr: %s", stderr.String())
		}
	})
	client.stdin = stdin
	client.pipe = responses
	return client
}

func (c *stdioMCPClient) sendRaw(frame map[string]any) {
	c.t.Helper()
	encoded, err := json.Marshal(frame)
	if err != nil {
		c.t.Fatal(err)
	}
	if _, err := c.stdin.Write(append(encoded, '\n')); err != nil {
		c.t.Fatalf("write stdio frame: %v", err)
	}
}

func (c *stdioMCPClient) call(method string, params map[string]any) map[string]any {
	c.t.Helper()
	c.nextID++
	frame := map[string]any{"jsonrpc": "2.0", "id": c.nextID, "method": method}
	if params != nil {
		frame["params"] = params
	}
	c.sendRaw(frame)
	select {
	case msg, ok := <-c.pipe:
		if !ok {
			c.t.Fatalf("stdio MCP closed before response to %s", method)
		}
		return msg
	case <-time.After(15 * time.Second):
		c.t.Fatalf("timed out waiting for stdio MCP response to %s", method)
	}
	return nil
}

func (c *stdioMCPClient) notify(method string) {
	c.t.Helper()
	c.sendRaw(map[string]any{"jsonrpc": "2.0", "method": method})
}

func (c *stdioMCPClient) handshake() {
	c.t.Helper()
	c.call("initialize", map[string]any{
		"protocolVersion": "2025-11-25",
		"capabilities":    map[string]any{},
		"clientInfo":      map[string]any{"name": "dbtest-client", "version": "1.0"},
	})
	c.notify("notifications/initialized")
}

func (c *stdioMCPClient) tool(name string, args map[string]any) map[string]any {
	c.t.Helper()
	resp := c.call("tools/call", map[string]any{"name": name, "arguments": args})
	result, ok := resp["result"].(map[string]any)
	if !ok {
		c.t.Fatalf("tools/call %s did not return result: %#v", name, resp)
	}
	return result
}

func httpMCPJSON(t *testing.T, client *http.Client, base, token, session string, frame map[string]any) (int, http.Header, map[string]any) {
	t.Helper()
	encoded, err := json.Marshal(frame)
	if err != nil {
		t.Fatal(err)
	}
	req, err := http.NewRequest(http.MethodPost, base+"/api/v1/mcp", bytes.NewReader(encoded))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	req.Header.Set("Authorization", "Bearer "+token)
	if session != "" {
		req.Header.Set("Mcp-Session-Id", session)
	}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	var body map[string]any
	if resp.StatusCode != http.StatusAccepted {
		_ = json.NewDecoder(resp.Body).Decode(&body)
	}
	return resp.StatusCode, resp.Header, body
}

type httpMCPClient struct {
	t       *testing.T
	client  *http.Client
	base    string
	token   string
	session string
	nextID  int
}

func newHTTPMCPClient(t *testing.T, client *http.Client, base, token string) *httpMCPClient {
	c := &httpMCPClient{t: t, client: client, base: base, token: token}
	status, headers, body := httpMCPJSON(t, client, base, token, "", map[string]any{
		"jsonrpc": "2.0", "id": 1, "method": "initialize",
		"params": map[string]any{"protocolVersion": "2025-11-25", "capabilities": map[string]any{}, "clientInfo": map[string]any{"name": "dbtest-http", "version": "1.0"}},
	})
	if status != http.StatusOK || body["result"] == nil {
		t.Fatalf("HTTP MCP initialize status=%d body=%#v", status, body)
	}
	c.session = headers.Get("Mcp-Session-Id")
	if c.session == "" {
		t.Fatal("HTTP MCP initialize missing Mcp-Session-Id")
	}
	status, _, _ = httpMCPJSON(t, client, base, token, c.session, map[string]any{"jsonrpc": "2.0", "method": "notifications/initialized"})
	if status != http.StatusAccepted {
		t.Fatalf("HTTP MCP initialized notification status = %d", status)
	}
	c.nextID = 1
	return c
}

func (c *httpMCPClient) call(method string, params map[string]any) map[string]any {
	c.t.Helper()
	c.nextID++
	frame := map[string]any{"jsonrpc": "2.0", "id": c.nextID, "method": method}
	if params != nil {
		frame["params"] = params
	}
	status, headers, body := httpMCPJSON(c.t, c.client, c.base, c.token, c.session, frame)
	if status != http.StatusOK {
		c.t.Fatalf("HTTP MCP %s status=%d body=%#v", method, status, body)
	}
	if headers.Get("Mcp-Session-Id") != c.session {
		c.t.Fatal("HTTP MCP response missing session header")
	}
	return body
}

func (c *httpMCPClient) tool(name string, args map[string]any) map[string]any {
	c.t.Helper()
	resp := c.call("tools/call", map[string]any{"name": name, "arguments": args})
	result, ok := resp["result"].(map[string]any)
	if !ok {
		c.t.Fatalf("HTTP tools/call %s did not return result: %#v", name, resp)
	}
	return result
}

func decodeStructured(t *testing.T, result map[string]any) map[string]any {
	t.Helper()
	if result["isError"] == true {
		t.Fatalf("tool returned error: %#v", result)
	}
	structured, ok := result["structuredContent"].(map[string]any)
	if !ok {
		t.Fatalf("tool result missing structuredContent: %#v", result)
	}
	return structured
}

func toolText(result map[string]any) string {
	content, _ := result["content"].([]any)
	if len(content) == 0 {
		return ""
	}
	first, _ := content[0].(map[string]any)
	text, _ := first["text"].(string)
	return text
}

func TestAgentSurfaceE2EWithCLIStdioAndStreamableHTTPDB(t *testing.T) {
	st, ctx := openAPIDBTestStore(t)
	cliBin, mcpBin := buildAgentSurfaceBinaries(t)
	password := "parcelot-dbtest-pass-1234"
	ownerA := seedAuthOrgUser(t, st, ctx, password)
	ownerB := seedAuthOrgUser(t, st, ctx, password)
	artStore, err := artifacts.Open(t.TempDir())
	if err != nil {
		t.Fatalf("artifacts.Open: %v", err)
	}
	cipher, err := secrets.New([]byte("01234567890123456789012345678901"))
	if err != nil {
		t.Fatalf("secrets.New: %v", err)
	}
	cfg := &config.Config{
		Env: "development", SessionTTL: time.Hour, ManifestMaxBytes: 4 << 20,
		PublicBaseURL: "http://localhost:18080",
		SecretKey:     []byte("01234567890123456789012345678901"),
	}
	srv := New(cfg, st, cipher, zap.NewNop(), artStore)
	ts := httptest.NewServer(srv.Engine)
	defer ts.Close()
	srv.Cfg.PublicBaseURL = ts.URL
	cookieA := sessionCookieFromLogin(t, srv, ownerA.Email, password)
	cookieB := sessionCookieFromLogin(t, srv, ownerB.Email, password)
	fixedSuffix := uuid.NewString()[:6]
	t.Cleanup(func() {
		bg := context.Background()
		for _, orgID := range []uuid.UUID{ownerA.OrgID, ownerB.OrgID} {
			_, _ = st.Pool().Exec(bg, `DELETE FROM audit_events WHERE org_id=$1`, orgID)
			_, _ = st.Pool().Exec(bg, `DELETE FROM agent_task_runs WHERE org_id=$1`, orgID)
			_, _ = st.Pool().Exec(bg, `DELETE FROM agent_tasks WHERE org_id=$1`, orgID)
			_, _ = st.Pool().Exec(bg, `DELETE FROM scan_findings WHERE org_id=$1`, orgID)
			_, _ = st.Pool().Exec(bg, `DELETE FROM scan_packages WHERE org_id=$1`, orgID)
			_, _ = st.Pool().Exec(bg, `DELETE FROM scan_evidence WHERE org_id=$1`, orgID)
			_, _ = st.Pool().Exec(bg, `DELETE FROM scan_runs WHERE org_id=$1`, orgID)
			_, _ = st.Pool().Exec(bg, `DELETE FROM scan_requests WHERE org_id=$1`, orgID)
			_, _ = st.Pool().Exec(bg, `DELETE FROM jobs WHERE org_id=$1`, orgID)
			_, _ = st.Pool().Exec(bg, `DELETE FROM intelligence_matches WHERE org_id=$1`, orgID)
			_, _ = st.Pool().Exec(bg, `DELETE FROM intelligence_items WHERE org_id=$1`, orgID)
			_, _ = st.Pool().Exec(bg, `DELETE FROM intelligence_sources WHERE org_id=$1`, orgID)
			_, _ = st.Pool().Exec(bg, `DELETE FROM dependency_occurrences WHERE org_id=$1`, orgID)
			_, _ = st.Pool().Exec(bg, `DELETE FROM manifest_file_ingestions WHERE org_id=$1`, orgID)
			_, _ = st.Pool().Exec(bg, `DELETE FROM repository_file_entries WHERE org_id=$1`, orgID)
			_, _ = st.Pool().Exec(bg, `DELETE FROM repository_snapshots WHERE org_id=$1`, orgID)
			_, _ = st.Pool().Exec(bg, `DELETE FROM projects WHERE org_id=$1`, orgID)
		}
	})

	projectA, err := st.UpsertProject(ctx, store.Project{
		OrgID: ownerA.OrgID, Slug: "agent-e2e-a-" + fixedSuffix, Name: "agent-e2e-a",
		Provider: "github", RepoFullName: "acme/agent-e2e-a-" + fixedSuffix, DefaultBranch: "main", Status: "active",
	})
	if err != nil {
		t.Fatalf("UpsertProject A: %v", err)
	}
	projectB, err := st.UpsertProject(ctx, store.Project{
		OrgID: ownerB.OrgID, Slug: "agent-e2e-b-" + fixedSuffix, Name: "agent-e2e-b",
		Provider: "github", RepoFullName: "acme/agent-e2e-b-" + fixedSuffix, DefaultBranch: "main", Status: "active",
	})
	if err != nil {
		t.Fatalf("UpsertProject B: %v", err)
	}
	seedAPIDependencySnapshot(t, st, ctx, ownerA.OrgID, projectA.ID, "package-lock.json", "npm", "lodash", "4.17.20", "pkg:npm/lodash@4.17.20")
	seedFixWeekFinding(t, st, ctx, ownerA.OrgID, ownerA.ID, projectA.ID, "CVE-2026-9910", "agent-e2e-a-"+fixedSuffix)
	seedAPIDependencySnapshot(t, st, ctx, ownerB.OrgID, projectB.ID, "package-lock.json", "npm", "lodash", "4.17.20", "pkg:npm/lodash@4.17.20")
	seedFixWeekFinding(t, st, ctx, ownerB.OrgID, ownerB.ID, projectB.ID, "CVE-2026-9911", "agent-e2e-b-"+fixedSuffix)

	mint := func(cookie *http.Cookie, name string, scopes []string) (string, string) {
		rec := doJSONRequest(srv, http.MethodPost, "/api/v1/auth/tokens", map[string]any{"name": name, "scopes": scopes, "days": 1}, nil, cookie)
		if rec.Code != http.StatusCreated {
			t.Fatalf("mint %s = %d: %s", name, rec.Code, rec.Body.String())
		}
		var body struct {
			Token  string         `json:"token"`
			Record store.APIToken `json:"record"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
			t.Fatal(err)
		}
		return body.Token, body.Record.ID.String()
	}
	readA, _ := mint(cookieA, "agent-e2e-read-a", []string{"read"})
	writeA, writeAID := mint(cookieA, "agent-e2e-write-a", []string{"read", "write", "agent:write"})
	writeB, _ := mint(cookieB, "agent-e2e-write-b", []string{"read", "write", "agent:write"})

	// --- ONLY CLI: scan (quick), rank (Fix this week), propose (agent task). ---
	cliEnvA := map[string]string{"PARCELOT_URL": ts.URL, "PARCELOT_TOKEN": writeA}
	stdout, stderr, code := runAgentCLI(t, cliBin, []string{"scan", "quick", projectA.ID.String(), "--json"}, cliEnvA)
	if code != 0 {
		t.Fatalf("CLI scan quick failed (%d): stdout=%s stderr=%s", code, stdout, stderr)
	}
	var quickBody map[string]any
	if err := json.Unmarshal([]byte(stdout), &quickBody); err != nil {
		t.Fatalf("CLI scan quick JSON: %v: %s", err, stdout)
	}
	if quickBody["job"] == nil {
		t.Fatalf("CLI scan quick did not return a job: %s", stdout)
	}
	stdout, stderr, code = runAgentCLI(t, cliBin, []string{"board", "fix-this-week", "--limit", "5", "--json"}, cliEnvA)
	if code != 0 {
		t.Fatalf("CLI rank failed (%d): %s %s", code, stdout, stderr)
	}
	var weekBody struct {
		Items []struct {
			ProjectID   uuid.UUID `json:"project_id"`
			PackageName string    `json:"package_name"`
			Action      struct {
				Kind string `json:"kind"`
			} `json:"action"`
		} `json:"items"`
	}
	if err := json.Unmarshal([]byte(stdout), &weekBody); err != nil {
		t.Fatalf("CLI fix-this-week JSON: %v: %s", err, stdout)
	}
	ranked := false
	for _, item := range weekBody.Items {
		if item.ProjectID == projectA.ID && item.PackageName == "lodash" && item.Action.Kind == "queue_security_fix" {
			ranked = true
		}
	}
	if !ranked {
		t.Fatalf("CLI rank did not return the reachable KEV fixable project item: %s", stdout)
	}
	stdout, stderr, code = runAgentCLI(t, cliBin, []string{
		"agent-task", "queue", projectA.ID.String(),
		"--title", "CLI upgrade lodash",
		"--objective", "Bump lodash to 4.17.21 in package-lock.json and keep tests green.",
		"--provider", "command", "--json",
	}, cliEnvA)
	if code != 0 {
		t.Fatalf("CLI propose failed (%d): %s %s", code, stdout, stderr)
	}
	var taskBody struct {
		AgentTask struct {
			ID       uuid.UUID `json:"id"`
			Status   string    `json:"status"`
			Provider string    `json:"provider"`
		} `json:"agent_task"`
	}
	if err := json.Unmarshal([]byte(stdout), &taskBody); err != nil || taskBody.AgentTask.ID == uuid.Nil || taskBody.AgentTask.Status != "queued" {
		t.Fatalf("CLI propose response invalid: err=%v body=%s", err, stdout)
	}

	// CLI read-only token cannot write (server-side scope enforcement).
	_, stderr, code = runAgentCLI(t, cliBin, []string{"scan", "quick", projectA.ID.String(), "--json"}, map[string]string{"PARCELOT_URL": ts.URL, "PARCELOT_TOKEN": readA})
	if code != 3 || !strings.Contains(strings.ToLower(stderr), "scope") {
		t.Fatalf("CLI read-only write expected exit 3 scope error, got code=%d stderr=%s", code, stderr)
	}
	// CLI tenant B cannot read tenant A project.
	stdout, stderr, code = runAgentCLI(t, cliBin, []string{"project-finding", "list", projectA.ID.String(), "--json"}, map[string]string{"PARCELOT_URL": ts.URL, "PARCELOT_TOKEN": writeB})
	if code != 4 || strings.Contains(stdout, "CVE-2026-9910") || !strings.Contains(strings.ToLower(stderr), "not found") {
		t.Fatalf("CLI cross-tenant read expected exit 4 not found, got code=%d stdout=%s stderr=%s", code, stdout, stderr)
	}

	// --- ONLY stdio MCP: scan, rank, propose. ---
	stdio := startStdioMCP(t, mcpBin, map[string]string{
		"PARCELOT_SERVER": ts.URL, "PARCELOT_API_TOKEN": writeA, "PARCELOT_MCP_ENABLE_WRITE": "true",
	})
	stdio.handshake()
	list := stdio.call("tools/list", map[string]any{})
	toolsList := list["result"].(map[string]any)["tools"].([]any)
	if len(toolsList) != 27 {
		t.Fatalf("stdio write tools/list = %d, want 27", len(toolsList))
	}
	scanResult := decodeStructured(t, stdio.tool("parcelot_scan_actions", map[string]any{"action": "quick", "id": projectA.ID.String(), "confirm": true}))
	if scanResult["job"] == nil {
		t.Fatalf("stdio scan quick missing job: %#v", scanResult)
	}
	riskResult := decodeStructured(t, stdio.tool("parcelot_search_risk", map[string]any{"action": "fix_this_week", "limit": 5}))
	if !strings.Contains(fmt.Sprint(riskResult["items"]), "lodash") {
		t.Fatalf("stdio rank missing lodash: %#v", riskResult)
	}
	preview := decodeStructured(t, stdio.tool("parcelot_remediation_actions", map[string]any{"action": "queue_agent_task", "id": projectA.ID.String(), "title": "MCP upgrade lodash", "objective": "Bump lodash to 4.17.21 in package-lock.json safely."}))
	if preview["requires_confirmation"] != true {
		t.Fatalf("stdio write did not preview: %#v", preview)
	}
	propose := decodeStructured(t, stdio.tool("parcelot_remediation_actions", map[string]any{"action": "queue_agent_task", "confirm": true, "id": projectA.ID.String(), "title": "MCP upgrade lodash", "objective": "Bump lodash to 4.17.21 in package-lock.json safely."}))
	if propose["agent_task"] == nil {
		t.Fatalf("stdio propose missing agent_task: %#v", propose)
	}

	// stdio read-only token cannot write even with an opt-in MCP client env: server scope denies.
	stdioRO := startStdioMCP(t, mcpBin, map[string]string{
		"PARCELOT_SERVER": ts.URL, "PARCELOT_API_TOKEN": readA, "PARCELOT_MCP_ENABLE_WRITE": "true",
	})
	stdioRO.handshake()
	denied := stdioRO.tool("parcelot_remediation_actions", map[string]any{"action": "queue_agent_task", "confirm": true, "id": projectA.ID.String(), "title": "Blocked write", "objective": "Read-only token must not write through MCP."})
	if denied["isError"] != true || !strings.Contains(strings.ToLower(toolText(denied)), "403") && !strings.Contains(strings.ToLower(toolText(denied)), "scope") {
		t.Fatalf("stdio read-only write not denied: %#v", denied)
	}
	// stdio tenant B cannot read tenant A project findings.
	stdioB := startStdioMCP(t, mcpBin, map[string]string{"PARCELOT_SERVER": ts.URL, "PARCELOT_API_TOKEN": writeB, "PARCELOT_MCP_ENABLE_WRITE": "true"})
	stdioB.handshake()
	cross := stdioB.tool("parcelot_search_risk", map[string]any{"action": "project_findings", "id": projectA.ID.String()})
	if cross["isError"] != true || strings.Contains(fmt.Sprint(cross), "CVE-2026-9910") {
		t.Fatalf("stdio cross-tenant read not denied: %#v", cross)
	}

	// --- ONLY streamable HTTP MCP: scan, rank, propose. ---
	httpClient := ts.Client()
	httpMCP := newHTTPMCPClient(t, httpClient, ts.URL, writeA)
	httpList := httpMCP.call("tools/list", map[string]any{})
	httpTools := httpList["result"].(map[string]any)["tools"].([]any)
	if len(httpTools) != 27 {
		t.Fatalf("HTTP write tools/list = %d, want 27", len(httpTools))
	}
	httpScan := decodeStructured(t, httpMCP.tool("parcelot_scan_actions", map[string]any{"action": "quick", "id": projectA.ID.String(), "confirm": true}))
	if httpScan["job"] == nil {
		t.Fatalf("HTTP scan quick missing job: %#v", httpScan)
	}
	httpRisk := decodeStructured(t, httpMCP.tool("parcelot_search_risk", map[string]any{"action": "fix_this_week", "limit": 5}))
	if !strings.Contains(fmt.Sprint(httpRisk["items"]), "lodash") {
		t.Fatalf("HTTP rank missing lodash: %#v", httpRisk)
	}
	httpPropose := decodeStructured(t, httpMCP.tool("parcelot_remediation_actions", map[string]any{"action": "queue_agent_task", "confirm": true, "id": projectA.ID.String(), "title": "HTTP MCP upgrade lodash", "objective": "Bump lodash to 4.17.21 in package-lock.json safely."}))
	if httpPropose["agent_task"] == nil {
		t.Fatalf("HTTP propose missing agent_task: %#v", httpPropose)
	}
	// Read-only HTTP MCP token exposes 20 tools and rejects writes.
	httpRO := newHTTPMCPClient(t, httpClient, ts.URL, readA)
	roList := httpRO.call("tools/list", map[string]any{})
	if got := len(roList["result"].(map[string]any)["tools"].([]any)); got != 20 {
		t.Fatalf("HTTP read-only tools/list = %d, want 20", got)
	}
	roWrite := httpRO.call("tools/call", map[string]any{"name": "parcelot_remediation_actions", "arguments": map[string]any{"action": "queue_agent_task", "confirm": true, "id": projectA.ID.String(), "title": "Blocked HTTP write", "objective": "Read-only token must not write through streamable HTTP."}})
	if roWrite["error"] == nil {
		t.Fatalf("HTTP read-only write should be rejected as unknown tool: %#v", roWrite)
	}
	// HTTP tenant B cannot read tenant A.
	httpB := newHTTPMCPClient(t, httpClient, ts.URL, writeB)
	httpCross := httpB.tool("parcelot_search_risk", map[string]any{"action": "project_findings", "id": projectA.ID.String()})
	if httpCross["isError"] != true || strings.Contains(fmt.Sprint(httpCross), "CVE-2026-9910") {
		t.Fatalf("HTTP cross-tenant read not denied: %#v", httpCross)
	}

	// --- Audit trail includes token identity and never stores the raw token. ---
	var auditCount int
	if err := st.Pool().QueryRow(ctx, `
		SELECT count(*) FROM audit_events
		WHERE org_id=$1 AND action='agent_task.queue'
		  AND metadata->'auth_token'->>'token_id'=$2
		  AND metadata->'auth_token'->>'token_name'='agent-e2e-write-a'
	`, ownerA.OrgID, writeAID).Scan(&auditCount); err != nil {
		t.Fatalf("query audit events: %v", err)
	}
	if auditCount < 2 {
		t.Fatalf("agent_task.queue audit events with token identity = %d, want at least CLI + MCP writes", auditCount)
	}
	var leaked int
	if err := st.Pool().QueryRow(ctx, `SELECT count(*) FROM audit_events WHERE org_id=$1 AND metadata::text LIKE '%'||$2||'%'`, ownerA.OrgID, writeA).Scan(&leaked); err != nil {
		t.Fatal(err)
	}
	if leaked != 0 {
		t.Fatalf("audit metadata leaked raw API token in %d rows", leaked)
	}
	var writeEventWithToken int
	if err := st.Pool().QueryRow(ctx, `
		SELECT count(*) FROM audit_events
		WHERE org_id=$1 AND action='api.write'
		  AND metadata->'auth_token'->>'token_id'=$2
	`, ownerA.OrgID, writeAID).Scan(&writeEventWithToken); err != nil {
		t.Fatal(err)
	}
	if writeEventWithToken < 3 {
		t.Fatalf("api.write audit events carrying token identity = %d, want all CLI/stdio/HTTP writes", writeEventWithToken)
	}
	// Tenant B cannot see tenant A audit events.
	var crossAudit int
	if err := st.Pool().QueryRow(ctx, `SELECT count(*) FROM audit_events WHERE org_id=$1 AND metadata::text LIKE '%agent-e2e-write-a%'`, ownerB.OrgID).Scan(&crossAudit); err != nil {
		t.Fatal(err)
	}
	if crossAudit != 0 {
		t.Fatalf("tenant B audit rows referenced tenant A token: %d", crossAudit)
	}
}
