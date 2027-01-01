package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"mime/multipart"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/dvorinka/parcelot/internal/agentsurface"
	"github.com/dvorinka/parcelot/internal/egress"
)

// Exit codes are stable for scripts: 0 ok, 1 generic, 2 usage/validation,
// 3 authentication/authorization, 4 not found, 5 confirmation required.
const (
	exitGeneric      = 1
	exitUsage        = 2
	exitAuth         = 3
	exitNotFound     = 4
	exitConfirmation = 5
)

type rawFlag struct {
	value  string
	set    bool
	isBool bool
}

func (r *rawFlag) String() string { return r.value }
func (r *rawFlag) Set(v string) error {
	r.value = v
	r.set = true
	return nil
}
func (r *rawFlag) IsBoolFlag() bool { return r.isBool }

type cliRequestResult struct {
	StatusCode  int
	ContentType string
	Body        []byte
	Headers     http.Header
}

func (c client) doRaw(ctx context.Context, method, path string, query url.Values, body []byte, contentType string, headers map[string]string, useAuth bool) (cliRequestResult, error) {
	httpClient := c.http
	if httpClient == nil {
		httpClient = egressHTTPClient()
	}
	endpoint := c.base + path
	if encoded := query.Encode(); encoded != "" {
		endpoint += "?" + encoded
	}
	var reader io.Reader
	if body != nil {
		reader = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, endpoint, reader)
	if err != nil {
		return cliRequestResult{}, &exitError{code: exitUsage, msg: "invalid request: " + err.Error()}
	}
	accept := "application/json, */*"
	req.Header.Set("Accept", accept)
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	req.Header.Set("User-Agent", "parcelot-cli")
	for key, value := range headers {
		req.Header.Set(key, value)
	}
	if useAuth {
		if c.token == "" {
			return cliRequestResult{}, &exitError{code: exitAuth, msg: fmt.Sprintf("no Parcelot API token configured; run `parcelot connect --url %s` or set PARCELOT_TOKEN", c.base)}
		}
		req.Header.Set("Authorization", "Bearer "+c.token)
	}
	resp, err := httpClient.Do(req)
	if err != nil {
		return cliRequestResult{}, &exitError{code: exitGeneric, msg: fmt.Sprintf("cannot reach Parcelot at %s: %v (check --url, profile, or run `parcelot doctor`)", c.base, err)}
	}
	defer func() { _ = resp.Body.Close() }()
	data, readErr := io.ReadAll(io.LimitReader(resp.Body, 64<<20))
	if readErr != nil {
		return cliRequestResult{}, &exitError{code: exitGeneric, msg: "read response: " + readErr.Error()}
	}
	return cliRequestResult{StatusCode: resp.StatusCode, ContentType: resp.Header.Get("Content-Type"), Body: data, Headers: resp.Header.Clone()}, nil
}

func apiErrorToCLI(base string, status int, body []byte) error {
	var envelope apiErrorEnvelope
	_ = json.Unmarshal(body, &envelope)
	code := envelope.Error.Code
	message := envelope.Error.Message
	if message == "" {
		message = strings.TrimSpace(string(body))
		if len(message) > 300 {
			message = message[:300] + "..."
		}
	}
	next := ""
	switch status {
	case http.StatusUnauthorized:
		next = fmt.Sprintf(" Run `parcelot connect --url %s` or set PARCELOT_TOKEN.", base)
		return &exitError{code: exitAuth, msg: fmt.Sprintf("HTTP %d (%s): %s.%s", status, code, message, next)}
	case http.StatusForbidden:
		next = " Check that the token carries the required scope (for example read, write, admin or agent:write)."
		return &exitError{code: exitAuth, msg: fmt.Sprintf("HTTP %d (%s): %s.%s", status, code, message, next)}
	case http.StatusNotFound:
		return &exitError{code: exitNotFound, msg: fmt.Sprintf("HTTP %d (%s): %s. Check the identifier with the matching list command.", status, code, message)}
	case http.StatusBadRequest, http.StatusUnprocessableEntity:
		return &exitError{code: exitUsage, msg: fmt.Sprintf("HTTP %d (%s): %s", status, code, message)}
	default:
		return &exitError{code: exitGeneric, msg: fmt.Sprintf("HTTP %d (%s): %s", status, code, message)}
	}
}

func encodeMultipart(req agentsurface.Request) ([]byte, string, error) {
	var buf bytes.Buffer
	writer := multipart.NewWriter(&buf)
	keys := make([]string, 0, len(req.Body)+len(req.BinaryFiles))
	for k := range req.Body {
		keys = append(keys, k)
	}
	for k := range req.BinaryFiles {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, key := range keys {
		if file, ok := req.BinaryFiles[key]; ok {
			part, err := writer.CreateFormFile(key, file.Filename)
			if err != nil {
				return nil, "", err
			}
			if _, err := part.Write(file.Data); err != nil {
				return nil, "", err
			}
			continue
		}
		value := req.Body[key]
		if text, ok := value.(string); ok {
			if err := writer.WriteField(key, text); err != nil {
				return nil, "", err
			}
			continue
		}
		raw, err := json.Marshal(value)
		if err != nil {
			return nil, "", err
		}
		if err := writer.WriteField(key, string(raw)); err != nil {
			return nil, "", err
		}
	}
	if err := writer.Close(); err != nil {
		return nil, "", err
	}
	return buf.Bytes(), writer.FormDataContentType(), nil
}

func executeOperationRequest(ctx context.Context, cl client, op agentsurface.Operation, req agentsurface.Request) (cliRequestResult, error) {
	var bodyBytes []byte
	contentType := ""
	if req.Method != http.MethodGet && req.Method != http.MethodHead && req.Method != http.MethodDelete {
		switch req.BodyType {
		case "multipart/form-data":
			encoded, ct, err := encodeMultipart(req)
			if err != nil {
				return cliRequestResult{}, &exitError{code: exitUsage, msg: "encode multipart request: " + err.Error()}
			}
			bodyBytes, contentType = encoded, ct
		case "application/x-www-form-urlencoded":
			values := url.Values{}
			for k, v := range req.Body {
				if text, ok := v.(string); ok {
					values.Set(k, text)
				} else {
					raw, _ := json.Marshal(v)
					values.Set(k, string(raw))
				}
			}
			bodyBytes = []byte(values.Encode())
			contentType = "application/x-www-form-urlencoded"
		default:
			if len(req.Body) > 0 || req.BodyType != "" {
				encoded, err := json.Marshal(req.Body)
				if err != nil {
					return cliRequestResult{}, &exitError{code: exitUsage, msg: "encode request body: " + err.Error()}
				}
				bodyBytes = encoded
				contentType = "application/json"
			}
		}
	}
	return cl.doRaw(ctx, req.Method, req.Path, req.Query, bodyBytes, contentType, req.Headers, true)
}

func previewRequest(req agentsurface.Request) map[string]any {
	preview := map[string]any{
		"dry_run": true,
		"method":  req.Method,
		"path":    req.Path,
	}
	if len(req.Query) > 0 {
		preview["query"] = req.Query
	}
	if len(req.Headers) > 0 {
		preview["headers"] = req.Headers
	}
	if req.BodyType == "multipart/form-data" {
		files := map[string]any{}
		for name, file := range req.BinaryFiles {
			files[name] = map[string]any{"filename": file.Filename, "size_bytes": len(file.Data)}
		}
		preview["multipart_fields"] = agentsurface.RedactPreviewValue(req.Body)
		preview["multipart_files"] = files
	} else if len(req.Body) > 0 {
		preview["body"] = agentsurface.RedactPreviewValue(req.Body)
	}
	return preview
}

// reorderOperationArgs moves flags ahead of positional path values because
// Go's flag package stops parsing at the first non-flag token.
func reorderOperationArgs(args []string, known map[string]*rawFlag) ([]string, []string, error) {
	var flags, positional []string
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if arg == "--" {
			positional = append(positional, args[i+1:]...)
			break
		}
		if !strings.HasPrefix(arg, "-") || arg == "-" {
			positional = append(positional, arg)
			continue
		}
		name := strings.TrimLeft(arg, "-")
		hasValue := strings.Contains(name, "=")
		if hasValue {
			name = strings.SplitN(name, "=", 2)[0]
		}
		rf, ok := known[name]
		if !ok {
			return nil, nil, fmt.Errorf("flag provided but not defined: -%s", name)
		}
		flags = append(flags, arg)
		if !hasValue && !rf.isBool {
			if i+1 >= len(args) {
				return nil, nil, fmt.Errorf("flag needs an argument: -%s", name)
			}
			i++
			flags = append(flags, args[i])
		}
	}
	return flags, positional, nil
}

func operationFlagName(name string) string {
	// --dry-run is a local preview. The API's dry_run field requests server validation.
	if name == "dry_run" {
		return name
	}
	return strings.ReplaceAll(name, "_", "-")
}

func runOperationCLI(op agentsurface.Operation, args []string) error {
	fs := flag.NewFlagSet("parcelot "+op.CLI, flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	flags := map[string]*rawFlag{}
	aliases := map[string]*rawFlag{}
	declare := func(name string, isBool bool, usage string) *rawFlag {
		if existing, ok := flags[name]; ok {
			return existing
		}
		rf := &rawFlag{isBool: isBool}
		flags[name] = rf
		fs.Var(rf, name, usage)
		if alias := operationFlagName(name); alias != name {
			aliases[alias] = rf
			fs.Var(rf, alias, "alias for --"+name)
		}
		return rf
	}
	for _, p := range op.Params {
		usage := p.Description
		if usage == "" {
			usage = p.In + " parameter"
		}
		if len(p.Enum) > 0 {
			usage += " (" + strings.Join(p.Enum, "|") + ")"
		}
		declare(p.Name, p.Type == "boolean", usage)
	}
	for _, f := range op.BodyFields {
		usage := f.Description
		if usage == "" {
			usage = "body field"
		}
		if f.Format == "binary" {
			usage += " (path to file)"
		}
		if len(f.Enum) > 0 {
			usage += " (" + strings.Join(f.Enum, "|") + ")"
		}
		declare(f.Name, f.Type == "boolean", usage)
	}
	bodyFlag := &rawFlag{}
	fs.Var(bodyFlag, "body", "JSON object merged into the request body (or raw payload for arbitrary JSON endpoints)")
	bodyFileFlag := &rawFlag{}
	fs.Var(bodyFileFlag, "body-file", "path to a JSON request body file or - for stdin")
	jsonOut := fs.Bool("json", false, "emit machine-readable JSON output with stable field names")
	dryRun := fs.Bool("dry-run", false, "print the request preview without sending it")
	yes := fs.Bool("yes", false, "confirm destructive operations")
	output := fs.String("output", "", "write raw response bytes to this file")
	watchFlag := fs.Bool("watch", false, "stream status updates until the scan or job reaches a terminal state")
	watchInterval := fs.Duration("watch-interval", time.Second, "poll interval for --watch")
	watchTimeout := fs.Duration("watch-timeout", 15*time.Minute, "maximum time for --watch")
	knownFlags := map[string]*rawFlag{}
	for name, rf := range flags {
		knownFlags[name] = rf
	}
	for alias, rf := range aliases {
		knownFlags[alias] = rf
	}
	builtinBool := map[string]bool{"json": true, "dry-run": true, "yes": true, "watch": true}
	for name := range builtinBool {
		knownFlags[name] = &rawFlag{isBool: true}
	}
	for _, name := range []string{"body", "body-file", "output", "watch-interval", "watch-timeout"} {
		knownFlags[name] = &rawFlag{}
	}
	flagArgs, positionalArgs, reorderErr := reorderOperationArgs(args, knownFlags)
	if reorderErr != nil {
		return &exitError{code: exitUsage, msg: reorderErr.Error()}
	}
	if err := fs.Parse(append(flagArgs, positionalArgs...)); err != nil {
		return &exitError{code: exitUsage, msg: err.Error()}
	}
	positionals := fs.Args()
	// Positional arguments fill missing required path parameters in path order.
	var pathParams []agentsurface.Param
	for _, p := range op.Params {
		if p.In == "path" {
			pathParams = append(pathParams, p)
		}
	}
	posIndex := 0
	for _, p := range pathParams {
		if f, ok := flags[p.Name]; ok && !f.set && posIndex < len(positionals) {
			f.value = positionals[posIndex]
			f.set = true
			posIndex++
		}
	}
	if posIndex < len(positionals) {
		return &exitError{code: exitUsage, msg: fmt.Sprintf("unexpected positional argument %q; usage: parcelot %s [path values] [flags]", positionals[posIndex], op.CLI)}
	}
	argValues := map[string]any{}
	for name, rf := range flags {
		if !rf.set {
			continue
		}
		argValues[name] = rf.value
	}
	// Read binary multipart file flags from disk.
	for _, f := range op.BodyFields {
		if op.BodyType == "multipart/form-data" && f.Format == "binary" {
			if rf, ok := flags[f.Name]; ok && rf.set {
				data, err := os.ReadFile(rf.value)
				if err != nil {
					return &exitError{code: exitUsage, msg: fmt.Sprintf("read --%s file %q: %v", f.Name, rf.value, err)}
				}
				argValues[f.Name] = data
			}
		}
	}
	if bodyFileFlag.set {
		var raw []byte
		var err error
		if bodyFileFlag.value == "-" {
			raw, err = io.ReadAll(io.LimitReader(os.Stdin, (1<<20)+1))
			if len(raw) > 1<<20 {
				return &exitError{code: exitUsage, msg: "--body-file - exceeds 1 MiB"}
			}
		} else {
			raw, err = os.ReadFile(bodyFileFlag.value)
		}
		if err != nil {
			return &exitError{code: exitUsage, msg: "read --body-file: " + err.Error()}
		}
		argValues["body"] = strings.TrimSpace(string(raw))
	}
	if bodyFlag.set {
		argValues["body"] = bodyFlag.value
	}
	req, err := agentsurface.BuildRequest(op, argValues)
	if err != nil {
		return &exitError{code: exitUsage, msg: err.Error() + fmt.Sprintf(" (see `parcelot %s --help`)", op.CLI)}
	}
	if *dryRun {
		printPrettyJSON(previewRequest(req))
		return nil
	}
	if op.IsDestructive() && !*yes {
		return &exitError{code: exitConfirmation, msg: fmt.Sprintf("refusing destructive operation `%s`: pass --yes to confirm or --dry-run to preview", op.CLI)}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	cl := resolveClient("", "", "")
	res, err := executeOperationRequest(ctx, cl, op, req)
	if err != nil {
		return err
	}
	if res.StatusCode < 200 || res.StatusCode >= 300 {
		return apiErrorToCLI(cl.base, res.StatusCode, res.Body)
	}
	// Raw downloads (SBOM, SARIF, VEX, artifact bytes, CSV) are written as-is.
	isJSON := strings.Contains(strings.ToLower(res.ContentType), "json") || (res.ContentType == "" && json.Valid(res.Body))
	if !isJSON || *output != "" {
		if *output != "" {
			if err := os.WriteFile(*output, res.Body, 0o600); err != nil {
				return &exitError{code: exitGeneric, msg: "write output: " + err.Error()}
			}
			fmt.Fprintf(os.Stderr, "Wrote %d bytes to %s\n", len(res.Body), *output)
			return nil
		}
		if _, err := os.Stdout.Write(res.Body); err != nil {
			return err
		}
		if len(res.Body) > 0 && res.Body[len(res.Body)-1] != '\n' {
			fmt.Println()
		}
		return nil
	}
	if *jsonOut {
		printPrettyJSONBytes(res.Body)
		return nil
	}
	printHumanOperationResult(op, res.Body)
	if *watchFlag {
		if op.OperationID != "getScanRequest" && op.OperationID != "getJob" {
			return &exitError{code: exitUsage, msg: "--watch is only supported for `scan get` and `job get`"}
		}
		return watchOperationCLI(ctx, op, req.Path, *watchInterval, *watchTimeout, *jsonOut)
	}
	return nil
}

func egressHTTPClient() *http.Client {
	return egress.WrapClient(&http.Client{Timeout: 30 * time.Second})
}

func printPrettyJSON(v any) {
	encoded, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		fmt.Println(v)
		return
	}
	fmt.Println(string(encoded))
}

func printPrettyJSONBytes(raw []byte) {
	var pretty bytes.Buffer
	if json.Indent(&pretty, raw, "", "  ") == nil {
		fmt.Println(pretty.String())
		return
	}
	fmt.Println(string(raw))
}

func printHumanOperationResult(op agentsurface.Operation, raw []byte) {
	var value any
	if err := json.Unmarshal(raw, &value); err != nil {
		fmt.Println(string(raw))
		return
	}
	object, ok := value.(map[string]any)
	if !ok {
		printPrettyJSON(value)
		return
	}
	listed := false
	for _, key := range []string{"projects", "scan_requests", "findings", "advisories", "packages", "jobs", "items", "events", "tokens", "members", "teams", "plans", "remediation_plans", "risk_acceptances", "agent_tasks", "update_requests", "campaigns", "connections", "sources", "sboms", "workspaces", "deliveries", "rules", "destinations", "sinks"} {
		rows, ok := object[key].([]any)
		if !ok {
			continue
		}
		fmt.Fprintf(os.Stderr, "%d %s\n", len(rows), key)
		w := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
		_, _ = fmt.Fprintln(w, "ID\tNAME\tSTATUS")
		for _, row := range rows {
			entry, _ := row.(map[string]any)
			_, _ = fmt.Fprintf(w, "%v\t%v\t%v\n", firstString(entry, "id", "package_name", "key", "path", "slug", "name"), firstString(entry, "name", "package_name", "repo_full_name", "subject", "key"), firstString(entry, "status", "phase", "severity", "action", "kind"))
		}
		_ = w.Flush()
		listed = true
		break
	}
	if listed {
		return
	}
	w := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
	keys := make([]string, 0, len(object))
	for k := range object {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, key := range keys {
		v := object[key]
		if _, isObj := v.(map[string]any); isObj {
			continue
		}
		if _, isArr := v.([]any); isArr {
			continue
		}
		_, _ = fmt.Fprintf(w, "%s\t%v\n", key, v)
	}
	_ = w.Flush()
	if strings.HasPrefix(op.CLI, "scan ") || strings.HasPrefix(op.CLI, "project ") {
		fmt.Println("(use --json for the full structured response)")
	} else {
		fmt.Println("(use --json for the full structured response)")
	}
}

func firstString(object map[string]any, keys ...string) string {
	for _, key := range keys {
		if object == nil {
			return ""
		}
		if value, ok := object[key]; ok && value != nil {
			text := fmt.Sprint(value)
			if len(text) > 48 {
				text = text[:48] + "..."
			}
			return text
		}
	}
	return ""
}

func terminalStatus(status string) bool {
	switch strings.ToLower(status) {
	case "succeeded", "failed", "cancelled", "canceled", "error", "skipped", "timed_out", "dead", "completed":
		return true
	}
	return false
}

func watchOperationCLI(ctx context.Context, op agentsurface.Operation, path string, interval, timeout time.Duration, jsonOut bool) error {
	deadline := time.Now().Add(timeout)
	if timeout <= 0 {
		deadline = time.Now().Add(15 * time.Minute)
	}
	cl := resolveClient("", "", "")
	last := ""
	for {
		reqCtx, cancel := context.WithDeadline(ctx, deadline)
		res, err := cl.doRaw(reqCtx, http.MethodGet, path, nil, nil, "", nil, true)
		cancel()
		if err != nil {
			return err
		}
		if res.StatusCode < 200 || res.StatusCode >= 300 {
			return apiErrorToCLI(cl.base, res.StatusCode, res.Body)
		}
		var object map[string]any
		if err := json.Unmarshal(res.Body, &object); err != nil {
			return err
		}
		var record map[string]any
		for _, key := range []string{"scan_request", "job"} {
			if inner, ok := object[key].(map[string]any); ok {
				record = inner
				break
			}
		}
		if record == nil {
			record = object
		}
		status := fmt.Sprint(record["status"])
		if jsonOut {
			line, _ := json.Marshal(record)
			fmt.Println(string(line))
		} else if status != last {
			fmt.Printf("%s\t%s\t%v\n", time.Now().UTC().Format(time.RFC3339), status, firstString(record, "id"))
		}
		last = status
		if terminalStatus(status) {
			if !jsonOut {
				fmt.Println("terminal status reached:", status)
			}
			return nil
		}
		if time.Now().After(deadline) {
			return &exitError{code: exitGeneric, msg: "watch timed out waiting for terminal status; last status: " + status}
		}
		select {
		case <-ctx.Done():
			return &exitError{code: exitGeneric, msg: "watch cancelled"}
		case <-time.After(interval):
		}
	}
}

func runCatalogCommand(noun string, args []string) error {
	if len(args) == 0 {
		verbs := agentsurface.CLINouns()[noun]
		fmt.Fprintf(os.Stderr, "usage: parcelot %s <%s> [flags]\n", noun, strings.Join(verbs, "|"))
		return &exitError{code: exitUsage, msg: "missing verb for " + noun}
	}
	verb := args[0]
	op, ok := agentsurface.LookupCLI(noun, verb)
	if !ok {
		suggestions := closeCLIVerbs(noun, verb)
		msg := fmt.Sprintf("unknown command %q %q", noun, verb)
		if len(suggestions) > 0 {
			msg += "; did you mean: " + strings.Join(suggestions, ", ")
		} else if verbs := agentsurface.CLINouns()[noun]; len(verbs) > 0 {
			msg += "; available verbs: " + strings.Join(verbs, ", ")
		}
		return &exitError{code: exitUsage, msg: msg}
	}
	return runOperationCLI(op, args[1:])
}

func closeCLIVerbs(noun, verb string) []string {
	var out []string
	for _, candidate := range agentsurface.CLINouns()[noun] {
		if strings.HasPrefix(candidate, verb) || strings.Contains(candidate, verb) {
			out = append(out, candidate)
		}
	}
	return out
}

func printOperationHelp(noun, verb string) bool {
	op, ok := agentsurface.LookupCLI(noun, verb)
	if !ok {
		return false
	}
	fmt.Printf("Usage: parcelot %s [flags]\n\nMethod: %s %s\n", op.CLI, op.Method, op.Path)
	if op.Description != "" {
		fmt.Println(op.Description)
	}
	fmt.Println("\nArguments:")
	for _, p := range append(append([]agentsurface.Param{}, op.Params...), op.BodyFields...) {
		required := ""
		if p.Required {
			required = " (required)"
		}
		kind := p.Type
		if p.Format != "" {
			kind += "," + p.Format
		}
		if p.Name == "dry_run" {
			p.Description = "send for server validation without saving (requires --yes)"
		}
		line := fmt.Sprintf("  --%s\t%s%s\t%s", operationFlagName(p.Name), kind, required, p.Description)
		if len(p.Enum) > 0 {
			line += " [" + strings.Join(p.Enum, "|") + "]"
		}
		fmt.Println(line)
	}
	fmt.Println("  --json\temit JSON")
	if op.Method != http.MethodGet && op.Method != http.MethodHead {
		fmt.Println("  --dry-run\tpreview without sending")
	}
	if op.IsDestructive() {
		fmt.Println("  --yes\tconfirm destructive operation")
	}
	fmt.Println("  --body\tJSON object merged into body")
	fmt.Println("  --output\twrite raw response bytes to file")
	return true
}

// runCompletion writes shell completion scripts for bash, zsh and fish.
func runCompletion(args []string) error {
	shell := "bash"
	if len(args) > 0 {
		shell = args[0]
	}
	top := []string{"login", "logout", "connect", "whoami", "doctor", "profile", "completion", "mcp", "ci", "airgap", "shield", "risk", "github-app", "version", "help"}
	nouns := agentsurface.CLINouns()
	nounNames := make([]string, 0, len(nouns))
	for n := range nouns {
		nounNames = append(nounNames, n)
	}
	sort.Strings(nounNames)
	switch shell {
	case "bash":
		fmt.Println("# bash completion for parcelot; source this file or place it in /etc/bash_completion.d/")
		fmt.Println("_parcelot_complete() {")
		fmt.Printf("  local cur=\"${COMP_WORDS[COMP_CWORD]}\" top=\"%s\" nouns=\"%s\"\n", strings.Join(append(top, nounNames...), " "), strings.Join(nounNames, " "))
		fmt.Println("  if [ \"$COMP_CWORD\" -eq 1 ]; then COMPREPLY=( $(compgen -W \"$top\" -- \"$cur\") ); return 0; fi")
		fmt.Println("  case \"${COMP_WORDS[1]}\" in")
		for _, noun := range nounNames {
			verbs := nouns[noun]
			_, _ = fmt.Fprintf(os.Stdout, "    %s) COMPREPLY=( $(compgen -W \"%s\" -- \"$cur\") ) ;;\n", noun, strings.Join(verbs, " "))
		}
		fmt.Println("  esac")
		fmt.Println("}")
		fmt.Println("complete -F _parcelot_complete parcelot")
	case "zsh":
		fmt.Println("#compdef parcelot")
		fmt.Printf("_parcelot() {\n  local -a nouns verbs\n  nouns=(%s)\n  if (( CURRENT == 2 )); then _alternative \"commands:command:(%s)\" \"nouns:noun:($nouns)\"; return; fi\n  case \"$words[2]\" in\n", strings.Join(nounNames, " "), strings.Join(append(top, nounNames...), " "))
		for _, noun := range nounNames {
			_, _ = fmt.Fprintf(os.Stdout, "    %s) _values 'verb' %s ;;\n", noun, strings.Join(nouns[noun], " "))
		}
		fmt.Println("  esac\n}\ncompdef _parcelot parcelot")
	case "fish":
		fmt.Println("# fish completion for parcelot")
		fmt.Printf("complete -c parcelot -n '__fish_use_subcommand' -a '%s'\n", strings.Join(append(top, nounNames...), " "))
		for _, noun := range nounNames {
			fmt.Printf("complete -c parcelot -n '__fish_seen_subcommand_from %s' -a '%s'\n", noun, strings.Join(nouns[noun], " "))
		}
	default:
		return &exitError{code: exitUsage, msg: "unsupported shell " + shell + " (supported: bash, zsh, fish)"}
	}
	return nil
}

func isTerminal(f *os.File) bool {
	info, err := f.Stat()
	if err != nil {
		return false
	}
	return info.Mode()&os.ModeCharDevice != 0
}

func readTokenFromStdin() (string, error) {
	raw, err := io.ReadAll(io.LimitReader(os.Stdin, 64*1024))
	if err != nil {
		return "", err
	}
	token := strings.TrimSpace(string(raw))
	if token == "" {
		return "", errors.New("stdin contained no token")
	}
	if strings.ContainsAny(token, " \t\r\n") {
		return "", errors.New("token read from stdin contains whitespace")
	}
	return token, nil
}

func writeFileAtomic(path string, data []byte, mode os.FileMode) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".parcelot-tmp-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer func() { _ = os.Remove(tmpName) }()
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Chmod(mode); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmpName, path)
}

var _ = strconv.Itoa
