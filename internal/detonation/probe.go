package detonation

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"net/url"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"syscall"
	"time"
)

const (
	maxExtractedFiles    = 5000
	maxExtractedBytes    = 128 << 20
	maxTraceBytesPerHook = 256 << 10
	maxHookSeconds       = 30
	maxSnapshotFiles     = 4000
	maxProcessEvents     = 256
	maxNetworkEvents     = 128
	maxFileEvents        = 300
	defaultHookPath      = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
)

// ProbeOptions describes one isolated detonation execution. Paths are absolute
// inside the sandbox.
type ProbeOptions struct {
	InputPath      string
	OutputPath     string
	WorkDir        string
	Ecosystem      string
	PackageName    string
	PackageVersion string
	NetworkPolicy  string
	AllowedEgress  []string
	Limits         Limits
}

type fileSnapshot struct {
	size int64
	mode fs.FileMode
	sha  string
}

var (
	envAssignmentPattern = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*=`)
	safeExecutable       = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._+-]{0,63}$`)
	shellKeywords        = map[string]bool{
		"for": true, "if": true, "then": true, "else": true, "elif": true, "fi": true,
		"do": true, "done": true, "while": true, "until": true, "case": true, "esac": true,
		"in": true, "function": true, "select": true, "time": true, "!": true, "{": true, "}": true,
	}
	networkTools = map[string]bool{
		"curl": true, "wget": true, "nc": true, "ncat": true, "netcat": true, "socat": true,
		"fetch": true, "aria2c": true, "lynx": true, "http": true, "bat": true,
	}
	fileTools = map[string]bool{
		"touch": true, "mkdir": true, "rm": true, "rmdir": true, "mv": true, "cp": true,
		"chmod": true, "chown": true, "ln": true, "tee": true, "dd": true, "install": true,
	}
	devTCPPattern = regexp.MustCompile(`/dev/tcp/([A-Za-z0-9.-]+)/`)
)

// RunProbe extracts a bounded package archive into the disposable work
// directory, executes package-declared install hooks under the sandboxed
// shell, collects structural process/file/network/syscall telemetry and writes
// the validated parcelot.detonation.v1 report.
func RunProbe(ctx context.Context, opts ProbeOptions) (Report, error) {
	opts.Ecosystem = NormalizeEcosystem(opts.Ecosystem)
	if err := ValidatePackageTarget(opts.Ecosystem, opts.PackageName, opts.PackageVersion); err != nil {
		return Report{}, err
	}
	if opts.NetworkPolicy == "" {
		opts.NetworkPolicy = NetworkPolicyNone
	}
	if opts.NetworkPolicy != NetworkPolicyNone && opts.NetworkPolicy != NetworkPolicyControlledEgress {
		return Report{}, fmt.Errorf("unsupported network policy %q", opts.NetworkPolicy)
	}
	if opts.Limits.MaxMemoryMiB == 0 && opts.Limits.MaxPIDs == 0 && opts.Limits.MaxCPUMillicores == 0 && opts.Limits.MaxDiskMiB == 0 && opts.Limits.TimeoutSeconds == 0 {
		opts.Limits = DefaultLimits()
	}
	if opts.Limits.TimeoutSeconds < 30 || opts.Limits.TimeoutSeconds > 7200 {
		return Report{}, errors.New("timeout_seconds must be between 30 and 7200")
	}
	if opts.NetworkPolicy == NetworkPolicyControlledEgress && len(opts.AllowedEgress) == 0 {
		return Report{}, errors.New("controlled-egress requires at least one allowed host")
	}
	cleanWorkDir := filepath.Clean(opts.WorkDir)
	if !filepath.IsAbs(cleanWorkDir) || strings.ContainsRune(cleanWorkDir, 0) {
		return Report{}, errors.New("detonation workdir must be an absolute NUL-free path")
	}
	if opts.OutputPath != "-" && (!filepath.IsAbs(opts.OutputPath) || strings.ContainsRune(opts.OutputPath, 0)) {
		return Report{}, errors.New("detonation output path must be absolute or '-' for stdout")
	}

	raw, err := readBoundedFile(opts.InputPath, MaxArchiveSize)
	if err != nil {
		return Report{}, fmt.Errorf("read package archive: %w", err)
	}
	archiveSum := sha256.Sum256(raw)
	report := Report{
		Schema:               ReportSchema,
		ProbeVersion:         ProbeVersion,
		Ecosystem:            opts.Ecosystem,
		PackageName:          strings.TrimSpace(opts.PackageName),
		PackageVersion:       strings.TrimSpace(opts.PackageVersion),
		ArchiveSHA256:        hex.EncodeToString(archiveSum[:]),
		Limits:               opts.Limits,
		NetworkPolicy:        opts.NetworkPolicy,
		AllowedEgress:        append([]string{}, opts.AllowedEgress...),
		BehavioralEvidence:   true,
		BlockAuthority:       false,
		BlockAuthorityReason: BehavioralEvidenceNote,
	}
	report.Normalize()

	pkgDir := filepath.Join(cleanWorkDir, "pkg")
	homeDir := filepath.Join(cleanWorkDir, "home")
	tmpDir := filepath.Join(cleanWorkDir, "tmp")
	for _, dir := range []string{pkgDir, homeDir, tmpDir} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return Report{}, fmt.Errorf("create detonation workdir: %w", err)
		}
	}
	if err := extractPackageArchive(raw, pkgDir); err != nil {
		return Report{}, err
	}
	packageRootAbs, packageRootRel, err := locatePackageRoot(pkgDir, opts.Ecosystem)
	if err != nil {
		return Report{}, err
	}
	report.PackageRoot = packageRootRel

	before, err := snapshotTree(packageRootAbs)
	if err != nil {
		return Report{}, err
	}
	report.SyscallTelemetry = collectSyscallTelemetry()

	hooks, warnings := detectHooks(pkgDir, packageRootAbs, opts.Ecosystem)
	report.Warnings = append(report.Warnings, warnings...)
	collector := newTelemetryCollector(opts.NetworkPolicy, opts.AllowedEgress)
	for _, hook := range hooks {
		hookResult := executeHook(ctx, hook, packageRootAbs, homeDir, tmpDir, opts, collector)
		report.Hooks = append(report.Hooks, hookResult)
	}
	report.ProcessEvents = collector.processEvents()
	report.NetworkEvents = collector.networkEvents()
	report.FileEvents = append(report.FileEvents, collector.fileEvents()...)
	after, err := snapshotTree(packageRootAbs)
	if err != nil {
		return Report{}, err
	}
	diffEvents, truncated := diffSnapshots(before, after)
	report.FileEvents = append(report.FileEvents, diffEvents...)
	if len(report.FileEvents) > maxFileEvents {
		report.FileEvents = report.FileEvents[:maxFileEvents]
		truncated = true
	}
	report.Truncated = report.Truncated || truncated || collector.truncated()
	report.Normalize()
	if err := report.Validate(); err != nil {
		return Report{}, err
	}
	encoded, err := json.Marshal(report)
	if err != nil {
		return Report{}, err
	}
	if len(encoded) > MaxReportBytes {
		return Report{}, errors.New("detonation report exceeds byte limit")
	}
	if opts.OutputPath == "-" {
		if _, err := os.Stdout.Write(encoded); err != nil {
			return Report{}, fmt.Errorf("write detonation report to stdout: %w", err)
		}
		return report, nil
	}
	if err := os.MkdirAll(filepath.Dir(opts.OutputPath), 0o700); err != nil {
		return Report{}, err
	}
	if err := os.WriteFile(opts.OutputPath, encoded, 0o600); err != nil {
		return Report{}, fmt.Errorf("write detonation report: %w", err)
	}
	return report, nil
}

func readBoundedFile(name string, max int64) ([]byte, error) {
	info, err := os.Stat(name)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, errors.New("input is not a regular file")
	}
	if info.Size() <= 0 || info.Size() > max {
		return nil, fmt.Errorf("input size %d is outside 1..%d bytes", info.Size(), max)
	}
	file, err := os.Open(name)
	if err != nil {
		return nil, err
	}
	defer func() { _ = file.Close() }()
	data, err := io.ReadAll(io.LimitReader(file, max+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > max {
		return nil, errors.New("input exceeds byte limit")
	}
	return data, nil
}

func safeArchivePath(name string) (string, bool) {
	name = strings.ReplaceAll(name, "\\", "/")
	if name == "" || strings.HasPrefix(name, "/") || strings.ContainsRune(name, 0) {
		return "", false
	}
	cleaned := path.Clean(name)
	if cleaned == "." || cleaned == ".." || strings.HasPrefix(cleaned, "../") {
		return "", false
	}
	for _, part := range strings.Split(cleaned, "/") {
		if part == "" || part == "." || part == ".." {
			return "", false
		}
	}
	return cleaned, true
}

func extractPackageArchive(raw []byte, dest string) error {
	total := int64(0)
	count := 0
	seen := map[string]bool{}
	writeEntry := func(name string, mode fs.FileMode, data []byte) error {
		rel, ok := safeArchivePath(name)
		if !ok {
			return fmt.Errorf("package archive entry %q has an unsafe path", name)
		}
		if seen[rel] {
			return fmt.Errorf("package archive contains duplicate path %q", rel)
		}
		seen[rel] = true
		if count >= maxExtractedFiles || total+int64(len(data)) > maxExtractedBytes {
			return errors.New("package archive exceeds extraction bounds")
		}
		target := filepath.Join(dest, filepath.FromSlash(rel))
		root := filepath.Clean(dest) + string(os.PathSeparator)
		if !strings.HasPrefix(filepath.Clean(target), root) {
			return fmt.Errorf("package archive entry %q escapes workspace", rel)
		}
		if err := os.MkdirAll(filepath.Dir(target), 0o700); err != nil {
			return err
		}
		cleanMode := fs.FileMode(0o644)
		if mode&0o111 != 0 {
			cleanMode = 0o755
		}
		if err := os.WriteFile(target, data, cleanMode); err != nil {
			return err
		}
		total += int64(len(data))
		count++
		return nil
	}
	switch {
	case len(raw) >= 4 && raw[0] == 'P' && raw[1] == 'K':
		zr, err := zip.NewReader(bytes.NewReader(raw), int64(len(raw)))
		if err != nil {
			return fmt.Errorf("open package zip archive: %w", err)
		}
		if len(zr.File) == 0 || len(zr.File) > maxExtractedFiles {
			return fmt.Errorf("package archive must contain 1..%d files", maxExtractedFiles)
		}
		for _, entry := range zr.File {
			if entry.FileInfo().IsDir() {
				continue
			}
			if !entry.Mode().IsRegular() {
				return fmt.Errorf("package archive entry %q is not a regular file", entry.Name)
			}
			if entry.UncompressedSize64 > maxExtractedBytes {
				return errors.New("package archive entry exceeds size limit")
			}
			rc, err := entry.Open()
			if err != nil {
				return err
			}
			data, readErr := io.ReadAll(io.LimitReader(rc, maxExtractedBytes+1))
			_ = rc.Close()
			if readErr != nil || len(data) > maxExtractedBytes {
				return errors.New("package archive entry could not be read safely")
			}
			if err := writeEntry(entry.Name, entry.Mode(), data); err != nil {
				return err
			}
		}
	case len(raw) >= 2 && raw[0] == 0x1f && raw[1] == 0x8b:
		gz, err := gzip.NewReader(bytes.NewReader(raw))
		if err != nil {
			return fmt.Errorf("open package tar.gz archive: %w", err)
		}
		defer func() { _ = gz.Close() }()
		tr := tar.NewReader(gz)
		for {
			hdr, err := tr.Next()
			if err == io.EOF {
				break
			}
			if err != nil {
				return fmt.Errorf("read package tar.gz archive: %w", err)
			}
			if hdr.Typeflag == tar.TypeDir {
				continue
			}
			if hdr.Typeflag != tar.TypeReg {
				return fmt.Errorf("package archive entry %q is not a regular file", hdr.Name)
			}
			if hdr.Size < 0 || hdr.Size > maxExtractedBytes || total+hdr.Size > maxExtractedBytes || count >= maxExtractedFiles {
				return errors.New("package archive exceeds entry or byte limit")
			}
			data, err := io.ReadAll(io.LimitReader(tr, hdr.Size+1))
			if err != nil || int64(len(data)) != hdr.Size {
				return errors.New("package archive entry could not be read safely")
			}
			if err := writeEntry(hdr.Name, fs.FileMode(hdr.Mode), data); err != nil {
				return err
			}
		}
	default:
		return errors.New("unsupported package archive format (expected zip or tar.gz)")
	}
	if count == 0 {
		return errors.New("package archive contains no regular files")
	}
	return nil
}

func locatePackageRoot(pkgDir, ecosystem string) (string, string, error) {
	roots := []string{}
	err := filepath.WalkDir(pkgDir, func(current string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d.IsDir() {
			return nil
		}
		rel, err := filepath.Rel(pkgDir, current)
		if err != nil {
			return err
		}
		rel = filepath.ToSlash(rel)
		base := strings.ToLower(path.Base(rel))
		candidate := false
		switch ecosystem {
		case "npm":
			candidate = base == "package.json"
		case "pypi":
			candidate = base == "setup.py" || base == "pyproject.toml"
		default:
			candidate = base == "package.json" || base == "setup.py"
		}
		if candidate {
			root := path.Dir(rel)
			if root == "." {
				root = ""
			}
			roots = append(roots, root)
		}
		return nil
	})
	if err != nil {
		return "", "", err
	}
	sort.Slice(roots, func(i, j int) bool {
		depthI := strings.Count(roots[i], "/")
		depthJ := strings.Count(roots[j], "/")
		if roots[i] == "" {
			depthI = -1
		}
		if roots[j] == "" {
			depthJ = -1
		}
		if depthI != depthJ {
			return depthI < depthJ
		}
		return roots[i] < roots[j]
	})
	root := pkgDir
	relRoot := ""
	if len(roots) > 0 {
		relRoot = roots[0]
		if relRoot != "" {
			root = filepath.Join(pkgDir, filepath.FromSlash(relRoot))
		}
	}
	info, err := os.Stat(root)
	if err != nil || !info.IsDir() {
		return "", "", fmt.Errorf("package root %q was not extracted", relRoot)
	}
	return root, relRoot, nil
}

type hookSpec struct {
	name         string
	script       string
	scriptSHA256 string
}

func detectHooks(pkgDir, packageRoot, ecosystem string) ([]hookSpec, []string) {
	warnings := []string{}
	switch ecosystem {
	case "npm":
		manifestPath := filepath.Join(packageRoot, "package.json")
		data, err := os.ReadFile(manifestPath)
		if errors.Is(err, os.ErrNotExist) {
			return nil, []string{"npm package archive has no package.json; no install hooks were declared"}
		}
		if err != nil {
			return nil, []string{"npm package.json could not be read"}
		}
		var manifest struct {
			Scripts map[string]string `json:"scripts"`
		}
		if err := json.Unmarshal(data, &manifest); err != nil {
			return nil, []string{"npm package.json is not valid JSON; no install hooks were executed"}
		}
		order := []string{"preinstall", "install", "postinstall"}
		hooks := []hookSpec{}
		for _, name := range order {
			script := strings.TrimSpace(manifest.Scripts[name])
			if script == "" {
				continue
			}
			sum := sha256.Sum256([]byte(script))
			hooks = append(hooks, hookSpec{name: name, script: script, scriptSHA256: hex.EncodeToString(sum[:])})
		}
		if len(hooks) == 0 {
			warnings = append(warnings, "npm package declares no preinstall/install/postinstall lifecycle hooks")
		}
		return hooks, warnings
	case "pypi":
		setupPath := filepath.Join(packageRoot, "setup.py")
		if data, err := os.ReadFile(setupPath); err == nil {
			sum := sha256.Sum256(data)
			script := `python3 setup.py install --prefix "$HOME/../py-install" --no-build-isolation`
			return []hookSpec{{name: "setup.py-install", script: script, scriptSHA256: hex.EncodeToString(sum[:])}}, warnings
		}
		if _, err := os.Stat(filepath.Join(packageRoot, "pyproject.toml")); err == nil {
			warnings = append(warnings, "pypi archive has pyproject.toml but no setup.py install hook; no executable hook was declared")
			return nil, warnings
		}
		return nil, []string{"pypi package archive has no setup.py; no install hook was declared"}
	default:
		warnings = append(warnings, fmt.Sprintf("ecosystem %s archive has no executable install/import hook in detonation wave 1; only package metadata was inspected", ecosystem))
		return nil, warnings
	}
}

func hookEnvironment(homeDir, tmpDir, hookName, packageName, packageVersion, workDir string) []string {
	env := []string{
		"HOME=" + homeDir,
		"TMPDIR=" + tmpDir,
		"PATH=" + defaultHookPath,
		"LANG=C",
		"npm_lifecycle_event=" + hookName,
		"npm_package_name=" + packageName,
		"npm_package_version=" + packageVersion,
		"INIT_CWD=" + workDir,
	}
	// Only non-secret runtime variables are forwarded into package hook code.
	for _, key := range []string{"SSL_CERT_FILE", "HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy", "NO_PROXY", "no_proxy"} {
		if value := strings.TrimSpace(os.Getenv(key)); value != "" && !strings.ContainsAny(value, "\r\n\x00") && len(value) <= 1024 {
			env = append(env, key+"="+value)
		}
	}
	return env
}

func executeHook(parent context.Context, hook hookSpec, packageRoot, homeDir, tmpDir string, opts ProbeOptions, collector *telemetryCollector) HookRun {
	result := HookRun{Name: hook.name, ScriptSHA256: hook.scriptSHA256}
	timeout := maxHookSeconds
	if opts.Limits.TimeoutSeconds > 0 && opts.Limits.TimeoutSeconds < timeout {
		timeout = opts.Limits.TimeoutSeconds
	}
	hookCtx, cancel := context.WithTimeout(parent, time.Duration(timeout)*time.Second)
	defer cancel()
	cmd := exec.CommandContext(hookCtx, "/bin/sh", "-euxc", hook.script)
	cmd.Dir = packageRoot
	cmd.Env = hookEnvironment(homeDir, tmpDir, hook.name, opts.PackageName, opts.PackageVersion, filepath.Dir(packageRoot))
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	stdout := &countingDiscard{limit: maxTraceBytesPerHook}
	stderr := &traceWriter{limit: maxTraceBytesPerHook, onLine: collector.observeLine(hook.name)}
	cmd.Stdout = stdout
	cmd.Stderr = stderr
	cmd.Cancel = func() error {
		if cmd.Process != nil {
			_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
			return cmd.Process.Kill()
		}
		return nil
	}
	started := time.Now()
	err := cmd.Run()
	result.DurationMS = time.Since(started).Milliseconds()
	result.StdoutBytes = int(stdout.total)
	result.StderrBytes = int(stderr.total)
	if stderr.truncated {
		collector.markTruncated()
	}
	if hookCtx.Err() == context.DeadlineExceeded {
		result.TimedOut = true
		result.ExitCode = -1
		result.Error = "hook exceeded timeout"
		return result
	}
	if err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			result.ExitCode = exitErr.ExitCode()
		} else {
			result.ExitCode = -1
			result.Error = "hook execution failed"
		}
	}
	return result
}

type countingDiscard struct {
	limit     int64
	total     int64
	truncated bool
}

func (w *countingDiscard) Write(p []byte) (int, error) {
	n := len(p)
	if w.total < w.limit {
		remaining := w.limit - w.total
		if int64(n) > remaining {
			w.truncated = true
		}
	}
	w.total += int64(n)
	return n, nil
}

type traceWriter struct {
	limit     int64
	total     int64
	buffered  int64
	line      strings.Builder
	onLine    func(string)
	truncated bool
}

func (w *traceWriter) Write(p []byte) (int, error) {
	n := len(p)
	w.total += int64(n)
	if w.buffered >= w.limit {
		w.truncated = true
		return n, nil
	}
	for _, b := range p {
		if w.buffered >= w.limit {
			w.truncated = true
			break
		}
		w.buffered++
		if b == '\n' {
			if w.line.Len() > 0 {
				w.onLine(w.line.String())
				w.line.Reset()
			}
			continue
		}
		if w.line.Len() < 4096 {
			w.line.WriteByte(b)
		}
	}
	return n, nil
}

type telemetryCollector struct {
	networkPolicy string
	allowed       map[string]bool
	procs         map[string]int
	procOrder     []string
	networkSeen   map[string]bool
	networks      []NetworkEvent
	fileSeen      map[string]bool
	files         []FileEvent
	trunc         bool
}

func newTelemetryCollector(policy string, allowedEgress []string) *telemetryCollector {
	allowed := map[string]bool{}
	for _, host := range allowedEgress {
		allowed[NormalizeHostname(host)] = true
	}
	return &telemetryCollector{
		networkPolicy: policy,
		allowed:       allowed,
		procs:         map[string]int{},
		networkSeen:   map[string]bool{},
		fileSeen:      map[string]bool{},
	}
}

func (c *telemetryCollector) markTruncated()  { c.trunc = true }
func (c *telemetryCollector) truncated() bool { return c.trunc }

func (c *telemetryCollector) observeLine(hook string) func(string) {
	return func(rawLine string) {
		line := strings.TrimRight(rawLine, "\r")
		if !strings.HasPrefix(line, "+") {
			return
		}
		trimmed := strings.TrimPrefix(strings.TrimLeft(line, "+"), " ")
		tokens := strings.Fields(trimmed)
		if len(tokens) == 0 {
			return
		}
		index := 0
		for index < len(tokens) && envAssignmentPattern.MatchString(tokens[index]) {
			index++
		}
		if index >= len(tokens) {
			return
		}
		executable := sanitizeExecutable(tokens[index])
		if executable == "" || shellKeywords[executable] {
			return
		}
		key := hook + "\x00" + executable
		if _, ok := c.procs[key]; !ok && len(c.procOrder) < maxProcessEvents {
			c.procOrder = append(c.procOrder, key)
		}
		if _, ok := c.procs[key]; ok || len(c.procs) < maxProcessEvents {
			c.procs[key]++
		} else {
			c.trunc = true
		}
		rest := tokens[index+1:]
		if networkTools[executable] {
			c.observeNetwork(hook, executable, rest, trimmed)
		}
		if fileTools[executable] || strings.Contains(line, ">") {
			c.observeFilePaths(hook, rest, trimmed)
		}
	}
}

func sanitizeExecutable(token string) string {
	token = strings.Trim(token, `"'`)
	if token == "" {
		return ""
	}
	if strings.ContainsAny(token, ";&|(){}$*?[") {
		return ""
	}
	if strings.Contains(token, "/") {
		token = path.Base(token)
	}
	if !safeExecutable.MatchString(token) {
		return ""
	}
	return token
}

func (c *telemetryCollector) observeNetwork(hook, tool string, rest []string, fullLine string) {
	host := ""
	candidates := append([]string{}, rest...)
	if matches := devTCPPattern.FindStringSubmatch(fullLine); len(matches) == 2 {
		candidates = append([]string{matches[1]}, candidates...)
	}
	for _, token := range candidates {
		clean := strings.Trim(token, `"'(),;`)
		if strings.HasPrefix(clean, "http://") || strings.HasPrefix(clean, "https://") {
			if parsed, err := url.Parse(clean); err == nil {
				host = NormalizeHostname(parsed.Hostname())
				break
			}
		}
		if host == "" && ValidHostname(clean) && !strings.HasPrefix(clean, "-") && strings.Contains(clean, ".") {
			host = NormalizeHostname(clean)
			break
		}
	}
	key := hook + "\x00" + tool + "\x00" + host
	if c.networkSeen[key] || len(c.networks) >= maxNetworkEvents {
		if len(c.networks) >= maxNetworkEvents {
			c.trunc = true
		}
		return
	}
	c.networkSeen[key] = true
	event := NetworkEvent{Hook: hook, Tool: tool, TargetHost: host, NetworkPolicy: c.networkPolicy}
	switch c.networkPolicy {
	case NetworkPolicyControlledEgress:
		if host != "" && c.allowed[host] {
			event.Allowed = true
			event.Blocked = false
			event.PolicyAction = "allowlist_allowed"
		} else {
			event.Allowed = false
			event.Blocked = true
			event.PolicyAction = "allowlist_denied"
		}
	default:
		event.Allowed = false
		event.Blocked = true
		event.PolicyAction = "blocked_by_network_namespace"
	}
	c.networks = append(c.networks, event)
}

func (c *telemetryCollector) observeFilePaths(hook string, rest []string, fullLine string) {
	tokens := append([]string{}, rest...)
	tokens = append(tokens, strings.FieldsFunc(fullLine, func(r rune) bool { return r == ' ' || r == '\t' || r == ';' })...)
	for _, raw := range tokens {
		token := strings.Trim(raw, `"'(),;`)
		for strings.HasPrefix(token, ">") {
			token = strings.TrimPrefix(token, ">")
		}
		if !strings.HasPrefix(token, "/") || strings.HasPrefix(token, "/dev/") {
			continue
		}
		if len(token) > 512 || strings.ContainsAny(token, "\x00\r\n") {
			continue
		}
		action := "outside_workspace_attempt"
		if strings.HasPrefix(token, "/work/") && !strings.Contains(token, "/../") {
			action = "outside_package_root"
		}
		key := hook + "\x00" + action + "\x00" + token
		if c.fileSeen[key] || len(c.files) >= maxFileEvents {
			if len(c.files) >= maxFileEvents {
				c.trunc = true
			}
			continue
		}
		c.fileSeen[key] = true
		c.files = append(c.files, FileEvent{Hook: hook, Path: token, Action: action})
	}
}

func (c *telemetryCollector) processEvents() []ProcessEvent {
	out := make([]ProcessEvent, 0, len(c.procOrder))
	for _, key := range c.procOrder {
		parts := strings.SplitN(key, "\x00", 2)
		out = append(out, ProcessEvent{Hook: parts[0], Executable: parts[1], Count: c.procs[key]})
	}
	return out
}

func (c *telemetryCollector) networkEvents() []NetworkEvent {
	return append([]NetworkEvent{}, c.networks...)
}

func (c *telemetryCollector) fileEvents() []FileEvent {
	return append([]FileEvent{}, c.files...)
}

func snapshotTree(root string) (map[string]fileSnapshot, error) {
	out := map[string]fileSnapshot{}
	count := 0
	err := filepath.WalkDir(root, func(current string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d.IsDir() {
			return nil
		}
		if count >= maxSnapshotFiles {
			return nil
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		if !info.Mode().IsRegular() {
			return nil
		}
		rel, err := filepath.Rel(root, current)
		if err != nil {
			return err
		}
		hash, err := fileSHA256(current, info.Size())
		if err != nil {
			return err
		}
		out[filepath.ToSlash(rel)] = fileSnapshot{size: info.Size(), mode: info.Mode().Perm(), sha: hash}
		count++
		return nil
	})
	return out, err
}

func fileSHA256(name string, size int64) (string, error) {
	if size > MaxArchiveSize {
		return "", nil
	}
	file, err := os.Open(name)
	if err != nil {
		return "", err
	}
	defer func() { _ = file.Close() }()
	hasher := sha256.New()
	if _, err := io.Copy(hasher, io.LimitReader(file, MaxArchiveSize+1)); err != nil {
		return "", err
	}
	return hex.EncodeToString(hasher.Sum(nil)), nil
}

func diffSnapshots(before, after map[string]fileSnapshot) ([]FileEvent, bool) {
	events := []FileEvent{}
	paths := map[string]bool{}
	for name := range before {
		paths[name] = true
	}
	for name := range after {
		paths[name] = true
	}
	sorted := make([]string, 0, len(paths))
	for name := range paths {
		sorted = append(sorted, name)
	}
	sort.Strings(sorted)
	truncated := false
	for _, name := range sorted {
		old, hadOld := before[name]
		current, hasCurrent := after[name]
		switch {
		case !hadOld && hasCurrent:
			events = append(events, FileEvent{Path: name, Action: "created", SizeBytes: current.size, SHA256: current.sha})
		case hadOld && !hasCurrent:
			events = append(events, FileEvent{Path: name, Action: "deleted", SizeBytes: old.size, SHA256: old.sha})
		case hadOld && hasCurrent && (old.sha != current.sha || old.size != current.size):
			events = append(events, FileEvent{Path: name, Action: "modified", SizeBytes: current.size, SHA256: current.sha})
		}
		if len(events) >= maxFileEvents {
			truncated = true
			break
		}
	}
	return events, truncated
}

// RunCLI is the `parcelot-scan-worker detonation-probe` entrypoint. It is
// invoked only as the sandboxed engine, never by parcelot-api.
func RunCLI(args []string) error {
	flags := flag.NewFlagSet("detonation-probe", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	showVersion := flags.Bool("version", false, "print probe version")
	input := flags.String("input", "", "package archive path")
	output := flags.String("output", "", "report output path")
	workDir := flags.String("workdir", "", "disposable work directory")
	ecosystem := flags.String("ecosystem", "", "package ecosystem")
	packageName := flags.String("package", "", "package name")
	packageVersion := flags.String("version-package", "", "package version")
	networkPolicy := flags.String("network-policy", NetworkPolicyNone, "network policy")
	allowedEgress := flags.String("allowed-egress", "", "comma-separated allowed egress hosts")
	maxMemory := flags.Int("max-memory-mib", 0, "memory limit")
	maxPIDs := flags.Int("max-pids", 0, "pids limit")
	maxCPU := flags.Int("max-cpu-millicores", 0, "cpu limit")
	maxDisk := flags.Int("max-disk-mib", 0, "disk limit")
	timeoutSeconds := flags.Int("timeout-seconds", 0, "timeout limit")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if *showVersion {
		fmt.Printf("parcelot-detonation %s\n", ProbeVersion)
		return nil
	}
	if strings.TrimSpace(*input) == "" || strings.TrimSpace(*output) == "" || strings.TrimSpace(*workDir) == "" {
		return errors.New("detonation probe requires --input, --output and --workdir")
	}
	hosts := []string{}
	for _, host := range strings.Split(*allowedEgress, ",") {
		host = strings.TrimSpace(host)
		if host != "" {
			hosts = append(hosts, host)
		}
	}
	limits := Limits{MaxMemoryMiB: *maxMemory, MaxPIDs: *maxPIDs, MaxCPUMillicores: *maxCPU, MaxDiskMiB: *maxDisk, TimeoutSeconds: *timeoutSeconds}
	_, err := RunProbe(context.Background(), ProbeOptions{
		InputPath: *input, OutputPath: *output, WorkDir: *workDir,
		Ecosystem: *ecosystem, PackageName: *packageName, PackageVersion: *packageVersion,
		NetworkPolicy: *networkPolicy, AllowedEgress: hosts, Limits: limits,
	})
	return err
}
