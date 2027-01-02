package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/dvorinka/parcelot/internal/aarts"
)

const guardManifestName = ".parcelot-guard-manifest.json"

type guardManifest struct {
	Host        string            `json:"host"`
	InstalledAt time.Time         `json:"installed_at"`
	Files       map[string]string `json:"files"` // relative filename -> sha256 hex
}

func runAgentGuard(args []string) error {
	if len(args) == 0 {
		return &exitError{code: exitUsage, msg: "usage: parcelot agent-guard <evaluate|install|uninstall|verify> [flags]"}
	}
	sub, rest := args[0], args[1:]
	switch sub {
	case "evaluate":
		return runAgentGuardEvaluate(rest)
	case "install":
		return runAgentGuardInstall(rest)
	case "uninstall":
		return runAgentGuardUninstall(rest)
	case "verify":
		return runAgentGuardVerify(rest)
	default:
		return &exitError{code: exitUsage, msg: fmt.Sprintf("unknown agent-guard subcommand %q", sub)}
	}
}

func runAgentGuardEvaluate(args []string) error {
	fs := flag.NewFlagSet("agent-guard evaluate", flag.ContinueOnError)
	eventFile := fs.String("event-file", "-", "path to AARTS event JSON file or - for stdin")
	policyFile := fs.String("policy-file", "", "optional policy JSON file")
	profile := fs.String("profile", aarts.ProfileDev, "policy profile (dev|ci|enterprise)")
	if err := fs.Parse(args); err != nil {
		return &exitError{code: exitUsage, msg: err.Error()}
	}
	var raw []byte
	var err error
	if *eventFile == "-" || *eventFile == "" {
		raw, err = io.ReadAll(io.LimitReader(os.Stdin, 1<<20))
	} else {
		raw, err = os.ReadFile(*eventFile)
	}
	if err != nil {
		return fmt.Errorf("read event: %w", err)
	}
	var ev aarts.Event
	if err := json.Unmarshal(raw, &ev); err != nil {
		return fmt.Errorf("decode event JSON: %w", err)
	}
	pol := aarts.DefaultPolicy(*profile)
	if strings.TrimSpace(*policyFile) != "" {
		pRaw, err := os.ReadFile(*policyFile)
		if err != nil {
			return fmt.Errorf("read policy: %w", err)
		}
		if err := json.Unmarshal(pRaw, &pol); err != nil {
			return fmt.Errorf("decode policy JSON: %w", err)
		}
	}
	verdict := aarts.Evaluate(ev, pol, time.Now().UTC())
	enc, _ := json.MarshalIndent(verdict, "", "  ")
	fmt.Println(string(enc))
	switch verdict.Decision {
	case aarts.DecisionDeny:
		return &exitError{code: 2, msg: verdict.Explanation}
	case aarts.DecisionAsk:
		return &exitError{code: 3, msg: verdict.Explanation}
	default:
		return nil
	}
}

func validateGuardHost(host string) (string, error) {
	h := strings.ToLower(strings.TrimSpace(host))
	switch h {
	case "claude-code", "codex", "cursor", "opencode", "mcp":
		return h, nil
	default:
		return "", &exitError{code: exitUsage, msg: "host must be claude-code, codex, cursor, opencode, or mcp"}
	}
}

func sha256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func runAgentGuardInstall(args []string) error {
	fs := flag.NewFlagSet("agent-guard install", flag.ContinueOnError)
	host := fs.String("host", "", "agent host (claude-code|codex|cursor|opencode|mcp)")
	dir := fs.String("dir", ".", "target directory for hook shim and tamper manifest")
	profile := fs.String("profile", aarts.ProfileEnterprise, "default profile embedded in hook shim")
	if err := fs.Parse(args); err != nil {
		return &exitError{code: exitUsage, msg: err.Error()}
	}
	h, err := validateGuardHost(*host)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(*dir, 0o750); err != nil {
		return err
	}
	hookName := fmt.Sprintf("parcelot-agent-guard-%s.sh", h)
	hookContent := fmt.Sprintf("#!/usr/bin/env bash\nset -euo pipefail\n# Parcelot AARTS v0.1 hook shim for %s\nexec parcelot agent-guard evaluate --profile %s --event-file -\n", h, *profile)
	hookPath := filepath.Join(*dir, hookName)
	if err := os.WriteFile(hookPath, []byte(hookContent), 0o700); err != nil {
		return err
	}
	manifest := guardManifest{
		Host:        h,
		InstalledAt: time.Now().UTC(),
		Files:       map[string]string{hookName: sha256Hex([]byte(hookContent))},
	}
	raw, _ := json.MarshalIndent(manifest, "", "  ")
	manifestPath := filepath.Join(*dir, guardManifestName)
	if err := os.WriteFile(manifestPath, raw, 0o600); err != nil {
		return err
	}
	fmt.Printf("installed %s hook shim and tamper manifest in %s\n", h, *dir)
	return nil
}

func runAgentGuardVerify(args []string) error {
	fs := flag.NewFlagSet("agent-guard verify", flag.ContinueOnError)
	dir := fs.String("dir", ".", "directory containing installed hook shim and tamper manifest")
	if err := fs.Parse(args); err != nil {
		return &exitError{code: exitUsage, msg: err.Error()}
	}
	raw, err := os.ReadFile(filepath.Join(*dir, guardManifestName))
	if err != nil {
		return &exitError{code: 2, msg: fmt.Sprintf("guard tamper manifest missing: %v", err)}
	}
	var manifest guardManifest
	if err := json.Unmarshal(raw, &manifest); err != nil {
		return &exitError{code: 2, msg: fmt.Sprintf("guard tamper manifest invalid: %v", err)}
	}
	for name, want := range manifest.Files {
		data, err := os.ReadFile(filepath.Join(*dir, name))
		if err != nil {
			return &exitError{code: 2, msg: fmt.Sprintf("guard hook %s missing or unreadable (tampered)", name)}
		}
		if got := sha256Hex(data); got != want {
			return &exitError{code: 2, msg: fmt.Sprintf("guard hook %s digest mismatch (tampered)", name)}
		}
	}
	fmt.Printf("verified %s guard hooks (%d files intact)\n", manifest.Host, len(manifest.Files))
	return nil
}

func runAgentGuardUninstall(args []string) error {
	fs := flag.NewFlagSet("agent-guard uninstall", flag.ContinueOnError)
	dir := fs.String("dir", ".", "directory containing installed hook shim and tamper manifest")
	if err := fs.Parse(args); err != nil {
		return &exitError{code: exitUsage, msg: err.Error()}
	}
	manifestPath := filepath.Join(*dir, guardManifestName)
	raw, err := os.ReadFile(manifestPath)
	if err != nil {
		return err
	}
	var manifest guardManifest
	if err := json.Unmarshal(raw, &manifest); err != nil {
		return err
	}
	for name := range manifest.Files {
		_ = os.Remove(filepath.Join(*dir, name))
	}
	_ = os.Remove(manifestPath)
	fmt.Printf("uninstalled %s guard hooks from %s\n", manifest.Host, *dir)
	return nil
}
