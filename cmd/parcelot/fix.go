package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"strings"

	"github.com/dvorinka/parcelot/internal/remediation"
)

func runFix(args []string) error {
	fs := flag.NewFlagSet("fix", flag.ContinueOnError)
	ecosystem := fs.String("ecosystem", "", "package ecosystem (npm, golang, pypi, cargo, ...)")
	pkgName := fs.String("package", "", "package name")
	sourcePath := fs.String("source-path", "", "manifest or lockfile path")
	currentVersion := fs.String("current-version", "", "currently installed version")
	targetVersion := fs.String("target-version", "", "target fixed version")
	dryRun := fs.Bool("dry-run", true, "preview remediation commands only (default true)")
	if err := fs.Parse(args); err != nil {
		return &exitError{code: exitUsage, msg: err.Error()}
	}
	if strings.TrimSpace(*pkgName) == "" || strings.TrimSpace(*sourcePath) == "" || strings.TrimSpace(*targetVersion) == "" {
		return &exitError{code: exitUsage, msg: "usage: parcelot fix --ecosystem <eco> --package <name> --source-path <path> [--current-version <ver>] --target-version <ver> [--dry-run=true]"}
	}
	suggestion := remediation.SuggestFix(strings.TrimSpace(*ecosystem), strings.TrimSpace(*sourcePath), strings.TrimSpace(*pkgName), strings.TrimSpace(*currentVersion), strings.TrimSpace(*targetVersion))
	payload := map[string]any{
		"dry_run":    *dryRun,
		"applied":    false,
		"suggestion": suggestion,
		"note":       "Preview only. Apply changes through your package manager or queue a server-side security-fix plan via parcelot project-update security-fix.",
	}
	raw, _ := json.MarshalIndent(payload, "", "  ")
	fmt.Println(string(raw))
	return nil
}
