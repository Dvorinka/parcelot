package main

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/dvorinka/parcelot/internal/module"
)

func runModuleRegistrySubcommand(args []string) error {
	if len(args) == 0 {
		return &exitError{code: exitUsage, msg: "usage: parcelot module <search|verify-index|install-index> [flags]"}
	}
	sub, rest := args[0], args[1:]
	switch sub {
	case "verify-index":
		return runModuleVerifyIndex(rest)
	case "search":
		return runModuleSearchIndex(rest)
	case "install-index":
		return runModuleInstallIndex(rest)
	default:
		return &exitError{code: exitUsage, msg: fmt.Sprintf("unknown module registry subcommand %q", sub)}
	}
}

func loadRegistryIndex(indexPath, pubKeyB64 string) (module.RegistryIndex, error) {
	raw, err := os.ReadFile(indexPath)
	if err != nil {
		return module.RegistryIndex{}, fmt.Errorf("read registry index: %w", err)
	}
	var idx module.RegistryIndex
	if err := json.Unmarshal(raw, &idx); err != nil {
		return module.RegistryIndex{}, fmt.Errorf("decode registry index: %w", err)
	}
	if strings.TrimSpace(pubKeyB64) != "" {
		pubBytes, err := base64.StdEncoding.DecodeString(strings.TrimSpace(pubKeyB64))
		if err != nil {
			return module.RegistryIndex{}, fmt.Errorf("decode public key: %w", err)
		}
		if err := module.VerifyRegistryIndex(idx, ed25519.PublicKey(pubBytes)); err != nil {
			return module.RegistryIndex{}, err
		}
	}
	return idx, nil
}

func runModuleVerifyIndex(args []string) error {
	fs := flag.NewFlagSet("module verify-index", flag.ContinueOnError)
	indexPath := fs.String("index", "", "path to parcelot.registry.index.v1 JSON")
	pubKey := fs.String("public-key", "", "base64 Ed25519 public key")
	if err := fs.Parse(args); err != nil {
		return &exitError{code: exitUsage, msg: err.Error()}
	}
	if *indexPath == "" || *pubKey == "" {
		return &exitError{code: exitUsage, msg: "both --index and --public-key are required"}
	}
	idx, err := loadRegistryIndex(*indexPath, *pubKey)
	if err != nil {
		return &exitError{code: 2, msg: err.Error()}
	}
	fmt.Printf("verified registry index (%d entries)\n", len(idx.Entries))
	return nil
}

func runModuleSearchIndex(args []string) error {
	fs := flag.NewFlagSet("module search", flag.ContinueOnError)
	indexPath := fs.String("index", "", "path to parcelot.registry.index.v1 JSON")
	pubKey := fs.String("public-key", "", "optional base64 Ed25519 public key")
	query := fs.String("query", "", "substring match on id/description/kind")
	if err := fs.Parse(args); err != nil {
		return &exitError{code: exitUsage, msg: err.Error()}
	}
	if *indexPath == "" {
		return &exitError{code: exitUsage, msg: "--index is required"}
	}
	idx, err := loadRegistryIndex(*indexPath, *pubKey)
	if err != nil {
		return &exitError{code: 2, msg: err.Error()}
	}
	q := strings.ToLower(strings.TrimSpace(*query))
	matches := []module.RegistryEntry{}
	for _, e := range idx.Entries {
		if q == "" || strings.Contains(strings.ToLower(e.ID+" "+e.Description+" "+e.Kind), q) {
			matches = append(matches, e)
		}
	}
	raw, _ := json.MarshalIndent(map[string]any{"entries": matches}, "", "  ")
	fmt.Println(string(raw))
	return nil
}

func runModuleInstallIndex(args []string) error {
	fs := flag.NewFlagSet("module install-index", flag.ContinueOnError)
	indexPath := fs.String("index", "", "path to parcelot.registry.index.v1 JSON")
	pubKey := fs.String("public-key", "", "base64 Ed25519 public key")
	entryID := fs.String("id", "", "entry ID to install from local archive")
	archive := fs.String("archive", "", "local archive file matching entry SHA-256")
	dest := fs.String("dest", ".", "destination directory")
	if err := fs.Parse(args); err != nil {
		return &exitError{code: exitUsage, msg: err.Error()}
	}
	if *indexPath == "" || *pubKey == "" || *entryID == "" || *archive == "" {
		return &exitError{code: exitUsage, msg: "--index, --public-key, --id, and --archive are required"}
	}
	idx, err := loadRegistryIndex(*indexPath, *pubKey)
	if err != nil {
		return &exitError{code: 2, msg: err.Error()}
	}
	var found *module.RegistryEntry
	for i := range idx.Entries {
		if idx.Entries[i].ID == *entryID {
			found = &idx.Entries[i]
			break
		}
	}
	if found == nil {
		return &exitError{code: 2, msg: "entry not found in verified registry index"}
	}
	data, err := os.ReadFile(*archive)
	if err != nil {
		return err
	}
	if err := module.VerifyEntryDigest(data, found.SHA256); err != nil {
		return &exitError{code: 2, msg: err.Error()}
	}
	if err := os.MkdirAll(*dest, 0o750); err != nil {
		return err
	}
	outPath := filepath.Join(*dest, filepath.Base(*archive))
	if err := os.WriteFile(outPath, data, 0o600); err != nil {
		return err
	}
	fmt.Printf("installed verified %s %s@%s to %s\n", found.Kind, found.ID, found.Version, outPath)
	return nil
}
