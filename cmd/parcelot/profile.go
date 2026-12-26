package main

import (
	"encoding/json"
	"fmt"
	"os"
	"sort"
	"strings"
)

func runProfile(args []string) error {
	if len(args) == 0 {
		return &exitError{code: exitUsage, msg: "usage: parcelot profile <list|use|show|delete|current> [name] [--json]"}
	}
	sub := args[0]
	rest := args[1:]
	asJSON := false
	var positional []string
	for _, arg := range rest {
		if arg == "--json" {
			asJSON = true
		} else if strings.HasPrefix(arg, "-") {
			return &exitError{code: exitUsage, msg: "unknown profile flag " + arg}
		} else {
			positional = append(positional, arg)
		}
	}
	cfg := loadCLIConfig()
	current := selectCLIProfile(cfg, "")
	if cfg.Profiles == nil {
		cfg.Profiles = map[string]cliProfile{}
	}
	if _, ok := cfg.Profiles["default"]; !ok && (cfg.URL != "" || cfg.Token != "") {
		cfg.Profiles["default"] = cliProfile{URL: cfg.URL, Token: cfg.Token}
	}
	switch sub {
	case "list":
		names := make([]string, 0, len(cfg.Profiles))
		for name := range cfg.Profiles {
			names = append(names, name)
		}
		sort.Strings(names)
		if asJSON {
			type row struct {
				Name     string `json:"name"`
				Current  bool   `json:"current"`
				URL      string `json:"url"`
				HasToken bool   `json:"has_token"`
			}
			rows := make([]row, 0, len(names))
			for _, name := range names {
				rows = append(rows, row{Name: name, Current: name == current, URL: cfg.Profiles[name].URL, HasToken: cfg.Profiles[name].Token != ""})
			}
			printPrettyJSON(map[string]any{"current_profile": current, "profiles": rows})
			return nil
		}
		for _, name := range names {
			marker := " "
			if name == current {
				marker = "*"
			}
			tokenState := "no token"
			if cfg.Profiles[name].Token != "" {
				tokenState = "token set"
			}
			fmt.Printf("%s %s\t%s\t%s\n", marker, name, cfg.Profiles[name].URL, tokenState)
		}
		return nil
	case "current":
		if asJSON {
			printPrettyJSON(map[string]any{"current_profile": current})
		} else {
			fmt.Println(current)
		}
		return nil
	case "show":
		name := current
		if len(positional) > 0 {
			name = positional[0]
		}
		entry, ok := cfg.Profiles[name]
		if !ok {
			return &exitError{code: exitNotFound, msg: fmt.Sprintf("profile %q not found; run `parcelot profile list`", name)}
		}
		masked := ""
		if entry.Token != "" {
			masked = "configured (hidden)"
		}
		if asJSON {
			printPrettyJSON(map[string]any{"name": name, "url": entry.URL, "token_set": entry.Token != "", "current": name == current})
		} else {
			fmt.Printf("profile: %s\nurl: %s\ntoken: %s\n", name, entry.URL, masked)
		}
		return nil
	case "use":
		if len(positional) != 1 {
			return &exitError{code: exitUsage, msg: "usage: parcelot profile use <name>"}
		}
		name := positional[0]
		if _, ok := cfg.Profiles[name]; !ok {
			return &exitError{code: exitNotFound, msg: fmt.Sprintf("profile %q not found; run `parcelot profile list`", name)}
		}
		cfg.CurrentProfile = name
		if name == "default" {
			cfg.URL = cfg.Profiles[name].URL
			cfg.Token = cfg.Profiles[name].Token
		}
		if err := writeCLIConfig(cfg); err != nil {
			return err
		}
		fmt.Printf("Active profile: %s\n", name)
		return nil
	case "delete":
		if len(positional) != 1 {
			return &exitError{code: exitUsage, msg: "usage: parcelot profile delete <name>"}
		}
		name := positional[0]
		if _, ok := cfg.Profiles[name]; !ok {
			return &exitError{code: exitNotFound, msg: fmt.Sprintf("profile %q not found; run `parcelot profile list`", name)}
		}
		delete(cfg.Profiles, name)
		if cfg.CurrentProfile == name {
			cfg.CurrentProfile = "default"
		}
		if name == "default" {
			cfg.URL = ""
			cfg.Token = ""
		}
		if err := writeCLIConfig(cfg); err != nil {
			return err
		}
		fmt.Printf("Deleted profile %s\n", name)
		return nil
	default:
		return &exitError{code: exitUsage, msg: "usage: parcelot profile <list|use|show|delete|current> [name] [--json]"}
	}
}

var _ = json.Marshal
var _ = os.Stderr
