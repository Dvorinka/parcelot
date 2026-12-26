package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"net/http"
	"os"
	"strings"
	"time"
)

func runDoctor(args []string) error {
	fs := flag.NewFlagSet("doctor", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	asJSON := fs.Bool("json", false, "emit JSON report")
	profileFlag := fs.String("profile", "", "profile override")
	urlFlag := fs.String("url", "", "server URL override")
	if err := fs.Parse(args); err != nil {
		return &exitError{code: exitUsage, msg: err.Error()}
	}
	type check struct {
		Name   string `json:"name"`
		OK     bool   `json:"ok"`
		Detail string `json:"detail"`
	}
	checks := []check{}
	path, pathErr := configFilePath()
	if pathErr != nil {
		checks = append(checks, check{Name: "config", OK: false, Detail: pathErr.Error()})
	} else if info, err := os.Stat(path); err != nil {
		if os.IsNotExist(err) {
			checks = append(checks, check{Name: "config", OK: true, Detail: "no config yet at " + path})
		} else {
			checks = append(checks, check{Name: "config", OK: false, Detail: err.Error()})
		}
	} else {
		permOK := info.Mode().Perm()&0o077 == 0
		checks = append(checks, check{Name: "config", OK: permOK, Detail: fmt.Sprintf("%s mode %04o", path, info.Mode().Perm())})
	}
	cfg := loadCLIConfig()
	profile := selectCLIProfile(cfg, *profileFlag)
	checks = append(checks, check{Name: "profile", OK: true, Detail: profile})
	cl := resolveClient(*profileFlag, *urlFlag, "")
	checks = append(checks, check{Name: "server_url", OK: cl.base != "", Detail: cl.base})
	checks = append(checks, check{Name: "token", OK: cl.token != "", Detail: map[bool]string{true: "configured", false: "missing; run `parcelot connect --url " + cl.base + "` or set PARCELOT_TOKEN"}[cl.token != ""]})
	exitCode := 0
	if cl.base == "" || cl.token == "" {
		if cl.token == "" {
			exitCode = exitAuth
		} else {
			exitCode = exitUsage
		}
	} else {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		health, err := cl.doRaw(ctx, http.MethodGet, "/healthz", nil, nil, "", nil, false)
		if err != nil || health.StatusCode != http.StatusOK {
			checks = append(checks, check{Name: "healthz", OK: false, Detail: fmt.Sprintf("unreachable at %s", cl.base)})
			exitCode = exitGeneric
		} else {
			checks = append(checks, check{Name: "healthz", OK: true, Detail: "ok"})
		}
		ready, err := cl.doRaw(ctx, http.MethodGet, "/readyz", nil, nil, "", nil, false)
		if err == nil && ready.StatusCode == http.StatusOK {
			checks = append(checks, check{Name: "readyz", OK: true, Detail: "ok"})
		} else {
			checks = append(checks, check{Name: "readyz", OK: false, Detail: "database not ready or unreachable"})
			if exitCode == 0 {
				exitCode = exitGeneric
			}
		}
		var me whoamiResponse
		meRes, err := cl.doRaw(ctx, http.MethodGet, "/api/v1/auth/me", nil, nil, "", nil, true)
		if err != nil || meRes.StatusCode != http.StatusOK {
			detail := "token rejected"
			if err == nil {
				detail = apiErrorToCLI(cl.base, meRes.StatusCode, meRes.Body).Error()
			}
			checks = append(checks, check{Name: "auth", OK: false, Detail: detail})
			exitCode = exitAuth
		} else if err := json.Unmarshal(meRes.Body, &me); err == nil {
			checks = append(checks, check{Name: "auth", OK: true, Detail: fmt.Sprintf("%s (%s)", me.User.Email, me.User.Role)})
			var tokens struct {
				Tokens []struct {
					Name       string   `json:"name"`
					Scopes     []string `json:"scopes"`
					RevokedAt  *string  `json:"revoked_at"`
					LastUsedAt *string  `json:"last_used_at"`
				} `json:"tokens"`
			}
			if tokRes, err := cl.doRaw(ctx, http.MethodGet, "/api/v1/auth/tokens", nil, nil, "", nil, true); err == nil && json.Unmarshal(tokRes.Body, &tokens) == nil {
				scopesSet := map[string]bool{}
				for _, tok := range tokens.Tokens {
					if tok.RevokedAt == nil {
						for _, scope := range tok.Scopes {
							scopesSet[scope] = true
						}
					}
				}
				var scopes []string
				for scope := range scopesSet {
					scopes = append(scopes, scope)
				}
				checks = append(checks, check{Name: "token_scopes", OK: len(scopes) > 0, Detail: strings.Join(scopes, ", ")})
			}
		}
	}
	if *asJSON {
		printPrettyJSON(map[string]any{"ok": exitCode == 0, "checks": checks})
	} else {
		anyFail := false
		for _, c := range checks {
			state := "PASS"
			if !c.OK {
				state = "FAIL"
				anyFail = true
			}
			fmt.Printf("%s %s: %s\n", state, c.Name, c.Detail)
		}
		if !anyFail {
			fmt.Println("All checks passed.")
		}
	}
	if exitCode != 0 {
		return &exitError{code: exitCode, msg: "doctor found problems"}
	}
	return nil
}
