package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"time"
)

type deviceStartResponse struct {
	DeviceCode              string   `json:"device_code"`
	UserCode                string   `json:"user_code"`
	VerificationURI         string   `json:"verification_uri"`
	VerificationURIComplete string   `json:"verification_uri_complete"`
	ExpiresIn               int      `json:"expires_in"`
	Interval                int      `json:"interval"`
	Scopes                  []string `json:"scopes"`
}

type devicePollResponse struct {
	Status  string   `json:"status"`
	Token   string   `json:"token"`
	TokenID string   `json:"token_id"`
	Scopes  []string `json:"scopes"`
	OrgID   string   `json:"org_id"`
	UserID  string   `json:"user_id"`
}

type whoamiResponse struct {
	User struct {
		ID    string `json:"id"`
		OrgID string `json:"org_id"`
		Email string `json:"email"`
		Name  string `json:"name"`
		Role  string `json:"role"`
	} `json:"user"`
}

type connectOptions struct {
	url       string
	profile   string
	token     string
	tokenFile string
	scopes    string
	name      string
}

func runConnect(args []string) error {
	fs := flag.NewFlagSet("connect", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	var opts connectOptions
	fs.StringVar(&opts.url, "url", "", "Parcelot control-plane base URL")
	fs.StringVar(&opts.profile, "profile", "", "profile name in config.json")
	fs.StringVar(&opts.token, "token", "", "non-interactive API token to verify and save")
	fs.StringVar(&opts.tokenFile, "token-file", "", "path to file containing a non-interactive API token to verify and save")
	fs.StringVar(&opts.scopes, "scopes", "read,write", "comma-separated scopes to request")
	fs.StringVar(&opts.name, "name", "", "client display name shown in browser approval prompt")
	noBrowser := fs.Bool("no-browser", false, "do not attempt to launch the local web browser")
	if err := fs.Parse(args); err != nil {
		return err
	}

	profile := strings.TrimSpace(opts.profile)
	if profile == "" {
		profile = strings.TrimSpace(getenv("PARCELOT_PROFILE"))
	}
	if profile == "" {
		profile = "default"
	}

	token, err := connectTokenValue(opts)
	if err != nil {
		return err
	}
	cl := resolveClient(profile, opts.url, token)
	if token != "" {
		return verifyAndSaveToken(cl, profile)
	}
	return runDeviceConnect(cl, profile, opts.name, opts.scopes, !*noBrowser)
}

func connectTokenValue(opts connectOptions) (string, error) {
	token := strings.TrimSpace(opts.token)
	if token == "" && strings.TrimSpace(opts.tokenFile) != "" {
		path := strings.TrimSpace(opts.tokenFile)
		raw, err := os.ReadFile(path)
		if err != nil {
			return "", fmt.Errorf("read token file: %w", err)
		}
		token = strings.TrimSpace(string(raw))
		if token == "" {
			return "", fmt.Errorf("token file %q is empty", path)
		}
	}
	if token == "" && strings.TrimSpace(opts.url) != "" {
		token = strings.TrimSpace(getenv("PARCELOT_TOKEN"))
	}
	return token, nil
}

func verifyAndSaveToken(cl client, profile string) error {
	var me whoamiResponse
	if _, _, err := cl.doJSON(context.Background(), http.MethodGet, "/api/v1/auth/me", nil, true, &me); err != nil {
		return fmt.Errorf("verify token against %s: %w", cl.base, err)
	}
	if err := saveProfileConfig(profile, cl.base, cl.token); err != nil {
		return err
	}
	fmt.Printf("Connected profile %q -> %s as %s (%s)\n", profile, cl.base, me.User.Email, me.User.Role)
	return nil
}

func resolvedClientName(flagValue string) string {
	if name := strings.TrimSpace(flagValue); name != "" {
		return name
	}
	host, _ := os.Hostname()
	if host != "" {
		return "parcelot-cli@" + host
	}
	return "parcelot-cli"
}

func parseConnectScopes(raw string) []string {
	var scopes []string
	for _, item := range strings.Split(raw, ",") {
		if item = strings.TrimSpace(item); item != "" {
			scopes = append(scopes, item)
		}
	}
	return scopes
}

func runDeviceConnect(cl client, profile, nameFlag, scopesFlag string, openBrowser bool) error {
	clientName := resolvedClientName(nameFlag)
	scopes := parseConnectScopes(scopesFlag)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Minute)
	defer cancel()

	var started deviceStartResponse
	if _, _, err := cl.doJSON(ctx, http.MethodPost, "/api/v1/auth/device", map[string]any{
		"client_name": clientName,
		"scopes":      scopes,
	}, false, &started); err != nil {
		return fmt.Errorf("start device authorization at %s: %w", cl.base, err)
	}

	verificationURL := started.VerificationURIComplete
	if strings.HasPrefix(verificationURL, "/") {
		verificationURL = cl.base + verificationURL
	}
	fmt.Printf("Authorize Parcelot CLI for %s\n", cl.base)
	fmt.Printf("Verification code : %s\n", started.UserCode)
	fmt.Printf("Approval URL      : %s\n", verificationURL)
	if openBrowser {
		tryOpenBrowser(verificationURL)
	}
	fmt.Printf("Waiting for browser approval (expires in %ds)...\n", started.ExpiresIn)

	interval := started.Interval
	if interval <= 0 {
		interval = 2
	}
	ticker := time.NewTicker(time.Duration(interval) * time.Second)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return errors.New("timed out waiting for CLI device authorization")
		case <-ticker.C:
			var polled devicePollResponse
			status, _, err := cl.doJSON(ctx, http.MethodPost, "/api/v1/auth/device/poll", map[string]string{
				"device_code": started.DeviceCode,
			}, false, &polled)
			if status == http.StatusAccepted {
				continue
			}
			if err != nil {
				return err
			}
			if polled.Status != "approved" || polled.Token == "" {
				continue
			}
			cl.token = polled.Token
			var me whoamiResponse
			if _, _, err := cl.doJSON(ctx, http.MethodGet, "/api/v1/auth/me", nil, true, &me); err != nil {
				return fmt.Errorf("verify approved token: %w", err)
			}
			if err := saveProfileConfig(profile, cl.base, polled.Token); err != nil {
				return err
			}
			fmt.Printf("Connected profile %q -> %s as %s (%s)\n", profile, cl.base, me.User.Email, me.User.Role)
			return nil
		}
	}
}

func tryOpenBrowser(targetURL string) {
	if runtime.GOOS == "linux" && os.Getenv("DISPLAY") == "" && os.Getenv("WAYLAND_DISPLAY") == "" {
		return
	}
	var command *exec.Cmd
	switch runtime.GOOS {
	case "darwin":
		command = exec.Command("open", targetURL)
	case "linux":
		command = exec.Command("xdg-open", targetURL)
	default:
		return
	}
	_ = command.Start()
}
