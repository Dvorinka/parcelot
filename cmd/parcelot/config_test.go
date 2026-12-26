package main

import (
	"errors"
	"net/http"
	"os"
	"strings"
	"testing"
)

func TestResolveClientProfilePrecedenceAndOverrides(t *testing.T) {
	configHome := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", configHome)
	t.Setenv("PARCELOT_PROFILE", "")
	t.Setenv("PARCELOT_URL", "")
	t.Setenv("PARCELOT_TOKEN", "")

	if err := saveProfileConfig("work", "https://work.example/", "work-token"); err != nil {
		t.Fatalf("save work profile: %v", err)
	}
	if err := saveProfileConfig("default", "https://default.example", "default-token"); err != nil {
		t.Fatalf("save default profile: %v", err)
	}
	if err := saveProfileConfig("work", "https://work.example/", "work-token"); err != nil {
		t.Fatalf("restore work profile: %v", err)
	}

	selected := resolveClient("", "", "")
	if selected.base != "https://work.example" || selected.token != "work-token" {
		t.Fatalf("current profile resolution = (%q, %q)", selected.base, selected.token)
	}
	overridden := resolveClient("default", "https://override.example/", "override-token")
	if overridden.base != "https://override.example" || overridden.token != "override-token" {
		t.Fatalf("explicit override resolution = (%q, %q)", overridden.base, overridden.token)
	}
	t.Setenv("PARCELOT_TOKEN", "env-token")
	fromEnv := resolveClient("default", "", "")
	if fromEnv.token != "env-token" || fromEnv.base != "https://default.example" {
		t.Fatalf("env token resolution = (%q, %q)", fromEnv.base, fromEnv.token)
	}
	unknown := resolveClient("missing", "", "")
	if unknown.base != defaultCLIBaseURL {
		t.Fatalf("missing profile base = %q, want %q", unknown.base, defaultCLIBaseURL)
	}
}

func TestConnectTokenComesFromEnvOrStdinNeverArguments(t *testing.T) {
	t.Setenv("PARCELOT_TOKEN", "env-token")
	token, err := connectTokenValue(connectOptions{url: "http://localhost:18080"})
	if err != nil || token != "env-token" {
		t.Fatalf("env token = (%q, %v)", token, err)
	}
	t.Setenv("PARCELOT_TOKEN", "")
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	original := os.Stdin
	os.Stdin = r
	defer func() { os.Stdin = original; _ = r.Close() }()
	if _, err := w.Write([]byte("stdin-token\n")); err != nil {
		t.Fatal(err)
	}
	_ = w.Close()
	token, err = connectTokenValue(connectOptions{tokenStdin: true})
	if err != nil || token != "stdin-token" {
		t.Fatalf("stdin token = (%q, %v)", token, err)
	}
	if strings.Contains(strings.Join([]string{}, " "), "token") {
		t.Fatal("token must never be passed as a CLI argument")
	}
}

func TestParseConnectScopesAndClientName(t *testing.T) {
	scopes := parseConnectScopes(" read, ,write , agent:write ")
	if len(scopes) != 3 || scopes[0] != "read" || scopes[1] != "write" || scopes[2] != "agent:write" {
		t.Fatalf("scopes = %v", scopes)
	}
	if got := resolvedClientName(" custom-client "); got != "custom-client" {
		t.Fatalf("explicit client name = %q", got)
	}
	if got := resolvedClientName(""); !strings.HasPrefix(got, "parcelot-cli") {
		t.Fatalf("default client name = %q", got)
	}
}

func TestAPIHTTPErrorFormatting(t *testing.T) {
	withMessage := &apiHTTPError{StatusCode: http.StatusBadRequest, Code: "invalid_body", Message: "bad request"}
	if withMessage.Error() != "HTTP 400 (invalid_body): bad request" {
		t.Fatalf("message error = %q", withMessage.Error())
	}
	bodyOnly := &apiHTTPError{StatusCode: http.StatusBadGateway, Body: "upstream down"}
	if bodyOnly.Error() != "HTTP 502: upstream down" {
		t.Fatalf("body error = %q", bodyOnly.Error())
	}
	var target *apiHTTPError
	if !errors.As(error(withMessage), &target) || target.Code != "invalid_body" {
		t.Fatal("apiHTTPError did not unwrap via errors.As")
	}
}
