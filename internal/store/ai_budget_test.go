package store

import (
	"encoding/json"
	"errors"
	"testing"

	"github.com/google/uuid"
)

func TestAIModelPolicyPrecedence(t *testing.T) {
	id := uuid.New()
	org := AIPolicy{Enabled: true, UseCases: []string{"pr_draft", "issue_draft"}, ModelOverrides: json.RawMessage(`{"pr_draft":"org"}`)}
	project := AIPolicy{Enabled: true, ProjectID: &id, UseCases: []string{"pr_draft"}, ModelOverrides: json.RawMessage(`{"pr_draft":"project"}`)}
	check := func(kind, want string, policies ...AIPolicy) {
		t.Helper()
		got, err := AIModel(policies, id, kind, "default")
		if want == "" {
			if !errors.Is(err, ErrAIDisabled) {
				t.Fatalf("expected refusal for %q, got %q %v", kind, got, err)
			}
			return
		}
		if err != nil || got != want {
			t.Fatalf("%s: got %q %v want %q", kind, got, err, want)
		}
	}
	check("pr_draft", "")
	check("pr_draft", "", org)
	check("pr_draft", "project", project, org)
	check("issue_draft", "", org, project)
	check("release_notes", "", org, project)
	org.AllProjects = true
	check("pr_draft", "org", org)
	check("issue_draft", "default", org)
	project.UseCases = nil
	check("issue_draft", "default", org, project)
	project.Enabled = false
	check("pr_draft", "", org, project)
	project.Enabled = true
	org.Enabled = false
	check("pr_draft", "", org, project)
}
