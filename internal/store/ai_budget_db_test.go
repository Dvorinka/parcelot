//go:build dbtest

package store

import (
	"errors"
	"sync"
	"sync/atomic"
	"testing"
)

func TestAIAtomicAdmissionDB(t *testing.T) {
	st, ctx := openDBTestStore(t)
	org, _ := newDBTestOrgAndUser(t, st, ctx)
	project := newDBTestProject(t, st, ctx, org, "meter", "active")
	p, err := st.CreateAIProvider(ctx, AIProvider{OrgID: org, Name: "test", Model: "m", Protocol: "openai-compatible", BaseURL: "http://localhost", Status: "untested", Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	policy := AIPolicy{OrgID: org, Enabled: true, AllProjects: true, HardStop: true, UseCases: []string{"pr_draft"}, DailyTokenLimit: 100, MonthlyCostMicrosLimit: 100}
	if _, err = st.UpsertAIPolicy(ctx, policy); err != nil {
		t.Fatal(err)
	}
	u := AIUsage{OrgID: org, ProjectID: &project.ID, ProviderID: &p.ID, Model: "m", UseCase: "pr_draft", InputTokens: 15, OutputTokens: 10, CostMicros: 25}
	if err = st.ReserveAI(ctx, &u, p); !errors.Is(err, ErrAIBudget) {
		t.Fatalf("expected pricing refusal: %v", err)
	}
	var success atomic.Int32
	var wg sync.WaitGroup
	for range 12 {
		wg.Go(func() {
			usage := AIUsage{OrgID: org, ProjectID: &project.ID, ProviderID: &p.ID, Model: "m", UseCase: "pr_draft", InputTokens: 15, OutputTokens: 10, CostMicros: 25, CostKnown: true}
			err := st.ReserveAI(ctx, &usage, p)
			if err == nil {
				success.Add(1)
			} else if !errors.Is(err, ErrAIBudget) {
				t.Errorf("reserve: %v", err)
			}
		})
	}
	wg.Wait()
	if success.Load() != 4 {
		t.Fatalf("admitted %d requests, want 4", success.Load())
	}
	summary, err := st.AIUsageSummary(ctx, org, &project.ID, "")
	if err != nil || summary.Totals.TotalTokens != 100 || summary.Totals.CostMicros != 100 {
		t.Fatalf("summary %+v %v", summary, err)
	}
	if _, err = st.Pool().Exec(ctx, `UPDATE ai_usage SET created_at=now()-interval '2 months' WHERE org_id=$1`, org); err != nil {
		t.Fatal(err)
	}
	policy.ProjectID = &project.ID
	policy.AllProjects = false
	policy.UseCaseLimits = map[string]AILimits{"pr_draft": {RequestTokens: 20}}
	if _, err = st.UpsertAIPolicy(ctx, policy); err != nil {
		t.Fatal(err)
	}
	u = AIUsage{OrgID: org, ProjectID: &project.ID, ProviderID: &p.ID, Model: "m", UseCase: "pr_draft", InputTokens: 15, OutputTokens: 10, CostMicros: 25, CostKnown: true}
	exact := u
	exact.InputTokens = 10
	if err = st.ReserveAI(ctx, &u, p); !errors.Is(err, ErrAIBudget) {
		t.Fatalf("request limit: %v", err)
	}
	if err = st.ReserveAI(ctx, &exact, p); err != nil {
		t.Fatalf("reset: %v", err)
	}
	exact.Status = "ok"
	if err = st.SettleAI(ctx, exact, p); err != nil {
		t.Fatal(err)
	}
	if err = st.SettleAI(ctx, exact, p); !errors.Is(err, ErrNotFound) {
		t.Fatalf("double settlement: %v", err)
	}
}
