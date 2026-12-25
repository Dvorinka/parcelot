//go:build dbtest

package store

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/dvorinka/parcelot/internal/agentcontract"
)

func TestCompleteAgentRunRejectsCancelledTaskDB(t *testing.T) {
	st, ctx := openDBTestStore(t)
	orgID, ownerID := newDBTestOrgAndUser(t, st, ctx)
	proj := newDBTestProject(t, st, ctx, orgID, "agent-cancel", "active")
	worker, err := st.CreateAgentWorker(ctx, AgentWorker{
		OrgID: orgID, Name: "cancel-worker", TokenHash: "hash-cancel-" + orgID.String(), TokenPrefix: "parcelot_agentworker_cancel",
		Capabilities: json.RawMessage(`{"phases":["propose"],"providers":["command"]}`),
		RegisteredBy: &ownerID,
	})
	if err != nil {
		t.Fatalf("CreateAgentWorker: %v", err)
	}
	policy, _, _ := agentcontract.NormalizePolicy(nil)
	policyJSON, _ := json.Marshal(policy)
	isoJSON, _ := json.Marshal(agentcontract.DefaultIsolation(agentcontract.PhasePropose))
	targetsJSON, _ := json.Marshal([]string{"package.json"})
	env := agentcontract.WorkEnvelope{
		OrgID: orgID, ProjectID: proj.ID, CommitSHA: strings.Repeat("b", 40),
		Provider: agentcontract.ProviderCommand, Title: "Cancelled proposal",
		Objective:   "Upgrade vulnerable package in package.json safely.",
		TargetPaths: []string{"package.json"}, Policy: policy,
	}
	if err := env.SealInputDigest(); err != nil {
		t.Fatal(err)
	}
	task, err := st.CreateAgentTask(ctx, AgentTask{
		OrgID: orgID, ProjectID: proj.ID, CommitSHA: env.CommitSHA, Provider: string(agentcontract.ProviderCommand),
		Title: env.Title, Objective: env.Objective, TargetPaths: targetsJSON, Policy: policyJSON,
		Isolation: isoJSON, InputDigest: env.InputDigest, IdempotencyKey: "embed-" + orgID.String(), RequestedBy: &ownerID,
	})
	if err != nil {
		t.Fatalf("CreateAgentTask: %v", err)
	}
	run, work, err := st.ClaimAgentRun(ctx, worker)
	if err != nil {
		t.Fatalf("ClaimAgentRun: %v", err)
	}
	if _, err := st.CancelAgentTask(ctx, orgID, task.ID, "operator cancelled"); err != nil {
		t.Fatalf("CancelAgentTask: %v", err)
	}
	if err := st.CompleteAgentRun(ctx, worker, agentcontract.ResultEnvelope{
		Contract: agentcontract.Version, AgentTaskID: task.ID, AgentRunID: run.ID, OrgID: orgID,
		Phase: agentcontract.PhasePropose, InputDigest: work.InputDigest, Provider: agentcontract.ProviderCommand,
		Status: agentcontract.ResultFailed, Error: "cancelled worker still reported failure",
	}); err != nil {
		t.Fatalf("CompleteAgentRun after cancel = %v", err)
	}
	after, err := st.AgentTaskByID(ctx, orgID, task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if after.Status != "cancelled" || after.CancellationReason == "" {
		t.Fatalf("task after cancelled completion = %+v, want cancelled", after)
	}
	runs, err := st.AgentRunsForTask(ctx, orgID, task.ID)
	if err != nil || len(runs) != 1 || runs[0].Status != "cancelled" {
		t.Fatalf("runs after cancelled completion = %+v err=%v", runs, err)
	}
}
