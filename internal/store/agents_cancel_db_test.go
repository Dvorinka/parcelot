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

func TestAgentWorkerCannotClaimOrCompleteAnotherTenantRunDB(t *testing.T) {
	st, ctx := openDBTestStore(t)
	orgA, ownerA := newDBTestOrgAndUser(t, st, ctx)
	orgB, ownerB := newDBTestOrgAndUser(t, st, ctx)
	projB := newDBTestProject(t, st, ctx, orgB, "tenant-b-agent", "active")
	workerA, err := st.CreateAgentWorker(ctx, AgentWorker{
		OrgID: orgA, Name: "worker-a-" + orgA.String()[:8], TokenHash: "hash-a-" + orgA.String(), TokenPrefix: "parcelot_agentworker_a",
		Capabilities: json.RawMessage(`{"phases":["propose"],"providers":["command"]}`), RegisteredBy: &ownerA,
	})
	if err != nil {
		t.Fatalf("CreateAgentWorker A: %v", err)
	}
	workerB, err := st.CreateAgentWorker(ctx, AgentWorker{
		OrgID: orgB, Name: "worker-b-" + orgB.String()[:8], TokenHash: "hash-b-" + orgB.String(), TokenPrefix: "parcelot_agentworker_b",
		Capabilities: json.RawMessage(`{"phases":["propose"],"providers":["command"]}`), RegisteredBy: &ownerB,
	})
	if err != nil {
		t.Fatalf("CreateAgentWorker B: %v", err)
	}
	policy, _, _ := agentcontract.NormalizePolicy(nil)
	policyJSON, _ := json.Marshal(policy)
	isoJSON, _ := json.Marshal(agentcontract.DefaultIsolation(agentcontract.PhasePropose))
	targetsJSON, _ := json.Marshal([]string{"package.json"})
	env := agentcontract.WorkEnvelope{
		OrgID: orgB, ProjectID: projB.ID, CommitSHA: strings.Repeat("c", 40),
		Provider: agentcontract.ProviderCommand, Title: "Tenant B only",
		Objective:   "Upgrade vulnerable package in package.json safely.",
		TargetPaths: []string{"package.json"}, Policy: policy,
	}
	if err := env.SealInputDigest(); err != nil {
		t.Fatal(err)
	}
	taskB, err := st.CreateAgentTask(ctx, AgentTask{
		OrgID: orgB, ProjectID: projB.ID, CommitSHA: env.CommitSHA, Provider: string(agentcontract.ProviderCommand),
		Title: env.Title, Objective: env.Objective, TargetPaths: targetsJSON, Policy: policyJSON,
		Isolation: isoJSON, InputDigest: env.InputDigest, IdempotencyKey: "tenant-b-" + orgB.String(), RequestedBy: &ownerB,
	})
	if err != nil {
		t.Fatalf("CreateAgentTask B: %v", err)
	}
	if _, _, err := st.ClaimAgentRun(ctx, workerA); err == nil {
		t.Fatal("tenant A worker claimed tenant B task")
	}
	runB, workB, err := st.ClaimAgentRun(ctx, workerB)
	if err != nil {
		t.Fatalf("tenant B worker claim: %v", err)
	}
	if _, err := st.ActiveAgentRunForWorker(ctx, workerA, runB.ID); err == nil {
		t.Fatal("tenant A worker reached tenant B active run")
	}
	if err := st.CompleteAgentRun(ctx, workerA, agentcontract.ResultEnvelope{
		Contract: agentcontract.Version, AgentTaskID: taskB.ID, AgentRunID: runB.ID, OrgID: orgB,
		Phase: agentcontract.PhasePropose, InputDigest: workB.InputDigest, Provider: agentcontract.ProviderCommand,
		Status: agentcontract.ResultFailed, Error: "cross tenant",
	}); err == nil {
		t.Fatal("tenant A worker completed tenant B run")
	}
	after, err := st.AgentTaskByID(ctx, orgB, taskB.ID)
	if err != nil {
		t.Fatal(err)
	}
	if after.Status != "running" {
		t.Fatalf("tenant B task mutated by tenant A worker: %+v", after)
	}
}
