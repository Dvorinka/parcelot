package shieldpolicy

import (
	"strings"
	"testing"
	"time"
)

func TestEvaluatePolicyProfilesSignalsAndDualControlExpiry(t *testing.T) {
	policy := DefaultPolicy()
	policy.Allow = []string{"pkg:npm/org-allowed@1.0.0"}
	policy.Block = []string{"pkg:npm/org-blocked@1.0.0"}
	policy.Profiles = map[string]Profile{
		"dev": {SignalPolicy: map[string]string{"pkg.malware.feed": DecisionAllow}},
		"ci":  {SignalPolicy: map[string]string{"pkg.advisory.match": DecisionBlock}},
	}
	now := time.Date(2026, 12, 31, 12, 0, 0, 0, time.UTC)
	pkg := Package{Ecosystem: "npm", Name: "evil", Version: "1.0.0", PURL: "pkg:npm/evil@1.0.0"}
	signals := []Signal{{ID: "pkg.malware.feed", Severity: "critical", Explanation: "malicious"}}

	decision, err := Evaluate(policy, "dev", pkg, signals, nil, now)
	if err != nil || decision.Decision != DecisionAllow {
		t.Fatalf("dev profile decision = %+v err=%v", decision, err)
	}
	decision, err = Evaluate(policy, "prod", pkg, signals, nil, now)
	if err != nil || decision.Decision != DecisionBlock {
		t.Fatalf("prod default decision = %+v err=%v", decision, err)
	}
	decision, _ = Evaluate(policy, "ci", Package{Ecosystem: "npm", Name: "adv", Version: "1.0.0", PURL: "pkg:npm/adv@1.0.0"},
		[]Signal{{ID: "pkg.advisory.match", Severity: "low", Explanation: "advisory"}}, nil, now)
	if decision.Decision != DecisionBlock {
		t.Fatalf("ci signal mapping decision = %+v", decision)
	}
	allowed := Package{Ecosystem: "npm", Name: "org-allowed", Version: "1.0.0", PURL: "pkg:npm/org-allowed@1.0.0"}
	if d, _ := Evaluate(policy, "prod", allowed, signals, nil, now); d.Decision != DecisionAllow {
		t.Fatalf("explicit org allow = %+v", d)
	}
	blocked := Package{Ecosystem: "npm", Name: "org-blocked", Version: "1.0.0", PURL: "pkg:npm/org-blocked@1.0.0"}
	if d, _ := Evaluate(policy, "prod", blocked, nil, nil, now); d.Decision != DecisionBlock {
		t.Fatalf("explicit org block = %+v", d)
	}

	// A same-user approval (invalid dual control) is ignored by the evaluator.
	bad := Exception{ID: "ex1", Ecosystem: "npm", PackageName: "evil", Version: "1.0.0", Environment: "prod", Effect: "allow",
		Status: "active", RequestedBy: "user-a", ApprovedBy: "user-a", ExpiresAt: now.Add(time.Hour)}
	if d, _ := Evaluate(policy, "prod", pkg, signals, []Exception{bad}, now); d.Decision != DecisionBlock || d.ExceptionID != "" {
		t.Fatalf("same-user exception applied: %+v", d)
	}
	good := bad
	good.ApprovedBy = "user-b"
	if d, _ := Evaluate(policy, "prod", pkg, signals, []Exception{good}, now); d.Decision != DecisionAllow || d.ExceptionID != "ex1" {
		t.Fatalf("dual-control exception not applied: %+v", d)
	}
	// Expired exceptions are ignored; wrong environment/signal scope ignored.
	expired := good
	expired.ExpiresAt = now
	if d, _ := Evaluate(policy, "prod", pkg, signals, []Exception{expired}, now); d.Decision != DecisionBlock {
		t.Fatalf("expired exception applied: %+v", d)
	}
	wrongEnv := good
	wrongEnv.Environment = "dev"
	if d, _ := Evaluate(policy, "prod", pkg, signals, []Exception{wrongEnv}, now); d.Decision != DecisionBlock {
		t.Fatalf("wrong environment exception applied: %+v", d)
	}
	wrongSignal := good
	wrongSignal.SignalID = "pkg.advisory.match"
	if d, _ := Evaluate(policy, "prod", pkg, signals, []Exception{wrongSignal}, now); d.Decision != DecisionBlock {
		t.Fatalf("wrong signal exception applied: %+v", d)
	}
	// Invalid profiles / signal ids fail validation.
	badPolicy := DefaultPolicy()
	badPolicy.SignalPolicy["not.a.signal"] = DecisionBlock
	if err := badPolicy.Normalize(); err == nil || !strings.Contains(err.Error(), "unknown risk signal") {
		t.Fatalf("unknown signal accepted: %v", err)
	}
	badEnv := DefaultPolicy()
	badEnv.Profiles = map[string]Profile{"staging": {}}
	if err := badEnv.Normalize(); err == nil {
		t.Fatal("invalid profile environment accepted")
	}
}
