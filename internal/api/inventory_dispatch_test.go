package api

import (
	"context"
	"strings"
	"testing"

	"github.com/google/uuid"
)

func TestInventoryDispatchForceFlag(t *testing.T) {
	orgID := uuid.New()
	projectID := uuid.New()
	const commitSHA = "abcdef0123456789abcdef0123456789abcdef01"

	type call struct {
		orgID, projectID uuid.UUID
		commit           string
		force            bool
	}
	var regularCalls, forceCalls []call
	regular := func(ctx context.Context, orgID, projectID uuid.UUID, commit string) error {
		regularCalls = append(regularCalls, call{orgID: orgID, projectID: projectID, commit: commit})
		return nil
	}
	forced := func(ctx context.Context, orgID, projectID uuid.UUID, commit string, force bool) error {
		forceCalls = append(forceCalls, call{orgID: orgID, projectID: projectID, commit: commit, force: force})
		return nil
	}

	// force=true payload produced by the enqueue helper routes to the force path.
	rawForce := inventoryTargetPayload(projectID, strings.ToUpper(commitSHA), true)
	if !strings.Contains(string(rawForce), `"force":true`) {
		t.Fatalf("force payload = %s, want force:true", rawForce)
	}
	if err := dispatchProjectInventoryJob(context.Background(), orgID, rawForce, regular, forced); err != nil {
		t.Fatalf("dispatch force payload: %v", err)
	}
	if len(forceCalls) != 1 || len(regularCalls) != 0 {
		t.Fatalf("force payload dispatch: force=%v regular=%v", forceCalls, regularCalls)
	}
	if got := forceCalls[0]; got.orgID != orgID || got.projectID != projectID || got.commit != commitSHA || !got.force {
		t.Fatalf("force dispatch call = %+v", got)
	}

	// Default payload leaves force false and keeps the regular path.
	rawDefault := inventoryTargetPayload(projectID, commitSHA, false)
	if strings.Contains(string(rawDefault), `"force"`) {
		t.Fatalf("default payload unexpectedly has force: %s", rawDefault)
	}
	if err := dispatchProjectInventoryJob(context.Background(), orgID, rawDefault, regular, forced); err != nil {
		t.Fatalf("dispatch default payload: %v", err)
	}
	if len(forceCalls) != 1 || len(regularCalls) != 1 {
		t.Fatalf("default payload dispatch: force=%v regular=%v", forceCalls, regularCalls)
	}
	if got := regularCalls[0]; got.orgID != orgID || got.projectID != projectID || got.commit != commitSHA || got.force {
		t.Fatalf("default dispatch call = %+v", got)
	}

	// Explicit force=false and missing force both stay on the regular path.
	for _, raw := range []string{
		`{"project_id":"` + projectID.String() + `","target_commit_sha":"` + commitSHA + `","force":false}`,
		`{"project_id":"` + projectID.String() + `","target_commit_sha":"` + commitSHA + `"}`,
	} {
		if err := dispatchProjectInventoryJob(context.Background(), orgID, []byte(raw), regular, forced); err != nil {
			t.Fatalf("dispatch %s: %v", raw, err)
		}
	}
	if len(forceCalls) != 1 || len(regularCalls) != 3 {
		t.Fatalf("regular-only payloads dispatch: force=%v regular=%v", forceCalls, regularCalls)
	}
	for _, got := range regularCalls[1:] {
		if got.commit != commitSHA || got.force {
			t.Fatalf("regular-only dispatch call = %+v", got)
		}
	}

	// Malformed project ids and payloads fail before any runner dispatch.
	if err := dispatchProjectInventoryJob(context.Background(), orgID, []byte(`{"project_id":"not-a-uuid","force":true}`), regular, forced); err == nil {
		t.Fatal("invalid project_id accepted")
	}
	if err := dispatchProjectInventoryJob(context.Background(), orgID, []byte(`{`), regular, forced); err == nil {
		t.Fatal("malformed payload accepted")
	}
	if len(forceCalls) != 1 || len(regularCalls) != 3 {
		t.Fatalf("error payloads dispatched: force=%v regular=%v", forceCalls, regularCalls)
	}
}
