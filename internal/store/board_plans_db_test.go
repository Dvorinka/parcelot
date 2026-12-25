//go:build dbtest

package store

import (
	"context"
	"testing"

	"github.com/google/uuid"
)

func TestBoardPlanPersistIsolationAndClearDB(t *testing.T) {
	st, ctx := openDBTestStore(t)
	orgID, userID := newDBTestOrgAndUser(t, st, ctx)
	otherOrgID, _ := newDBTestOrgAndUser(t, st, ctx)

	secondUserID := uuid.New()
	suffix := uuid.NewString()[:8]
	if _, err := st.pool.Exec(ctx, `INSERT INTO users (id, email, name, password_hash) VALUES ($1,$2,$3,'unused')`,
		secondUserID, "board-"+suffix+"@example.invalid", "board second"); err != nil {
		t.Fatalf("insert second user: %v", err)
	}
	if _, err := st.pool.Exec(ctx, `INSERT INTO org_members (org_id, user_id, role) VALUES ($1,$2,'member')`,
		orgID, secondUserID); err != nil {
		t.Fatalf("insert second member: %v", err)
	}
	t.Cleanup(func() {
		_, _ = st.pool.Exec(context.Background(), `DELETE FROM users WHERE id=$1`, secondUserID)
	})

	empty, err := st.BoardPlan(ctx, orgID, userID)
	if err != nil || len(empty.Items) != 0 || empty.UpdatedAt != nil {
		t.Fatalf("initial plan = %+v, %v; want empty without updated_at", empty, err)
	}
	items := []BoardPlanItem{{
		Key: "npm:lodash:app", ProjectID: uuid.New(), PackageName: "lodash",
		PackageVersion: "4.17.20", Ecosystem: "npm", SourcePath: "package.json",
		SuggestedVersion: "4.17.21", VulnerabilityIDs: []string{"CVE-2021-23337"},
		TargetRoute: "update",
	}}
	stored, err := st.PutBoardPlan(ctx, orgID, userID, items)
	if err != nil || stored.UpdatedAt == nil || len(stored.Items) != 1 {
		t.Fatalf("PutBoardPlan = %+v, %v", stored, err)
	}
	got, err := st.BoardPlan(ctx, orgID, userID)
	if err != nil || len(got.Items) != 1 || got.Items[0].Key != "npm:lodash:app" ||
		got.Items[0].SuggestedVersion != "4.17.21" || len(got.Items[0].VulnerabilityIDs) != 1 {
		t.Fatalf("BoardPlan = %+v, %v", got, err)
	}

	// Another user in the same org and another org must not see the plan.
	if other, err := st.BoardPlan(ctx, orgID, secondUserID); err != nil || len(other.Items) != 0 {
		t.Fatalf("second user plan = %+v, %v; want empty", other, err)
	}
	if other, err := st.BoardPlan(ctx, otherOrgID, userID); err != nil || len(other.Items) != 0 {
		t.Fatalf("foreign org plan = %+v, %v; want empty", other, err)
	}
	if _, err := st.PutBoardPlan(ctx, orgID, secondUserID, []BoardPlanItem{{Key: "second"}}); err != nil {
		t.Fatalf("put second user plan: %v", err)
	}
	if got, _ := st.BoardPlan(ctx, orgID, userID); len(got.Items) != 1 || got.Items[0].Key != "npm:lodash:app" {
		t.Fatalf("primary plan overwritten by second user: %+v", got)
	}

	// Replacing an empty plan stores [] and clearing is idempotent.
	if stored, err := st.PutBoardPlan(ctx, orgID, userID, []BoardPlanItem{}); err != nil || stored.Items == nil || len(stored.Items) != 0 {
		t.Fatalf("empty replace = %+v, %v", stored, err)
	}
	if err := st.DeleteBoardPlan(ctx, orgID, userID); err != nil {
		t.Fatalf("DeleteBoardPlan: %v", err)
	}
	if got, err := st.BoardPlan(ctx, orgID, userID); err != nil || len(got.Items) != 0 {
		t.Fatalf("after delete = %+v, %v", got, err)
	}
	if err := st.DeleteBoardPlan(ctx, orgID, userID); err != nil {
		t.Fatalf("idempotent DeleteBoardPlan: %v", err)
	}
	if other, _ := st.BoardPlan(ctx, orgID, secondUserID); len(other.Items) != 1 {
		t.Fatalf("second user plan changed by primary delete: %+v", other)
	}
}
