//go:build dbtest

package store

import (
	"bytes"
	"context"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/dvorinka/parcelot/migrations"
)

func migrationSection(t *testing.T, filename string, down bool) string {
	t.Helper()
	raw, err := migrations.FS.ReadFile(filename)
	if err != nil {
		t.Fatalf("read migration %s: %v", filename, err)
	}
	marker := []byte("-- +goose Down")
	idx := bytes.Index(raw, marker)
	if idx < 0 {
		if down {
			t.Fatalf("migration %s has no Down section", filename)
		}
		return string(raw)
	}
	if down {
		return string(raw[idx+len(marker):])
	}
	return string(raw[:idx])
}

func rawSQL(ctx context.Context, conn *pgxpool.Conn, sqlText string) error {
	_, err := conn.Conn().PgConn().Exec(ctx, sqlText).ReadAll()
	return err
}

func setupMigration0064Schema(t *testing.T, ctx context.Context, st *Store) (*pgxpool.Conn, string, uuid.UUID) {
	t.Helper()
	schema := "m0064_" + strings.ReplaceAll(uuid.NewString(), "-", "")
	conn, err := st.Pool().Acquire(ctx)
	if err != nil {
		t.Fatalf("acquire connection: %v", err)
	}
	t.Cleanup(func() {
		conn.Release()
		bg := context.Background()
		_, _ = st.Pool().Exec(bg, "DROP SCHEMA IF EXISTS "+schema+" CASCADE")
	})
	if err := rawSQL(ctx, conn, "CREATE SCHEMA "+schema); err != nil {
		t.Fatalf("create test schema: %v", err)
	}
	if err := rawSQL(ctx, conn, "SET search_path TO "+schema+", public"); err != nil {
		t.Fatalf("set search_path: %v", err)
	}
	if err := rawSQL(ctx, conn, "CREATE TABLE orgs (id uuid PRIMARY KEY)"); err != nil {
		t.Fatalf("create test orgs table: %v", err)
	}
	orgID := uuid.New()
	if err := rawSQL(ctx, conn, "INSERT INTO orgs(id) VALUES ('"+orgID.String()+"')"); err != nil {
		t.Fatalf("insert test org: %v", err)
	}
	if err := rawSQL(ctx, conn, migrationSection(t, "0063_cluster_workloads.sql", false)); err != nil {
		t.Fatalf("apply 0063 up: %v", err)
	}
	return conn, schema, orgID
}

func uniqueConstraintColumns(t *testing.T, ctx context.Context, conn *pgxpool.Conn) map[string][]string {
	t.Helper()
	rows, err := conn.Query(ctx, `
		SELECT c.conname, array_agg(a.attname ORDER BY u.ord)
		FROM pg_constraint c
		JOIN LATERAL unnest(c.conkey) WITH ORDINALITY AS u(attnum, ord) ON true
		JOIN pg_attribute a ON a.attrelid = c.conrelid AND a.attnum = u.attnum
		WHERE c.conrelid = 'cluster_workloads'::regclass AND c.contype = 'u'
		GROUP BY c.conname
		ORDER BY c.conname`)
	if err != nil {
		t.Fatalf("query unique constraints: %v", err)
	}
	defer rows.Close()
	out := map[string][]string{}
	for rows.Next() {
		var name string
		var cols []string
		if err := rows.Scan(&name, &cols); err != nil {
			t.Fatalf("scan unique constraint: %v", err)
		}
		out[name] = cols
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("unique constraint rows: %v", err)
	}
	return out
}

func countConstraintsWithColumns(constraints map[string][]string, want []string) (int, string) {
	count := 0
	name := ""
	for candidate, cols := range constraints {
		if len(cols) != len(want) {
			continue
		}
		matches := true
		for i := range want {
			if cols[i] != want[i] {
				matches = false
				break
			}
		}
		if matches {
			count++
			name = candidate
		}
	}
	return count, name
}

var (
	legacyWorkloadKeyColumns = []string{"org_id", "cluster", "workload", "kind", "image_reference"}
	namespaceWorkloadKeyCols = []string{"org_id", "cluster", "namespace", "workload", "kind", "image_reference"}
	unrelatedUniqueColumns   = []string{"org_id", "cluster", "source", "node"}
)

func insertWorkloadRow(t *testing.T, ctx context.Context, conn *pgxpool.Conn, orgID uuid.UUID, namespace, node string) {
	t.Helper()
	err := rawSQL(ctx, conn, "INSERT INTO cluster_workloads (org_id, cluster, namespace, workload, kind, image_reference, node) VALUES ('"+
		orgID.String()+"', 'prod-eu', '"+namespace+"', 'web', 'Deployment', 'ghcr.io/acme/app:1.2.3', '"+node+"')")
	if err != nil {
		t.Fatalf("insert workload row namespace=%s: %v", namespace, err)
	}
}

func TestMigration0064UpPreservesUnrelatedUniqueConstraintDB(t *testing.T) {
	st, ctx := openDBTestStore(t)
	conn, _, orgID := setupMigration0064Schema(t, ctx, st)
	if err := rawSQL(ctx, conn, "ALTER TABLE cluster_workloads ADD CONSTRAINT cluster_workloads_extra_unique UNIQUE (org_id, cluster, source, node)"); err != nil {
		t.Fatalf("add unrelated unique constraint: %v", err)
	}
	if err := rawSQL(ctx, conn, migrationSection(t, "0064_cluster_workload_namespace.sql", false)); err != nil {
		t.Fatalf("apply 0064 up: %v", err)
	}
	constraints := uniqueConstraintColumns(t, ctx, conn)
	if count, _ := countConstraintsWithColumns(constraints, legacyWorkloadKeyColumns); count != 0 {
		t.Fatalf("legacy five-column unique constraint still present: %v", constraints)
	}
	if count, _ := countConstraintsWithColumns(constraints, namespaceWorkloadKeyCols); count != 1 {
		t.Fatalf("namespace-scoped unique constraint count = %d, want 1: %v", count, constraints)
	}
	if count, _ := countConstraintsWithColumns(constraints, unrelatedUniqueColumns); count != 1 {
		t.Fatalf("unrelated unique constraint count = %d, want 1 preserved: %v", count, constraints)
	}
	insertWorkloadRow(t, ctx, conn, orgID, "prod", "n1")
	insertWorkloadRow(t, ctx, conn, orgID, "staging", "n2")
	if err := rawSQL(ctx, conn, "INSERT INTO cluster_workloads (org_id, cluster, namespace, workload, kind, image_reference) VALUES ('"+
		orgID.String()+"', 'prod-eu', 'prod', 'web', 'Deployment', 'ghcr.io/acme/app:1.2.3')"); err == nil {
		t.Fatal("duplicate workload row in the same namespace was accepted")
	}
}

func TestMigration0064OrdinaryDownAndUpDB(t *testing.T) {
	st, ctx := openDBTestStore(t)
	conn, _, orgID := setupMigration0064Schema(t, ctx, st)
	if err := rawSQL(ctx, conn, "ALTER TABLE cluster_workloads ADD CONSTRAINT cluster_workloads_extra_unique UNIQUE (org_id, cluster, source, node)"); err != nil {
		t.Fatalf("add unrelated unique constraint: %v", err)
	}
	up := migrationSection(t, "0064_cluster_workload_namespace.sql", false)
	down := migrationSection(t, "0064_cluster_workload_namespace.sql", true)
	if err := rawSQL(ctx, conn, up); err != nil {
		t.Fatalf("apply 0064 up: %v", err)
	}
	insertWorkloadRow(t, ctx, conn, orgID, "prod", "n1")
	if err := rawSQL(ctx, conn, down); err != nil {
		t.Fatalf("apply 0064 down: %v", err)
	}
	constraints := uniqueConstraintColumns(t, ctx, conn)
	if count, _ := countConstraintsWithColumns(constraints, legacyWorkloadKeyColumns); count != 1 {
		t.Fatalf("legacy unique constraint count after down = %d, want 1: %v", count, constraints)
	}
	if count, _ := countConstraintsWithColumns(constraints, namespaceWorkloadKeyCols); count != 0 {
		t.Fatalf("namespace unique constraint still present after down: %v", constraints)
	}
	if count, _ := countConstraintsWithColumns(constraints, unrelatedUniqueColumns); count != 1 {
		t.Fatalf("unrelated unique constraint count after down = %d, want 1: %v", count, constraints)
	}
	var rows int
	if err := conn.QueryRow(ctx, "SELECT count(*) FROM cluster_workloads WHERE org_id=$1", orgID).Scan(&rows); err != nil {
		t.Fatalf("count rows after down: %v", err)
	}
	if rows != 1 {
		t.Fatalf("rows after down = %d, want 1", rows)
	}
	if err := rawSQL(ctx, conn, up); err != nil {
		t.Fatalf("re-apply 0064 up: %v", err)
	}
	constraints = uniqueConstraintColumns(t, ctx, conn)
	if count, _ := countConstraintsWithColumns(constraints, namespaceWorkloadKeyCols); count != 1 {
		t.Fatalf("namespace unique constraint count after re-up = %d, want 1: %v", count, constraints)
	}
	if count, _ := countConstraintsWithColumns(constraints, legacyWorkloadKeyColumns); count != 0 {
		t.Fatalf("legacy unique constraint reappeared after re-up: %v", constraints)
	}
	if count, _ := countConstraintsWithColumns(constraints, unrelatedUniqueColumns); count != 1 {
		t.Fatalf("unrelated unique constraint count after re-up = %d, want 1: %v", count, constraints)
	}
}

func TestMigration0064DowngradeRefusesNamespaceConflictTransactionallyDB(t *testing.T) {
	st, ctx := openDBTestStore(t)
	conn, _, orgID := setupMigration0064Schema(t, ctx, st)
	up := migrationSection(t, "0064_cluster_workload_namespace.sql", false)
	down := migrationSection(t, "0064_cluster_workload_namespace.sql", true)
	if err := rawSQL(ctx, conn, up); err != nil {
		t.Fatalf("apply 0064 up: %v", err)
	}
	insertWorkloadRow(t, ctx, conn, orgID, "prod", "n1")
	insertWorkloadRow(t, ctx, conn, orgID, "staging", "n2")
	before := uniqueConstraintColumns(t, ctx, conn)
	if err := rawSQL(ctx, conn, "BEGIN"); err != nil {
		t.Fatalf("begin transaction: %v", err)
	}
	err := rawSQL(ctx, conn, down)
	if err == nil || !strings.Contains(err.Error(), "cannot downgrade migration 0064") {
		_ = rawSQL(ctx, conn, "ROLLBACK")
		t.Fatalf("conflicting downgrade error = %v, want safe refusal", err)
	}
	if err := rawSQL(ctx, conn, "ROLLBACK"); err != nil {
		t.Fatalf("roll back downgrade: %v", err)
	}
	after := uniqueConstraintColumns(t, ctx, conn)
	if count, _ := countConstraintsWithColumns(after, namespaceWorkloadKeyCols); count != 1 {
		t.Fatalf("namespace unique constraint changed after refused downgrade: before=%v after=%v", before, after)
	}
	if count, _ := countConstraintsWithColumns(after, legacyWorkloadKeyColumns); count != 0 {
		t.Fatalf("legacy unique constraint added after refused downgrade: %v", after)
	}
	var rows int
	if err := conn.QueryRow(ctx, "SELECT count(*) FROM cluster_workloads WHERE org_id=$1", orgID).Scan(&rows); err != nil {
		t.Fatalf("count rows after refused downgrade: %v", err)
	}
	if rows != 2 {
		t.Fatalf("rows after refused downgrade = %d, want 2 (no data deletion)", rows)
	}
	var namespaces []string
	rowsQuery, err := conn.Query(ctx, "SELECT namespace FROM cluster_workloads WHERE org_id=$1 ORDER BY namespace", orgID)
	if err != nil {
		t.Fatalf("query namespaces: %v", err)
	}
	defer rowsQuery.Close()
	for rowsQuery.Next() {
		var namespace string
		if err := rowsQuery.Scan(&namespace); err != nil {
			t.Fatalf("scan namespace: %v", err)
		}
		namespaces = append(namespaces, namespace)
	}
	if strings.Join(namespaces, ",") != "prod,staging" {
		t.Fatalf("namespaces after refused downgrade = %v, want prod,staging", namespaces)
	}
}

func TestMigration0064UpRefusesUnexpectedSchemaSafelyDB(t *testing.T) {
	st, ctx := openDBTestStore(t)
	conn, _, _ := setupMigration0064Schema(t, ctx, st)
	if err := rawSQL(ctx, conn, "ALTER TABLE cluster_workloads ADD CONSTRAINT cluster_workloads_extra_unique UNIQUE (org_id, cluster, source, node)"); err != nil {
		t.Fatalf("add unrelated unique constraint: %v", err)
	}
	constraints := uniqueConstraintColumns(t, ctx, conn)
	_, legacyName := countConstraintsWithColumns(constraints, legacyWorkloadKeyColumns)
	if legacyName == "" {
		t.Fatalf("expected 0063 five-column unique constraint: %v", constraints)
	}
	if err := rawSQL(ctx, conn, "ALTER TABLE cluster_workloads DROP CONSTRAINT "+pgx.Identifier{legacyName}.Sanitize()); err != nil {
		t.Fatalf("drop legacy constraint to simulate unexpected schema: %v", err)
	}
	err := rawSQL(ctx, conn, migrationSection(t, "0064_cluster_workload_namespace.sql", false))
	if err == nil || !strings.Contains(err.Error(), "migration 0064 expected") {
		t.Fatalf("unexpected schema migration error = %v, want safe refusal", err)
	}
	constraints = uniqueConstraintColumns(t, ctx, conn)
	if count, _ := countConstraintsWithColumns(constraints, namespaceWorkloadKeyCols); count != 0 {
		t.Fatalf("unexpected schema migration added a namespace unique constraint: %v", constraints)
	}
	if count, _ := countConstraintsWithColumns(constraints, unrelatedUniqueColumns); count != 1 {
		t.Fatalf("unexpected schema migration changed unrelated unique constraint: %v", constraints)
	}
}
