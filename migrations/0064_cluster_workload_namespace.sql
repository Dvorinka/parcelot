-- +goose Up
-- Workloads with the same name, kind, and image can run in multiple
-- namespaces of one cluster, so namespace belongs in the identity key.
-- Match the exact legacy five-column unique key by catalog columns instead of
-- dropping every unique constraint, so unrelated self-hosted constraints stay
-- intact. Fail before changing anything when the expected schema is not present.
-- +goose StatementBegin
DO $$
DECLARE
    legacy_count int;
    current_count int;
    c_name text;
BEGIN
    SELECT count(*), min(conname) INTO legacy_count, c_name
    FROM pg_constraint c
    WHERE c.conrelid = 'cluster_workloads'::regclass
      AND c.contype = 'u'
      AND c.conkey = (
          SELECT array_agg(a.attnum ORDER BY k.ord)
          FROM unnest(ARRAY['org_id', 'cluster', 'workload', 'kind', 'image_reference'])
               WITH ORDINALITY AS k(name, ord)
          JOIN pg_attribute a
            ON a.attrelid = c.conrelid AND a.attname = k.name
      );
    IF legacy_count = 0 THEN
        RAISE EXCEPTION 'migration 0064 expected the 0063 five-column unique key on cluster_workloads (org_id, cluster, workload, kind, image_reference)';
    ELSIF legacy_count > 1 THEN
        RAISE EXCEPTION 'migration 0064 found % matching five-column unique constraints on cluster_workloads, expected exactly one', legacy_count;
    END IF;

    SELECT count(*) INTO current_count
    FROM pg_constraint c
    WHERE c.conrelid = 'cluster_workloads'::regclass
      AND c.contype = 'u'
      AND c.conkey = (
          SELECT array_agg(a.attnum ORDER BY k.ord)
          FROM unnest(ARRAY['org_id', 'cluster', 'namespace', 'workload', 'kind', 'image_reference'])
               WITH ORDINALITY AS k(name, ord)
          JOIN pg_attribute a
            ON a.attrelid = c.conrelid AND a.attname = k.name
      );
    IF current_count > 0 THEN
        RAISE EXCEPTION 'migration 0064 found an existing namespace-scoped unique constraint on cluster_workloads; refusing to modify unexpected schema';
    END IF;

    EXECUTE format('ALTER TABLE cluster_workloads DROP CONSTRAINT %I', c_name);
END $$;
-- +goose StatementEnd

ALTER TABLE cluster_workloads
    ADD CONSTRAINT cluster_workloads_org_cluster_namespace_workload_kind_image_key
    UNIQUE (org_id, cluster, namespace, workload, kind, image_reference);

-- +goose Down
-- Downgrading restores the legacy five-column unique key. This is only possible
-- when no workload identity has rows in multiple namespaces; conflicting data
-- aborts the migration before any constraint or row is changed.
-- +goose StatementBegin
DO $$
DECLARE
    conflicts int;
    current_count int;
    c_name text;
BEGIN
    SELECT count(*) INTO conflicts
    FROM (
        SELECT 1
        FROM cluster_workloads
        GROUP BY org_id, cluster, workload, kind, image_reference
        HAVING count(*) > 1
    ) duplicates;
    IF conflicts > 0 THEN
        RAISE EXCEPTION 'cannot downgrade migration 0064: % workload key(s) have multiple namespace rows; resolve duplicates before downgrading', conflicts;
    END IF;

    SELECT count(*), min(conname) INTO current_count, c_name
    FROM pg_constraint c
    WHERE c.conrelid = 'cluster_workloads'::regclass
      AND c.contype = 'u'
      AND c.conkey = (
          SELECT array_agg(a.attnum ORDER BY k.ord)
          FROM unnest(ARRAY['org_id', 'cluster', 'namespace', 'workload', 'kind', 'image_reference'])
               WITH ORDINALITY AS k(name, ord)
          JOIN pg_attribute a
            ON a.attrelid = c.conrelid AND a.attname = k.name
      );
    IF current_count = 0 THEN
        RAISE EXCEPTION 'migration 0064 downgrade expected the namespace-scoped unique constraint on cluster_workloads';
    ELSIF current_count > 1 THEN
        RAISE EXCEPTION 'migration 0064 downgrade found % matching namespace-scoped unique constraints on cluster_workloads, expected exactly one', current_count;
    END IF;

    EXECUTE format('ALTER TABLE cluster_workloads DROP CONSTRAINT %I', c_name);
END $$;
-- +goose StatementEnd

ALTER TABLE cluster_workloads
    ADD CONSTRAINT cluster_workloads_org_id_cluster_workload_kind_image_ref_key
    UNIQUE (org_id, cluster, workload, kind, image_reference);
