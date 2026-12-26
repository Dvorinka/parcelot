-- +goose Up
-- Workloads with the same name, kind, and image can run in multiple
-- namespaces of one cluster, so namespace belongs in the identity key.
-- +goose StatementBegin
DO $$
DECLARE
    c_name text;
BEGIN
    FOR c_name IN
        SELECT conname
        FROM pg_constraint
        WHERE conrelid = 'cluster_workloads'::regclass
          AND contype = 'u'
    LOOP
        EXECUTE format('ALTER TABLE cluster_workloads DROP CONSTRAINT IF EXISTS %I', c_name);
    END LOOP;
END $$;
-- +goose StatementEnd

ALTER TABLE cluster_workloads
    ADD CONSTRAINT cluster_workloads_org_cluster_namespace_workload_kind_image_key
    UNIQUE (org_id, cluster, namespace, workload, kind, image_reference);

-- +goose Down
ALTER TABLE cluster_workloads
    DROP CONSTRAINT IF EXISTS cluster_workloads_org_cluster_namespace_workload_kind_image_key;

ALTER TABLE cluster_workloads
    ADD CONSTRAINT cluster_workloads_org_id_cluster_workload_kind_image_ref_key
    UNIQUE (org_id, cluster, workload, kind, image_reference);
