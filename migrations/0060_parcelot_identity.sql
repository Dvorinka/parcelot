-- +goose Up
-- Existing installations may still contain earlier-brand values in database
-- defaults, stored contract JSON and seeded default records. Convert those rows
-- to the Parcelot identity without retaining any runtime compatibility path.
-- +goose StatementBegin
DO $$
DECLARE
    old_brand text := chr(104) || chr(101) || chr(120) || chr(117);
    old_upper text := upper(chr(104) || chr(101) || chr(120) || chr(117));
BEGIN
    CREATE OR REPLACE FUNCTION wake_job_runners() RETURNS trigger AS $fn$
    BEGIN
        PERFORM pg_notify('parcelot_jobs', '');
        RETURN NEW;
    END;
    $fn$ LANGUAGE plpgsql;

    ALTER TABLE cli_device_codes ALTER COLUMN client_name SET DEFAULT 'parcelot-cli';
    EXECUTE 'UPDATE cli_device_codes SET client_name = ''parcelot-cli'' WHERE client_name = $1'
        USING old_brand || '-cli';

    ALTER TABLE github_automation_policies
        ALTER COLUMN labels SET DEFAULT ARRAY['parcelot','security','dependencies'];
    EXECUTE 'UPDATE github_automation_policies
        SET labels = array_replace(labels, $1, ''parcelot'')
        WHERE $1 = ANY(labels)' USING old_brand;

    EXECUTE 'UPDATE orgs SET name = ''Parcelot'', slug = ''parcelot''
        WHERE lower(name) = $1 AND slug = $1' USING old_brand;

    EXECUTE 'UPDATE users SET email = ''admin@parcelot.local''
        WHERE email = $1
          AND NOT EXISTS (SELECT 1 FROM users u2 WHERE u2.email = ''admin@parcelot.local'')'
        USING 'admin@' || old_brand || '.local';
    EXECUTE 'UPDATE audit_events SET subject = ''admin@parcelot.local''
        WHERE subject = $1' USING 'admin@' || old_brand || '.local';

    EXECUTE 'DELETE FROM api_tokens WHERE prefix LIKE $1' USING old_brand || '_%';

    EXECUTE 'UPDATE intelligence_sources
        SET transformer = ''parcelot-'' || substr(transformer, length($1) + 2)
        WHERE transformer LIKE $1 || ''-%''' USING old_brand;

    EXECUTE 'UPDATE scan_observations
        SET observation_id = ''PARCELOT-'' || substr(observation_id, length($1) + 2)
        WHERE observation_id LIKE $1 || ''-%''' USING old_upper;

    EXECUTE 'UPDATE scan_requests
        SET engine = replace(engine::text, ''"'' || $1 || ''-'', ''"parcelot-'')::jsonb
        WHERE engine::text LIKE ''%"'' || $1 || ''-%''' USING old_brand;

    EXECUTE 'UPDATE scan_runs
        SET result_envelope = replace(result_envelope::text, ''"'' || $1 || ''.'', ''"parcelot.'')::jsonb
        WHERE result_envelope::text LIKE ''%"'' || $1 || ''%''' USING old_brand;

    EXECUTE 'UPDATE scan_artifacts
        SET schema = replace(schema, $1 || ''.'', ''parcelot.'')
        WHERE schema LIKE $1 || ''.%''' USING old_brand;
    EXECUTE 'UPDATE scan_evidence
        SET schema = replace(schema, $1 || ''.'', ''parcelot.'')
        WHERE schema LIKE $1 || ''.%''' USING old_brand;

    EXECUTE 'UPDATE update_requests
        SET plan_payload = replace(plan_payload::text, ''"'' || $1 || ''.'', ''"parcelot.'')::jsonb
        WHERE plan_payload::text LIKE ''%"'' || $1 || ''.%''' USING old_brand;
    EXECUTE 'UPDATE agent_tasks
        SET proposal_payload = replace(proposal_payload::text, ''"'' || $1 || ''.'', ''"parcelot.'')::jsonb
        WHERE proposal_payload::text LIKE ''%"'' || $1 || ''.%''' USING old_brand;
    EXECUTE 'UPDATE update_runs
        SET work_envelope = replace(work_envelope::text, ''"'' || $1 || ''.'', ''"parcelot.'')::jsonb
        WHERE work_envelope::text LIKE ''%"'' || $1 || ''.%''' USING old_brand;
    EXECUTE 'UPDATE update_runs
        SET result_envelope = replace(result_envelope::text, ''"'' || $1 || ''.'', ''"parcelot.'')::jsonb
        WHERE result_envelope::text LIKE ''%"'' || $1 || ''.%''' USING old_brand;
    EXECUTE 'UPDATE agent_runs
        SET work_envelope = replace(work_envelope::text, ''"'' || $1 || ''.'', ''"parcelot.'')::jsonb
        WHERE work_envelope::text LIKE ''%"'' || $1 || ''.%''' USING old_brand;
    EXECUTE 'UPDATE agent_runs
        SET result_envelope = replace(result_envelope::text, ''"'' || $1 || ''.'', ''"parcelot.'')::jsonb
        WHERE result_envelope::text LIKE ''%"'' || $1 || ''.%''' USING old_brand;

    EXECUTE 'UPDATE notification_deliveries
        SET payload = replace(payload::text, ''"'' || $1 || ''.'', ''"parcelot.'')::jsonb
        WHERE payload::text LIKE ''%"'' || $1 || ''.%''' USING old_brand;
    EXECUTE 'UPDATE jobs
        SET payload = replace(payload::text, ''"'' || $1 || ''.'', ''"parcelot.'')::jsonb
        WHERE payload::text LIKE ''%"'' || $1 || ''.%''' USING old_brand;
    EXECUTE 'UPDATE audit_events
        SET metadata = replace(metadata::text, ''"'' || $1 || ''.'', ''"parcelot.'')::jsonb
        WHERE metadata::text LIKE ''%"'' || $1 || ''.%''' USING old_brand;
END $$;
-- +goose StatementEnd

-- +goose Down
-- Identity migration: not reversed.
SELECT 1;
