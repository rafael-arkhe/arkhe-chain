-- Additive migration: replicated WORM portable WER index with FORCE RLS and append-only triggers.
CREATE TABLE portable_wer_objects (
    tenant_id text NOT NULL,
    stream_id text NOT NULL,
    leaf_index bigint NOT NULL CHECK (leaf_index >= 0),
    execution_id text NOT NULL CHECK (length(trim(execution_id)) > 0),
    record_hash bytea NOT NULL CHECK (octet_length(record_hash) = 32),
    worm_object_uri text NOT NULL CHECK (length(trim(worm_object_uri)) > 0),
    worm_object_sha256 bytea NOT NULL CHECK (octet_length(worm_object_sha256) = 32),
    checkpoint_root bytea NOT NULL CHECK (octet_length(checkpoint_root) = 32),
    checkpoint_leaf_count bigint NOT NULL CHECK (checkpoint_leaf_count >= 1),
    tee_measurement_pcr bytea CHECK (tee_measurement_pcr IS NULL OR octet_length(tee_measurement_pcr) = 32),
    witness_count integer NOT NULL CHECK (witness_count >= 0),
    external_timestamp_secs bigint,
    created_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, stream_id, leaf_index),
    UNIQUE (tenant_id, stream_id, execution_id),
    UNIQUE (tenant_id, stream_id, record_hash)
);

CREATE INDEX idx_portable_wer_objects_tenant_stream_root
    ON portable_wer_objects (tenant_id, stream_id, checkpoint_root);

DO $$
DECLARE t text := 'portable_wer_objects';
BEGIN
    EXECUTE format('ALTER TABLE %I ENABLE ROW LEVEL SECURITY', t);
    EXECUTE format('ALTER TABLE %I FORCE ROW LEVEL SECURITY', t);
    EXECUTE format('CREATE POLICY tenant_isolation_%I ON %I USING (tenant_id = arkhe_assert_tenant()) WITH CHECK (tenant_id = arkhe_assert_tenant())', t, t);
    EXECUTE format('CREATE TRIGGER %I_no_update_delete BEFORE UPDATE OR DELETE ON %I FOR EACH ROW EXECUTE FUNCTION arkhe_reject_mutation()', t, t);
    EXECUTE format('REVOKE ALL ON %I FROM PUBLIC', t);
    EXECUTE format('GRANT SELECT, INSERT ON %I TO arkhe_append', t);
    EXECUTE format('GRANT SELECT ON %I TO arkhe_read', t);
    EXECUTE format('REVOKE UPDATE, DELETE, TRUNCATE ON %I FROM arkhe_append, arkhe_read', t);
END $$;
