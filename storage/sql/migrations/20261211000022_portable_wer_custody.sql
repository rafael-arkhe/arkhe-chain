-- Additive migration: original migrations remain immutable.
-- Durable append-only PostgreSQL custody for PortableWer bundles and SignedCheckpoint anchors.
CREATE TABLE portable_wer_records (
    tenant_id text NOT NULL,
    stream_id text NOT NULL,
    leaf_index bigint NOT NULL CHECK (leaf_index >= 0),
    execution_id text NOT NULL CHECK (length(execution_id) > 0),
    record_hash bytea NOT NULL CHECK (octet_length(record_hash) = 32),
    intent_digest bytea NOT NULL CHECK (octet_length(intent_digest) = 32),
    worker_digest bytea NOT NULL CHECK (octet_length(worker_digest) = 32),
    worker_key_id text,
    checkpoint_root bytea NOT NULL CHECK (octet_length(checkpoint_root) = 32),
    issued_at bigint NOT NULL CHECK (issued_at >= 0),
    bundle jsonb NOT NULL CHECK (jsonb_typeof(bundle) = 'object'),
    created_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, stream_id, leaf_index),
    UNIQUE (tenant_id, stream_id, execution_id),
    UNIQUE (tenant_id, record_hash)
);

CREATE TABLE portable_wer_checkpoints (
    tenant_id text NOT NULL,
    stream_id text NOT NULL,
    leaf_count bigint NOT NULL CHECK (leaf_count >= 1),
    mmr_size bigint NOT NULL CHECK (mmr_size >= 1),
    root bytea NOT NULL CHECK (octet_length(root) = 32),
    covered_up_to bytea NOT NULL CHECK (octet_length(covered_up_to) = 32),
    log_id bytea NOT NULL CHECK (octet_length(log_id) = 32),
    log_key_id text,
    issued_at bigint NOT NULL CHECK (issued_at >= 0),
    checkpoint jsonb NOT NULL CHECK (jsonb_typeof(checkpoint) = 'object'),
    timestamp_proof jsonb CHECK (timestamp_proof IS NULL OR jsonb_typeof(timestamp_proof) = 'object'),
    created_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, stream_id, leaf_count)
);

CREATE INDEX portable_wer_records_issued_idx
    ON portable_wer_records (tenant_id, stream_id, issued_at);

CREATE INDEX portable_wer_checkpoints_issued_idx
    ON portable_wer_checkpoints (tenant_id, stream_id, issued_at);

DO $$
DECLARE t text;
BEGIN
    FOREACH t IN ARRAY ARRAY['portable_wer_records', 'portable_wer_checkpoints'] LOOP
        EXECUTE format('ALTER TABLE %I ENABLE ROW LEVEL SECURITY', t);
        EXECUTE format('ALTER TABLE %I FORCE ROW LEVEL SECURITY', t);
        EXECUTE format('CREATE POLICY tenant_isolation_%I ON %I USING (tenant_id = arkhe_assert_tenant()) WITH CHECK (tenant_id = arkhe_assert_tenant())', t, t);
        EXECUTE format('CREATE TRIGGER %I_no_update_delete BEFORE UPDATE OR DELETE ON %I FOR EACH ROW EXECUTE FUNCTION arkhe_reject_mutation()', t, t);
        EXECUTE format('REVOKE ALL ON %I FROM PUBLIC', t);
        EXECUTE format('GRANT SELECT, INSERT ON %I TO arkhe_append', t);
        EXECUTE format('GRANT SELECT ON %I TO arkhe_read', t);
        EXECUTE format('REVOKE UPDATE, DELETE, TRUNCATE ON %I FROM arkhe_append, arkhe_read', t);
    END LOOP;
END $$;
