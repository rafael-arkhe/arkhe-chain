-- Additive migration: append-only, tenant-isolated calibration projection tables.
-- Original migrations remain immutable.

ALTER TABLE public.work_objects
  DROP CONSTRAINT IF EXISTS work_objects_object_type_check;
ALTER TABLE public.work_objects
  ADD CONSTRAINT work_objects_object_type_check
  CHECK (object_type IN (
    'WorkIntent',
    'WorkerExecutionRecord',
    'AuthenticatedPolicyRequest',
    'FormalProof',
    'CalibrationPrediction',
    'CalibrationOutcome',
    'CalibrationReport'
  ));

CREATE TABLE public.calibration_pairs (
    tenant_id text NOT NULL,
    cohort_digest bytea NOT NULL CHECK (octet_length(cohort_digest) = 32),
    prediction_ref bytea NOT NULL CHECK (octet_length(prediction_ref) = 32),
    outcome_ref bytea NOT NULL CHECK (octet_length(outcome_ref) = 32),
    predicted_bps integer NOT NULL CHECK (predicted_bps >= 0 AND predicted_bps <= 10000),
    observed boolean NOT NULL,
    predicted_at bigint NOT NULL CHECK (predicted_at >= 0),
    resolved_at bigint NOT NULL CHECK (resolved_at > predicted_at),
    policy_digest bytea CHECK (policy_digest IS NULL OR octet_length(policy_digest) = 32),
    source text NOT NULL DEFAULT 'native' CHECK (source IN ('native', 'intra')),
    created_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, cohort_digest, prediction_ref),
    UNIQUE (tenant_id, outcome_ref)
);

CREATE INDEX idx_calibration_pairs_tenant_cohort_created
    ON public.calibration_pairs (tenant_id, cohort_digest, created_at ASC);

CREATE TABLE public.calibration_snapshots (
    tenant_id text NOT NULL,
    cohort_digest bytea NOT NULL CHECK (octet_length(cohort_digest) = 32),
    snapshot_sequence bigserial NOT NULL,
    report_digest bytea NOT NULL CHECK (octet_length(report_digest) = 32),
    history_digest bytea NOT NULL CHECK (octet_length(history_digest) = 32),
    worker_record_hash bytea NOT NULL CHECK (octet_length(worker_record_hash) = 32),
    sample_count integer NOT NULL CHECK (sample_count >= 0),
    minimum_samples integer NOT NULL CHECK (minimum_samples > 0),
    status text NOT NULL CHECK (status IN ('InsufficientHistory', 'DescriptiveMetricsAvailable')),
    created_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, cohort_digest, report_digest)
);

CREATE INDEX idx_calibration_snapshots_latest
    ON public.calibration_snapshots (tenant_id, cohort_digest, snapshot_sequence DESC);

DO $$
DECLARE t text;
BEGIN
    FOREACH t IN ARRAY ARRAY['calibration_pairs', 'calibration_snapshots'] LOOP
        EXECUTE format('ALTER TABLE public.%I ENABLE ROW LEVEL SECURITY', t);
        EXECUTE format('ALTER TABLE public.%I FORCE ROW LEVEL SECURITY', t);
        EXECUTE format('CREATE POLICY tenant_isolation_%I ON public.%I USING (tenant_id = arkhe_assert_tenant()) WITH CHECK (tenant_id = arkhe_assert_tenant())', t, t);
        EXECUTE format('CREATE TRIGGER %I_no_update_delete BEFORE UPDATE OR DELETE ON public.%I FOR EACH ROW EXECUTE FUNCTION arkhe_reject_mutation()', t, t);
        EXECUTE format('REVOKE ALL ON public.%I FROM PUBLIC', t);
        EXECUTE format('GRANT SELECT, INSERT ON public.%I TO arkhe_append', t);
        EXECUTE format('GRANT SELECT ON public.%I TO arkhe_read', t);
        EXECUTE format('REVOKE UPDATE, DELETE, TRUNCATE ON public.%I FROM arkhe_append, arkhe_read', t);
    END LOOP;
END $$;

REVOKE ALL ON SEQUENCE public.calibration_snapshots_snapshot_sequence_seq FROM PUBLIC;
GRANT USAGE, SELECT ON SEQUENCE public.calibration_snapshots_snapshot_sequence_seq TO arkhe_append;
GRANT SELECT ON SEQUENCE public.calibration_snapshots_snapshot_sequence_seq TO arkhe_read;
