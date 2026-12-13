-- Additive migration: monotonic sequence watermark on calibration_pairs and
-- serialized incremental CohortAccumulator checkpoints on calibration_snapshots.
-- Original migrations remain immutable.

ALTER TABLE public.calibration_pairs
    ADD COLUMN IF NOT EXISTS pair_sequence bigserial NOT NULL;

REVOKE ALL ON SEQUENCE public.calibration_pairs_pair_sequence_seq FROM PUBLIC;
GRANT USAGE, SELECT ON SEQUENCE public.calibration_pairs_pair_sequence_seq TO arkhe_append;
GRANT SELECT ON SEQUENCE public.calibration_pairs_pair_sequence_seq TO arkhe_read;

CREATE INDEX IF NOT EXISTS idx_calibration_pairs_tenant_cohort_seq
    ON public.calibration_pairs (tenant_id, cohort_digest, pair_sequence ASC);

ALTER TABLE public.calibration_snapshots
    ADD COLUMN IF NOT EXISTS last_pair_sequence bigint NOT NULL DEFAULT 0 CHECK (last_pair_sequence >= 0),
    ADD COLUMN IF NOT EXISTS accumulator_state jsonb;
