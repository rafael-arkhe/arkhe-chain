-- Additive migration: monotonic sequence cursor and delta-read index for calibration_pairs.
-- Original migrations remain immutable.

ALTER TABLE public.calibration_pairs
    ADD COLUMN pair_sequence bigint GENERATED ALWAYS AS IDENTITY NOT NULL;

CREATE INDEX idx_calibration_pairs_tenant_cohort_seq
    ON public.calibration_pairs (tenant_id, cohort_digest, pair_sequence ASC);

REVOKE ALL ON SEQUENCE public.calibration_pairs_pair_sequence_seq FROM PUBLIC;
GRANT USAGE, SELECT ON SEQUENCE public.calibration_pairs_pair_sequence_seq TO arkhe_append;
GRANT SELECT ON SEQUENCE public.calibration_pairs_pair_sequence_seq TO arkhe_read;
