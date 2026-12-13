-- Additive migration: persist incremental MMR peaks on portable_wer_objects
-- and add descending lookup indexes for O(1) latest-row queries.
-- Original migrations remain immutable.

ALTER TABLE public.portable_wer_objects
    ADD COLUMN IF NOT EXISTS checkpoint_peaks bytea[];

CREATE INDEX IF NOT EXISTS idx_portable_wer_objects_tenant_stream_leaf_desc
    ON public.portable_wer_objects (tenant_id, stream_id, leaf_index DESC);

CREATE INDEX IF NOT EXISTS idx_wormgraph_records_tenant_seq_desc
    ON public.wormgraph_records (tenant_id, append_sequence DESC);
