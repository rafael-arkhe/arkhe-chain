-- Additive migration: original migrations remain immutable.
-- Composite index enabling O(delta) tenant-scoped WormGraph checkpoint delta scans.
CREATE INDEX IF NOT EXISTS wormgraph_records_tenant_seq_idx
    ON wormgraph_records (tenant_id, append_sequence ASC)
    INCLUDE (record_hash);
