-- Seed preview_dispatches on enqueue and add tenant-leading partial indexes
-- so preview worker polling scales with active dispatches instead of history.
INSERT INTO preview_dispatches (tenant_id, requested_by, operation_id)
SELECT tenant_id, requested_by, operation_id
FROM preview_jobs
ON CONFLICT DO NOTHING;

-- Allow enqueue role to seed initial READY dispatch rows only; UPDATE and DELETE stay revoked.
GRANT INSERT ON preview_dispatches TO arkhe_preview_enqueue;

-- Partial B-tree indexes with tenant_id leading to match RLS predicates.
CREATE INDEX IF NOT EXISTS preview_dispatches_active_leases_idx
    ON preview_dispatches (tenant_id, lease_until)
    WHERE state IN ('LEASED', 'RUNNING');

CREATE INDEX IF NOT EXISTS preview_dispatches_ready_unscoped_idx
    ON preview_dispatches (tenant_id, available_at, operation_id)
    WHERE state IN ('READY', 'RETRY') AND attempts < 3;

CREATE INDEX IF NOT EXISTS preview_dispatches_ready_scoped_idx
    ON preview_dispatches (tenant_id, requested_by, available_at, operation_id)
    WHERE state IN ('READY', 'RETRY') AND attempts < 3;

CREATE INDEX IF NOT EXISTS preview_dispatches_reclaim_scoped_idx
    ON preview_dispatches (tenant_id, requested_by, lease_until, available_at, operation_id)
    WHERE state = 'LEASED' AND attempts < 3;
