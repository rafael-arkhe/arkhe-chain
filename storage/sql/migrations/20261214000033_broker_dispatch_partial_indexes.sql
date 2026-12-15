-- Partial B-tree indexes on broker_daemon_dispatches leading with tenant_id
-- to match FORCE RLS predicates and keep daemon claim polling O(active_leases).

CREATE INDEX idx_broker_daemon_dispatches_active_lease
 ON broker_daemon_dispatches (tenant_id, lease_until)
 WHERE state IN ('LEASED', 'RUNNING');

CREATE INDEX idx_broker_daemon_dispatches_claimable
 ON broker_daemon_dispatches (tenant_id, available_at, operation_id)
 WHERE state IN ('READY', 'RETRY') AND attempts < 3;

CREATE INDEX idx_broker_daemon_dispatches_reclaimable
 ON broker_daemon_dispatches (tenant_id, lease_until, available_at, operation_id)
 WHERE state = 'LEASED' AND attempts < 3;
