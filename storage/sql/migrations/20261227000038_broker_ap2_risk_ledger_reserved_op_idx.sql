-- no-transaction
-- zero-downtime-allow: MISSING_LOCK_TIMEOUT (PostgreSQL/sqlx exige sentença única em migração -- no-transaction com CONCURRENTLY)
-- Índice B-Tree parcial para os hot paths `reconcile_succeeded` e `reconcile_failed` por `operation_id` em `broker_ap2_risk_ledger`, mantendo lookup O(log N_ativas) restrito a reservas em voo.
CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_broker_ap2_risk_ledger_reserved_op
    ON broker_ap2_risk_ledger (tenant_id, operation_id)
    WHERE status = 'RESERVED';
