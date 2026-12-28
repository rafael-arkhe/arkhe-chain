-- no-transaction
-- zero-downtime-allow: MISSING_LOCK_TIMEOUT (PostgreSQL/sqlx exige sentença única em migração -- no-transaction com CONCURRENTLY)
-- Índice B-Tree covering (Rank 2) para o hot path `drawdown_reset_audits` em `broker_ap2_risk_drawdown_resets`, habilitando Index-Only Scan em O(log N + K) ordenado por `id ASC` sem heap fetches.
CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_broker_ap2_risk_drawdown_resets_channel_covering
    ON broker_ap2_risk_drawdown_resets (tenant_id, channel_id, currency, id)
    INCLUDE (operator_id, reason, reset_at_unix, previous_drawdown_minor);
