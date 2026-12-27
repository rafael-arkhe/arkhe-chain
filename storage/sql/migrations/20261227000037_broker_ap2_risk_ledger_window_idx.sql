-- no-transaction
-- zero-downtime-allow: MISSING_LOCK_TIMEOUT (PostgreSQL/sqlx exige sentença única em migração -- no-transaction com CONCURRENTLY)
-- Índice B-Tree parcial covering para os hot paths `reserve_exposure` e `current_exposure` em `broker_ap2_risk_ledger`, permitindo Index-Only Scan em O(log N + K_janela) sem varrer entradas `RELEASED` ou janelas antigas.
CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_broker_ap2_risk_ledger_window_exposure
    ON broker_ap2_risk_ledger (tenant_id, channel_id, currency, window_start_unix, window_seconds)
    INCLUDE (status, amount_minor)
    WHERE status IN ('RESERVED', 'SETTLED');
