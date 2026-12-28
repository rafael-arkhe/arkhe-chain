-- no-transaction
-- zero-downtime-allow: MISSING_LOCK_TIMEOUT (PostgreSQL/sqlx exige sentença única em migração -- no-transaction com CONCURRENTLY)
-- Remove o índice B-Tree não-covering anterior (`000040`), integralmente coberto por `idx_broker_ap2_risk_drawdown_resets_channel_covering` (`000041`), evitando amplificação duplicada de escrita e garantindo seleção determinística do Index-Only Scan.
DROP INDEX CONCURRENTLY IF EXISTS idx_broker_ap2_risk_drawdown_resets_channel_id;
