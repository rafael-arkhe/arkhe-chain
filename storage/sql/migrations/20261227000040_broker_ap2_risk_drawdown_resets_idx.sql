-- no-transaction
-- zero-downtime-allow: MISSING_LOCK_TIMEOUT (PostgreSQL/sqlx exige sentença única em migração -- no-transaction com CONCURRENTLY)
-- Índice B-Tree composto para a consulta de auditoria `drawdown_reset_audits` em `broker_ap2_risk_drawdown_resets`, reduzindo de Seq Scan O(N) + Sort O(K log K) para Index Scan O(log N + K_canal) já ordenado por `id ASC` sem colunas text livres na chave.
CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_broker_ap2_risk_drawdown_resets_channel_id
    ON broker_ap2_risk_drawdown_resets (tenant_id, channel_id, currency, id);
