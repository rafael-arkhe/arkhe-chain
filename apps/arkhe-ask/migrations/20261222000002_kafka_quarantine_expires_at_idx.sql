-- no-transaction
-- zero-downtime-allow: MISSING_LOCK_TIMEOUT (PostgreSQL/sqlx exige sentença única em migração -- no-transaction com CONCURRENTLY)
-- Índice B-Tree para eliminar sequential scan em `ask_quarantine_purge_expired` sobre `ask_kafka_quarantine (expires_at)`.
CREATE INDEX CONCURRENTLY IF NOT EXISTS ask_kafka_quarantine_expires_at_idx
    ON ask_kafka_quarantine (expires_at);
