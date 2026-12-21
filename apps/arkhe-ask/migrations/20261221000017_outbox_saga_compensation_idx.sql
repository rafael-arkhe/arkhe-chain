-- no-transaction
-- zero-downtime-allow: MISSING_LOCK_TIMEOUT (PostgreSQL/sqlx exige sentença única em migração -- no-transaction com CONCURRENTLY)
-- Índice parcial para eliminar sequential scan do reconciliador Saga (`claim_next_compensation_required` e `pending_saga_compensation_count`).
CREATE INDEX CONCURRENTLY IF NOT EXISTS ask_verified_saga_compensation_idx
    ON ask_verified_outbox (created_at, event_id)
    WHERE saga_state = 'compensation_required';
