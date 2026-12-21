-- no-transaction
-- zero-downtime-allow: MISSING_LOCK_TIMEOUT (PostgreSQL/sqlx exige sentença única em migração -- no-transaction com CONCURRENTLY)
-- Índice parcial expand-and-contract alinhado ao predicado de `claim_next_pending` (`published_at IS NULL AND saga_state = 'custody_committed'`).
CREATE INDEX CONCURRENTLY IF NOT EXISTS ask_verified_claimable_custody_idx
    ON ask_verified_outbox (created_at, event_id)
    WHERE published_at IS NULL AND saga_state = 'custody_committed';
