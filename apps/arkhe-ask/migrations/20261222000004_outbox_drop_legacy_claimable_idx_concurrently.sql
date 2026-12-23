-- no-transaction
-- zero-downtime-allow: MISSING_LOCK_TIMEOUT (PostgreSQL/sqlx exige sentença única em migração -- no-transaction com CONCURRENTLY)
-- Fase contract da migração 018: remove índice parcial legado sobreposto ask_verified_claimable_idx (substituído por ask_verified_claimable_custody_idx).
DROP INDEX CONCURRENTLY IF EXISTS ask_verified_claimable_idx;
