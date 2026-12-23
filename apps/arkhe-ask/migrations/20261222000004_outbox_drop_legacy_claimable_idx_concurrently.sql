-- no-transaction
-- zero-downtime-allow: MISSING_LOCK_TIMEOUT (PostgreSQL/sqlx exige sentença única em migração -- no-transaction com CONCURRENTLY)
-- Fase contract da migração 018: remove o índice parcial legado sobreposto `ask_verified_claimable_idx`
-- (substituído por `ask_verified_claimable_custody_idx` em `20261221000018_outbox_claimable_custody_idx.sql`).
DROP INDEX CONCURRENTLY IF EXISTS ask_verified_claimable_idx;
