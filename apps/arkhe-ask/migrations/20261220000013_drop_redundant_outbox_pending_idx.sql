-- no-transaction
-- Limpeza zero-downtime (delete first): remove o índice parcial redundante
-- `ask_verified_pending_idx` (migração 003), preservando `ask_verified_claimable_idx` (009).
DROP INDEX CONCURRENTLY IF EXISTS ask_verified_pending_idx;
