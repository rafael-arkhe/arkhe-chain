-- no-transaction
-- Limpeza zero-downtime (delete first): remove o índice parcial redundante
-- `ask_verified_outbox_claimable_idx` (migração 008), preservando `ask_verified_claimable_idx` (009).
DROP INDEX CONCURRENTLY IF EXISTS ask_verified_outbox_claimable_idx;
