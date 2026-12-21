-- no-transaction
-- Remove índice parcial redundante ask_verified_outbox_claimable_idx (substituído por ask_verified_claimable_idx na migração 009).
DROP INDEX CONCURRENTLY IF EXISTS ask_verified_outbox_claimable_idx;
