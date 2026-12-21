-- Remove colunas órfãs de lease da migração 008 (0 referências em src/; substituídas por claimed_until/claim_token na migração 009).
ALTER TABLE ask_verified_outbox
    DROP COLUMN IF EXISTS lease_expires_at,
    DROP COLUMN IF EXISTS lease_owner;
