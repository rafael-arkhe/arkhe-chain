-- Limpeza zero-downtime (delete first): revoga privilégios UPDATE e remove as
-- colunas órfãs `lease_expires_at` e `lease_owner` introduzidas na migração 008
-- (substituídas por `claimed_until` e `claim_token` na migração 009;
-- zero referências em `apps/arkhe-ask/src/`).
SET LOCAL lock_timeout = '2s';

DO $$
BEGIN
    IF EXISTS (
        SELECT 1
        FROM information_schema.columns
        WHERE table_schema = current_schema()
          AND table_name = 'ask_verified_outbox'
          AND column_name = 'lease_expires_at'
    ) THEN
        REVOKE UPDATE (lease_expires_at) ON ask_verified_outbox FROM arkhe_ask_relay;
    END IF;

    IF EXISTS (
        SELECT 1
        FROM information_schema.columns
        WHERE table_schema = current_schema()
          AND table_name = 'ask_verified_outbox'
          AND column_name = 'lease_owner'
    ) THEN
        REVOKE UPDATE (lease_owner) ON ask_verified_outbox FROM arkhe_ask_relay;
    END IF;
END $$;

ALTER TABLE ask_verified_outbox
    DROP COLUMN IF EXISTS lease_expires_at,
    DROP COLUMN IF EXISTS lease_owner;
