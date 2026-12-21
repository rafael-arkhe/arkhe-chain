-- Adiciona colunas de máquina de estados Saga e reconciliação/compensação
-- em `ask_verified_outbox` de forma zero-downtime, preservando FORCE RLS.

SET LOCAL lock_timeout = '5s';

ALTER TABLE ask_verified_outbox
    ADD COLUMN IF NOT EXISTS saga_id TEXT;

ALTER TABLE ask_verified_outbox
    ADD COLUMN IF NOT EXISTS saga_state TEXT DEFAULT 'pending_custody' NOT NULL;

ALTER TABLE ask_verified_outbox
    ADD COLUMN IF NOT EXISTS custody_receipt_id TEXT;

ALTER TABLE ask_verified_outbox
    ADD COLUMN IF NOT EXISTS compensation_reason TEXT;

DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1
        FROM pg_constraint
        WHERE conname = 'ask_verified_outbox_saga_state_check'
          AND conrelid = 'ask_verified_outbox'::regclass
    ) THEN
        ALTER TABLE ask_verified_outbox
            ADD CONSTRAINT ask_verified_outbox_saga_state_check
            CHECK (
                saga_state IN (
                    'pending_custody',
                    'custody_committed',
                    'anchored',
                    'compensation_required',
                    'compensated'
                )
            ) NOT VALID;
    END IF;
END $$;

ALTER TABLE ask_verified_outbox ENABLE ROW LEVEL SECURITY;
ALTER TABLE ask_verified_outbox FORCE ROW LEVEL SECURITY;

GRANT UPDATE (saga_id, saga_state, custody_receipt_id, compensation_reason)
    ON ask_verified_outbox TO arkhe_ask_relay;
