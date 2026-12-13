-- Outbox short lease columns, multi-partition Kafka cursors, Rekor batch witness,
-- and tenant-isolated FORCE RLS on ask_custody_receipts.

ALTER TABLE ask_verified_outbox
    ADD COLUMN IF NOT EXISTS lease_expires_at TIMESTAMPTZ,
    ADD COLUMN IF NOT EXISTS lease_owner TEXT;

CREATE INDEX IF NOT EXISTS ask_verified_outbox_claimable_idx
    ON ask_verified_outbox(created_at, event_id)
    WHERE published_at IS NULL;

GRANT UPDATE (published_at, lease_expires_at, lease_owner) ON ask_verified_outbox TO arkhe_ask_relay;

ALTER TABLE ask_kafka_cursors
    ADD COLUMN IF NOT EXISTS partition INTEGER NOT NULL DEFAULT 0 CHECK (partition >= 0);

ALTER TABLE ask_kafka_cursors
    DROP CONSTRAINT IF EXISTS ask_kafka_cursors_pkey;

ALTER TABLE ask_kafka_cursors
    ADD PRIMARY KEY (topic, partition);

ALTER TABLE ask_custody_batches
    ADD COLUMN IF NOT EXISTS rekor_witness JSONB;

-- RLS and least-privilege grants on ask_custody_receipts and ask_custody_batches
-- are provisioned in 007_rls_and_roles.sql (separating arkhe_ask_relay from
-- arkhe_ask_custody_worker). Ensure no broad relay policy remains.
DROP POLICY IF EXISTS relay_access_ask_custody_receipts ON ask_custody_receipts;
