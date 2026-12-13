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

ALTER TABLE ask_custody_receipts ENABLE ROW LEVEL SECURITY;
ALTER TABLE ask_custody_receipts FORCE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS tenant_isolation_ask_custody_receipts ON ask_custody_receipts;
CREATE POLICY tenant_isolation_ask_custody_receipts ON ask_custody_receipts
    FOR ALL
    TO arkhe_ask_app
    USING (tenant_id = ask_assert_tenant())
    WITH CHECK (tenant_id = ask_assert_tenant());

DROP POLICY IF EXISTS relay_access_ask_custody_receipts ON ask_custody_receipts;
CREATE POLICY relay_access_ask_custody_receipts ON ask_custody_receipts
    FOR ALL
    TO arkhe_ask_relay
    USING (true)
    WITH CHECK (true);

REVOKE ALL ON ask_custody_receipts FROM PUBLIC;
REVOKE ALL ON ask_custody_batches FROM PUBLIC;

GRANT SELECT, INSERT, UPDATE ON ask_custody_receipts TO arkhe_ask_app;
GRANT SELECT ON ask_custody_batches TO arkhe_ask_app;

GRANT SELECT, UPDATE ON ask_custody_receipts TO arkhe_ask_relay;
GRANT SELECT, INSERT, UPDATE ON ask_custody_batches TO arkhe_ask_relay;
