-- Add lease-based claim columns to ask_verified_outbox so relay workers never
-- hold Postgres transactions or row locks across Kafka publish RPCs, and add
-- ask_kafka_quarantine for atomic poison-pill persistence.

ALTER TABLE ask_verified_outbox
    ADD COLUMN IF NOT EXISTS claimed_until TIMESTAMPTZ,
    ADD COLUMN IF NOT EXISTS claim_token TEXT;

CREATE INDEX IF NOT EXISTS ask_verified_claimable_idx
    ON ask_verified_outbox(created_at, event_id)
    WHERE published_at IS NULL;

GRANT UPDATE (published_at, claimed_until, claim_token)
    ON ask_verified_outbox TO arkhe_ask_relay;

CREATE TABLE IF NOT EXISTS ask_kafka_quarantine (
    topic TEXT NOT NULL,
    partition INTEGER NOT NULL CHECK (partition >= 0),
    kafka_offset BIGINT NOT NULL CHECK (kafka_offset >= 0),
    raw_key BYTEA,
    raw_value BYTEA,
    headers JSONB NOT NULL DEFAULT '{}'::jsonb,
    error_reason TEXT NOT NULL,
    error_detail TEXT NOT NULL,
    quarantined_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (topic, partition, kafka_offset)
);

REVOKE ALL ON ask_kafka_quarantine FROM PUBLIC;
GRANT SELECT, INSERT, UPDATE ON ask_kafka_quarantine TO arkhe_ask_app;

REVOKE ALL ON ask_custody_batches FROM PUBLIC;
REVOKE ALL ON ask_custody_receipts FROM PUBLIC;
GRANT SELECT, INSERT, UPDATE ON ask_custody_batches TO arkhe_ask_app;
GRANT SELECT, INSERT, UPDATE ON ask_custody_receipts TO arkhe_ask_app;
