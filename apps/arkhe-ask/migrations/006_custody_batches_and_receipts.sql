CREATE TABLE IF NOT EXISTS ask_custody_batches (
    batch_id TEXT PRIMARY KEY,
    status TEXT NOT NULL CHECK (status IN ('sealed', 'anchored')),
    policy_digest TEXT NOT NULL,
    leaf_count BIGINT NOT NULL CHECK (leaf_count > 0),
    checkpoint JSONB NOT NULL,
    ots_proof_hex TEXT,
    ots_pending_commitment_hex TEXT,
    ots_calendar_url TEXT,
    ots_bitcoin_block_height BIGINT,
    ots_bitcoin_merkle_root_hex TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    anchored_at TIMESTAMPTZ
);

CREATE INDEX IF NOT EXISTS ask_custody_batches_pending_ots_idx
    ON ask_custody_batches(created_at)
    WHERE status = 'sealed' AND ots_pending_commitment_hex IS NOT NULL;

CREATE TABLE IF NOT EXISTS ask_custody_receipts (
    receipt_id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL CHECK (btrim(tenant_id) <> ''),
    status TEXT NOT NULL CHECK (status IN ('pending', 'sealed', 'anchored')),
    record_digest_hex TEXT NOT NULL,
    payload JSONB NOT NULL,
    envelope JSONB NOT NULL,
    batch_id TEXT REFERENCES ask_custody_batches(batch_id),
    leaf_index BIGINT,
    leaf_count BIGINT,
    mmr_inclusion_steps JSONB,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    sealed_at TIMESTAMPTZ
);

CREATE INDEX IF NOT EXISTS ask_custody_receipts_pending_idx
    ON ask_custody_receipts(created_at, receipt_id)
    WHERE status = 'pending';

CREATE INDEX IF NOT EXISTS ask_custody_receipts_tenant_idx
    ON ask_custody_receipts(tenant_id, receipt_id);
