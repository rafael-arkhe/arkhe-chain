-- Durable PostgreSQL custody store for multi-rail proof bundles.
-- Stores only cryptographic digests, opaque evidence identifiers, signed checkpoints,
-- RFC 3161 tokens with embedded revocation collateral, Rekor inclusion witnesses,
-- and Bitcoin OP_RETURN SPV proofs. Never stores raw queries, answers, or document chunks.

CREATE TABLE IF NOT EXISTS custody_records (
    receipt_id TEXT PRIMARY KEY,
    commitment_digest_hex TEXT NOT NULL UNIQUE,
    query_digest_hex TEXT NOT NULL,
    answer_digest_hex TEXT NOT NULL,
    mmr_root_hex TEXT NOT NULL,
    snapshot_id TEXT NOT NULL,
    tsa_sealed BOOLEAN NOT NULL DEFAULT TRUE,
    rekor_log_index BIGINT,
    bitcoin_txid TEXT,
    bitcoin_confirmations INTEGER,
    bundle_json JSONB NOT NULL,
    created_at_unix BIGINT NOT NULL,
    updated_at_unix BIGINT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_custody_records_commitment
    ON custody_records (commitment_digest_hex);

CREATE INDEX IF NOT EXISTS idx_custody_records_created
    ON custody_records (created_at_unix DESC);
