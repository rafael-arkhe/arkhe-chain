ALTER TABLE ask_proof_anchors
    ADD COLUMN IF NOT EXISTS policy_digest TEXT,
    ADD COLUMN IF NOT EXISTS custody_proof JSONB;
