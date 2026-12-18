ALTER TABLE ask_proof_anchors
    ADD COLUMN IF NOT EXISTS leaf_count BIGINT
        CHECK (leaf_count IS NULL OR leaf_count >= 1);

UPDATE ask_proof_anchors
SET leaf_count = (custody_proof->'checkpoint'->>'leaf_count')::BIGINT
WHERE leaf_count IS NULL
  AND custody_proof IS NOT NULL
  AND custody_proof->'checkpoint'->>'leaf_count' IS NOT NULL;

CREATE UNIQUE INDEX IF NOT EXISTS ask_proof_anchors_leaf_count_desc_idx
    ON ask_proof_anchors (leaf_count DESC)
    WHERE leaf_count IS NOT NULL;
