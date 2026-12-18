-- Add indexed monotonic `leaf_count` and `batch_checkpoint_id` linkage to
-- `ask_proof_anchors` so outbox batches advance the MMR head in O(1) and each
-- anchored event references the epoch `SignedCheckpoint` covering its leaf index.

ALTER TABLE ask_proof_anchors
    ADD COLUMN IF NOT EXISTS leaf_count BIGINT CHECK (leaf_count IS NULL OR leaf_count > 0),
    ADD COLUMN IF NOT EXISTS batch_checkpoint_id TEXT;

CREATE UNIQUE INDEX IF NOT EXISTS ask_proof_anchors_leaf_count_idx
    ON ask_proof_anchors (leaf_count DESC)
    WHERE leaf_count IS NOT NULL;

CREATE INDEX IF NOT EXISTS ask_proof_anchors_batch_checkpoint_idx
    ON ask_proof_anchors (batch_checkpoint_id)
    WHERE batch_checkpoint_id IS NOT NULL;
