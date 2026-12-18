-- Add indexed `batch_checkpoint_id` linkage to `ask_proof_anchors` so outbox
-- batches anchor multiple events under one epoch `SignedCheckpoint` while
-- reusing the indexed `leaf_count` column added in `20261218000011_proof_anchor_leaf_count.sql`.

ALTER TABLE ask_proof_anchors
    ADD COLUMN IF NOT EXISTS batch_checkpoint_id TEXT;

CREATE INDEX IF NOT EXISTS ask_proof_anchors_batch_checkpoint_idx
    ON ask_proof_anchors (batch_checkpoint_id)
    WHERE batch_checkpoint_id IS NOT NULL;
