-- Tabela append-only para persistir transações EVM de ancoragem de checkpoints AKG-MMR-v2
-- sem mutar a tabela imutável mmr_checkpoints.
CREATE TABLE IF NOT EXISTS mmr_checkpoint_evm_anchors (
    tenant_id                text NOT NULL,
    stream_id                text NOT NULL,
    leaf_count               bigint NOT NULL CHECK (leaf_count > 0),
    mmr_root                 bytea NOT NULL CHECK (octet_length(mmr_root) = 32),
    action_gate_receipt_hash bytea CHECK (action_gate_receipt_hash IS NULL OR octet_length(action_gate_receipt_hash) = 32),
    evm_tx_hash              text NOT NULL CHECK (evm_tx_hash ~ '^0x[0-9a-fA-F]{64}$'),
    evm_block_number         bigint CHECK (evm_block_number IS NULL OR evm_block_number >= 0),
    anchored_at              timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, stream_id, leaf_count),
    FOREIGN KEY (tenant_id, stream_id, leaf_count)
        REFERENCES mmr_checkpoints (tenant_id, stream_id, leaf_count)
);

CREATE INDEX IF NOT EXISTS mmr_checkpoint_evm_anchors_receipt_idx
    ON mmr_checkpoint_evm_anchors (tenant_id, action_gate_receipt_hash)
    WHERE action_gate_receipt_hash IS NOT NULL;

CREATE TRIGGER mmr_checkpoint_evm_anchors_no_update_delete
    BEFORE UPDATE OR DELETE ON mmr_checkpoint_evm_anchors
    FOR EACH ROW EXECUTE FUNCTION arkhe_reject_mutation();

ALTER TABLE mmr_checkpoint_evm_anchors ENABLE ROW LEVEL SECURITY;
ALTER TABLE mmr_checkpoint_evm_anchors FORCE ROW LEVEL SECURITY;

CREATE POLICY tenant_isolation_mmr_checkpoint_evm_anchors ON mmr_checkpoint_evm_anchors
    USING (tenant_id = arkhe_assert_tenant())
    WITH CHECK (tenant_id = arkhe_assert_tenant());

GRANT SELECT, INSERT ON mmr_checkpoint_evm_anchors TO arkhe_append;
GRANT SELECT ON mmr_checkpoint_evm_anchors TO arkhe_read;
REVOKE UPDATE, DELETE, TRUNCATE ON mmr_checkpoint_evm_anchors FROM arkhe_append, arkhe_read;
