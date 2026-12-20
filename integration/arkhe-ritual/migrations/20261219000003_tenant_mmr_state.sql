-- Estado incremental de picos MMR por tenant e nós pós-ordem para provas O(log N)
-- sem varredura completa de ritual_log_leaves e sem bloqueio global em ritual_control.
CREATE TABLE ritual_tenant_mmr_state (
    tenant UUID PRIMARY KEY,
    leaf_count BIGINT NOT NULL DEFAULT 0 CHECK (leaf_count >= 0),
    mmr_size BIGINT NOT NULL DEFAULT 0 CHECK (mmr_size >= 0),
    peaks BYTEA[] NOT NULL DEFAULT ARRAY[]::BYTEA[],
    last_record_hash BYTEA CHECK (last_record_hash IS NULL OR octet_length(last_record_hash) = 32)
);

CREATE TABLE ritual_log_mmr_nodes (
    tenant UUID NOT NULL REFERENCES ritual_tenant_mmr_state(tenant),
    node_index BIGINT NOT NULL CHECK (node_index >= 0),
    node_hash BYTEA NOT NULL CHECK (octet_length(node_hash) = 32),
    PRIMARY KEY (tenant, node_index)
);
