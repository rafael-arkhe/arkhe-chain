-- Particionamento HASH de `chunks` por `tenant_id` (expand-and-contract) com
-- 16 partições iniciais (`chunks_p00`..`chunks_p15`), preservando `FORCE ROW LEVEL SECURITY`,
-- política `tenant_isolation_chunks`, índices HNSW locais `WITH (m = 16, ef_construction = 128)`,
-- backfill em lotes e swap atômico.
SET LOCAL lock_timeout = '2s';
SELECT pg_advisory_xact_lock(8172046016);

DO $$
DECLARE
    current_relkind "char";
    part_idx INTEGER;
    part_name TEXT;
    idx_name TEXT;
    batch_size CONSTANT INTEGER := 1000;
    last_ctid TID := NULL;
    next_ctid TID := NULL;
    batch_count INTEGER := 0;
    src_count BIGINT := 0;
    dst_count BIGINT := 0;
BEGIN
    SELECT c.relkind
      INTO current_relkind
      FROM pg_class c
      JOIN pg_namespace n ON n.oid = c.relnamespace
     WHERE n.nspname = current_schema()
       AND c.relname = 'chunks';

    IF current_relkind = 'p' THEN
        RETURN;
    END IF;

    -- 1. EXPAND: criar tabela particionada `chunks_p` com 16 partições HASH por `tenant_id`.
    CREATE TABLE chunks_p (
        tenant_id TEXT,
        id TEXT NOT NULL,
        text TEXT NOT NULL,
        embedding vector(1536) NOT NULL
    ) PARTITION BY HASH (tenant_id);

    FOR part_idx IN 0..15 LOOP
        part_name := 'chunks_p' || lpad(part_idx::text, 2, '0');
        EXECUTE format(
            'CREATE TABLE %I PARTITION OF chunks_p FOR VALUES WITH (MODULUS 16, REMAINDER %s)',
            part_name,
            part_idx
        );
    END LOOP;

    -- Índice único composto incluindo a chave de particionamento (`tenant_id`).
    CREATE UNIQUE INDEX chunks_p_tenant_id_id_idx ON chunks_p (tenant_id, id);

    -- Índice HNSW particionado com parâmetros explícitos `WITH (m = 16, ef_construction = 128)`
    -- e índices HNSW locais por partição preservando o prefixo `chunks_embedding_idx`.
    CREATE INDEX chunks_p_embedding_idx
        ON ONLY chunks_p USING hnsw (embedding vector_cosine_ops)
        WITH (m = 16, ef_construction = 128);

    FOR part_idx IN 0..15 LOOP
        part_name := 'chunks_p' || lpad(part_idx::text, 2, '0');
        idx_name := 'chunks_embedding_idx_p' || lpad(part_idx::text, 2, '0');
        EXECUTE format(
            'CREATE INDEX %I ON %I USING hnsw (embedding vector_cosine_ops) WITH (m = 16, ef_construction = 128)',
            idx_name,
            part_name
        );
        EXECUTE format(
            'ALTER INDEX chunks_p_embedding_idx ATTACH PARTITION %I',
            idx_name
        );
    END LOOP;

    -- 2. RLS em profundidade: ENABLE + FORCE ROW LEVEL SECURITY, política
    --    `tenant_isolation_chunks` e REVOKE PUBLIC na tabela pai e em todas as 16 partições.
    ALTER TABLE chunks_p ENABLE ROW LEVEL SECURITY;
    ALTER TABLE chunks_p FORCE ROW LEVEL SECURITY;
    DROP POLICY IF EXISTS tenant_isolation_chunks ON chunks_p;
    CREATE POLICY tenant_isolation_chunks ON chunks_p
        USING (tenant_id = ask_assert_tenant())
        WITH CHECK (tenant_id = ask_assert_tenant());
    REVOKE ALL ON chunks_p FROM PUBLIC;
    GRANT SELECT, INSERT, UPDATE ON chunks_p TO arkhe_ask_app;

    FOR part_idx IN 0..15 LOOP
        part_name := 'chunks_p' || lpad(part_idx::text, 2, '0');
        EXECUTE format('ALTER TABLE %I ENABLE ROW LEVEL SECURITY', part_name);
        EXECUTE format('ALTER TABLE %I FORCE ROW LEVEL SECURITY', part_name);
        EXECUTE format('DROP POLICY IF EXISTS tenant_isolation_chunks ON %I', part_name);
        EXECUTE format(
            'CREATE POLICY tenant_isolation_chunks ON %I USING (tenant_id = ask_assert_tenant()) WITH CHECK (tenant_id = ask_assert_tenant())',
            part_name
        );
        EXECUTE format('REVOKE ALL ON %I FROM PUBLIC', part_name);
    END LOOP;

    -- 3. BACKFILL EM LOTES ordenados por `ctid` (preservando linhas legadas com `tenant_id IS NULL`).
    LOOP
        WITH batch AS (
            SELECT ctid, tenant_id, id, text, embedding
            FROM chunks
            WHERE last_ctid IS NULL OR ctid > last_ctid
            ORDER BY ctid
            LIMIT batch_size
        ),
        copied AS (
            INSERT INTO chunks_p (tenant_id, id, text, embedding)
            SELECT tenant_id, id, text, embedding
            FROM batch
            ON CONFLICT (tenant_id, id) DO UPDATE
                SET text = EXCLUDED.text,
                    embedding = EXCLUDED.embedding
            RETURNING 1
        )
        SELECT max(b.ctid), count(*)
          INTO next_ctid, batch_count
          FROM batch b;

        EXIT WHEN batch_count = 0;
        last_ctid := next_ctid;
    END LOOP;

    -- 4. SWAP ATÔMICO + CONTRACT: bloqueia `chunks`, sincroniza eventual delta,
    --    valida contagem, aplica restrição `NOT VALID` para futuras escritas,
    --    substitui `chunks` por `chunks_p` e remove a tabela legada.
    LOCK TABLE chunks IN ACCESS EXCLUSIVE MODE;

    INSERT INTO chunks_p (tenant_id, id, text, embedding)
    SELECT tenant_id, id, text, embedding
    FROM chunks
    WHERE last_ctid IS NOT NULL AND ctid > last_ctid
    ON CONFLICT (tenant_id, id) DO UPDATE
        SET text = EXCLUDED.text,
            embedding = EXCLUDED.embedding;

    SELECT count(*) INTO src_count FROM chunks;
    SELECT count(*) INTO dst_count FROM chunks_p;
    IF src_count <> dst_count THEN
        RAISE EXCEPTION 'chunks hash partition backfill mismatch: source=%, target=%', src_count, dst_count;
    END IF;

    ALTER TABLE chunks_p
        ADD CONSTRAINT chunks_tenant_required
        CHECK (tenant_id IS NOT NULL AND btrim(tenant_id) <> '') NOT VALID;

    ALTER TABLE chunks RENAME TO chunks_legacy_unpartitioned;
    DROP TABLE chunks_legacy_unpartitioned;

    ALTER TABLE chunks_p RENAME TO chunks;
    ALTER INDEX chunks_p_tenant_id_id_idx RENAME TO chunks_tenant_id_id_idx;
    ALTER INDEX chunks_p_embedding_idx RENAME TO chunks_embedding_idx;
END $$;
