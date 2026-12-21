-- zero-downtime-allow: NON_CONCURRENT_INDEX
-- Adiciona coluna indexável `saga_status`, índice parcial para registros
-- pendentes de ancoragem e função read-only em lote compatível com
-- `FORCE ROW LEVEL SECURITY` em `custody_records`.
--
-- Nota operacional: `sqlx::migrate::Migrator` envia cada arquivo de migração em
-- uma única carga PostgreSQL; combinar `ALTER TABLE` e `CREATE INDEX CONCURRENTLY`
-- no mesmo arquivo falha no PostgreSQL com `cannot run inside a transaction block`.
-- Por isso esta migração única utiliza `SET LOCAL lock_timeout = '5s'` com
-- `CREATE INDEX IF NOT EXISTS`.

SET LOCAL lock_timeout = '5s';

ALTER TABLE custody_records
    ADD COLUMN IF NOT EXISTS saga_status TEXT;

DO $$
DECLARE
    updated_rows INTEGER;
BEGIN
    LOOP
        WITH batch AS (
            SELECT ctid
            FROM custody_records
            WHERE saga_status IS NULL
              AND bundle_json ? 'saga_status'
            LIMIT 1000
        )
        UPDATE custody_records cr
        SET saga_status = cr.bundle_json->>'saga_status'
        FROM batch
        WHERE cr.ctid = batch.ctid;

        GET DIAGNOSTICS updated_rows = ROW_COUNT;
        EXIT WHEN updated_rows = 0;
    END LOOP;
END $$;

CREATE INDEX IF NOT EXISTS idx_custody_records_unanchored_pending
    ON custody_records (tenant_id, created_at_unix ASC, receipt_id ASC)
    WHERE (rekor_log_index IS NULL OR bitcoin_txid IS NULL)
      AND COALESCE(saga_status, '') NOT IN ('compensation_required', 'compensated');

CREATE OR REPLACE FUNCTION custody_batch_list_unanchored(
    p_tenant_ids TEXT[],
    p_require_rekor BOOLEAN,
    p_require_bitcoin BOOLEAN,
    p_limit INTEGER
)
RETURNS TABLE (
    tenant_id TEXT,
    receipt_id TEXT
)
LANGUAGE plpgsql
STABLE
SECURITY DEFINER
SET search_path = pg_catalog, public
AS $$
#variable_conflict use_column
BEGIN
    IF p_tenant_ids IS NULL OR COALESCE(array_length(p_tenant_ids, 1), 0) = 0 THEN
        RAISE EXCEPTION 'p_tenant_ids must be non-empty'
            USING ERRCODE = 'invalid_parameter_value';
    END IF;

    IF p_limit IS NULL OR p_limit <= 0 THEN
        RETURN;
    END IF;

    IF NOT COALESCE(p_require_rekor, FALSE) AND NOT COALESCE(p_require_bitcoin, FALSE) THEN
        RETURN;
    END IF;

    RETURN QUERY
    SELECT cr.tenant_id, cr.receipt_id
    FROM custody_records cr
    WHERE cr.tenant_id = ANY(p_tenant_ids)
      AND (cr.rekor_log_index IS NULL OR cr.bitcoin_txid IS NULL)
      AND (
          (p_require_rekor AND cr.rekor_log_index IS NULL)
          OR (p_require_bitcoin AND cr.bitcoin_txid IS NULL)
      )
      AND COALESCE(cr.saga_status, '') NOT IN ('compensation_required', 'compensated')
    ORDER BY cr.created_at_unix ASC, cr.receipt_id ASC
    LIMIT p_limit;
END
$$;

REVOKE ALL ON FUNCTION custody_batch_list_unanchored(TEXT[], BOOLEAN, BOOLEAN, INTEGER) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION custody_batch_list_unanchored(TEXT[], BOOLEAN, BOOLEAN, INTEGER) TO arkhe_custody_app;
