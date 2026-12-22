-- Substitui o DELETE não paginado em `ask_quarantine_purge_expired` por remoção
-- em lotes (`LIMIT 1000` via `ctid`) apoiada no índice `ask_kafka_quarantine_expires_at_idx`,
-- preservando `SECURITY DEFINER`, `SET search_path = pg_catalog, public`,
-- FORCE ROW LEVEL SECURITY e privilégio exclusivo de `arkhe_ask_quarantine_worker`.

SET LOCAL lock_timeout = '5s';

DO $$
DECLARE
    target_schema text := current_schema();
BEGIN
    EXECUTE format($fn$
        CREATE OR REPLACE FUNCTION %I.ask_quarantine_purge_expired(
            p_now TIMESTAMPTZ DEFAULT NOW()
        )
        RETURNS BIGINT
        LANGUAGE plpgsql
        SECURITY DEFINER
        SET search_path = pg_catalog, public
        AS $body$
        DECLARE
            v_cutoff TIMESTAMPTZ := COALESCE(p_now, NOW());
            v_batch_deleted BIGINT := 0;
            v_total_deleted BIGINT := 0;
        BEGIN
            LOOP
                WITH batch AS (
                    SELECT ctid
                    FROM %I.ask_kafka_quarantine
                    WHERE expires_at <= v_cutoff
                    LIMIT 1000
                )
                DELETE FROM %I.ask_kafka_quarantine AS q
                USING batch
                WHERE q.ctid = batch.ctid;

                GET DIAGNOSTICS v_batch_deleted = ROW_COUNT;
                v_total_deleted := v_total_deleted + v_batch_deleted;
                EXIT WHEN v_batch_deleted = 0;
            END LOOP;

            RETURN v_total_deleted;
        END;
        $body$;
    $fn$, target_schema, target_schema, target_schema);

    EXECUTE format(
        'REVOKE ALL ON FUNCTION %I.ask_quarantine_purge_expired(TIMESTAMPTZ) FROM PUBLIC, arkhe_ask_app, arkhe_ask_relay, arkhe_ask_custody_worker',
        target_schema
    );
    EXECUTE format(
        'GRANT EXECUTE ON FUNCTION %I.ask_quarantine_purge_expired(TIMESTAMPTZ) TO arkhe_ask_quarantine_worker',
        target_schema
    );
END $$;
