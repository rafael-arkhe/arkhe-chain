-- Adiciona retenção por TTL (`expires_at`, padrão de 30 dias) e função
-- `SECURITY DEFINER` `ask_quarantine_purge_expired(p_now TIMESTAMPTZ)` em
-- `ask_kafka_quarantine`, preservando FORCE ROW LEVEL SECURITY e privilégio
-- mínimo restrito a `arkhe_ask_quarantine_worker`.

SET LOCAL lock_timeout = '5s';

ALTER TABLE ask_kafka_quarantine
    ADD COLUMN IF NOT EXISTS expires_at TIMESTAMPTZ DEFAULT (NOW() + INTERVAL '30 days') NOT NULL;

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
            v_deleted BIGINT := 0;
        BEGIN
            DELETE FROM %I.ask_kafka_quarantine
             WHERE expires_at <= COALESCE(p_now, NOW());
            GET DIAGNOSTICS v_deleted = ROW_COUNT;
            RETURN v_deleted;
        END;
        $body$;
    $fn$, target_schema, target_schema);

    EXECUTE format(
        'REVOKE ALL ON FUNCTION %I.ask_quarantine_purge_expired(TIMESTAMPTZ) FROM PUBLIC, arkhe_ask_app, arkhe_ask_relay, arkhe_ask_custody_worker',
        target_schema
    );
    EXECUTE format(
        'GRANT EXECUTE ON FUNCTION %I.ask_quarantine_purge_expired(TIMESTAMPTZ) TO arkhe_ask_quarantine_worker',
        target_schema
    );
END $$;
