-- Harden `ask_kafka_quarantine` following the `wormgraph_writer_fence` pattern:
--   1. Provision dedicated `arkhe_ask_quarantine_worker` NOLOGIN role.
--   2. Revoke all direct table privileges from PUBLIC and application/worker roles.
--   3. Enable FORCE ROW LEVEL SECURITY with a default-deny policy.
--   4. Expose `ask_quarantine_record(...)` and `ask_quarantine_count()` as
--      SECURITY DEFINER functions with locked `search_path = pg_catalog, public`
--      executable exclusively by `arkhe_ask_quarantine_worker`.

DO $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'arkhe_ask_quarantine_worker') THEN
    CREATE ROLE arkhe_ask_quarantine_worker NOLOGIN NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE NOINHERIT;
  END IF;
END $$;

-- Allow `arkhe_ask_app` (which is NOINHERIT) to explicitly assume
-- `arkhe_ask_quarantine_worker` via `SET LOCAL ROLE` inside dedicated
-- quarantine worker transactions.
GRANT arkhe_ask_quarantine_worker TO arkhe_ask_app;

-- Revoke every direct table privilege on `ask_kafka_quarantine`.
REVOKE ALL ON ask_kafka_quarantine FROM PUBLIC, arkhe_ask_app, arkhe_ask_relay, arkhe_ask_custody_worker, arkhe_ask_quarantine_worker;

-- Enforce FORCE ROW LEVEL SECURITY with a default-deny policy so no
-- non-owner/non-bypass role can read or mutate rows directly.
ALTER TABLE ask_kafka_quarantine ENABLE ROW LEVEL SECURITY;
ALTER TABLE ask_kafka_quarantine FORCE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS quarantine_worker_access_ask_kafka_quarantine ON ask_kafka_quarantine;
DROP POLICY IF EXISTS deny_direct_access_ask_kafka_quarantine ON ask_kafka_quarantine;
CREATE POLICY deny_direct_access_ask_kafka_quarantine ON ask_kafka_quarantine
  USING (false)
  WITH CHECK (false);

-- Allow `arkhe_ask_quarantine_worker` to advance `ask_kafka_cursors` atomically
-- inside the same transaction as `ask_quarantine_record(...)`.
GRANT SELECT, UPDATE ON ask_kafka_cursors TO arkhe_ask_quarantine_worker;

-- Create schema-qualified SECURITY DEFINER RPCs with locked search_path so
-- both `public` and isolated test schemas resolve their own table safely.
DO $$
DECLARE
  target_schema text := current_schema();
BEGIN
  EXECUTE format('GRANT USAGE ON SCHEMA %I TO arkhe_ask_quarantine_worker', target_schema);

  EXECUTE format($fn$
    CREATE OR REPLACE FUNCTION %I.ask_quarantine_record(
      p_topic TEXT,
      p_partition INTEGER,
      p_kafka_offset BIGINT,
      p_raw_key BYTEA,
      p_raw_value BYTEA,
      p_headers JSONB,
      p_error_reason TEXT,
      p_error_detail TEXT
    )
    RETURNS VOID
    LANGUAGE plpgsql
    SECURITY DEFINER
    SET search_path = pg_catalog, public
    AS $body$
    BEGIN
      INSERT INTO %I.ask_kafka_quarantine (
        topic, partition, kafka_offset, raw_key, raw_value, headers,
        error_reason, error_detail
      )
      VALUES (
        p_topic,
        p_partition,
        p_kafka_offset,
        p_raw_key,
        p_raw_value,
        COALESCE(p_headers, '{}'::jsonb),
        p_error_reason,
        p_error_detail
      )
      ON CONFLICT (topic, partition, kafka_offset) DO NOTHING;
    END;
    $body$;
  $fn$, target_schema, target_schema);

  EXECUTE format($fn$
    CREATE OR REPLACE FUNCTION %I.ask_quarantine_count()
    RETURNS BIGINT
    LANGUAGE sql
    STABLE
    SECURITY DEFINER
    SET search_path = pg_catalog, public
    AS $body$
      SELECT COUNT(*) FROM %I.ask_kafka_quarantine;
    $body$;
  $fn$, target_schema, target_schema);

  EXECUTE format(
    'REVOKE ALL ON FUNCTION %I.ask_quarantine_record(TEXT, INTEGER, BIGINT, BYTEA, BYTEA, JSONB, TEXT, TEXT) FROM PUBLIC, arkhe_ask_app, arkhe_ask_relay, arkhe_ask_custody_worker',
    target_schema
  );
  EXECUTE format(
    'GRANT EXECUTE ON FUNCTION %I.ask_quarantine_record(TEXT, INTEGER, BIGINT, BYTEA, BYTEA, JSONB, TEXT, TEXT) TO arkhe_ask_quarantine_worker',
    target_schema
  );

  EXECUTE format(
    'REVOKE ALL ON FUNCTION %I.ask_quarantine_count() FROM PUBLIC, arkhe_ask_app, arkhe_ask_relay, arkhe_ask_custody_worker',
    target_schema
  );
  EXECUTE format(
    'GRANT EXECUTE ON FUNCTION %I.ask_quarantine_count() TO arkhe_ask_quarantine_worker',
    target_schema
  );
END $$;
