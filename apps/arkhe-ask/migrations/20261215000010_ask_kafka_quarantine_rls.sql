-- Enforce FORCE ROW LEVEL SECURITY and least-privilege worker isolation on
-- `ask_kafka_quarantine` using a dedicated NOINHERIT role
-- (`arkhe_ask_quarantine_worker`).

REVOKE ALL ON ask_kafka_quarantine FROM PUBLIC;
REVOKE ALL ON ask_kafka_quarantine FROM arkhe_ask_app;

DO $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'arkhe_ask_quarantine_worker') THEN
    CREATE ROLE arkhe_ask_quarantine_worker NOLOGIN NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE NOINHERIT;
  END IF;
END $$;

-- Allow arkhe_ask_app to explicitly assume arkhe_ask_quarantine_worker via
-- SET LOCAL ROLE inside dedicated poison-pill quarantine transactions while
-- keeping NOINHERIT so normal app sessions cannot read or mutate quarantine rows.
GRANT arkhe_ask_quarantine_worker TO arkhe_ask_app;

ALTER TABLE ask_kafka_quarantine ENABLE ROW LEVEL SECURITY;
ALTER TABLE ask_kafka_quarantine FORCE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS quarantine_worker_access_ask_kafka_quarantine ON ask_kafka_quarantine;
CREATE POLICY quarantine_worker_access_ask_kafka_quarantine ON ask_kafka_quarantine
  FOR ALL
  TO arkhe_ask_quarantine_worker
  USING (true)
  WITH CHECK (true);

GRANT USAGE ON SCHEMA public TO arkhe_ask_quarantine_worker;
GRANT SELECT, INSERT, UPDATE ON ask_kafka_quarantine TO arkhe_ask_quarantine_worker;
GRANT SELECT ON ask_kafka_cursors TO arkhe_ask_quarantine_worker;
GRANT UPDATE (next_offset) ON ask_kafka_cursors TO arkhe_ask_quarantine_worker;
