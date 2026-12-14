-- Enforce tenant-scoped FORCE ROW LEVEL SECURITY on arkhe-ask tables and
-- provision restricted non-superuser roles for application requests and the
-- cross-tenant outbox relay.

CREATE OR REPLACE FUNCTION ask_assert_tenant()
RETURNS text
LANGUAGE plpgsql
STABLE
AS $$
DECLARE
  tid text := current_setting('app.tenant_id', true);
BEGIN
  IF tid IS NULL OR btrim(tid) = '' THEN
    RAISE EXCEPTION 'app.tenant_id is not set'
      USING ERRCODE = 'insufficient_privilege';
  END IF;
  RETURN tid;
END
$$;

DO $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'arkhe_ask_app') THEN
    CREATE ROLE arkhe_ask_app NOLOGIN NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE NOINHERIT;
  END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'arkhe_ask_relay') THEN
    CREATE ROLE arkhe_ask_relay NOLOGIN NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE NOINHERIT;
  END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'arkhe_ask_custody_worker') THEN
    CREATE ROLE arkhe_ask_custody_worker NOLOGIN NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE NOINHERIT;
  END IF;
END $$;

-- Allow arkhe_ask_app to explicitly assume arkhe_ask_relay or
-- arkhe_ask_custody_worker via SET LOCAL ROLE inside dedicated background
-- worker transactions while keeping NOINHERIT so normal app queries remain
-- strictly tenant-isolated under arkhe_ask_app.
GRANT arkhe_ask_relay TO arkhe_ask_app;
GRANT arkhe_ask_custody_worker TO arkhe_ask_app;

-- Preserve legacy NULL tenant_id rows in chunks while keeping them invisible
-- under tenant_id = ask_assert_tenant().
ALTER TABLE chunks ENABLE ROW LEVEL SECURITY;
ALTER TABLE chunks FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS tenant_isolation_chunks ON chunks;
CREATE POLICY tenant_isolation_chunks ON chunks
  USING (tenant_id = ask_assert_tenant())
  WITH CHECK (tenant_id = ask_assert_tenant());

ALTER TABLE ask_verified_outbox ENABLE ROW LEVEL SECURITY;
ALTER TABLE ask_verified_outbox FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS tenant_isolation_ask_verified_outbox ON ask_verified_outbox;
CREATE POLICY tenant_isolation_ask_verified_outbox ON ask_verified_outbox
  FOR ALL
  TO arkhe_ask_app
  USING (tenant_id = ask_assert_tenant())
  WITH CHECK (tenant_id = ask_assert_tenant());

DROP POLICY IF EXISTS relay_access_ask_verified_outbox ON ask_verified_outbox;
CREATE POLICY relay_access_ask_verified_outbox ON ask_verified_outbox
  FOR ALL
  TO arkhe_ask_relay
  USING (true)
  WITH CHECK (true);

ALTER TABLE ask_custody_receipts ENABLE ROW LEVEL SECURITY;
ALTER TABLE ask_custody_receipts FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS tenant_isolation_ask_custody_receipts ON ask_custody_receipts;
CREATE POLICY tenant_isolation_ask_custody_receipts ON ask_custody_receipts
  FOR ALL
  TO arkhe_ask_app
  USING (tenant_id = ask_assert_tenant())
  WITH CHECK (tenant_id = ask_assert_tenant());

DROP POLICY IF EXISTS custody_worker_access_ask_custody_receipts ON ask_custody_receipts;
CREATE POLICY custody_worker_access_ask_custody_receipts ON ask_custody_receipts
  FOR ALL
  TO arkhe_ask_custody_worker
  USING (true)
  WITH CHECK (true);

REVOKE ALL ON chunks FROM PUBLIC;
REVOKE ALL ON ask_verified_outbox FROM PUBLIC;
REVOKE ALL ON ask_proof_anchors FROM PUBLIC;
REVOKE ALL ON ask_kafka_cursors FROM PUBLIC;
REVOKE ALL ON ask_custody_batches FROM PUBLIC;
REVOKE ALL ON ask_custody_receipts FROM PUBLIC;

GRANT SELECT, INSERT, UPDATE ON chunks TO arkhe_ask_app;
GRANT SELECT, INSERT, UPDATE ON ask_verified_outbox TO arkhe_ask_app;
GRANT SELECT, INSERT, UPDATE ON ask_proof_anchors TO arkhe_ask_app;
GRANT SELECT, INSERT, UPDATE ON ask_kafka_cursors TO arkhe_ask_app;
GRANT SELECT, INSERT, UPDATE ON ask_custody_receipts TO arkhe_ask_app;
GRANT SELECT ON ask_custody_batches TO arkhe_ask_app;

GRANT SELECT ON ask_verified_outbox TO arkhe_ask_relay;
GRANT UPDATE (published_at) ON ask_verified_outbox TO arkhe_ask_relay;

GRANT SELECT, INSERT, UPDATE ON ask_custody_batches TO arkhe_ask_custody_worker;
GRANT SELECT ON ask_custody_receipts TO arkhe_ask_custody_worker;
GRANT UPDATE (status, envelope, batch_id, leaf_index, leaf_count, mmr_inclusion_steps, sealed_at)
  ON ask_custody_receipts TO arkhe_ask_custody_worker;
