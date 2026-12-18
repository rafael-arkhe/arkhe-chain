-- Enforce tenant-scoped FORCE ROW LEVEL SECURITY and least-privilege NOINHERIT
-- roles across all 13 arkhe-ritual tables.

CREATE OR REPLACE FUNCTION ritual_assert_tenant()
RETURNS uuid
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
  RETURN tid::uuid;
END
$$;

DO $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'arkhe_ritual_app') THEN
    CREATE ROLE arkhe_ritual_app NOLOGIN NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE NOINHERIT;
  END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'arkhe_ritual_worker') THEN
    CREATE ROLE arkhe_ritual_worker NOLOGIN NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE NOINHERIT;
  END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'arkhe_ritual_admin') THEN
    CREATE ROLE arkhe_ritual_admin NOLOGIN NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE NOINHERIT;
  END IF;
END $$;

GRANT USAGE ON SCHEMA public TO arkhe_ritual_app, arkhe_ritual_worker, arkhe_ritual_admin;
REVOKE ALL ON FUNCTION ritual_assert_tenant() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ritual_assert_tenant() TO arkhe_ritual_app, arkhe_ritual_worker, arkhe_ritual_admin;

-- 1. ritual_control (singleton host control row)
ALTER TABLE ritual_control ENABLE ROW LEVEL SECURITY;
ALTER TABLE ritual_control FORCE ROW LEVEL SECURITY;
REVOKE ALL ON ritual_control FROM PUBLIC;
DROP POLICY IF EXISTS ritual_control_read_lock ON ritual_control;
CREATE POLICY ritual_control_read_lock ON ritual_control
  FOR SELECT
  TO arkhe_ritual_app, arkhe_ritual_worker
  USING (singleton);
DROP POLICY IF EXISTS ritual_control_update_lock ON ritual_control;
CREATE POLICY ritual_control_update_lock ON ritual_control
  FOR UPDATE
  TO arkhe_ritual_app, arkhe_ritual_worker
  USING (singleton)
  WITH CHECK (singleton);
DROP POLICY IF EXISTS ritual_control_admin_all ON ritual_control;
CREATE POLICY ritual_control_admin_all ON ritual_control
  FOR ALL
  TO arkhe_ritual_admin
  USING (singleton)
  WITH CHECK (singleton);
GRANT SELECT, UPDATE (singleton) ON ritual_control TO arkhe_ritual_app, arkhe_ritual_worker;
GRANT SELECT, UPDATE ON ritual_control TO arkhe_ritual_admin;

-- 2. ritual_policies (host policy registry)
ALTER TABLE ritual_policies ENABLE ROW LEVEL SECURITY;
ALTER TABLE ritual_policies FORCE ROW LEVEL SECURITY;
REVOKE ALL ON ritual_policies FROM PUBLIC;
DROP POLICY IF EXISTS ritual_policies_read ON ritual_policies;
CREATE POLICY ritual_policies_read ON ritual_policies
  FOR SELECT
  TO arkhe_ritual_app, arkhe_ritual_worker
  USING (true);
DROP POLICY IF EXISTS ritual_policies_admin_all ON ritual_policies;
CREATE POLICY ritual_policies_admin_all ON ritual_policies
  FOR ALL
  TO arkhe_ritual_admin
  USING (true)
  WITH CHECK (true);
GRANT SELECT ON ritual_policies TO arkhe_ritual_app, arkhe_ritual_worker;
GRANT SELECT, INSERT, UPDATE ON ritual_policies TO arkhe_ritual_admin;

-- 3. ritual_destination_keys (host destination public keys)
ALTER TABLE ritual_destination_keys ENABLE ROW LEVEL SECURITY;
ALTER TABLE ritual_destination_keys FORCE ROW LEVEL SECURITY;
REVOKE ALL ON ritual_destination_keys FROM PUBLIC;
DROP POLICY IF EXISTS ritual_destination_keys_read ON ritual_destination_keys;
CREATE POLICY ritual_destination_keys_read ON ritual_destination_keys
  FOR SELECT
  TO arkhe_ritual_app, arkhe_ritual_worker
  USING (true);
DROP POLICY IF EXISTS ritual_destination_keys_admin_all ON ritual_destination_keys;
CREATE POLICY ritual_destination_keys_admin_all ON ritual_destination_keys
  FOR ALL
  TO arkhe_ritual_admin
  USING (true)
  WITH CHECK (true);
GRANT SELECT ON ritual_destination_keys TO arkhe_ritual_app, arkhe_ritual_worker;
GRANT SELECT, INSERT, UPDATE ON ritual_destination_keys TO arkhe_ritual_admin;

-- 4. ritual_fee_accounts (tenant-keyed simulated balances)
ALTER TABLE ritual_fee_accounts ENABLE ROW LEVEL SECURITY;
ALTER TABLE ritual_fee_accounts FORCE ROW LEVEL SECURITY;
REVOKE ALL ON ritual_fee_accounts FROM PUBLIC;
DROP POLICY IF EXISTS tenant_isolation_ritual_fee_accounts ON ritual_fee_accounts;
CREATE POLICY tenant_isolation_ritual_fee_accounts ON ritual_fee_accounts
  FOR ALL
  TO arkhe_ritual_app
  USING (tenant = ritual_assert_tenant())
  WITH CHECK (tenant = ritual_assert_tenant());
DROP POLICY IF EXISTS admin_access_ritual_fee_accounts ON ritual_fee_accounts;
CREATE POLICY admin_access_ritual_fee_accounts ON ritual_fee_accounts
  FOR ALL
  TO arkhe_ritual_admin
  USING (true)
  WITH CHECK (true);
GRANT SELECT, UPDATE ON ritual_fee_accounts TO arkhe_ritual_app;
GRANT SELECT, INSERT, UPDATE ON ritual_fee_accounts TO arkhe_ritual_admin;

-- 5. ritual_challenges (tenant-keyed admission challenges)
ALTER TABLE ritual_challenges ENABLE ROW LEVEL SECURITY;
ALTER TABLE ritual_challenges FORCE ROW LEVEL SECURITY;
REVOKE ALL ON ritual_challenges FROM PUBLIC;
DROP POLICY IF EXISTS tenant_isolation_ritual_challenges ON ritual_challenges;
CREATE POLICY tenant_isolation_ritual_challenges ON ritual_challenges
  FOR ALL
  TO arkhe_ritual_app
  USING (tenant = ritual_assert_tenant())
  WITH CHECK (tenant = ritual_assert_tenant());
DROP POLICY IF EXISTS admin_read_ritual_challenges ON ritual_challenges;
CREATE POLICY admin_read_ritual_challenges ON ritual_challenges
  FOR SELECT
  TO arkhe_ritual_admin
  USING (true);
GRANT SELECT, INSERT, UPDATE ON ritual_challenges TO arkhe_ritual_app;
GRANT SELECT ON ritual_challenges TO arkhe_ritual_admin;

-- 6. ritual_effects (tenant-keyed effects)
ALTER TABLE ritual_effects ENABLE ROW LEVEL SECURITY;
ALTER TABLE ritual_effects FORCE ROW LEVEL SECURITY;
REVOKE ALL ON ritual_effects FROM PUBLIC;
DROP POLICY IF EXISTS tenant_isolation_ritual_effects ON ritual_effects;
CREATE POLICY tenant_isolation_ritual_effects ON ritual_effects
  FOR ALL
  TO arkhe_ritual_app
  USING (tenant = ritual_assert_tenant())
  WITH CHECK (tenant = ritual_assert_tenant());
DROP POLICY IF EXISTS worker_access_ritual_effects ON ritual_effects;
CREATE POLICY worker_access_ritual_effects ON ritual_effects
  FOR ALL
  TO arkhe_ritual_worker
  USING (true)
  WITH CHECK (true);
DROP POLICY IF EXISTS admin_read_ritual_effects ON ritual_effects;
CREATE POLICY admin_read_ritual_effects ON ritual_effects
  FOR SELECT
  TO arkhe_ritual_admin
  USING (true);
GRANT SELECT, INSERT, UPDATE ON ritual_effects TO arkhe_ritual_app;
GRANT SELECT, UPDATE ON ritual_effects TO arkhe_ritual_worker;
GRANT SELECT ON ritual_effects TO arkhe_ritual_admin;

-- 7. ritual_authorizations (effect-linked authorizations)
ALTER TABLE ritual_authorizations ENABLE ROW LEVEL SECURITY;
ALTER TABLE ritual_authorizations FORCE ROW LEVEL SECURITY;
REVOKE ALL ON ritual_authorizations FROM PUBLIC;
DROP POLICY IF EXISTS tenant_isolation_ritual_authorizations ON ritual_authorizations;
CREATE POLICY tenant_isolation_ritual_authorizations ON ritual_authorizations
  FOR ALL
  TO arkhe_ritual_app
  USING (
    EXISTS (
      SELECT 1
      FROM ritual_effects e
      WHERE e.id = ritual_authorizations.effect
        AND e.tenant = ritual_assert_tenant()
    )
  )
  WITH CHECK (
    EXISTS (
      SELECT 1
      FROM ritual_effects e
      WHERE e.id = ritual_authorizations.effect
        AND e.tenant = ritual_assert_tenant()
    )
  );
DROP POLICY IF EXISTS worker_read_ritual_authorizations ON ritual_authorizations;
CREATE POLICY worker_read_ritual_authorizations ON ritual_authorizations
  FOR SELECT
  TO arkhe_ritual_worker
  USING (true);
DROP POLICY IF EXISTS admin_read_ritual_authorizations ON ritual_authorizations;
CREATE POLICY admin_read_ritual_authorizations ON ritual_authorizations
  FOR SELECT
  TO arkhe_ritual_admin
  USING (true);
GRANT SELECT, INSERT ON ritual_authorizations TO arkhe_ritual_app;
GRANT SELECT ON ritual_authorizations TO arkhe_ritual_worker, arkhe_ritual_admin;

-- 8. ritual_outbox (effect-linked outbox)
ALTER TABLE ritual_outbox ENABLE ROW LEVEL SECURITY;
ALTER TABLE ritual_outbox FORCE ROW LEVEL SECURITY;
REVOKE ALL ON ritual_outbox FROM PUBLIC;
DROP POLICY IF EXISTS tenant_isolation_ritual_outbox ON ritual_outbox;
CREATE POLICY tenant_isolation_ritual_outbox ON ritual_outbox
  FOR ALL
  TO arkhe_ritual_app
  USING (
    EXISTS (
      SELECT 1
      FROM ritual_effects e
      WHERE e.id = ritual_outbox.effect
        AND e.tenant = ritual_assert_tenant()
    )
  )
  WITH CHECK (
    EXISTS (
      SELECT 1
      FROM ritual_effects e
      WHERE e.id = ritual_outbox.effect
        AND e.tenant = ritual_assert_tenant()
    )
  );
DROP POLICY IF EXISTS worker_read_ritual_outbox ON ritual_outbox;
CREATE POLICY worker_read_ritual_outbox ON ritual_outbox
  FOR SELECT
  TO arkhe_ritual_worker
  USING (true);
DROP POLICY IF EXISTS admin_read_ritual_outbox ON ritual_outbox;
CREATE POLICY admin_read_ritual_outbox ON ritual_outbox
  FOR SELECT
  TO arkhe_ritual_admin
  USING (true);
GRANT SELECT, INSERT, UPDATE ON ritual_outbox TO arkhe_ritual_app;
GRANT SELECT ON ritual_outbox TO arkhe_ritual_worker, arkhe_ritual_admin;

-- 9. ritual_fee_ledger (tenant-keyed fee debits)
ALTER TABLE ritual_fee_ledger ENABLE ROW LEVEL SECURITY;
ALTER TABLE ritual_fee_ledger FORCE ROW LEVEL SECURITY;
REVOKE ALL ON ritual_fee_ledger FROM PUBLIC;
DROP POLICY IF EXISTS tenant_isolation_ritual_fee_ledger ON ritual_fee_ledger;
CREATE POLICY tenant_isolation_ritual_fee_ledger ON ritual_fee_ledger
  FOR ALL
  TO arkhe_ritual_app
  USING (tenant = ritual_assert_tenant())
  WITH CHECK (tenant = ritual_assert_tenant());
DROP POLICY IF EXISTS admin_read_ritual_fee_ledger ON ritual_fee_ledger;
CREATE POLICY admin_read_ritual_fee_ledger ON ritual_fee_ledger
  FOR SELECT
  TO arkhe_ritual_admin
  USING (true);
GRANT SELECT, INSERT ON ritual_fee_ledger TO arkhe_ritual_app;
GRANT SELECT ON ritual_fee_ledger TO arkhe_ritual_admin;

-- 10. ritual_attempts (effect-linked dispatch attempts)
ALTER TABLE ritual_attempts ENABLE ROW LEVEL SECURITY;
ALTER TABLE ritual_attempts FORCE ROW LEVEL SECURITY;
REVOKE ALL ON ritual_attempts FROM PUBLIC;
DROP POLICY IF EXISTS tenant_read_ritual_attempts ON ritual_attempts;
CREATE POLICY tenant_read_ritual_attempts ON ritual_attempts
  FOR SELECT
  TO arkhe_ritual_app
  USING (
    EXISTS (
      SELECT 1
      FROM ritual_effects e
      WHERE e.id = ritual_attempts.effect
        AND e.tenant = ritual_assert_tenant()
    )
  );
DROP POLICY IF EXISTS worker_access_ritual_attempts ON ritual_attempts;
CREATE POLICY worker_access_ritual_attempts ON ritual_attempts
  FOR ALL
  TO arkhe_ritual_worker
  USING (true)
  WITH CHECK (true);
DROP POLICY IF EXISTS admin_read_ritual_attempts ON ritual_attempts;
CREATE POLICY admin_read_ritual_attempts ON ritual_attempts
  FOR SELECT
  TO arkhe_ritual_admin
  USING (true);
GRANT SELECT ON ritual_attempts TO arkhe_ritual_app, arkhe_ritual_admin;
GRANT SELECT, INSERT, UPDATE ON ritual_attempts TO arkhe_ritual_worker;

-- 11. ritual_destination_receipts (effect-linked destination receipts)
ALTER TABLE ritual_destination_receipts ENABLE ROW LEVEL SECURITY;
ALTER TABLE ritual_destination_receipts FORCE ROW LEVEL SECURITY;
REVOKE ALL ON ritual_destination_receipts FROM PUBLIC;
DROP POLICY IF EXISTS tenant_read_ritual_destination_receipts ON ritual_destination_receipts;
CREATE POLICY tenant_read_ritual_destination_receipts ON ritual_destination_receipts
  FOR SELECT
  TO arkhe_ritual_app
  USING (
    EXISTS (
      SELECT 1
      FROM ritual_effects e
      WHERE e.id = ritual_destination_receipts.effect
        AND e.tenant = ritual_assert_tenant()
    )
  );
DROP POLICY IF EXISTS worker_access_ritual_destination_receipts ON ritual_destination_receipts;
CREATE POLICY worker_access_ritual_destination_receipts ON ritual_destination_receipts
  FOR ALL
  TO arkhe_ritual_worker
  USING (true)
  WITH CHECK (true);
DROP POLICY IF EXISTS admin_read_ritual_destination_receipts ON ritual_destination_receipts;
CREATE POLICY admin_read_ritual_destination_receipts ON ritual_destination_receipts
  FOR SELECT
  TO arkhe_ritual_admin
  USING (true);
GRANT SELECT ON ritual_destination_receipts TO arkhe_ritual_app, arkhe_ritual_admin;
GRANT SELECT, INSERT, UPDATE ON ritual_destination_receipts TO arkhe_ritual_worker;

-- 12. ritual_log_leaves (tenant-keyed MMR append log)
ALTER TABLE ritual_log_leaves ENABLE ROW LEVEL SECURITY;
ALTER TABLE ritual_log_leaves FORCE ROW LEVEL SECURITY;
REVOKE ALL ON ritual_log_leaves FROM PUBLIC;
DROP POLICY IF EXISTS tenant_isolation_ritual_log_leaves ON ritual_log_leaves;
CREATE POLICY tenant_isolation_ritual_log_leaves ON ritual_log_leaves
  FOR ALL
  TO arkhe_ritual_app
  USING (tenant = ritual_assert_tenant())
  WITH CHECK (tenant = ritual_assert_tenant());
DROP POLICY IF EXISTS admin_read_ritual_log_leaves ON ritual_log_leaves;
CREATE POLICY admin_read_ritual_log_leaves ON ritual_log_leaves
  FOR SELECT
  TO arkhe_ritual_admin
  USING (true);
GRANT SELECT, INSERT ON ritual_log_leaves TO arkhe_ritual_app;
GRANT SELECT ON ritual_log_leaves TO arkhe_ritual_admin;

-- 13. ritual_stripe_requests (effect-linked Stripe test journal)
ALTER TABLE ritual_stripe_requests ENABLE ROW LEVEL SECURITY;
ALTER TABLE ritual_stripe_requests FORCE ROW LEVEL SECURITY;
REVOKE ALL ON ritual_stripe_requests FROM PUBLIC;
DROP POLICY IF EXISTS tenant_read_ritual_stripe_requests ON ritual_stripe_requests;
CREATE POLICY tenant_read_ritual_stripe_requests ON ritual_stripe_requests
  FOR SELECT
  TO arkhe_ritual_app
  USING (
    EXISTS (
      SELECT 1
      FROM ritual_effects e
      WHERE e.id = ritual_stripe_requests.effect
        AND e.tenant = ritual_assert_tenant()
    )
  );
DROP POLICY IF EXISTS worker_access_ritual_stripe_requests ON ritual_stripe_requests;
CREATE POLICY worker_access_ritual_stripe_requests ON ritual_stripe_requests
  FOR ALL
  TO arkhe_ritual_worker
  USING (true)
  WITH CHECK (true);
DROP POLICY IF EXISTS admin_read_ritual_stripe_requests ON ritual_stripe_requests;
CREATE POLICY admin_read_ritual_stripe_requests ON ritual_stripe_requests
  FOR SELECT
  TO arkhe_ritual_admin
  USING (true);
GRANT SELECT ON ritual_stripe_requests TO arkhe_ritual_app, arkhe_ritual_admin;
GRANT SELECT, INSERT, UPDATE ON ritual_stripe_requests TO arkhe_ritual_worker;
