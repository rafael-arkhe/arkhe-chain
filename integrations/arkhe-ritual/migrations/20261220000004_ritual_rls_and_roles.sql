-- Enforça FORCE ROW LEVEL SECURITY e roles de menor privilégio em todas as 15 tabelas
-- da suíte integration/arkhe-ritual (13 tabelas base + 2 tabelas de estado MMR incremental).

SET LOCAL lock_timeout = '5s';

CREATE OR REPLACE FUNCTION ritual_assert_tenant()
RETURNS UUID
LANGUAGE plpgsql
STABLE
AS $$
DECLARE
  tid TEXT := current_setting('app.tenant_id', true);
BEGIN
  IF tid IS NULL OR btrim(tid) = '' THEN
    RAISE EXCEPTION 'app.tenant_id is not set'
      USING ERRCODE = 'insufficient_privilege';
  END IF;
  RETURN tid::UUID;
EXCEPTION
  WHEN invalid_text_representation THEN
    RAISE EXCEPTION 'app.tenant_id is not a valid UUID'
      USING ERRCODE = 'insufficient_privilege';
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

-- Permite que arkhe_ritual_app assuma explicitamente arkhe_ritual_worker ou
-- arkhe_ritual_admin via SET LOCAL ROLE dentro de transações dedicadas, mantendo
-- NOINHERIT para que consultas padrão permaneçam estritamente isoladas por tenant.
GRANT arkhe_ritual_worker TO arkhe_ritual_app;
GRANT arkhe_ritual_admin TO arkhe_ritual_app;
GRANT USAGE ON SCHEMA public TO arkhe_ritual_app, arkhe_ritual_worker, arkhe_ritual_admin;

-- ============================================================================
-- 1. Tabelas globais de controle de host (3 tabelas)
--    SELECT para arkhe_ritual_app e arkhe_ritual_worker;
--    SELECT, INSERT, UPDATE exclusivamente para arkhe_ritual_admin.
-- ============================================================================

ALTER TABLE ritual_control ENABLE ROW LEVEL SECURITY;
ALTER TABLE ritual_control FORCE ROW LEVEL SECURITY;
REVOKE ALL ON ritual_control FROM PUBLIC;
DROP POLICY IF EXISTS ritual_control_read_policy ON ritual_control;
CREATE POLICY ritual_control_read_policy ON ritual_control
  FOR SELECT
  TO arkhe_ritual_app, arkhe_ritual_worker
  USING (true);
DROP POLICY IF EXISTS ritual_control_admin_policy ON ritual_control;
CREATE POLICY ritual_control_admin_policy ON ritual_control
  FOR ALL
  TO arkhe_ritual_admin
  USING (true)
  WITH CHECK (true);
GRANT SELECT ON ritual_control TO arkhe_ritual_app, arkhe_ritual_worker;
GRANT SELECT, INSERT, UPDATE ON ritual_control TO arkhe_ritual_admin;

ALTER TABLE ritual_policies ENABLE ROW LEVEL SECURITY;
ALTER TABLE ritual_policies FORCE ROW LEVEL SECURITY;
REVOKE ALL ON ritual_policies FROM PUBLIC;
DROP POLICY IF EXISTS ritual_policies_read_policy ON ritual_policies;
CREATE POLICY ritual_policies_read_policy ON ritual_policies
  FOR SELECT
  TO arkhe_ritual_app, arkhe_ritual_worker
  USING (true);
DROP POLICY IF EXISTS ritual_policies_admin_policy ON ritual_policies;
CREATE POLICY ritual_policies_admin_policy ON ritual_policies
  FOR ALL
  TO arkhe_ritual_admin
  USING (true)
  WITH CHECK (true);
GRANT SELECT ON ritual_policies TO arkhe_ritual_app, arkhe_ritual_worker;
GRANT SELECT, INSERT, UPDATE ON ritual_policies TO arkhe_ritual_admin;

ALTER TABLE ritual_destination_keys ENABLE ROW LEVEL SECURITY;
ALTER TABLE ritual_destination_keys FORCE ROW LEVEL SECURITY;
REVOKE ALL ON ritual_destination_keys FROM PUBLIC;
DROP POLICY IF EXISTS ritual_destination_keys_read_policy ON ritual_destination_keys;
CREATE POLICY ritual_destination_keys_read_policy ON ritual_destination_keys
  FOR SELECT
  TO arkhe_ritual_app, arkhe_ritual_worker
  USING (true);
DROP POLICY IF EXISTS ritual_destination_keys_admin_policy ON ritual_destination_keys;
CREATE POLICY ritual_destination_keys_admin_policy ON ritual_destination_keys
  FOR ALL
  TO arkhe_ritual_admin
  USING (true)
  WITH CHECK (true);
GRANT SELECT ON ritual_destination_keys TO arkhe_ritual_app, arkhe_ritual_worker;
GRANT SELECT, INSERT, UPDATE ON ritual_destination_keys TO arkhe_ritual_admin;

-- ============================================================================
-- 2. Tabelas com coluna tenant UUID direta (7 tabelas)
--    Isolamento estrito tenant = ritual_assert_tenant() para arkhe_ritual_app.
-- ============================================================================

ALTER TABLE ritual_fee_accounts ENABLE ROW LEVEL SECURITY;
ALTER TABLE ritual_fee_accounts FORCE ROW LEVEL SECURITY;
REVOKE ALL ON ritual_fee_accounts FROM PUBLIC;
DROP POLICY IF EXISTS tenant_isolation_ritual_fee_accounts ON ritual_fee_accounts;
CREATE POLICY tenant_isolation_ritual_fee_accounts ON ritual_fee_accounts
  FOR ALL
  TO arkhe_ritual_app
  USING (tenant = ritual_assert_tenant())
  WITH CHECK (tenant = ritual_assert_tenant());
GRANT SELECT, INSERT, UPDATE ON ritual_fee_accounts TO arkhe_ritual_app;

ALTER TABLE ritual_challenges ENABLE ROW LEVEL SECURITY;
ALTER TABLE ritual_challenges FORCE ROW LEVEL SECURITY;
REVOKE ALL ON ritual_challenges FROM PUBLIC;
DROP POLICY IF EXISTS tenant_isolation_ritual_challenges ON ritual_challenges;
CREATE POLICY tenant_isolation_ritual_challenges ON ritual_challenges
  FOR ALL
  TO arkhe_ritual_app
  USING (tenant = ritual_assert_tenant())
  WITH CHECK (tenant = ritual_assert_tenant());
GRANT SELECT, INSERT, UPDATE ON ritual_challenges TO arkhe_ritual_app;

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
GRANT SELECT, INSERT, UPDATE ON ritual_effects TO arkhe_ritual_app;
GRANT SELECT, UPDATE ON ritual_effects TO arkhe_ritual_worker;

ALTER TABLE ritual_fee_ledger ENABLE ROW LEVEL SECURITY;
ALTER TABLE ritual_fee_ledger FORCE ROW LEVEL SECURITY;
REVOKE ALL ON ritual_fee_ledger FROM PUBLIC;
DROP POLICY IF EXISTS tenant_isolation_ritual_fee_ledger ON ritual_fee_ledger;
CREATE POLICY tenant_isolation_ritual_fee_ledger ON ritual_fee_ledger
  FOR ALL
  TO arkhe_ritual_app
  USING (tenant = ritual_assert_tenant())
  WITH CHECK (tenant = ritual_assert_tenant());
GRANT SELECT, INSERT ON ritual_fee_ledger TO arkhe_ritual_app;

ALTER TABLE ritual_log_leaves ENABLE ROW LEVEL SECURITY;
ALTER TABLE ritual_log_leaves FORCE ROW LEVEL SECURITY;
REVOKE ALL ON ritual_log_leaves FROM PUBLIC;
DROP POLICY IF EXISTS tenant_isolation_ritual_log_leaves ON ritual_log_leaves;
CREATE POLICY tenant_isolation_ritual_log_leaves ON ritual_log_leaves
  FOR ALL
  TO arkhe_ritual_app
  USING (tenant = ritual_assert_tenant())
  WITH CHECK (tenant = ritual_assert_tenant());
GRANT SELECT, INSERT ON ritual_log_leaves TO arkhe_ritual_app;

ALTER TABLE ritual_tenant_mmr_state ENABLE ROW LEVEL SECURITY;
ALTER TABLE ritual_tenant_mmr_state FORCE ROW LEVEL SECURITY;
REVOKE ALL ON ritual_tenant_mmr_state FROM PUBLIC;
DROP POLICY IF EXISTS tenant_isolation_ritual_tenant_mmr_state ON ritual_tenant_mmr_state;
CREATE POLICY tenant_isolation_ritual_tenant_mmr_state ON ritual_tenant_mmr_state
  FOR ALL
  TO arkhe_ritual_app
  USING (tenant = ritual_assert_tenant())
  WITH CHECK (tenant = ritual_assert_tenant());
GRANT SELECT, INSERT, UPDATE ON ritual_tenant_mmr_state TO arkhe_ritual_app;

ALTER TABLE ritual_log_mmr_nodes ENABLE ROW LEVEL SECURITY;
ALTER TABLE ritual_log_mmr_nodes FORCE ROW LEVEL SECURITY;
REVOKE ALL ON ritual_log_mmr_nodes FROM PUBLIC;
DROP POLICY IF EXISTS tenant_isolation_ritual_log_mmr_nodes ON ritual_log_mmr_nodes;
CREATE POLICY tenant_isolation_ritual_log_mmr_nodes ON ritual_log_mmr_nodes
  FOR ALL
  TO arkhe_ritual_app
  USING (tenant = ritual_assert_tenant())
  WITH CHECK (tenant = ritual_assert_tenant());
GRANT SELECT, INSERT ON ritual_log_mmr_nodes TO arkhe_ritual_app;

-- ============================================================================
-- 3. Tabelas vinculadas por effect (5 tabelas)
--    Isolamento via EXISTS em ritual_effects para arkhe_ritual_app;
--    acesso operacional controlado para arkhe_ritual_worker.
-- ============================================================================

ALTER TABLE ritual_authorizations ENABLE ROW LEVEL SECURITY;
ALTER TABLE ritual_authorizations FORCE ROW LEVEL SECURITY;
REVOKE ALL ON ritual_authorizations FROM PUBLIC;
DROP POLICY IF EXISTS tenant_isolation_ritual_authorizations ON ritual_authorizations;
CREATE POLICY tenant_isolation_ritual_authorizations ON ritual_authorizations
  FOR ALL
  TO arkhe_ritual_app
  USING (
    EXISTS (
      SELECT 1 FROM ritual_effects e
      WHERE e.id = ritual_authorizations.effect
        AND e.tenant = ritual_assert_tenant()
    )
  )
  WITH CHECK (
    EXISTS (
      SELECT 1 FROM ritual_effects e
      WHERE e.id = ritual_authorizations.effect
        AND e.tenant = ritual_assert_tenant()
    )
  );
DROP POLICY IF EXISTS worker_read_ritual_authorizations ON ritual_authorizations;
CREATE POLICY worker_read_ritual_authorizations ON ritual_authorizations
  FOR SELECT
  TO arkhe_ritual_worker
  USING (true);
GRANT SELECT, INSERT ON ritual_authorizations TO arkhe_ritual_app;
GRANT SELECT ON ritual_authorizations TO arkhe_ritual_worker;

ALTER TABLE ritual_outbox ENABLE ROW LEVEL SECURITY;
ALTER TABLE ritual_outbox FORCE ROW LEVEL SECURITY;
REVOKE ALL ON ritual_outbox FROM PUBLIC;
DROP POLICY IF EXISTS tenant_isolation_ritual_outbox ON ritual_outbox;
CREATE POLICY tenant_isolation_ritual_outbox ON ritual_outbox
  FOR ALL
  TO arkhe_ritual_app
  USING (
    EXISTS (
      SELECT 1 FROM ritual_effects e
      WHERE e.id = ritual_outbox.effect
        AND e.tenant = ritual_assert_tenant()
    )
  )
  WITH CHECK (
    EXISTS (
      SELECT 1 FROM ritual_effects e
      WHERE e.id = ritual_outbox.effect
        AND e.tenant = ritual_assert_tenant()
    )
  );
DROP POLICY IF EXISTS worker_read_ritual_outbox ON ritual_outbox;
CREATE POLICY worker_read_ritual_outbox ON ritual_outbox
  FOR SELECT
  TO arkhe_ritual_worker
  USING (true);
GRANT SELECT, INSERT, UPDATE ON ritual_outbox TO arkhe_ritual_app;
GRANT SELECT ON ritual_outbox TO arkhe_ritual_worker;

ALTER TABLE ritual_attempts ENABLE ROW LEVEL SECURITY;
ALTER TABLE ritual_attempts FORCE ROW LEVEL SECURITY;
REVOKE ALL ON ritual_attempts FROM PUBLIC;
DROP POLICY IF EXISTS tenant_read_ritual_attempts ON ritual_attempts;
CREATE POLICY tenant_read_ritual_attempts ON ritual_attempts
  FOR SELECT
  TO arkhe_ritual_app
  USING (
    EXISTS (
      SELECT 1 FROM ritual_effects e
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
GRANT SELECT ON ritual_attempts TO arkhe_ritual_app;
GRANT SELECT, INSERT, UPDATE ON ritual_attempts TO arkhe_ritual_worker;

ALTER TABLE ritual_destination_receipts ENABLE ROW LEVEL SECURITY;
ALTER TABLE ritual_destination_receipts FORCE ROW LEVEL SECURITY;
REVOKE ALL ON ritual_destination_receipts FROM PUBLIC;
DROP POLICY IF EXISTS tenant_read_ritual_destination_receipts ON ritual_destination_receipts;
CREATE POLICY tenant_read_ritual_destination_receipts ON ritual_destination_receipts
  FOR SELECT
  TO arkhe_ritual_app
  USING (
    EXISTS (
      SELECT 1 FROM ritual_effects e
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
GRANT SELECT ON ritual_destination_receipts TO arkhe_ritual_app;
GRANT SELECT, INSERT, UPDATE ON ritual_destination_receipts TO arkhe_ritual_worker;

ALTER TABLE ritual_stripe_requests ENABLE ROW LEVEL SECURITY;
ALTER TABLE ritual_stripe_requests FORCE ROW LEVEL SECURITY;
REVOKE ALL ON ritual_stripe_requests FROM PUBLIC;
DROP POLICY IF EXISTS tenant_read_ritual_stripe_requests ON ritual_stripe_requests;
CREATE POLICY tenant_read_ritual_stripe_requests ON ritual_stripe_requests
  FOR SELECT
  TO arkhe_ritual_app
  USING (
    EXISTS (
      SELECT 1 FROM ritual_effects e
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
GRANT SELECT ON ritual_stripe_requests TO arkhe_ritual_app;
GRANT SELECT, INSERT, UPDATE ON ritual_stripe_requests TO arkhe_ritual_worker;
