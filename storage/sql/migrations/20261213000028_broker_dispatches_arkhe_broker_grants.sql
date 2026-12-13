-- Additive consolidation migration: grant least-privilege arkhe_broker
-- permissions on the fenced broker_dispatches table family (20261031000020)
-- and deprecate the unfenced 20261211000021 tables without weakening RLS or triggers.

DO $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'arkhe_broker') THEN
    CREATE ROLE arkhe_broker NOLOGIN NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE NOINHERIT;
  END IF;
END $$;

DO $$
DECLARE
  t text;
BEGIN
  FOREACH t IN ARRAY ARRAY[
    'broker_dispatches',
    'broker_authenticated_nonces',
    'broker_closed_mandates',
    'broker_global_kill_switch',
    'broker_kill_switch_audit'
  ] LOOP
    EXECUTE format('GRANT SELECT, INSERT ON %I TO arkhe_broker', t);
  END LOOP;
END $$;

GRANT UPDATE (status, fence, owner_token, receipt, reconciliation_reason, updated_at)
  ON broker_dispatches TO arkhe_broker;
GRANT UPDATE (engaged, reason, updated_by, updated_at_ns, epoch, updated_at)
  ON broker_global_kill_switch TO arkhe_broker;

-- Deprecate the unfenced 20261211000021 tables and block new broker writes to them
-- while preserving FORCE ROW LEVEL SECURITY and read-only audit visibility.
DO $$
DECLARE
  t text;
BEGIN
  FOREACH t IN ARRAY ARRAY[
    'broker_dispatch',
    'broker_closed_consumption',
    'broker_authenticated_consumption',
    'pg_broker_global_kill_switch',
    'pg_broker_kill_switch_audit'
  ] LOOP
    EXECUTE format('REVOKE INSERT, UPDATE ON %I FROM arkhe_broker', t);
    EXECUTE format(
      'COMMENT ON TABLE %I IS %L',
      t,
      'DEPRECATED: superseded by fenced broker_dispatches table family (20261031000020). Do not write new rows.'
    );
  END LOOP;
END $$;
