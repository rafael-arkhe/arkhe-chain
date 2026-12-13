-- Multi-node PostgreSQL CapabilityBroker journal with FORCE RLS.
-- Covers dispatch reservations, single-use closed-mandate consumption,
-- authenticated nonce consumption, and the singleton global kill switch.

DO $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'arkhe_broker') THEN
    CREATE ROLE arkhe_broker NOLOGIN NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE NOINHERIT;
  END IF;
END $$;

CREATE TABLE broker_dispatch (
  tenant_id text NOT NULL,
  caller text NOT NULL,
  operation bytea NOT NULL,
  binding bytea NOT NULL,
  owner text NOT NULL,
  status text NOT NULL CHECK (status IN ('UNCERTAIN', 'COMPLETED')),
  receipt bytea,
  created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
  updated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
  PRIMARY KEY (tenant_id, caller, operation),
  CHECK (octet_length(operation) = 32),
  CHECK (octet_length(binding) = 32),
  CHECK ((status = 'COMPLETED') = (receipt IS NOT NULL))
);

CREATE TABLE broker_closed_consumption (
  tenant_id text NOT NULL,
  closed bytea NOT NULL,
  caller text NOT NULL,
  operation bytea NOT NULL,
  consumed_at timestamptz NOT NULL DEFAULT clock_timestamp(),
  PRIMARY KEY (tenant_id, closed),
  CHECK (octet_length(closed) = 32),
  CHECK (octet_length(operation) = 32)
);

CREATE TABLE broker_authenticated_consumption (
  tenant_id text NOT NULL,
  caller text NOT NULL,
  nonce bytea NOT NULL,
  operation bytea NOT NULL,
  consumed_at timestamptz NOT NULL DEFAULT clock_timestamp(),
  PRIMARY KEY (tenant_id, caller, nonce),
  CHECK (octet_length(nonce) = 32),
  CHECK (octet_length(operation) = 32)
);

CREATE TABLE pg_broker_global_kill_switch (
  tenant_id text NOT NULL,
  id integer NOT NULL CHECK (id = 1),
  engaged smallint NOT NULL CHECK (engaged IN (0, 1)),
  reason text NOT NULL DEFAULT '',
  updated_by text NOT NULL DEFAULT '',
  updated_at_ns bigint NOT NULL DEFAULT 0,
  epoch bigint NOT NULL DEFAULT 0 CHECK (epoch >= 0),
  PRIMARY KEY (tenant_id, id)
);

CREATE TABLE pg_broker_kill_switch_audit (
  seq bigserial NOT NULL,
  tenant_id text NOT NULL,
  epoch bigint NOT NULL CHECK (epoch >= 0),
  engaged smallint NOT NULL CHECK (engaged IN (0, 1)),
  operator text NOT NULL,
  reason text NOT NULL,
  updated_at_ns bigint NOT NULL,
  PRIMARY KEY (tenant_id, seq)
);

CREATE FUNCTION arkhe_pg_broker_dispatch_transition() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  IF ROW(NEW.tenant_id, NEW.caller, NEW.operation, NEW.binding, NEW.owner)
     IS DISTINCT FROM ROW(OLD.tenant_id, OLD.caller, OLD.operation, OLD.binding, OLD.owner)
     OR OLD.status <> 'UNCERTAIN'
     OR NEW.status <> 'COMPLETED'
     OR NEW.receipt IS NULL THEN
    RAISE EXCEPTION 'invalid broker dispatch transition';
  END IF;
  NEW.updated_at := clock_timestamp();
  RETURN NEW;
END $$;

CREATE TRIGGER broker_dispatch_transition
  BEFORE UPDATE ON broker_dispatch
  FOR EACH ROW EXECUTE FUNCTION arkhe_pg_broker_dispatch_transition();

CREATE TRIGGER broker_dispatch_no_delete
  BEFORE DELETE ON broker_dispatch
  FOR EACH ROW EXECUTE FUNCTION arkhe_reject_mutation();

CREATE TRIGGER broker_closed_consumption_immutable
  BEFORE UPDATE OR DELETE ON broker_closed_consumption
  FOR EACH ROW EXECUTE FUNCTION arkhe_reject_mutation();

CREATE TRIGGER broker_authenticated_consumption_immutable
  BEFORE UPDATE OR DELETE ON broker_authenticated_consumption
  FOR EACH ROW EXECUTE FUNCTION arkhe_reject_mutation();

CREATE TRIGGER pg_broker_global_kill_switch_no_delete
  BEFORE DELETE ON pg_broker_global_kill_switch
  FOR EACH ROW EXECUTE FUNCTION arkhe_reject_mutation();

CREATE TRIGGER pg_broker_kill_switch_audit_immutable
  BEFORE UPDATE OR DELETE ON pg_broker_kill_switch_audit
  FOR EACH ROW EXECUTE FUNCTION arkhe_reject_mutation();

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
    EXECUTE format('ALTER TABLE %I ENABLE ROW LEVEL SECURITY', t);
    EXECUTE format('ALTER TABLE %I FORCE ROW LEVEL SECURITY', t);
    EXECUTE format(
      'CREATE POLICY tenant_isolation_%I ON %I
         USING (tenant_id = arkhe_assert_tenant())
         WITH CHECK (tenant_id = arkhe_assert_tenant())',
      t, t
    );
    EXECUTE format('REVOKE ALL ON %I FROM PUBLIC', t);
    EXECUTE format('GRANT SELECT, INSERT ON %I TO arkhe_broker', t);
    EXECUTE format('GRANT SELECT ON %I TO arkhe_read', t);
  END LOOP;
END $$;

GRANT UPDATE (status, receipt, updated_at) ON broker_dispatch TO arkhe_broker;
GRANT UPDATE (engaged, reason, updated_by, updated_at_ns, epoch) ON pg_broker_global_kill_switch TO arkhe_broker;
GRANT USAGE, SELECT ON SEQUENCE pg_broker_kill_switch_audit_seq_seq TO arkhe_broker;
