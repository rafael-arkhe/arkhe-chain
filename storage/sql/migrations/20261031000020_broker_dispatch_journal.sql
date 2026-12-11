-- Operational broker dispatch journal, fencing tokens, single-use nonces,
-- closed AP2 mandate consumption, and persisted global kill switch.
-- Additive only: preserves all existing append-only evidence tables and FORCE RLS.

CREATE TABLE broker_dispatches (
 tenant_id text NOT NULL,
 caller text NOT NULL,
 operation_id bytea NOT NULL CHECK (octet_length(operation_id) = 32),
 binding_digest bytea NOT NULL CHECK (octet_length(binding_digest) = 32),
 owner_token uuid NOT NULL,
 fence bigint NOT NULL DEFAULT 1 CHECK (fence >= 1),
 status text NOT NULL DEFAULT 'UNCERTAIN'
  CHECK (status IN ('UNCERTAIN', 'COMPLETED', 'RECONCILIATION_REQUIRED')),
 receipt bytea,
 reconciliation_reason text,
 created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 updated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 PRIMARY KEY (tenant_id, caller, operation_id),
 CHECK ((status = 'COMPLETED') = (receipt IS NOT NULL)),
 CHECK ((status = 'RECONCILIATION_REQUIRED') = (reconciliation_reason IS NOT NULL))
);

CREATE TABLE broker_authenticated_nonces (
 tenant_id text NOT NULL,
 caller text NOT NULL,
 nonce bytea NOT NULL CHECK (octet_length(nonce) = 32),
 operation_id bytea NOT NULL CHECK (octet_length(operation_id) = 32),
 created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 PRIMARY KEY (tenant_id, caller, nonce),
 FOREIGN KEY (tenant_id, caller, operation_id)
  REFERENCES broker_dispatches(tenant_id, caller, operation_id)
);

CREATE TABLE broker_closed_mandates (
 tenant_id text NOT NULL,
 closed_mandate bytea NOT NULL CHECK (octet_length(closed_mandate) = 32),
 caller text NOT NULL,
 operation_id bytea NOT NULL CHECK (octet_length(operation_id) = 32),
 created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 PRIMARY KEY (tenant_id, closed_mandate),
 FOREIGN KEY (tenant_id, caller, operation_id)
  REFERENCES broker_dispatches(tenant_id, caller, operation_id)
);

CREATE TABLE broker_global_kill_switch (
 tenant_id text NOT NULL PRIMARY KEY,
 engaged boolean NOT NULL DEFAULT true,
 reason text NOT NULL DEFAULT 'initial_conservative_halt',
 updated_by text NOT NULL DEFAULT 'system:init',
 updated_at_ns bigint NOT NULL DEFAULT 0,
 epoch bigint NOT NULL DEFAULT 0 CHECK (epoch >= 0),
 updated_at timestamptz NOT NULL DEFAULT clock_timestamp()
);

CREATE TABLE broker_kill_switch_audit (
 tenant_id text NOT NULL,
 epoch bigint NOT NULL CHECK (epoch >= 0),
 engaged boolean NOT NULL,
 operator text NOT NULL,
 reason text NOT NULL,
 updated_at_ns bigint NOT NULL,
 created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 PRIMARY KEY (tenant_id, epoch)
);

CREATE FUNCTION arkhe_broker_dispatch_transition() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 IF ROW(NEW.tenant_id, NEW.caller, NEW.operation_id, NEW.binding_digest, NEW.created_at)
  IS DISTINCT FROM ROW(OLD.tenant_id, OLD.caller, OLD.operation_id, OLD.binding_digest, OLD.created_at)
 OR NOT (
  -- Normal completion by the original reservation owner under the same fence.
  (OLD.status = 'UNCERTAIN' AND NEW.status = 'COMPLETED'
   AND NEW.owner_token = OLD.owner_token AND NEW.fence = OLD.fence
   AND NEW.reconciliation_reason IS NULL)
  -- Reconciler completion after authenticated upstream probe with incremented fence.
  OR (OLD.status = 'UNCERTAIN' AND NEW.status = 'COMPLETED'
   AND NEW.fence = OLD.fence + 1
   AND NEW.reconciliation_reason IS NULL)
  -- Escalation from UNCERTAIN to manual reconciliation with incremented fence.
  OR (OLD.status = 'UNCERTAIN' AND NEW.status = 'RECONCILIATION_REQUIRED'
   AND NEW.fence = OLD.fence + 1
   AND NEW.receipt IS NULL)
  -- Explicit operator reconciliation finalizing receipt with incremented fence.
  OR (OLD.status = 'RECONCILIATION_REQUIRED' AND NEW.status = 'COMPLETED'
   AND NEW.fence = OLD.fence + 1
   AND NEW.reconciliation_reason IS NULL)
 ) THEN
  RAISE EXCEPTION 'invalid broker dispatch transition';
 END IF;
 RETURN NEW;
END $$;

CREATE FUNCTION arkhe_broker_kill_switch_transition() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 IF NEW.tenant_id IS DISTINCT FROM OLD.tenant_id
  OR NEW.epoch <> OLD.epoch + 1
  OR btrim(NEW.updated_by) = ''
  OR btrim(NEW.reason) = '' THEN
  RAISE EXCEPTION 'invalid broker kill switch transition';
 END IF;
 RETURN NEW;
END $$;

CREATE TRIGGER broker_dispatch_transition
 BEFORE UPDATE ON broker_dispatches
 FOR EACH ROW EXECUTE FUNCTION arkhe_broker_dispatch_transition();

CREATE TRIGGER broker_dispatch_no_delete
 BEFORE DELETE ON broker_dispatches
 FOR EACH ROW EXECUTE FUNCTION arkhe_reject_mutation();

CREATE TRIGGER broker_authenticated_nonces_immutable
 BEFORE UPDATE OR DELETE ON broker_authenticated_nonces
 FOR EACH ROW EXECUTE FUNCTION arkhe_reject_mutation();

CREATE TRIGGER broker_closed_mandates_immutable
 BEFORE UPDATE OR DELETE ON broker_closed_mandates
 FOR EACH ROW EXECUTE FUNCTION arkhe_reject_mutation();

CREATE TRIGGER broker_kill_switch_transition
 BEFORE UPDATE ON broker_global_kill_switch
 FOR EACH ROW EXECUTE FUNCTION arkhe_broker_kill_switch_transition();

CREATE TRIGGER broker_kill_switch_no_delete
 BEFORE DELETE ON broker_global_kill_switch
 FOR EACH ROW EXECUTE FUNCTION arkhe_reject_mutation();

CREATE TRIGGER broker_kill_switch_audit_immutable
 BEFORE UPDATE OR DELETE ON broker_kill_switch_audit
 FOR EACH ROW EXECUTE FUNCTION arkhe_reject_mutation();

CREATE INDEX broker_dispatches_active_idx
 ON broker_dispatches(tenant_id, fence)
 WHERE status IN ('UNCERTAIN', 'RECONCILIATION_REQUIRED');

DO $$ DECLARE t text; BEGIN
 FOREACH t IN ARRAY ARRAY[
  'broker_dispatches',
  'broker_authenticated_nonces',
  'broker_closed_mandates',
  'broker_global_kill_switch',
  'broker_kill_switch_audit'
 ] LOOP
  EXECUTE format('ALTER TABLE %I ENABLE ROW LEVEL SECURITY', t);
  EXECUTE format('ALTER TABLE %I FORCE ROW LEVEL SECURITY', t);
  EXECUTE format(
   'CREATE POLICY tenant_isolation_%I ON %I USING (tenant_id = arkhe_assert_tenant()) WITH CHECK (tenant_id = arkhe_assert_tenant())',
   t, t
  );
  EXECUTE format('REVOKE ALL ON %I FROM PUBLIC', t);
  EXECUTE format('GRANT SELECT, INSERT ON %I TO arkhe_operations', t);
  EXECUTE format('GRANT SELECT ON %I TO arkhe_read', t);
 END LOOP;
END $$;

GRANT UPDATE(status, fence, owner_token, receipt, reconciliation_reason, updated_at)
 ON broker_dispatches TO arkhe_operations;
GRANT UPDATE(engaged, reason, updated_by, updated_at_ns, epoch, updated_at)
 ON broker_global_kill_switch TO arkhe_operations;
