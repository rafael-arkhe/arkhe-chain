-- Isolated broker daemon dispatch queue, append-only admission/event audit,
-- monotonic fencing tokens, and manual reconciliation escalation.
-- Preserves FORCE RLS and all existing append-only evidence constraints.
DO $$ BEGIN
 IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname='arkhe_broker_enqueue') THEN
  CREATE ROLE arkhe_broker_enqueue NOLOGIN NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE NOINHERIT;
 END IF;
 IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname='arkhe_broker_execute') THEN
  CREATE ROLE arkhe_broker_execute NOLOGIN NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE NOINHERIT;
 END IF;
END $$;

CREATE TABLE broker_admissions (
 tenant_id text NOT NULL,
 requested_by text NOT NULL,
 operation_id bytea NOT NULL CHECK (octet_length(operation_id)=32),
 policy_digest bytea NOT NULL CHECK (octet_length(policy_digest)=32),
 authorization_ref bytea NOT NULL CHECK (octet_length(authorization_ref)=32),
 action text NOT NULL,
 scope text NOT NULL,
 required_channels jsonb NOT NULL,
 payload jsonb NOT NULL,
 admission_digest bytea NOT NULL CHECK (octet_length(admission_digest)=32),
 created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 PRIMARY KEY(tenant_id,requested_by,operation_id)
);

CREATE TABLE broker_daemon_dispatches (
 tenant_id text NOT NULL,
 requested_by text NOT NULL,
 operation_id bytea NOT NULL CHECK (octet_length(operation_id)=32),
 state text NOT NULL DEFAULT 'READY' CHECK(state IN ('READY','LEASED','RUNNING','RETRY','SUCCEEDED','FAILED','DEAD','UNCERTAIN')),
 attempts integer NOT NULL DEFAULT 0 CHECK(attempts BETWEEN 0 AND 3),
 fence bigint NOT NULL DEFAULT 0 CHECK(fence >= 0),
 owner_token uuid,
 lease_until timestamptz,
 available_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 result jsonb,
 receipt bytea,
 updated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 PRIMARY KEY(tenant_id,requested_by,operation_id),
 FOREIGN KEY(tenant_id,requested_by,operation_id) REFERENCES broker_admissions(tenant_id,requested_by,operation_id),
 CHECK ((state IN ('LEASED','RUNNING')) = (owner_token IS NOT NULL AND lease_until IS NOT NULL))
);

CREATE TABLE broker_execution_events (
 tenant_id text NOT NULL,
 requested_by text NOT NULL,
 operation_id bytea NOT NULL CHECK (octet_length(operation_id)=32),
 event_id uuid NOT NULL,
 fence bigint NOT NULL CHECK(fence >= 0),
 state text NOT NULL,
 details jsonb NOT NULL,
 created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 PRIMARY KEY(tenant_id,event_id),
 FOREIGN KEY(tenant_id,requested_by,operation_id) REFERENCES broker_admissions(tenant_id,requested_by,operation_id)
);

CREATE TABLE broker_reconciliation_escalations (
 tenant_id text NOT NULL,
 requested_by text NOT NULL,
 operation_id bytea NOT NULL CHECK (octet_length(operation_id)=32),
 fence bigint NOT NULL CHECK(fence >= 0),
 reason text NOT NULL,
 created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 PRIMARY KEY(tenant_id,requested_by,operation_id),
 FOREIGN KEY(tenant_id,requested_by,operation_id) REFERENCES broker_admissions(tenant_id,requested_by,operation_id)
);

CREATE FUNCTION arkhe_broker_daemon_dispatch_transition() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 IF ROW(NEW.tenant_id,NEW.requested_by,NEW.operation_id) IS DISTINCT FROM ROW(OLD.tenant_id,OLD.requested_by,OLD.operation_id)
 OR NOT (
  -- Claim READY/RETRY/expired LEASED with strictly monotonic fence and incremented attempts
  (OLD.state IN ('READY','RETRY','LEASED') AND NEW.state='LEASED' AND NEW.attempts=OLD.attempts+1 AND NEW.fence=OLD.fence+1
   AND (OLD.state<>'LEASED' OR OLD.lease_until<=clock_timestamp()) AND NEW.available_at<=clock_timestamp())
  -- Heartbeat renewal while holding an active lease
  OR (OLD.state IN ('LEASED','RUNNING') AND NEW.state=OLD.state AND NEW.attempts=OLD.attempts AND NEW.fence=OLD.fence AND NEW.owner_token=OLD.owner_token AND OLD.lease_until>clock_timestamp())
  -- Transition from LEASED to RUNNING before external dispatch
  OR (OLD.state='LEASED' AND NEW.state='RUNNING' AND NEW.attempts=OLD.attempts AND NEW.fence=OLD.fence AND NEW.owner_token=OLD.owner_token AND OLD.lease_until>clock_timestamp())
  -- Completion / failure / preemption-uncertain from LEASED or RUNNING
  OR (OLD.state IN ('LEASED','RUNNING') AND NEW.state IN ('FAILED','SUCCEEDED','UNCERTAIN','DEAD','RETRY') AND NEW.attempts=OLD.attempts AND NEW.fence=OLD.fence
      AND (NEW.state<>'RETRY' OR OLD.state='LEASED') AND (NEW.state<>'SUCCEEDED' OR OLD.state='RUNNING'))
  -- Fenced reconciliation resolution from UNCERTAIN -> SUCCEEDED/FAILED/DEAD (strictly monotonic fence)
  OR (OLD.state='UNCERTAIN' AND NEW.state IN ('SUCCEEDED','FAILED','DEAD') AND NEW.attempts=OLD.attempts AND NEW.fence=OLD.fence+1)
 ) THEN RAISE EXCEPTION 'invalid broker dispatch transition'; END IF;
 RETURN NEW;
END $$;

CREATE TRIGGER broker_admissions_immutable BEFORE UPDATE OR DELETE ON broker_admissions FOR EACH ROW EXECUTE FUNCTION arkhe_reject_mutation();
CREATE TRIGGER broker_daemon_dispatch_transition BEFORE UPDATE ON broker_daemon_dispatches FOR EACH ROW EXECUTE FUNCTION arkhe_broker_daemon_dispatch_transition();
CREATE TRIGGER broker_daemon_dispatch_no_delete BEFORE DELETE ON broker_daemon_dispatches FOR EACH ROW EXECUTE FUNCTION arkhe_reject_mutation();
CREATE TRIGGER broker_execution_immutable BEFORE UPDATE OR DELETE ON broker_execution_events FOR EACH ROW EXECUTE FUNCTION arkhe_reject_mutation();
CREATE TRIGGER broker_reconciliation_immutable BEFORE UPDATE OR DELETE ON broker_reconciliation_escalations FOR EACH ROW EXECUTE FUNCTION arkhe_reject_mutation();

DO $$ DECLARE t text; BEGIN
 FOREACH t IN ARRAY ARRAY['broker_admissions','broker_daemon_dispatches','broker_execution_events','broker_reconciliation_escalations'] LOOP
  EXECUTE format('ALTER TABLE %I ENABLE ROW LEVEL SECURITY',t);
  EXECUTE format('ALTER TABLE %I FORCE ROW LEVEL SECURITY',t);
  EXECUTE format('CREATE POLICY tenant_isolation_%I ON %I USING (tenant_id=arkhe_assert_tenant()) WITH CHECK (tenant_id=arkhe_assert_tenant())',t,t);
  EXECUTE format('REVOKE ALL ON %I FROM PUBLIC',t);
  EXECUTE format('GRANT SELECT ON %I TO arkhe_read',t);
 END LOOP;
END $$;

GRANT SELECT,INSERT ON broker_admissions,broker_daemon_dispatches TO arkhe_broker_enqueue;
GRANT SELECT ON broker_admissions,broker_execution_events,broker_reconciliation_escalations TO arkhe_broker_enqueue;
GRANT SELECT ON broker_admissions TO arkhe_broker_execute;
GRANT SELECT,INSERT ON broker_daemon_dispatches,broker_execution_events,broker_reconciliation_escalations TO arkhe_broker_execute;
GRANT UPDATE(state,attempts,fence,owner_token,lease_until,available_at,result,receipt,updated_at) ON broker_daemon_dispatches TO arkhe_broker_execute;
GRANT SELECT,INSERT ON manual_reconciliation_requests TO arkhe_broker_execute;
