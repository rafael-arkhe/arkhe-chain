-- Additive migration extending 20261211000020_broker_dispatch.sql with immutable
-- single-use closed-mandate and authenticated-nonce consumption tables referencing
-- broker_admissions under FORCE ROW LEVEL SECURITY.
--
-- Also marks legacy broker_dispatches (20261031000020_broker_dispatch_journal.sql)
-- and broker_dispatch (20261211000021_pg_broker_journal.sql) tables as DEPRECATED
-- without dropping any historical rows.

CREATE TABLE broker_daemon_closed_mandates (
 tenant_id text NOT NULL,
 closed_mandate bytea NOT NULL CHECK (octet_length(closed_mandate) = 32),
 requested_by text NOT NULL,
 operation_id bytea NOT NULL CHECK (octet_length(operation_id) = 32),
 created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 PRIMARY KEY (tenant_id, closed_mandate),
 FOREIGN KEY (tenant_id, requested_by, operation_id)
  REFERENCES broker_admissions(tenant_id, requested_by, operation_id)
);

CREATE TABLE broker_daemon_authenticated_nonces (
 tenant_id text NOT NULL,
 requested_by text NOT NULL,
 nonce bytea NOT NULL CHECK (octet_length(nonce) = 32),
 operation_id bytea NOT NULL CHECK (octet_length(operation_id) = 32),
 created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 PRIMARY KEY (tenant_id, requested_by, nonce),
 FOREIGN KEY (tenant_id, requested_by, operation_id)
  REFERENCES broker_admissions(tenant_id, requested_by, operation_id)
);

CREATE TRIGGER broker_daemon_closed_mandates_immutable
 BEFORE UPDATE OR DELETE ON broker_daemon_closed_mandates
 FOR EACH ROW EXECUTE FUNCTION arkhe_reject_mutation();

CREATE TRIGGER broker_daemon_authenticated_nonces_immutable
 BEFORE UPDATE OR DELETE ON broker_daemon_authenticated_nonces
 FOR EACH ROW EXECUTE FUNCTION arkhe_reject_mutation();

DO $$ DECLARE t text; BEGIN
 FOREACH t IN ARRAY ARRAY[
  'broker_daemon_closed_mandates',
  'broker_daemon_authenticated_nonces'
 ] LOOP
  EXECUTE format('ALTER TABLE %I ENABLE ROW LEVEL SECURITY', t);
  EXECUTE format('ALTER TABLE %I FORCE ROW LEVEL SECURITY', t);
  EXECUTE format(
   'CREATE POLICY tenant_isolation_%I ON %I USING (tenant_id=arkhe_assert_tenant()) WITH CHECK (tenant_id=arkhe_assert_tenant())',
   t, t
  );
  EXECUTE format('REVOKE ALL ON %I FROM PUBLIC', t);
  EXECUTE format('GRANT SELECT ON %I TO arkhe_read', t);
  EXECUTE format('GRANT SELECT, INSERT ON %I TO arkhe_broker_enqueue', t);
  EXECUTE format('GRANT SELECT ON %I TO arkhe_broker_execute', t);
 END LOOP;
END $$;

COMMENT ON TABLE broker_dispatches IS
 'DEPRECATED (20261031000020_broker_dispatch_journal.sql): superseded by broker_daemon_dispatches. Retained read-only until retention and audit exports complete.';
COMMENT ON TABLE broker_authenticated_nonces IS
 'DEPRECATED (20261031000020_broker_dispatch_journal.sql): superseded by broker_daemon_authenticated_nonces. Retained read-only until retention and audit exports complete.';
COMMENT ON TABLE broker_closed_mandates IS
 'DEPRECATED (20261031000020_broker_dispatch_journal.sql): superseded by broker_daemon_closed_mandates. Retained read-only until retention and audit exports complete.';
COMMENT ON TABLE broker_dispatch IS
 'DEPRECATED (20261211000021_pg_broker_journal.sql): superseded by broker_daemon_dispatches. Retained read-only until retention and audit exports complete.';
COMMENT ON TABLE broker_closed_consumption IS
 'DEPRECATED (20261211000021_pg_broker_journal.sql): superseded by broker_daemon_closed_mandates. Retained read-only until retention and audit exports complete.';
COMMENT ON TABLE broker_authenticated_consumption IS
 'DEPRECATED (20261211000021_pg_broker_journal.sql): superseded by broker_daemon_authenticated_nonces. Retained read-only until retention and audit exports complete.';
