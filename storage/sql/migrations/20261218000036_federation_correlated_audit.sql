-- Append-only cross-instance Layer L10 correlated audit records with FORCE RLS.
-- Enforces per-tenant isolation via `arkhe_assert_tenant()` and unique
-- `(tenant_id, instance_id, logical_clock)` ordering for cross-restart tail recovery.

CREATE TABLE federation_correlated_audit_records (
  seq bigserial NOT NULL,
  tenant_id text NOT NULL,
  protocol_version text NOT NULL,
  instance_id text NOT NULL,
  region_id text NOT NULL,
  correlation_id text NOT NULL,
  logical_clock bigint NOT NULL CHECK (logical_clock >= 0),
  source_component text NOT NULL,
  stage text NOT NULL,
  intent_digest bytea NOT NULL CHECK (octet_length(intent_digest) = 32),
  error_code text NOT NULL,
  payload_digest bytea NOT NULL CHECK (octet_length(payload_digest) = 32),
  prev_hash bytea NOT NULL CHECK (octet_length(prev_hash) = 32),
  canonical_digest bytea NOT NULL CHECK (octet_length(canonical_digest) = 32),
  signer_public_key bytea NOT NULL CHECK (octet_length(signer_public_key) = 32),
  signature bytea NOT NULL CHECK (octet_length(signature) = 64),
  recorded_at timestamptz NOT NULL DEFAULT clock_timestamp(),
  PRIMARY KEY (tenant_id, seq),
  CONSTRAINT federation_correlated_audit_records_tenant_instance_clock_key
    UNIQUE (tenant_id, instance_id, logical_clock)
);

CREATE TRIGGER federation_correlated_audit_records_no_update_delete
  BEFORE UPDATE OR DELETE ON federation_correlated_audit_records
  FOR EACH ROW EXECUTE FUNCTION arkhe_reject_mutation();

ALTER TABLE federation_correlated_audit_records ENABLE ROW LEVEL SECURITY;
ALTER TABLE federation_correlated_audit_records FORCE ROW LEVEL SECURITY;

CREATE POLICY tenant_isolation_federation_correlated_audit_records
  ON federation_correlated_audit_records
  USING (tenant_id = arkhe_assert_tenant())
  WITH CHECK (tenant_id = arkhe_assert_tenant());

REVOKE ALL ON federation_correlated_audit_records FROM PUBLIC;
REVOKE ALL ON SEQUENCE federation_correlated_audit_records_seq_seq FROM PUBLIC;

GRANT USAGE ON SCHEMA public TO arkhe_append, arkhe_read;
GRANT SELECT, INSERT ON federation_correlated_audit_records TO arkhe_append;
GRANT USAGE, SELECT ON SEQUENCE federation_correlated_audit_records_seq_seq TO arkhe_append;
GRANT SELECT ON federation_correlated_audit_records TO arkhe_read;

REVOKE UPDATE, DELETE, TRUNCATE ON federation_correlated_audit_records FROM arkhe_append, arkhe_read;
