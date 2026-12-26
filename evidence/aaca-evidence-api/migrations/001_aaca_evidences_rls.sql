-- Migração PostgreSQL do Módulo 12 (AACA Evidence API)
-- Substrato operacional exclusivo de persistência, auditoria e observabilidade.
-- NÃO executa loops cognitivos nem aprova gates científicos do AACA.
-- Política estritamente PostgreSQL RLS (ENABLE + FORCE ROW LEVEL SECURITY), nunca Oracle VPD.

SET LOCAL lock_timeout = '5s';

CREATE TABLE IF NOT EXISTS aaca_evidences (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL CHECK (length(trim(tenant_id)) > 0),
    idempotency_key TEXT NOT NULL CHECK (length(trim(idempotency_key)) > 0),
    request_digest TEXT NOT NULL CHECK (length(request_digest) = 64),
    envelope_version TEXT NOT NULL CHECK (envelope_version = 'aaca.evidence.v1'),
    evidence_type TEXT NOT NULL CHECK (length(trim(evidence_type)) > 0),
    canonical_payload_jcs TEXT NOT NULL,
    payload_sha256 TEXT NOT NULL CHECK (length(payload_sha256) = 64),
    signature_algorithm TEXT NOT NULL CHECK (signature_algorithm = 'ED25519'),
    signature_key_id TEXT NOT NULL CHECK (length(trim(signature_key_id)) > 0),
    signature_value TEXT NOT NULL CHECK (length(trim(signature_value)) > 0),
    traceparent TEXT NOT NULL CHECK (length(trim(traceparent)) > 0),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (tenant_id, idempotency_key)
);

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'arkhe_aaca_evidence_api') THEN
        CREATE ROLE arkhe_aaca_evidence_api NOLOGIN NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE NOINHERIT;
    END IF;
END $$;

CREATE OR REPLACE FUNCTION aaca_assert_tenant()
RETURNS TEXT
LANGUAGE plpgsql
STABLE
AS $$
DECLARE
    current_tenant TEXT;
BEGIN
    current_tenant := NULLIF(trim(current_setting('app.tenant_id', true)), '');
    IF current_tenant IS NULL THEN
        RAISE EXCEPTION 'ERR_RLS_TENANT_VIOLATION: contexto app.tenant_id ausente';
    END IF;
    RETURN current_tenant;
END;
$$;

CREATE OR REPLACE FUNCTION aaca_evidences_reject_mutation()
RETURNS TRIGGER
LANGUAGE plpgsql
AS $$
BEGIN
    RAISE EXCEPTION 'ERR_AACA_EVIDENCE_IMMUTABLE: registros de evidência são estritamente append-only';
END;
$$;

DROP TRIGGER IF EXISTS trg_aaca_evidences_append_only ON aaca_evidences;
CREATE TRIGGER trg_aaca_evidences_append_only
    BEFORE UPDATE OR DELETE ON aaca_evidences
    FOR EACH ROW
    EXECUTE FUNCTION aaca_evidences_reject_mutation();

ALTER TABLE aaca_evidences ENABLE ROW LEVEL SECURITY;
ALTER TABLE aaca_evidences FORCE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS tenant_isolation_aaca_evidences ON aaca_evidences;
CREATE POLICY tenant_isolation_aaca_evidences ON aaca_evidences
    USING (tenant_id = aaca_assert_tenant())
    WITH CHECK (tenant_id = aaca_assert_tenant());

REVOKE ALL ON aaca_evidences FROM PUBLIC;
REVOKE ALL ON FUNCTION aaca_assert_tenant() FROM PUBLIC;
GRANT USAGE ON SCHEMA public TO arkhe_aaca_evidence_api;
GRANT EXECUTE ON FUNCTION aaca_assert_tenant() TO arkhe_aaca_evidence_api;
GRANT SELECT, INSERT ON aaca_evidences TO arkhe_aaca_evidence_api;
