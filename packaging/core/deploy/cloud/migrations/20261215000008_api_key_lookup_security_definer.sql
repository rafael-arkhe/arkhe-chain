-- Single-RTT read-only API key lookup helper for arkhe-provenance-mcp.
-- Preserves ENABLE + FORCE ROW LEVEL SECURITY on api_keys and keeps
-- arkhe_cloud_billing_app as NOSUPERUSER NOBYPASSRLS without granting direct
-- cross-tenant table access. Only the 64-character SHA-256 secret_hash digest
-- is accepted; plaintext API keys never enter PostgreSQL.

CREATE OR REPLACE FUNCTION arkhe_lookup_api_key_by_hash(
  p_secret_hash text,
  p_tenant_hint text DEFAULT NULL
)
RETURNS TABLE (
  id text,
  tenant_id text,
  seat text,
  secret_hash text,
  scopes text[],
  status text,
  expires_at timestamptz,
  grace_expires_at timestamptz
)
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = pg_catalog, public
AS $$
  SELECT
    ak.id,
    ak.tenant_id,
    ak.seat,
    ak.secret_hash,
    ak.scopes,
    ak.status,
    ak.expires_at,
    ak.grace_expires_at
  FROM api_keys ak
  WHERE ak.secret_hash = p_secret_hash
    AND (p_tenant_hint IS NULL OR ak.tenant_id = p_tenant_hint)
  LIMIT 1;
$$;

REVOKE ALL ON FUNCTION arkhe_lookup_api_key_by_hash(text, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION arkhe_lookup_api_key_by_hash(text, text) TO arkhe_cloud_billing_app;
