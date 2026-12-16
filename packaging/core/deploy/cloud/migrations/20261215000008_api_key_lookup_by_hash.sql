-- Single-RTT read-only lookup helper for opaque API key verification in
-- arkhe-provenance-mcp.
-- Preserves ENABLE + FORCE ROW LEVEL SECURITY on api_keys and keeps
-- arkhe_cloud_billing_app NOSUPERUSER NOBYPASSRLS while enabling cold-key
-- verification by SHA-256 secret_hash in one round-trip (with optional
-- tenant_hint validation) without scanning tenants or granting BYPASSRLS.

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
    k.id,
    k.tenant_id,
    k.seat,
    k.secret_hash,
    k.scopes,
    k.status,
    k.expires_at,
    k.grace_expires_at
  FROM api_keys k
  WHERE k.secret_hash = p_secret_hash
    AND (
      p_tenant_hint IS NULL
      OR btrim(p_tenant_hint) = ''
      OR k.tenant_id = btrim(p_tenant_hint)
    )
  LIMIT 1;
$$;

REVOKE ALL ON FUNCTION arkhe_lookup_api_key_by_hash(text, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION arkhe_lookup_api_key_by_hash(text, text) TO arkhe_cloud_billing_app;
