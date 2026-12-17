-- Hydrate active token revocations on startup and preserve operator global
-- revocations (including permanent expires_at = 0 mapped to 'infinity').
-- Preserves ENABLE + FORCE ROW LEVEL SECURITY on revoked_tokens and keeps
-- arkhe_cloud_billing_app NOSUPERUSER NOBYPASSRLS while exposing a read-only
-- SECURITY DEFINER hydration helper restricted strictly to arkhe_cloud_billing_app.

ALTER TABLE revoked_tokens
  ADD COLUMN IF NOT EXISTS is_global boolean NOT NULL DEFAULT false;

CREATE OR REPLACE FUNCTION arkhe_list_active_revoked_tokens()
RETURNS TABLE (
  tenant_id text,
  token_id text,
  expires_at_unix bigint,
  is_global boolean
)
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = pg_catalog, public
AS $$
  SELECT
    rt.tenant_id,
    rt.token_id,
    CASE
      WHEN rt.expires_at = 'infinity'::timestamptz THEN 0::bigint
      ELSE EXTRACT(EPOCH FROM rt.expires_at)::bigint
    END AS expires_at_unix,
    rt.is_global
  FROM revoked_tokens rt
  WHERE rt.expires_at = 'infinity'::timestamptz
     OR rt.expires_at > clock_timestamp();
$$;

REVOKE ALL ON FUNCTION arkhe_list_active_revoked_tokens() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION arkhe_list_active_revoked_tokens() TO arkhe_cloud_billing_app;
