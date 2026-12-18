-- On-prem single-host PostgreSQL bootstrap for packaging/core/deploy/compose.yaml.
-- Applied automatically by postgres:16 via /docker-entrypoint-initdb.d on an empty
-- data directory. Application startup (connect_if_configured) runs zero revocation DDL.

CREATE TABLE IF NOT EXISTS provenance_observations (
  id bigserial PRIMARY KEY,
  observed_at timestamptz NOT NULL DEFAULT now(),
  receipt_id text NOT NULL,
  receipt_kind text NOT NULL,
  overall text NOT NULL,
  receipt_sha256 text NOT NULL
);

CREATE TABLE IF NOT EXISTS revoked_tokens (
  tenant_id text NOT NULL,
  token_id text NOT NULL,
  revoked_at timestamptz NOT NULL DEFAULT clock_timestamp(),
  expires_at timestamptz NOT NULL,
  is_global boolean NOT NULL DEFAULT false,
  PRIMARY KEY (tenant_id, token_id)
);

CREATE INDEX IF NOT EXISTS idx_revoked_tokens_expires
  ON revoked_tokens (expires_at);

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
