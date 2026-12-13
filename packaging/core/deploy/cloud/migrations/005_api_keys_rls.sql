-- Managed Multi-Tenant Cloud Verifier: Opaque API Keys with FORCE ROW LEVEL SECURITY
-- Guardrails:
--   1. Multi-tenant api_keys table enforces ENABLE + FORCE ROW LEVEL SECURITY via arkhe_assert_tenant().
--   2. Plaintext API keys are NEVER stored in PostgreSQL; only key_prefix and SHA-256 secret_hash are stored.
--   3. All queries against api_keys must run inside a transaction setting `SET LOCAL app.tenant_id`.
--   4. Customer receipt signing private keys are NEVER stored in PostgreSQL.

CREATE TABLE IF NOT EXISTS api_keys (
  id text PRIMARY KEY,
  tenant_id text NOT NULL,
  seat text NOT NULL,
  display_name text NOT NULL,
  key_prefix text NOT NULL,
  secret_hash text NOT NULL UNIQUE CHECK (secret_hash ~ '^[0-9a-f]{64}$'),
  scopes text[] NOT NULL DEFAULT ARRAY['verify:read']::text[],
  status text NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'rotating', 'revoked')),
  created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
  expires_at timestamptz,
  grace_expires_at timestamptz,
  revoked_at timestamptz,
  last_used_at timestamptz,
  rotated_to_key_id text REFERENCES api_keys(id)
);

CREATE INDEX IF NOT EXISTS idx_api_keys_tenant_created
  ON api_keys (tenant_id, created_at DESC);

CREATE INDEX IF NOT EXISTS idx_api_keys_tenant_prefix
  ON api_keys (tenant_id, key_prefix);

ALTER TABLE api_keys ENABLE ROW LEVEL SECURITY;
ALTER TABLE api_keys FORCE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS tenant_isolation_api_keys ON api_keys;
CREATE POLICY tenant_isolation_api_keys ON api_keys
  USING (tenant_id = arkhe_assert_tenant())
  WITH CHECK (tenant_id = arkhe_assert_tenant());
