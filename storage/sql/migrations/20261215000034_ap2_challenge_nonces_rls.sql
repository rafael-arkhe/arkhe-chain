-- Enforce multi-tenant isolation with FORCE ROW LEVEL SECURITY and a
-- least-privilege role (`arkhe_ap2_role`) on `ap2_challenge_nonces`.

ALTER TABLE ap2_challenge_nonces
    ADD COLUMN IF NOT EXISTS tenant_id TEXT;

UPDATE ap2_challenge_nonces
SET tenant_id = 'default'
WHERE tenant_id IS NULL;

ALTER TABLE ap2_challenge_nonces
    ALTER COLUMN tenant_id SET NOT NULL;

ALTER TABLE ap2_challenge_nonces
    DROP CONSTRAINT IF EXISTS ap2_challenge_nonces_pkey;

ALTER TABLE ap2_challenge_nonces
    ADD PRIMARY KEY (tenant_id, role_id, nonce);

DROP INDEX IF EXISTS idx_ap2_challenge_nonces_expires_at;
CREATE INDEX IF NOT EXISTS idx_ap2_challenge_nonces_expires_at
    ON ap2_challenge_nonces (tenant_id, role_id, expires_at)
    WHERE consumed_at IS NULL;

DO $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'arkhe_ap2_role') THEN
    CREATE ROLE arkhe_ap2_role NOLOGIN NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE NOINHERIT;
  END IF;
END $$;

ALTER TABLE ap2_challenge_nonces ENABLE ROW LEVEL SECURITY;
ALTER TABLE ap2_challenge_nonces FORCE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS tenant_isolation_ap2_challenge_nonces ON ap2_challenge_nonces;
CREATE POLICY tenant_isolation_ap2_challenge_nonces ON ap2_challenge_nonces
    USING (tenant_id = arkhe_assert_tenant())
    WITH CHECK (tenant_id = arkhe_assert_tenant());

REVOKE ALL ON ap2_challenge_nonces FROM PUBLIC;
GRANT USAGE ON SCHEMA public TO arkhe_ap2_role;
GRANT EXECUTE ON FUNCTION arkhe_assert_tenant() TO arkhe_ap2_role;
GRANT SELECT, INSERT, UPDATE, DELETE ON ap2_challenge_nonces TO arkhe_ap2_role;
