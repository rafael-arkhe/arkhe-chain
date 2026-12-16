-- Provision the dedicated least-privilege runtime role (`arkhe_ap2_nonce_app`)
-- for `arkhe-ap2-role` challenge nonce storage under FORCE ROW LEVEL SECURITY.

DO $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'arkhe_ap2_nonce_app') THEN
    CREATE ROLE arkhe_ap2_nonce_app NOLOGIN NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE NOINHERIT;
  END IF;
END $$;

REVOKE ALL ON ap2_challenge_nonces FROM PUBLIC;
GRANT USAGE ON SCHEMA public TO arkhe_ap2_nonce_app;
GRANT EXECUTE ON FUNCTION arkhe_assert_tenant() TO arkhe_ap2_nonce_app;
GRANT SELECT, INSERT, UPDATE, DELETE ON ap2_challenge_nonces TO arkhe_ap2_nonce_app;
