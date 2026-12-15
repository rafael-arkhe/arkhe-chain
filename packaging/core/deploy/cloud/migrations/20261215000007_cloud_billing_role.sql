-- Provision the least-privilege NOLOGIN application role for cloud-billing
-- inside migrations so deny-by-default RLS catalog audits verify its existence
-- immediately after migration. Deployment automation grants LOGIN separately.

DO $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'arkhe_cloud_billing_app') THEN
    CREATE ROLE arkhe_cloud_billing_app NOLOGIN NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE NOINHERIT;
  END IF;
END $$;

REVOKE ALL ON ALL TABLES IN SCHEMA public FROM PUBLIC;
REVOKE ALL ON ALL SEQUENCES IN SCHEMA public FROM PUBLIC;
GRANT USAGE ON SCHEMA public TO arkhe_cloud_billing_app;
GRANT SELECT, INSERT, UPDATE ON ALL TABLES IN SCHEMA public TO arkhe_cloud_billing_app;
GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO arkhe_cloud_billing_app;
GRANT EXECUTE ON ALL FUNCTIONS IN SCHEMA public TO arkhe_cloud_billing_app;
