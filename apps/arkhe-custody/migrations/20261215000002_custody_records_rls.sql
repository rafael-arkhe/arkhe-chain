-- Enforce tenant-scoped FORCE ROW LEVEL SECURITY and least-privilege role
-- grants (`arkhe_custody_app`) on `custody_records`.

ALTER TABLE custody_records
    ADD COLUMN IF NOT EXISTS tenant_id TEXT;

UPDATE custody_records
SET tenant_id = bundle_json->'snapshot_checkpoint'->>'tenant_id'
WHERE tenant_id IS NULL;

ALTER TABLE custody_records
    ALTER COLUMN tenant_id SET NOT NULL;

CREATE INDEX IF NOT EXISTS idx_custody_records_tenant_receipt
    ON custody_records (tenant_id, receipt_id);

CREATE OR REPLACE FUNCTION custody_assert_tenant()
RETURNS text
LANGUAGE plpgsql
STABLE
AS $$
DECLARE
  tid text := current_setting('app.tenant_id', true);
BEGIN
  IF tid IS NULL OR btrim(tid) = '' THEN
    RAISE EXCEPTION 'app.tenant_id is not set'
      USING ERRCODE = 'insufficient_privilege';
  END IF;
  RETURN tid;
END
$$;

DO $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'arkhe_custody_app') THEN
    CREATE ROLE arkhe_custody_app NOLOGIN NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE NOINHERIT;
  END IF;
END $$;

ALTER TABLE custody_records ENABLE ROW LEVEL SECURITY;
ALTER TABLE custody_records FORCE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS tenant_isolation_custody_records ON custody_records;
CREATE POLICY tenant_isolation_custody_records ON custody_records
    USING (tenant_id = custody_assert_tenant())
    WITH CHECK (tenant_id = custody_assert_tenant());

REVOKE ALL ON custody_records FROM PUBLIC;
GRANT USAGE ON SCHEMA public TO arkhe_custody_app;
GRANT EXECUTE ON FUNCTION custody_assert_tenant() TO arkhe_custody_app;
GRANT SELECT, INSERT, UPDATE ON custody_records TO arkhe_custody_app;
