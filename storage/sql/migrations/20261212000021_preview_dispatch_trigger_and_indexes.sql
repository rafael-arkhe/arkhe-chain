-- Seed preview_dispatches atomically from preview_jobs via a least-privilege
-- trigger and add tenant-leading partial indexes for O(1) worker polling.

-- 1. Backfill any existing preview_jobs rows idempotently.
INSERT INTO preview_dispatches (tenant_id, requested_by, operation_id)
SELECT tenant_id, requested_by, operation_id
FROM preview_jobs
ON CONFLICT DO NOTHING;

-- 2. Dedicated NOSUPERUSER NOBYPASSRLS role owning the trigger function so
-- FORCE ROW LEVEL SECURITY on preview_dispatches remains enforced.
DO $$ BEGIN
 IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'arkhe_preview_dispatch_seeder') THEN
  CREATE ROLE arkhe_preview_dispatch_seeder NOLOGIN NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE NOINHERIT;
 END IF;
END $$;

REVOKE ALL ON preview_dispatches FROM arkhe_preview_dispatch_seeder;
GRANT INSERT ON preview_dispatches TO arkhe_preview_dispatch_seeder;

CREATE FUNCTION arkhe_preview_seed_dispatch()
RETURNS trigger
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public
AS $$
BEGIN
 IF NEW.tenant_id IS DISTINCT FROM public.arkhe_assert_tenant() THEN
  RAISE EXCEPTION 'preview dispatch trigger tenant mismatch'
   USING ERRCODE = 'insufficient_privilege';
 END IF;
 INSERT INTO public.preview_dispatches (tenant_id, requested_by, operation_id)
 VALUES (NEW.tenant_id, NEW.requested_by, NEW.operation_id)
 ON CONFLICT DO NOTHING;
 RETURN NEW;
END $$;

ALTER FUNCTION arkhe_preview_seed_dispatch() OWNER TO arkhe_preview_dispatch_seeder;
REVOKE ALL ON FUNCTION arkhe_preview_seed_dispatch() FROM PUBLIC;

CREATE TRIGGER preview_jobs_seed_dispatch
 AFTER INSERT ON preview_jobs
 FOR EACH ROW
 EXECUTE FUNCTION arkhe_preview_seed_dispatch();

-- 3. Partial B-tree indexes leading with tenant_id to match RLS predicates.
CREATE INDEX idx_preview_dispatches_active_lease
 ON preview_dispatches (tenant_id, lease_until)
 WHERE state IN ('LEASED', 'RUNNING');

CREATE INDEX idx_preview_dispatches_claimable
 ON preview_dispatches (tenant_id, available_at, operation_id)
 WHERE state IN ('READY', 'RETRY') AND attempts < 3;

CREATE INDEX idx_preview_dispatches_claimable_actor
 ON preview_dispatches (tenant_id, requested_by, available_at, operation_id)
 WHERE state IN ('READY', 'RETRY') AND attempts < 3;

CREATE INDEX idx_preview_dispatches_reclaimable_actor
 ON preview_dispatches (tenant_id, requested_by, lease_until, available_at, operation_id)
 WHERE state = 'LEASED' AND attempts < 3;
