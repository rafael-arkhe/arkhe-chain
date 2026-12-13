-- Lease-based multi-replica coordination for MeterSyncWorker in arkhe-provenance-mcp.
-- Replaces session-scoped PostgreSQL advisory locks (which held pooled connections across
-- Stripe HTTP calls and retry backoffs) with short-lived lease rows claimed atomically via
-- `FOR UPDATE SKIP LOCKED`.
--
-- Guardrails:
--   1. Backward-compatible with rolling deployments: leaves `billing_meter_events` and its
--      append-only write-once trigger untouched so older and newer replicas coexist safely.
--   2. Enforces ENABLE + FORCE ROW LEVEL SECURITY on `billing_meter_sync_leases` via
--      `arkhe_assert_tenant()`.
--   3. Cross-tenant lease coordination runs through minimal `SECURITY DEFINER` helpers
--      without granting `BYPASSRLS` to the runtime application role.

CREATE TABLE IF NOT EXISTS billing_meter_sync_leases (
  tenant_id text PRIMARY KEY,
  claimed_by text NOT NULL,
  claim_expires_at timestamptz NOT NULL,
  claimed_at timestamptz NOT NULL DEFAULT clock_timestamp(),
  updated_at timestamptz NOT NULL DEFAULT clock_timestamp()
);

CREATE INDEX IF NOT EXISTS idx_billing_meter_sync_leases_expires
  ON billing_meter_sync_leases (claim_expires_at);

ALTER TABLE billing_meter_sync_leases ENABLE ROW LEVEL SECURITY;
ALTER TABLE billing_meter_sync_leases FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS tenant_isolation_billing_meter_sync_leases ON billing_meter_sync_leases;
CREATE POLICY tenant_isolation_billing_meter_sync_leases ON billing_meter_sync_leases
  USING (tenant_id = arkhe_assert_tenant())
  WITH CHECK (tenant_id = arkhe_assert_tenant());

CREATE OR REPLACE FUNCTION arkhe_claim_unsent_meter_tenants(
  p_worker_id text,
  p_lease_ms bigint DEFAULT 60000,
  p_limit integer DEFAULT 100
)
RETURNS TABLE (tenant_id text, stripe_customer_id text, claim_expires_at timestamptz)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public
AS $$
#variable_conflict use_column
DECLARE
  v_now timestamptz := clock_timestamp();
  v_lease_secs double precision := GREATEST(0.1, COALESCE(p_lease_ms, 60000)::double precision / 1000.0);
  v_expires timestamptz := v_now + make_interval(secs => v_lease_secs);
  v_limit integer := GREATEST(1, LEAST(COALESCE(p_limit, 100), 1000));
BEGIN
  IF p_worker_id IS NULL OR length(trim(p_worker_id)) = 0 THEN
    RAISE EXCEPTION 'p_worker_id must be non-empty'
      USING ERRCODE = 'invalid_parameter_value';
  END IF;

  -- Ensure every candidate tenant with unsent events has a lease row (idempotent).
  INSERT INTO billing_meter_sync_leases (tenant_id, claimed_by, claim_expires_at, claimed_at, updated_at)
  SELECT DISTINCT bme.tenant_id, '', to_timestamp(0), v_now, v_now
  FROM billing_meter_events bme
  INNER JOIN tenant_billing_accounts tba ON tba.tenant_id = bme.tenant_id
  WHERE bme.stripe_usage_record_id IS NULL
  ON CONFLICT ON CONSTRAINT billing_meter_sync_leases_pkey DO NOTHING;

  -- Atomically claim up to v_limit tenants whose lease is expired or already held by p_worker_id,
  -- skipping any tenant row locked by a concurrent claiming transaction via FOR UPDATE SKIP LOCKED.
  RETURN QUERY
  WITH candidates AS (
    SELECT l.tenant_id, tba.stripe_customer_id
    FROM billing_meter_sync_leases l
    INNER JOIN tenant_billing_accounts tba ON tba.tenant_id = l.tenant_id
    WHERE (l.claim_expires_at <= v_now OR l.claimed_by = p_worker_id)
      AND EXISTS (
        SELECT 1
        FROM billing_meter_events bme
        WHERE bme.tenant_id = l.tenant_id
          AND bme.stripe_usage_record_id IS NULL
      )
    ORDER BY l.tenant_id ASC
    LIMIT v_limit
    FOR UPDATE OF l SKIP LOCKED
  ),
  claimed AS (
    UPDATE billing_meter_sync_leases l
    SET claimed_by = p_worker_id,
        claim_expires_at = v_expires,
        claimed_at = v_now,
        updated_at = v_now
    FROM candidates c
    WHERE l.tenant_id = c.tenant_id
    RETURNING l.tenant_id, c.stripe_customer_id, l.claim_expires_at
  )
  SELECT claimed.tenant_id, claimed.stripe_customer_id, claimed.claim_expires_at
  FROM claimed
  ORDER BY claimed.tenant_id ASC;
END
$$;

CREATE OR REPLACE FUNCTION arkhe_release_meter_tenant_lease(
  p_tenant_id text,
  p_worker_id text
)
RETURNS boolean
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public
AS $$
DECLARE
  v_rows integer;
BEGIN
  UPDATE billing_meter_sync_leases
  SET claimed_by = '',
      claim_expires_at = to_timestamp(0),
      updated_at = clock_timestamp()
  WHERE tenant_id = p_tenant_id
    AND claimed_by = p_worker_id;
  GET DIAGNOSTICS v_rows = ROW_COUNT;
  RETURN v_rows > 0;
END
$$;
