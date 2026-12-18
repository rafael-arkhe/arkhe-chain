-- Durable PostgreSQL outbox for quota alert deliveries with lease-coordinated
-- multi-replica claiming via `FOR UPDATE SKIP LOCKED`.
--
-- Guardrails:
--   1. Preserves ENABLE + FORCE ROW LEVEL SECURITY on `billing_quota_alert_deliveries`.
--   2. Cross-tenant discovery and lease claiming run through minimal `SECURITY DEFINER`
--      functions with locked `search_path = pg_catalog, public`, revoking `PUBLIC`
--      execution and granting `EXECUTE` strictly to `arkhe_cloud_billing_app`.

ALTER TABLE billing_quota_alert_deliveries
  ADD COLUMN IF NOT EXISTS status text NOT NULL DEFAULT 'pending'
    CHECK (status IN ('pending', 'delivered', 'dead_letter')),
  ADD COLUMN IF NOT EXISTS attempt_count integer NOT NULL DEFAULT 0
    CHECK (attempt_count >= 0),
  ADD COLUMN IF NOT EXISTS next_attempt_at timestamptz NOT NULL DEFAULT clock_timestamp(),
  ADD COLUMN IF NOT EXISTS claimed_by text NOT NULL DEFAULT '',
  ADD COLUMN IF NOT EXISTS claim_expires_at timestamptz NOT NULL DEFAULT to_timestamp(0),
  ADD COLUMN IF NOT EXISTS delivered_at timestamptz,
  ADD COLUMN IF NOT EXISTS last_error text,
  ADD COLUMN IF NOT EXISTS current_units bigint NOT NULL DEFAULT 0
    CHECK (current_units >= 0),
  ADD COLUMN IF NOT EXISTS included_units bigint NOT NULL DEFAULT 0
    CHECK (included_units >= 0),
  ADD COLUMN IF NOT EXISTS usage_percent integer NOT NULL DEFAULT 0
    CHECK (usage_percent >= 0);

CREATE INDEX IF NOT EXISTS idx_billing_quota_alert_deliveries_outbox_pending
  ON billing_quota_alert_deliveries (next_attempt_at ASC, triggered_at ASC)
  WHERE status = 'pending';

-- Discover tenants with at least one enabled quota alert rule without requiring
-- BYPASSRLS on the runtime application role.
CREATE OR REPLACE FUNCTION arkhe_list_quota_alert_tenants(
  p_limit integer DEFAULT 1000
)
RETURNS TABLE (tenant_id text)
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = pg_catalog, public
AS $$
  SELECT DISTINCT bqa.tenant_id
  FROM billing_quota_alerts bqa
  WHERE bqa.enabled = true
  ORDER BY bqa.tenant_id ASC
  LIMIT GREATEST(1, LEAST(COALESCE(p_limit, 1000), 10000));
$$;

-- Atomically claim up to `p_limit` pending outbox rows whose retry window is due
-- and whose lease has expired (or is already held by `p_worker_id`), skipping rows
-- locked by concurrent replicas via `FOR UPDATE SKIP LOCKED`.
CREATE OR REPLACE FUNCTION arkhe_claim_pending_quota_alert_deliveries(
  p_worker_id text,
  p_lease_ms bigint DEFAULT 60000,
  p_limit integer DEFAULT 50
)
RETURNS TABLE (
  idempotency_key text,
  tenant_id text,
  cycle_key text,
  threshold_percent smallint,
  channel text,
  destination text,
  current_units bigint,
  included_units bigint,
  usage_percent integer,
  attempt_count integer,
  triggered_at timestamptz,
  claim_expires_at timestamptz
)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public
AS $$
#variable_conflict use_column
DECLARE
  v_now timestamptz := clock_timestamp();
  v_lease_secs double precision := GREATEST(0.1, COALESCE(p_lease_ms, 60000)::double precision / 1000.0);
  v_expires timestamptz := v_now + make_interval(secs => v_lease_secs);
  v_limit integer := GREATEST(1, LEAST(COALESCE(p_limit, 50), 1000));
BEGIN
  IF p_worker_id IS NULL OR length(trim(p_worker_id)) = 0 THEN
    RAISE EXCEPTION 'p_worker_id must be non-empty'
      USING ERRCODE = 'invalid_parameter_value';
  END IF;

  RETURN QUERY
  WITH candidates AS (
    SELECT d.idempotency_key
    FROM billing_quota_alert_deliveries d
    WHERE d.status = 'pending'
      AND d.next_attempt_at <= v_now
      AND (d.claim_expires_at <= v_now OR d.claimed_by = p_worker_id)
    ORDER BY d.next_attempt_at ASC, d.triggered_at ASC
    LIMIT v_limit
    FOR UPDATE OF d SKIP LOCKED
  ),
  claimed AS (
    UPDATE billing_quota_alert_deliveries d
    SET claimed_by = p_worker_id,
        claim_expires_at = v_expires
    FROM candidates c
    WHERE d.idempotency_key = c.idempotency_key
    RETURNING
      d.idempotency_key,
      d.tenant_id,
      d.cycle_key,
      d.threshold_percent,
      d.channel,
      d.destination,
      d.current_units,
      d.included_units,
      d.usage_percent,
      d.attempt_count,
      d.triggered_at,
      d.claim_expires_at
  )
  SELECT
    claimed.idempotency_key,
    claimed.tenant_id,
    claimed.cycle_key,
    claimed.threshold_percent,
    claimed.channel,
    claimed.destination,
    claimed.current_units,
    claimed.included_units,
    claimed.usage_percent,
    claimed.attempt_count,
    claimed.triggered_at,
    claimed.claim_expires_at
  FROM claimed
  ORDER BY claimed.triggered_at ASC, claimed.idempotency_key ASC;
END
$$;

REVOKE ALL ON FUNCTION arkhe_list_quota_alert_tenants(integer) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION arkhe_list_quota_alert_tenants(integer) TO arkhe_cloud_billing_app;

REVOKE ALL ON FUNCTION arkhe_claim_pending_quota_alert_deliveries(text, bigint, integer) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION arkhe_claim_pending_quota_alert_deliveries(text, bigint, integer) TO arkhe_cloud_billing_app;
