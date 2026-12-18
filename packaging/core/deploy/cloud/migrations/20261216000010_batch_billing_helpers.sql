-- Minimal SECURITY DEFINER read-only batch helpers for multi-tenant entitlement
-- hydration and quota alert evaluation in arkhe-provenance-mcp.
--
-- Guardrails:
--   1. Preserves ENABLE + FORCE ROW LEVEL SECURITY on all billing tables and never
--      grants BYPASSRLS to arkhe_cloud_billing_app.
--   2. Every query filters strictly by `tenant_id = ANY(p_tenant_ids)` and rejects
--      NULL or empty `p_tenant_ids` with `invalid_parameter_value`.
--   3. Reuses existing composite index `idx_billing_meter_events_tenant_time`
--      `(tenant_id, recorded_at DESC)` for cycle usage totals.
--   4. Revokes default PUBLIC EXECUTE and grants EXECUTE only to `arkhe_cloud_billing_app`.

CREATE OR REPLACE FUNCTION arkhe_batch_get_tenant_entitlements(
  p_tenant_ids text[]
)
RETURNS TABLE (
  tenant_id text,
  plan_tier text,
  status text,
  updated_at timestamptz
)
LANGUAGE plpgsql
STABLE
SECURITY DEFINER
SET search_path = pg_catalog, public
AS $$
#variable_conflict use_column
BEGIN
  IF p_tenant_ids IS NULL OR COALESCE(array_length(p_tenant_ids, 1), 0) = 0 THEN
    RAISE EXCEPTION 'p_tenant_ids must be non-empty'
      USING ERRCODE = 'invalid_parameter_value';
  END IF;

  RETURN QUERY
  SELECT
    tba.tenant_id,
    tba.plan_tier,
    tba.status,
    tba.updated_at
  FROM tenant_billing_accounts tba
  WHERE tba.tenant_id = ANY(p_tenant_ids)
  ORDER BY tba.tenant_id ASC;
END
$$;

CREATE OR REPLACE FUNCTION arkhe_batch_eval_quota_alerts(
  p_tenant_ids text[],
  p_period_start timestamptz,
  p_period_end timestamptz
)
RETURNS TABLE (
  tenant_id text,
  threshold_percent smallint,
  channel text,
  destination text,
  last_triggered_cycle text,
  last_triggered_at timestamptz,
  plan_tier text,
  current_units bigint
)
LANGUAGE plpgsql
STABLE
SECURITY DEFINER
SET search_path = pg_catalog, public
AS $$
#variable_conflict use_column
BEGIN
  IF p_tenant_ids IS NULL OR COALESCE(array_length(p_tenant_ids, 1), 0) = 0 THEN
    RAISE EXCEPTION 'p_tenant_ids must be non-empty'
      USING ERRCODE = 'invalid_parameter_value';
  END IF;

  IF p_period_start IS NULL OR p_period_end IS NULL OR p_period_end <= p_period_start THEN
    RAISE EXCEPTION 'p_period_end must be greater than p_period_start'
      USING ERRCODE = 'invalid_parameter_value';
  END IF;

  RETURN QUERY
  WITH enabled_alerts AS (
    SELECT
      bqa.tenant_id,
      bqa.threshold_percent,
      bqa.channel,
      bqa.destination,
      bqa.last_triggered_cycle,
      bqa.last_triggered_at
    FROM billing_quota_alerts bqa
    WHERE bqa.tenant_id = ANY(p_tenant_ids)
      AND bqa.enabled = true
  ),
  active_tenants AS (
    SELECT DISTINCT ea.tenant_id
    FROM enabled_alerts ea
  ),
  usage_totals AS (
    SELECT
      bme.tenant_id,
      COALESCE(SUM(bme.units), 0)::bigint AS total_units
    FROM billing_meter_events bme
    WHERE bme.tenant_id = ANY(p_tenant_ids)
      AND bme.tenant_id IN (SELECT at.tenant_id FROM active_tenants at)
      AND bme.recorded_at >= p_period_start
      AND bme.recorded_at < p_period_end
    GROUP BY bme.tenant_id
  )
  SELECT
    ea.tenant_id,
    ea.threshold_percent,
    ea.channel,
    ea.destination,
    ea.last_triggered_cycle,
    ea.last_triggered_at,
    tba.plan_tier,
    COALESCE(ut.total_units, 0)::bigint AS current_units
  FROM enabled_alerts ea
  LEFT JOIN tenant_billing_accounts tba
    ON tba.tenant_id = ea.tenant_id
    AND tba.tenant_id = ANY(p_tenant_ids)
  LEFT JOIN usage_totals ut
    ON ut.tenant_id = ea.tenant_id
  ORDER BY ea.tenant_id ASC, ea.threshold_percent ASC;
END
$$;

REVOKE ALL ON FUNCTION arkhe_batch_get_tenant_entitlements(text[]) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION arkhe_batch_get_tenant_entitlements(text[]) TO arkhe_cloud_billing_app;

REVOKE ALL ON FUNCTION arkhe_batch_eval_quota_alerts(text[], timestamptz, timestamptz) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION arkhe_batch_eval_quota_alerts(text[], timestamptz, timestamptz) TO arkhe_cloud_billing_app;

-- Allow the least-privilege application role to replace tenant quota alert rules
-- under FORCE ROW LEVEL SECURITY (`pg_replace_quota_alerts` deletes and reinserts
-- rows scoped by `SET LOCAL app.tenant_id`).
GRANT DELETE ON TABLE billing_quota_alerts TO arkhe_cloud_billing_app;
