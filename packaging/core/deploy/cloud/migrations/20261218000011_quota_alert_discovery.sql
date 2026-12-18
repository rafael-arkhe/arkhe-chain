-- Controlled tenant discovery helper for QuotaAlertEvaluator in arkhe-provenance-mcp.
-- Preserves ENABLE + FORCE ROW LEVEL SECURITY on billing_quota_alerts and
-- billing_quota_alert_deliveries while allowing the background evaluator to discover
-- tenants with persisted enabled quota alert rules after pod restarts without granting
-- BYPASSRLS to arkhe_cloud_billing_app.

CREATE OR REPLACE FUNCTION arkhe_list_quota_alert_tenants(p_limit integer DEFAULT 1000)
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

REVOKE ALL ON FUNCTION arkhe_list_quota_alert_tenants(integer) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION arkhe_list_quota_alert_tenants(integer) TO arkhe_cloud_billing_app;
