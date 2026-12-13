-- Controlled discovery function for the consolidated MeterSyncWorker in arkhe-provenance-mcp.
-- Preserves FORCE ROW LEVEL SECURITY and append-only triggers on billing_meter_events and
-- tenant_billing_accounts while allowing the background worker to discover which tenants have
-- unsent rows (stripe_usage_record_id IS NULL) after pod restarts without granting BYPASSRLS
-- to the runtime application role.

CREATE OR REPLACE FUNCTION arkhe_discover_unsent_meter_tenants(p_limit integer DEFAULT 100)
RETURNS TABLE (tenant_id text, stripe_customer_id text)
LANGUAGE sql
SECURITY DEFINER
SET search_path = public, pg_temp
AS $$
  SELECT DISTINCT bme.tenant_id, tba.stripe_customer_id
  FROM billing_meter_events bme
  INNER JOIN tenant_billing_accounts tba
    ON tba.tenant_id = bme.tenant_id
  WHERE bme.stripe_usage_record_id IS NULL
  ORDER BY bme.tenant_id ASC
  LIMIT GREATEST(1, LEAST(COALESCE(p_limit, 100), 1000));
$$;
