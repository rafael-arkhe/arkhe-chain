-- Controlled discovery and customer-lookup helpers for the consolidated billing
-- control plane & MeterSyncWorker in arkhe-provenance-mcp.
-- Preserves FORCE ROW LEVEL SECURITY and append-only triggers on billing_meter_events and
-- tenant_billing_accounts while allowing the background worker to discover which tenants have
-- unsent rows (stripe_usage_record_id IS NULL) after pod restarts and resolving customer-only
-- Stripe webhooks without granting BYPASSRLS to the runtime application role.

CREATE INDEX IF NOT EXISTS idx_billing_meter_events_unsent
  ON billing_meter_events (tenant_id, id)
  WHERE stripe_usage_record_id IS NULL;

CREATE OR REPLACE FUNCTION arkhe_discover_unsent_meter_tenants(p_limit integer DEFAULT 100)
RETURNS TABLE (tenant_id text, stripe_customer_id text)
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = pg_catalog, public
AS $$
  SELECT DISTINCT bme.tenant_id, tba.stripe_customer_id
  FROM billing_meter_events bme
  INNER JOIN tenant_billing_accounts tba
    ON tba.tenant_id = bme.tenant_id
  WHERE bme.stripe_usage_record_id IS NULL
  ORDER BY bme.tenant_id ASC
  LIMIT GREATEST(1, LEAST(COALESCE(p_limit, 100), 1000));
$$;

CREATE OR REPLACE FUNCTION arkhe_resolve_tenant_by_stripe_customer(p_stripe_customer_id text)
RETURNS text
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = pg_catalog, public
AS $$
  SELECT tba.tenant_id
  FROM tenant_billing_accounts tba
  WHERE tba.stripe_customer_id = p_stripe_customer_id
  LIMIT 1;
$$;
