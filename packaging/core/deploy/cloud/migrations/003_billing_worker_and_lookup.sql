-- Minimal SECURITY DEFINER helpers for the dedicated billing control plane
-- (`arkhe-billing-api`) so the runtime DB role never needs BYPASSRLS while
-- preserving FORCE ROW LEVEL SECURITY on all six multi-tenant tables.
--
-- 1. Partial index for fast unsent meter event discovery and per-tenant fetch.
CREATE INDEX IF NOT EXISTS idx_billing_meter_events_unsent
  ON billing_meter_events (tenant_id, id)
  WHERE stripe_usage_record_id IS NULL;

-- 2. Cross-tenant discovery returning ONLY (tenant_id, stripe_customer_id) pairs
--    that currently have unsent rows in billing_meter_events.
CREATE OR REPLACE FUNCTION arkhe_discover_unsent_meter_tenants(p_limit integer DEFAULT 100)
RETURNS TABLE (tenant_id text, stripe_customer_id text)
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = pg_catalog, public
AS $$
  SELECT DISTINCT m.tenant_id, a.stripe_customer_id
  FROM billing_meter_events m
  INNER JOIN tenant_billing_accounts a
    ON a.tenant_id = m.tenant_id
  WHERE m.stripe_usage_record_id IS NULL
  ORDER BY m.tenant_id ASC
  LIMIT GREATEST(p_limit, 1);
$$;

-- 3. Resolve a tenant_id from stripe_customer_id for Stripe webhooks that omit
--    tenant metadata (e.g. invoice.paid, invoice.payment_failed, subscription updates).
CREATE OR REPLACE FUNCTION arkhe_resolve_tenant_by_stripe_customer(p_stripe_customer_id text)
RETURNS text
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = pg_catalog, public
AS $$
  SELECT a.tenant_id
  FROM tenant_billing_accounts a
  WHERE a.stripe_customer_id = p_stripe_customer_id
  LIMIT 1;
$$;
