-- Managed Multi-Tenant Cloud Verifier: Usage Rollups, Quota Alerts & Invoice PDF Links
-- Extends 001_cloud_billing_rls.sql and 002_billing_meter_sync_trigger.sql.
-- Guardrails:
--   1. Every new multi-tenant table enforces ENABLE + FORCE ROW LEVEL SECURITY via arkhe_assert_tenant().
--   2. Quota alert deliveries enforce per-cycle idempotency via unique (tenant_id, cycle_key, threshold_percent).

-- 1. Extend stripe_invoices with Stripe-hosted invoice and PDF download URLs
ALTER TABLE stripe_invoices
  ADD COLUMN IF NOT EXISTS hosted_invoice_url text,
  ADD COLUMN IF NOT EXISTS invoice_pdf_url text;

-- 2. Pre-aggregated usage rollups (daily / monthly) with Stripe reconciliation state (FORCE RLS)
CREATE TABLE IF NOT EXISTS billing_usage_rollups (
  tenant_id text NOT NULL,
  granularity text NOT NULL CHECK (granularity IN ('daily', 'monthly')),
  period_start timestamptz NOT NULL,
  period_end timestamptz NOT NULL,
  local_units bigint NOT NULL DEFAULT 0 CHECK (local_units >= 0),
  stripe_units bigint CHECK (stripe_units IS NULL OR stripe_units >= 0),
  last_reconciled_at timestamptz,
  updated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
  PRIMARY KEY (tenant_id, granularity, period_start),
  CHECK (period_end > period_start)
);

CREATE INDEX IF NOT EXISTS idx_billing_usage_rollups_tenant_period
  ON billing_usage_rollups (tenant_id, granularity, period_start DESC);

-- 3. Tenant-configured quota alert thresholds (FORCE RLS)
CREATE TABLE IF NOT EXISTS billing_quota_alerts (
  tenant_id text NOT NULL,
  threshold_percent smallint NOT NULL CHECK (threshold_percent >= 1 AND threshold_percent <= 100),
  enabled boolean NOT NULL DEFAULT true,
  channel text NOT NULL DEFAULT 'email' CHECK (channel IN ('email', 'webhook')),
  destination text NOT NULL DEFAULT '',
  last_triggered_cycle text,
  last_triggered_at timestamptz,
  updated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
  PRIMARY KEY (tenant_id, threshold_percent)
);

CREATE INDEX IF NOT EXISTS idx_billing_quota_alerts_tenant_enabled
  ON billing_quota_alerts (tenant_id, enabled);

-- 4. Idempotent quota alert delivery log: at most one notification per threshold per cycle (FORCE RLS)
CREATE TABLE IF NOT EXISTS billing_quota_alert_deliveries (
  idempotency_key text PRIMARY KEY,
  tenant_id text NOT NULL,
  cycle_key text NOT NULL,
  threshold_percent smallint NOT NULL CHECK (threshold_percent >= 1 AND threshold_percent <= 100),
  channel text NOT NULL CHECK (channel IN ('email', 'webhook')),
  destination text NOT NULL DEFAULT '',
  triggered_at timestamptz NOT NULL DEFAULT clock_timestamp(),
  UNIQUE (tenant_id, cycle_key, threshold_percent)
);

CREATE INDEX IF NOT EXISTS idx_billing_quota_alert_deliveries_tenant_cycle
  ON billing_quota_alert_deliveries (tenant_id, cycle_key DESC);

-- Enforce FORCE RLS on all new multi-tenant billing tables using arkhe_assert_tenant()
DO $$
DECLARE
  t text;
BEGIN
  FOREACH t IN ARRAY ARRAY[
    'billing_usage_rollups',
    'billing_quota_alerts',
    'billing_quota_alert_deliveries'
  ]
  LOOP
    EXECUTE format('ALTER TABLE %I ENABLE ROW LEVEL SECURITY', t);
    EXECUTE format('ALTER TABLE %I FORCE ROW LEVEL SECURITY', t);
    EXECUTE format('DROP POLICY IF EXISTS tenant_isolation_%I ON %I', t, t);
    EXECUTE format(
      'CREATE POLICY tenant_isolation_%I ON %I
         USING (tenant_id = arkhe_assert_tenant())
         WITH CHECK (tenant_id = arkhe_assert_tenant())',
      t, t
    );
  END LOOP;
END $$;
