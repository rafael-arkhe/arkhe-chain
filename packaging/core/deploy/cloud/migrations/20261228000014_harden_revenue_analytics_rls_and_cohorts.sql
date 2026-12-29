-- Endurecimento de isolamento multi-tenant, refresh concorrente e coortes SCD2 em `cloud-billing`:
--   1. Fecha vazamento cross-tenant em `mv_tenant_mrr_monthly` revogando acesso direto de
--      `PUBLIC` e `arkhe_cloud_billing_app` e recriando `v_tenant_mrr_monthly` com
--      `security_invoker = false, security_barrier = true` filtrada por `arkhe_assert_tenant()`.
--   2. Converte `arkhe_refresh_revenue_analytics_mvs()` para `SECURITY DEFINER` com
--      `SET search_path = pg_catalog, public`, resolvendo ownership das MVs e `FORCE RLS`.
--   3. Recria `mv_tenant_retention_cohort_monthly` expandindo intervalos SCD Type 2 por mês
--      via `generate_series`, garantindo que tenants estavelmente `active` sem nova mutação
--      continuem contabilizados como `retained_tenants` em `month_offset = 1, 2, ...`.
-- zero-downtime-allow: NON_CONCURRENT_INDEX (índice único criado sobre materialized view recém-recriada na mesma migração transacional)
-- zero-downtime-allow: DUPLICATE_INDEX_DEFINITION (recriação do índice único da materialized view após DROP MATERIALIZED VIEW IF EXISTS mv_tenant_retention_cohort_monthly)

SET LOCAL lock_timeout = '5s';

-- 1. Fechar vazamento cross-tenant em mv_tenant_mrr_monthly via view security_barrier
REVOKE ALL ON mv_tenant_mrr_monthly FROM PUBLIC, arkhe_cloud_billing_app;

CREATE OR REPLACE VIEW v_tenant_mrr_monthly
WITH (security_invoker = false, security_barrier = true) AS
SELECT
  tenant_id,
  revenue_month,
  currency,
  plan_tier,
  definition_version,
  paid_event_count,
  gross_mrr_minor,
  total_psp_fees_minor,
  total_taxes_minor,
  total_ai_inference_cost_minor,
  contribution_mrr_minor
FROM mv_tenant_mrr_monthly
WHERE tenant_id = arkhe_assert_tenant();

REVOKE ALL ON v_tenant_mrr_monthly FROM PUBLIC;
GRANT SELECT ON v_tenant_mrr_monthly TO arkhe_cloud_billing_app;

-- 2. Corrigir ownership + FORCE RLS no refresh concorrente das Materialized Views
CREATE OR REPLACE FUNCTION arkhe_refresh_revenue_analytics_mvs()
RETURNS void
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public
AS $$
BEGIN
  REFRESH MATERIALIZED VIEW CONCURRENTLY public.mv_tenant_mrr_monthly;
  REFRESH MATERIALIZED VIEW CONCURRENTLY public.mv_tenant_retention_cohort_monthly;
END
$$;

REVOKE ALL ON FUNCTION arkhe_refresh_revenue_analytics_mvs() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION arkhe_refresh_revenue_analytics_mvs() TO arkhe_cloud_billing_app;

-- 3. Corrigir expansão de intervalos SCD Type 2 em mv_tenant_retention_cohort_monthly
DROP MATERIALIZED VIEW IF EXISTS mv_tenant_retention_cohort_monthly;

CREATE MATERIALIZED VIEW mv_tenant_retention_cohort_monthly AS
WITH tenant_cohorts AS (
  SELECT
    tenant_id,
    date_trunc('month', MIN(valid_from) AT TIME ZONE 'UTC')::date AS cohort_month
  FROM dim_tenant_subscription_scd2
  GROUP BY tenant_id
),
expanded_scd2 AS (
  SELECT
    s.tenant_id,
    tc.cohort_month,
    gs::date AS activity_month,
    s.plan_tier,
    s.definition_version,
    s.status,
    s.churn_kind
  FROM dim_tenant_subscription_scd2 s
  JOIN tenant_cohorts tc ON tc.tenant_id = s.tenant_id
  CROSS JOIN LATERAL generate_series(
    date_trunc('month', s.valid_from AT TIME ZONE 'UTC'),
    date_trunc('month', COALESCE(s.valid_to, now()) AT TIME ZONE 'UTC'),
    interval '1 month'
  ) AS gs
  WHERE s.valid_to IS NULL
     OR gs < s.valid_to AT TIME ZONE 'UTC'
     OR gs = date_trunc('month', s.valid_from AT TIME ZONE 'UTC')
),
tenant_months AS (
  SELECT
    tenant_id,
    cohort_month,
    activity_month,
    plan_tier,
    definition_version,
    bool_or(status IN ('active', 'trialing')) AS is_retained,
    bool_or(churn_kind = 'voluntary') AS has_voluntary_churn,
    bool_or(churn_kind = 'involuntary') AS has_involuntary_churn
  FROM expanded_scd2
  GROUP BY
    tenant_id,
    cohort_month,
    activity_month,
    plan_tier,
    definition_version
)
SELECT
  cohort_month,
  activity_month,
  ((EXTRACT(YEAR FROM activity_month)::int - EXTRACT(YEAR FROM cohort_month)::int) * 12
    + (EXTRACT(MONTH FROM activity_month)::int - EXTRACT(MONTH FROM cohort_month)::int)) AS month_offset,
  plan_tier,
  definition_version,
  COUNT(DISTINCT tenant_id)::bigint AS total_tenants,
  COUNT(DISTINCT tenant_id) FILTER (WHERE is_retained)::bigint AS retained_tenants,
  COUNT(DISTINCT tenant_id) FILTER (WHERE has_voluntary_churn)::bigint AS voluntary_churn_tenants,
  COUNT(DISTINCT tenant_id) FILTER (WHERE has_involuntary_churn)::bigint AS involuntary_churn_tenants
FROM tenant_months
GROUP BY
  cohort_month,
  activity_month,
  plan_tier,
  definition_version;

CREATE UNIQUE INDEX uq_mv_tenant_retention_cohort_monthly_pk
  ON mv_tenant_retention_cohort_monthly (cohort_month, activity_month, plan_tier, definition_version);

REVOKE ALL ON mv_tenant_retention_cohort_monthly FROM PUBLIC;
GRANT SELECT ON mv_tenant_retention_cohort_monthly TO arkhe_cloud_billing_app;
