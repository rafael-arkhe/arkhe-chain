-- Analytics de Receita SaaS: segregação do papel de refresh analítico,
-- isolamento total das Materialized Views, RPC SECURITY DEFINER de MRR por tenant
-- e expansão mensal por generate_series na MV de coortes SCD Type 2.
--
-- Alterações de segurança e contrato:
--   1. Cria o papel dedicado `arkhe_cloud_billing_analytics_refresh`
--      (`NOLOGIN NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE NOINHERIT`),
--      único papel autorizado a executar `arkhe_refresh_revenue_analytics_mvs()`.
--   2. Revoga todos os privilégios diretos em `mv_tenant_mrr_monthly` e
--      `mv_tenant_retention_cohort_monthly` de `PUBLIC` e `arkhe_cloud_billing_app`.
--   3. Substitui `v_tenant_mrr_monthly` pela função `SECURITY DEFINER`
--      `arkhe_query_tenant_mrr_monthly(p_from date, p_to date)` com
--      `SET search_path = pg_catalog, public`, filtrando internamente por
--      `tenant_id = arkhe_assert_tenant()` e `revenue_month BETWEEN p_from AND p_to`.
--   4. Recria `mv_tenant_retention_cohort_monthly` expandindo intervalos SCD2
--      `[valid_from, COALESCE(valid_to, now()))` por mês calendário via `generate_series(...)`.
--
-- zero-downtime-allow: NON_CONCURRENT_INDEX (índice único criado sobre materialized view recém-recriada na mesma migração transacional)
-- zero-downtime-allow: DUPLICATE_INDEX_DEFINITION (recriação do índice único uq_mv_tenant_retention_cohort_monthly_pk após DROP MATERIALIZED VIEW da MV de coorte)

SET LOCAL lock_timeout = '5s';

-- 1. Papel dedicado de refresh analítico (sem LOGIN, sem SUPERUSER, sem BYPASSRLS)
DO $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'arkhe_cloud_billing_analytics_refresh') THEN
    CREATE ROLE arkhe_cloud_billing_analytics_refresh NOLOGIN NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE NOINHERIT;
  END IF;
END $$;

GRANT USAGE ON SCHEMA public TO arkhe_cloud_billing_analytics_refresh;

-- 2. Isolamento total das Materialized Views e substituição da view por RPC SECURITY DEFINER
REVOKE ALL ON public.mv_tenant_mrr_monthly FROM PUBLIC, arkhe_cloud_billing_app;
REVOKE ALL ON public.mv_tenant_retention_cohort_monthly FROM PUBLIC, arkhe_cloud_billing_app;

DROP VIEW IF EXISTS public.v_tenant_mrr_monthly;

CREATE OR REPLACE FUNCTION public.arkhe_query_tenant_mrr_monthly(
  p_from date,
  p_to date
)
RETURNS TABLE (
  tenant_id text,
  revenue_month date,
  currency text,
  plan_tier text,
  definition_version text,
  paid_event_count bigint,
  gross_mrr_minor bigint,
  total_psp_fees_minor bigint,
  total_taxes_minor bigint,
  total_ai_inference_cost_minor bigint,
  contribution_mrr_minor bigint
)
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = pg_catalog, public
AS $$
  SELECT
    m.tenant_id,
    m.revenue_month,
    m.currency,
    m.plan_tier,
    m.definition_version,
    m.paid_event_count,
    m.gross_mrr_minor,
    m.total_psp_fees_minor,
    m.total_taxes_minor,
    m.total_ai_inference_cost_minor,
    m.contribution_mrr_minor
  FROM public.mv_tenant_mrr_monthly m
  WHERE m.tenant_id = public.arkhe_assert_tenant()
    AND m.revenue_month BETWEEN p_from AND p_to
  ORDER BY
    m.revenue_month ASC,
    m.currency ASC,
    m.plan_tier ASC,
    m.definition_version ASC;
$$;

REVOKE ALL ON FUNCTION public.arkhe_query_tenant_mrr_monthly(date, date) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.arkhe_query_tenant_mrr_monthly(date, date) TO arkhe_cloud_billing_app;

-- 3. Correção da MV de retenção por coorte SCD2 expandindo [valid_from, COALESCE(valid_to, now())) por mês calendário
DROP MATERIALIZED VIEW IF EXISTS public.mv_tenant_retention_cohort_monthly;

CREATE MATERIALIZED VIEW public.mv_tenant_retention_cohort_monthly AS
WITH tenant_cohorts AS (
  SELECT
    tenant_id,
    date_trunc('month', MIN(valid_from) AT TIME ZONE 'UTC')::date AS cohort_month
  FROM public.dim_tenant_subscription_scd2
  GROUP BY tenant_id
),
expanded_intervals AS (
  SELECT
    s.tenant_id,
    tc.cohort_month,
    gs.activity_month_ts::date AS activity_month,
    s.plan_tier,
    s.definition_version,
    s.status,
    s.churn_kind,
    date_trunc('month', s.valid_from AT TIME ZONE 'UTC')::date AS version_start_month
  FROM public.dim_tenant_subscription_scd2 s
  JOIN tenant_cohorts tc ON tc.tenant_id = s.tenant_id
  CROSS JOIN LATERAL generate_series(
    date_trunc('month', s.valid_from AT TIME ZONE 'UTC'),
    date_trunc(
      'month',
      GREATEST(
        s.valid_from,
        COALESCE(s.valid_to, now()) - interval '1 microsecond'
      ) AT TIME ZONE 'UTC'
    ),
    interval '1 month'
  ) AS gs(activity_month_ts)
),
tenant_months AS (
  SELECT
    tenant_id,
    cohort_month,
    activity_month,
    plan_tier,
    definition_version,
    bool_or(status IN ('active', 'trialing')) AS is_retained,
    bool_or(churn_kind = 'voluntary' AND activity_month = version_start_month) AS has_voluntary_churn,
    bool_or(churn_kind = 'involuntary' AND activity_month = version_start_month) AS has_involuntary_churn
  FROM expanded_intervals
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

CREATE UNIQUE INDEX IF NOT EXISTS uq_mv_tenant_retention_cohort_monthly_pk
  ON public.mv_tenant_retention_cohort_monthly (cohort_month, activity_month, plan_tier, definition_version);

REVOKE ALL ON public.mv_tenant_retention_cohort_monthly FROM PUBLIC, arkhe_cloud_billing_app;
GRANT SELECT ON public.mv_tenant_retention_cohort_monthly TO arkhe_cloud_billing_analytics_refresh;

-- 4. Segregação do refresh concorrente das MVs para o papel dedicado via SECURITY DEFINER
CREATE OR REPLACE FUNCTION public.arkhe_refresh_revenue_analytics_mvs()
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

REVOKE ALL ON FUNCTION public.arkhe_refresh_revenue_analytics_mvs() FROM PUBLIC, arkhe_cloud_billing_app;
GRANT EXECUTE ON FUNCTION public.arkhe_refresh_revenue_analytics_mvs() TO arkhe_cloud_billing_analytics_refresh;
