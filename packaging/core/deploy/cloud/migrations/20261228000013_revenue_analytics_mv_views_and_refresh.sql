-- Analytics de Receita SaaS: view SECURITY INVOKER multi-tenant sobre MV de MRR
-- e função de refresh concorrente sem bloqueio de leituras (ADR-026).
-- Migração puramente aditiva sobre `20261228000012_revenue_analytics_scd2_and_mvs.sql`:
--   1. Expõe `mv_tenant_mrr_monthly` aos tenants via view `SECURITY INVOKER` filtrada
--      por `tenant_id = arkhe_assert_tenant()`.
--   2. Centraliza `REFRESH MATERIALIZED VIEW CONCURRENTLY` em `arkhe_refresh_revenue_analytics_mvs()`
--      usando os índices únicos `uq_mv_tenant_mrr_monthly_pk` e `uq_mv_tenant_retention_cohort_monthly_pk`.
--   3. Preserva privilégio mínimo (`REVOKE ALL ... FROM PUBLIC` e concessão restrita a `arkhe_cloud_billing_app`).

SET LOCAL lock_timeout = '5s';

CREATE OR REPLACE VIEW v_tenant_mrr_monthly
WITH (security_invoker = true) AS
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

CREATE OR REPLACE FUNCTION arkhe_refresh_revenue_analytics_mvs()
RETURNS void
LANGUAGE plpgsql
SECURITY INVOKER
SET search_path = pg_catalog, public
AS $$
BEGIN
  REFRESH MATERIALIZED VIEW CONCURRENTLY public.mv_tenant_mrr_monthly;
  REFRESH MATERIALIZED VIEW CONCURRENTLY public.mv_tenant_retention_cohort_monthly;
END
$$;

REVOKE ALL ON FUNCTION arkhe_refresh_revenue_analytics_mvs() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION arkhe_refresh_revenue_analytics_mvs() TO arkhe_cloud_billing_app;
