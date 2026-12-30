-- Analytics de Receita SaaS: SCD Type 2 na Camada de Aplicação, Tabela Fato e Materialized Views
-- Estende o conjunto `cloud-billing` preservando:
--   1. `ENABLE` + `FORCE ROW LEVEL SECURITY` em todas as novas tabelas multi-tenant via `arkhe_assert_tenant()`.
--   2. Manutenção explícita de SCD Type 2 pela camada de aplicação Rust (`billing_pg.rs`),
--      sem trigger SQL em `tenant_billing_accounts`, permitindo registrar `churn_kind`
--      (`voluntary` | `involuntary`) e `definition_version` diretamente do domínio.
--   3. Trilha append-only em `fact_billing_revenue_events` (`BEFORE UPDATE OR DELETE`) e
--      proibição de exclusão histórica em `dim_tenant_subscription_scd2` (`BEFORE DELETE`).
--   4. Privilégio mínimo: `REVOKE ALL ... FROM PUBLIC` e concessão restrita a `arkhe_cloud_billing_app`.
-- zero-downtime-allow: NON_CONCURRENT_INDEX (índices criados apenas em tabelas e materialized views recém-criadas na mesma migração transacional, sem tráfego pré-existente)
-- zero-downtime-allow: POLYMORPHIC_ASSOCIATION_FORBIDDEN (colunas source_event_id/source_event_type e event_id/event_type registram metadados de eventos externos Stripe em ledger analítico SCD2/fato, sem associação polimórfica entre tabelas internas)

SET LOCAL lock_timeout = '5s';

-- 1. Dimensão SCD Type 2 de assinaturas de tenants (mantida explicitamente em `billing_pg.rs`)
CREATE TABLE IF NOT EXISTS dim_tenant_subscription_scd2 (
  version_id bigserial PRIMARY KEY,
  tenant_id text NOT NULL,
  stripe_customer_id text NOT NULL,
  stripe_subscription_id text,
  plan_tier text NOT NULL CHECK (plan_tier IN ('starter', 'pro', 'enterprise')),
  status text NOT NULL CHECK (
    status IN ('incomplete', 'incomplete_expired', 'trialing', 'active', 'past_due', 'canceled', 'unpaid', 'paused')
  ),
  churn_kind text CHECK (churn_kind IS NULL OR churn_kind IN ('voluntary', 'involuntary')),
  definition_version text NOT NULL DEFAULT 'saas-metrics-v1' CHECK (btrim(definition_version) <> ''),
  source_event_id text,
  source_event_type text,
  valid_from timestamptz NOT NULL DEFAULT clock_timestamp(),
  valid_to timestamptz,
  is_current boolean NOT NULL DEFAULT true,
  created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
  CHECK (valid_to IS NULL OR valid_to >= valid_from),
  CHECK ((is_current = true AND valid_to IS NULL) OR (is_current = false AND valid_to IS NOT NULL))
);

CREATE UNIQUE INDEX IF NOT EXISTS uq_dim_tenant_subscription_scd2_current
  ON dim_tenant_subscription_scd2 (tenant_id)
  WHERE is_current = true;

CREATE INDEX IF NOT EXISTS idx_dim_tenant_subscription_scd2_tenant_valid
  ON dim_tenant_subscription_scd2 (tenant_id, valid_from DESC);

DROP TRIGGER IF EXISTS dim_tenant_subscription_scd2_no_delete ON dim_tenant_subscription_scd2;
CREATE TRIGGER dim_tenant_subscription_scd2_no_delete
  BEFORE DELETE ON dim_tenant_subscription_scd2
  FOR EACH ROW EXECUTE FUNCTION arkhe_reject_mutation();

-- 2. Tabela fato append-only de eventos de receita e margem de contribuição (FORCE RLS)
CREATE TABLE IF NOT EXISTS fact_billing_revenue_events (
  id bigserial PRIMARY KEY,
  tenant_id text NOT NULL,
  event_id text NOT NULL CHECK (btrim(event_id) <> ''),
  event_type text NOT NULL CHECK (btrim(event_type) <> ''),
  stripe_invoice_id text,
  stripe_subscription_id text,
  plan_tier text NOT NULL CHECK (plan_tier IN ('starter', 'pro', 'enterprise')),
  status text NOT NULL CHECK (
    status IN (
      'open', 'paid', 'past_due', 'void', 'uncollectible',
      'incomplete', 'incomplete_expired', 'trialing', 'active', 'canceled', 'unpaid', 'paused'
    )
  ),
  currency text NOT NULL CHECK (char_length(currency) = 3),
  gross_amount_minor bigint NOT NULL DEFAULT 0 CHECK (gross_amount_minor >= 0),
  psp_fees_minor bigint NOT NULL DEFAULT 0 CHECK (psp_fees_minor >= 0),
  taxes_minor bigint NOT NULL DEFAULT 0 CHECK (taxes_minor >= 0),
  ai_inference_cost_minor bigint NOT NULL DEFAULT 0 CHECK (ai_inference_cost_minor >= 0),
  net_contribution_minor bigint GENERATED ALWAYS AS (
    gross_amount_minor - psp_fees_minor - taxes_minor - ai_inference_cost_minor
  ) STORED,
  churn_kind text CHECK (churn_kind IS NULL OR churn_kind IN ('voluntary', 'involuntary')),
  definition_version text NOT NULL DEFAULT 'saas-metrics-v1' CHECK (btrim(definition_version) <> ''),
  occurred_at timestamptz NOT NULL DEFAULT clock_timestamp(),
  recorded_at timestamptz NOT NULL DEFAULT clock_timestamp(),
  UNIQUE (tenant_id, event_id)
);

CREATE INDEX IF NOT EXISTS idx_fact_billing_revenue_events_tenant_occurred
  ON fact_billing_revenue_events (tenant_id, occurred_at DESC);

DROP TRIGGER IF EXISTS fact_billing_revenue_events_no_update_delete ON fact_billing_revenue_events;
CREATE TRIGGER fact_billing_revenue_events_no_update_delete
  BEFORE UPDATE OR DELETE ON fact_billing_revenue_events
  FOR EACH ROW EXECUTE FUNCTION arkhe_reject_mutation();

-- 3. Aplicar ENABLE + FORCE ROW LEVEL SECURITY nas novas tabelas analíticas multi-tenant
DO $$
DECLARE
  t text;
BEGIN
  FOREACH t IN ARRAY ARRAY[
    'dim_tenant_subscription_scd2',
    'fact_billing_revenue_events'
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

-- 4. Materialized View mensal de MRR e margem de contribuição por tenant
CREATE MATERIALIZED VIEW IF NOT EXISTS mv_tenant_mrr_monthly AS
SELECT
  tenant_id,
  date_trunc('month', occurred_at AT TIME ZONE 'UTC')::date AS revenue_month,
  currency,
  plan_tier,
  definition_version,
  COUNT(*)::bigint AS paid_event_count,
  COALESCE(SUM(gross_amount_minor), 0)::bigint AS gross_mrr_minor,
  COALESCE(SUM(psp_fees_minor), 0)::bigint AS total_psp_fees_minor,
  COALESCE(SUM(taxes_minor), 0)::bigint AS total_taxes_minor,
  COALESCE(SUM(ai_inference_cost_minor), 0)::bigint AS total_ai_inference_cost_minor,
  COALESCE(SUM(net_contribution_minor), 0)::bigint AS contribution_mrr_minor
FROM fact_billing_revenue_events
WHERE status = 'paid'
GROUP BY
  tenant_id,
  date_trunc('month', occurred_at AT TIME ZONE 'UTC')::date,
  currency,
  plan_tier,
  definition_version;

CREATE UNIQUE INDEX IF NOT EXISTS uq_mv_tenant_mrr_monthly_pk
  ON mv_tenant_mrr_monthly (tenant_id, revenue_month, currency, plan_tier, definition_version);

-- 5. Materialized View mensal de coortes de retenção e separação de churn (voluntário vs involuntário)
CREATE MATERIALIZED VIEW IF NOT EXISTS mv_tenant_retention_cohort_monthly AS
WITH tenant_cohorts AS (
  SELECT
    tenant_id,
    date_trunc('month', MIN(valid_from) AT TIME ZONE 'UTC')::date AS cohort_month
  FROM dim_tenant_subscription_scd2
  GROUP BY tenant_id
),
tenant_months AS (
  SELECT
    s.tenant_id,
    tc.cohort_month,
    date_trunc('month', s.valid_from AT TIME ZONE 'UTC')::date AS activity_month,
    s.plan_tier,
    s.definition_version,
    bool_or(s.status IN ('active', 'trialing')) AS is_retained,
    bool_or(s.churn_kind = 'voluntary') AS has_voluntary_churn,
    bool_or(s.churn_kind = 'involuntary') AS has_involuntary_churn
  FROM dim_tenant_subscription_scd2 s
  JOIN tenant_cohorts tc ON tc.tenant_id = s.tenant_id
  GROUP BY
    s.tenant_id,
    tc.cohort_month,
    date_trunc('month', s.valid_from AT TIME ZONE 'UTC')::date,
    s.plan_tier,
    s.definition_version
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
  ON mv_tenant_retention_cohort_monthly (cohort_month, activity_month, plan_tier, definition_version);

-- 6. Privilégio mínimo: revogar PUBLIC e conceder apenas o estritamente necessário a arkhe_cloud_billing_app
REVOKE ALL ON dim_tenant_subscription_scd2 FROM PUBLIC;
REVOKE ALL ON SEQUENCE dim_tenant_subscription_scd2_version_id_seq FROM PUBLIC;
GRANT SELECT, INSERT, UPDATE ON dim_tenant_subscription_scd2 TO arkhe_cloud_billing_app;
GRANT USAGE, SELECT ON SEQUENCE dim_tenant_subscription_scd2_version_id_seq TO arkhe_cloud_billing_app;

REVOKE ALL ON fact_billing_revenue_events FROM PUBLIC;
REVOKE ALL ON SEQUENCE fact_billing_revenue_events_id_seq FROM PUBLIC;
GRANT SELECT, INSERT ON fact_billing_revenue_events TO arkhe_cloud_billing_app;
GRANT USAGE, SELECT ON SEQUENCE fact_billing_revenue_events_id_seq TO arkhe_cloud_billing_app;

REVOKE ALL ON mv_tenant_mrr_monthly, mv_tenant_retention_cohort_monthly FROM PUBLIC;
GRANT SELECT ON mv_tenant_mrr_monthly, mv_tenant_retention_cohort_monthly TO arkhe_cloud_billing_app;
