-- no-transaction
-- Modelo analítico de receita multi-tenant (Star Schema + SCD Type 2 + Materialized Views).
-- Migração aditiva e zero-downtime na suíte `cloud-billing`:
--   1. Preserva `tenant_billing_accounts` e `stripe_invoices` intactos para o caminho OLTP.
--   2. Todos os valores monetários são inteiros em centavos (`bigint`), sem tipos de ponto flutuante.
--   3. Tabelas base impõem `ENABLE + FORCE ROW LEVEL SECURITY` via `arkhe_assert_tenant()` e `REVOKE ALL FROM PUBLIC`.
--   4. Tabela fato `fact_billing_revenue_events` é append-only via `arkhe_reject_mutation()`.
--   5. Materialized Views (ADR-026) possuem `UNIQUE INDEX` obrigatório para `REFRESH MATERIALIZED VIEW CONCURRENTLY`,
--      `REVOKE ALL FROM PUBLIC` e exposição aos tenants exclusivamente por views `SECURITY INVOKER` filtradas por
--      `tenant_id = arkhe_assert_tenant()`.

SET lock_timeout = '5s';

-- 1. Dimensão SCD Type 2 de assinaturas de tenants (FORCE RLS, histórico imutável contra DELETE)
CREATE TABLE IF NOT EXISTS dim_tenant_subscription_scd2 (
  scd_id bigserial PRIMARY KEY,
  tenant_id text NOT NULL,
  plan_tier text NOT NULL CHECK (plan_tier IN ('starter', 'pro', 'enterprise')),
  status text NOT NULL CHECK (
    status IN ('incomplete', 'incomplete_expired', 'trialing', 'active', 'past_due', 'canceled', 'unpaid', 'paused')
  ),
  mrr_minor bigint NOT NULL CHECK (mrr_minor >= 0),
  currency text NOT NULL DEFAULT 'BRL' CHECK (char_length(currency) = 3),
  churn_kind text CHECK (churn_kind IN ('voluntary', 'involuntary')),
  valid_from timestamptz NOT NULL DEFAULT clock_timestamp(),
  valid_to timestamptz,
  is_current boolean NOT NULL DEFAULT true,
  CHECK (
    (is_current AND valid_to IS NULL)
    OR (NOT is_current AND valid_to IS NOT NULL AND valid_to >= valid_from)
  )
);

CREATE UNIQUE INDEX CONCURRENTLY IF NOT EXISTS idx_dim_tenant_subscription_scd2_current
  ON dim_tenant_subscription_scd2 (tenant_id)
  WHERE is_current = true;

CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_dim_tenant_subscription_scd2_tenant_valid
  ON dim_tenant_subscription_scd2 (tenant_id, valid_from DESC);

ALTER TABLE dim_tenant_subscription_scd2 ENABLE ROW LEVEL SECURITY;
ALTER TABLE dim_tenant_subscription_scd2 FORCE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS tenant_isolation_dim_tenant_subscription_scd2 ON dim_tenant_subscription_scd2;
CREATE POLICY tenant_isolation_dim_tenant_subscription_scd2
  ON dim_tenant_subscription_scd2
  USING (tenant_id = arkhe_assert_tenant())
  WITH CHECK (tenant_id = arkhe_assert_tenant());

DROP TRIGGER IF EXISTS dim_tenant_subscription_scd2_no_delete ON dim_tenant_subscription_scd2;
CREATE TRIGGER dim_tenant_subscription_scd2_no_delete
  BEFORE DELETE ON dim_tenant_subscription_scd2
  FOR EACH ROW EXECUTE FUNCTION arkhe_reject_mutation();

REVOKE ALL ON TABLE dim_tenant_subscription_scd2 FROM PUBLIC;
REVOKE ALL ON SEQUENCE dim_tenant_subscription_scd2_scd_id_seq FROM PUBLIC;
GRANT SELECT, INSERT, UPDATE ON TABLE dim_tenant_subscription_scd2 TO arkhe_cloud_billing_app;
GRANT USAGE, SELECT ON SEQUENCE dim_tenant_subscription_scd2_scd_id_seq TO arkhe_cloud_billing_app;

-- Trigger SCD Type 2 em `tenant_billing_accounts`: fecha registro vigente e insere nova versão
-- sempre que `plan_tier` ou `status` mudarem, preservando o caminho OLTP intacto.
CREATE OR REPLACE FUNCTION arkhe_sync_tenant_subscription_scd2()
RETURNS trigger
LANGUAGE plpgsql
SECURITY INVOKER
SET search_path = pg_catalog, public
AS $$
DECLARE
  v_now timestamptz := clock_timestamp();
  v_prev_currency text;
  v_currency text;
  v_mrr_minor bigint;
  v_churn_kind text;
BEGIN
  IF TG_OP = 'INSERT'
     OR NEW.plan_tier IS DISTINCT FROM OLD.plan_tier
     OR NEW.status IS DISTINCT FROM OLD.status
  THEN
    SELECT d.currency
      INTO v_prev_currency
      FROM dim_tenant_subscription_scd2 d
     WHERE d.tenant_id = NEW.tenant_id
       AND d.is_current = true
     LIMIT 1;

    UPDATE dim_tenant_subscription_scd2
       SET valid_to = v_now,
           is_current = false
     WHERE tenant_id = NEW.tenant_id
       AND is_current = true;

    v_currency := COALESCE(v_prev_currency, 'BRL');

    IF NEW.status IN ('active', 'trialing') THEN
      v_mrr_minor := CASE NEW.plan_tier
        WHEN 'starter' THEN 4900::bigint
        WHEN 'pro' THEN 29900::bigint
        WHEN 'enterprise' THEN 149900::bigint
        ELSE 0::bigint
      END;
    ELSE
      v_mrr_minor := 0::bigint;
    END IF;

    v_churn_kind := CASE
      WHEN NEW.status = 'canceled' THEN 'voluntary'
      WHEN NEW.status IN ('unpaid', 'incomplete_expired') THEN 'involuntary'
      ELSE NULL
    END;

    INSERT INTO dim_tenant_subscription_scd2 (
      tenant_id,
      plan_tier,
      status,
      mrr_minor,
      currency,
      churn_kind,
      valid_from,
      valid_to,
      is_current
    ) VALUES (
      NEW.tenant_id,
      NEW.plan_tier,
      NEW.status,
      v_mrr_minor,
      v_currency,
      v_churn_kind,
      v_now,
      NULL,
      true
    );
  END IF;

  RETURN NEW;
END
$$;

REVOKE ALL ON FUNCTION arkhe_sync_tenant_subscription_scd2() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION arkhe_sync_tenant_subscription_scd2() TO arkhe_cloud_billing_app;

DROP TRIGGER IF EXISTS tenant_billing_accounts_scd2_sync ON tenant_billing_accounts;
CREATE TRIGGER tenant_billing_accounts_scd2_sync
  AFTER INSERT OR UPDATE ON tenant_billing_accounts
  FOR EACH ROW EXECUTE FUNCTION arkhe_sync_tenant_subscription_scd2();

-- 2. Tabela Fato de eventos financeiros de receita (append-only + FORCE RLS + bigint em centavos)
CREATE TABLE IF NOT EXISTS fact_billing_revenue_events (
  event_id bigserial PRIMARY KEY,
  tenant_id text NOT NULL,
  amount_minor bigint NOT NULL,
  currency text NOT NULL CHECK (char_length(currency) = 3),
  event_kind text NOT NULL CHECK (
    event_kind IN ('invoice_paid', 'refund', 'med2_reversal', 'chargeback')
  ),
  occurred_at timestamptz NOT NULL DEFAULT clock_timestamp(),
  stripe_invoice_id text,
  definition_version text NOT NULL,
  recorded_at timestamptz NOT NULL DEFAULT clock_timestamp()
);

CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_fact_billing_revenue_events_tenant_occurred
  ON fact_billing_revenue_events (tenant_id, occurred_at DESC);

CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_fact_billing_revenue_events_stripe_invoice
  ON fact_billing_revenue_events (tenant_id, stripe_invoice_id)
  WHERE stripe_invoice_id IS NOT NULL;

ALTER TABLE fact_billing_revenue_events ENABLE ROW LEVEL SECURITY;
ALTER TABLE fact_billing_revenue_events FORCE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS tenant_isolation_fact_billing_revenue_events ON fact_billing_revenue_events;
CREATE POLICY tenant_isolation_fact_billing_revenue_events
  ON fact_billing_revenue_events
  USING (tenant_id = arkhe_assert_tenant())
  WITH CHECK (tenant_id = arkhe_assert_tenant());

DROP TRIGGER IF EXISTS fact_billing_revenue_events_no_update_delete ON fact_billing_revenue_events;
CREATE TRIGGER fact_billing_revenue_events_no_update_delete
  BEFORE UPDATE OR DELETE ON fact_billing_revenue_events
  FOR EACH ROW EXECUTE FUNCTION arkhe_reject_mutation();

REVOKE ALL ON TABLE fact_billing_revenue_events FROM PUBLIC;
REVOKE ALL ON SEQUENCE fact_billing_revenue_events_event_id_seq FROM PUBLIC;
GRANT SELECT, INSERT ON TABLE fact_billing_revenue_events TO arkhe_cloud_billing_app;
GRANT USAGE, SELECT ON SEQUENCE fact_billing_revenue_events_event_id_seq TO arkhe_cloud_billing_app;

-- 3. Materialized View mensal de MRR e receita líquida por tenant (ADR-026, bigint + timestamptz)
CREATE MATERIALIZED VIEW IF NOT EXISTS mv_tenant_mrr_monthly AS
SELECT
  f.tenant_id,
  f.currency,
  (date_trunc('month', f.occurred_at AT TIME ZONE 'UTC') AT TIME ZONE 'UTC')::timestamptz AS revenue_month,
  COALESCE(
    SUM(CASE WHEN f.event_kind = 'invoice_paid' THEN f.amount_minor ELSE 0::bigint END),
    0::bigint
  )::bigint AS gross_revenue_minor,
  COALESCE(
    SUM(CASE WHEN f.event_kind = 'refund' THEN ABS(f.amount_minor) ELSE 0::bigint END),
    0::bigint
  )::bigint AS refund_minor,
  COALESCE(
    SUM(CASE WHEN f.event_kind = 'med2_reversal' THEN ABS(f.amount_minor) ELSE 0::bigint END),
    0::bigint
  )::bigint AS med2_reversal_minor,
  COALESCE(
    SUM(CASE WHEN f.event_kind = 'chargeback' THEN ABS(f.amount_minor) ELSE 0::bigint END),
    0::bigint
  )::bigint AS chargeback_minor,
  COALESCE(
    SUM(
      CASE
        WHEN f.event_kind = 'invoice_paid' THEN f.amount_minor
        ELSE -ABS(f.amount_minor)
      END
    ),
    0::bigint
  )::bigint AS net_revenue_minor,
  COUNT(*)::bigint AS event_count
FROM fact_billing_revenue_events f
GROUP BY
  f.tenant_id,
  f.currency,
  (date_trunc('month', f.occurred_at AT TIME ZONE 'UTC') AT TIME ZONE 'UTC');

CREATE UNIQUE INDEX CONCURRENTLY IF NOT EXISTS idx_mv_tenant_mrr_monthly_pk
  ON mv_tenant_mrr_monthly (tenant_id, currency, revenue_month);

-- 4. Materialized View mensal de retenção por coorte de tenant (ADR-026, bigint + basis points + timestamptz)
CREATE MATERIALIZED VIEW IF NOT EXISTS mv_tenant_retention_cohort_monthly AS
WITH monthly_net AS (
  SELECT
    f.tenant_id,
    f.currency,
    (date_trunc('month', f.occurred_at AT TIME ZONE 'UTC') AT TIME ZONE 'UTC')::timestamptz AS activity_month,
    COALESCE(
      SUM(CASE WHEN f.event_kind = 'invoice_paid' THEN f.amount_minor ELSE 0::bigint END),
      0::bigint
    )::bigint AS paid_minor,
    COALESCE(
      SUM(
        CASE
          WHEN f.event_kind = 'invoice_paid' THEN f.amount_minor
          ELSE -ABS(f.amount_minor)
        END
      ),
      0::bigint
    )::bigint AS net_revenue_minor,
    COUNT(*)::bigint AS active_event_count
  FROM fact_billing_revenue_events f
  GROUP BY
    f.tenant_id,
    f.currency,
    (date_trunc('month', f.occurred_at AT TIME ZONE 'UTC') AT TIME ZONE 'UTC')
),
cohorts AS (
  SELECT
    m.tenant_id,
    m.currency,
    MIN(m.activity_month)::timestamptz AS cohort_month
  FROM monthly_net m
  WHERE m.paid_minor > 0::bigint
  GROUP BY m.tenant_id, m.currency
),
cohort_base AS (
  SELECT
    c.tenant_id,
    c.currency,
    c.cohort_month,
    COALESCE(m.paid_minor, 0::bigint)::bigint AS cohort_initial_revenue_minor
  FROM cohorts c
  JOIN monthly_net m
    ON m.tenant_id = c.tenant_id
   AND m.currency = c.currency
   AND m.activity_month = c.cohort_month
)
SELECT
  cb.tenant_id,
  cb.currency,
  cb.cohort_month,
  m.activity_month,
  (
    (EXTRACT(YEAR FROM age(m.activity_month, cb.cohort_month))::bigint * 12::bigint)
    + EXTRACT(MONTH FROM age(m.activity_month, cb.cohort_month))::bigint
  )::bigint AS months_since_cohort,
  cb.cohort_initial_revenue_minor::bigint AS cohort_initial_revenue_minor,
  m.net_revenue_minor::bigint AS retained_net_revenue_minor,
  CASE
    WHEN cb.cohort_initial_revenue_minor > 0::bigint
      THEN ((m.net_revenue_minor * 10000::bigint) / cb.cohort_initial_revenue_minor)::bigint
    ELSE 0::bigint
  END AS net_retention_bps,
  m.active_event_count::bigint AS active_event_count
FROM cohort_base cb
JOIN monthly_net m
  ON m.tenant_id = cb.tenant_id
 AND m.currency = cb.currency
 AND m.activity_month >= cb.cohort_month;

CREATE UNIQUE INDEX CONCURRENTLY IF NOT EXISTS idx_mv_tenant_retention_cohort_monthly_pk
  ON mv_tenant_retention_cohort_monthly (tenant_id, currency, cohort_month, activity_month);

-- Bloquear acesso direto PUBLIC às MVs e expor apenas via views SECURITY INVOKER filtradas por arkhe_assert_tenant()
REVOKE ALL ON mv_tenant_mrr_monthly FROM PUBLIC;
REVOKE ALL ON mv_tenant_retention_cohort_monthly FROM PUBLIC;
GRANT SELECT ON mv_tenant_mrr_monthly TO arkhe_cloud_billing_app;
GRANT SELECT ON mv_tenant_retention_cohort_monthly TO arkhe_cloud_billing_app;

CREATE OR REPLACE VIEW v_tenant_mrr_monthly
WITH (security_invoker = true) AS
SELECT
  tenant_id,
  currency,
  revenue_month,
  gross_revenue_minor,
  refund_minor,
  med2_reversal_minor,
  chargeback_minor,
  net_revenue_minor,
  event_count
FROM mv_tenant_mrr_monthly
WHERE tenant_id = arkhe_assert_tenant();

CREATE OR REPLACE VIEW v_tenant_retention_cohort_monthly
WITH (security_invoker = true) AS
SELECT
  tenant_id,
  currency,
  cohort_month,
  activity_month,
  months_since_cohort,
  cohort_initial_revenue_minor,
  retained_net_revenue_minor,
  net_retention_bps,
  active_event_count
FROM mv_tenant_retention_cohort_monthly
WHERE tenant_id = arkhe_assert_tenant();

REVOKE ALL ON v_tenant_mrr_monthly FROM PUBLIC;
REVOKE ALL ON v_tenant_retention_cohort_monthly FROM PUBLIC;
GRANT SELECT ON v_tenant_mrr_monthly TO arkhe_cloud_billing_app;
GRANT SELECT ON v_tenant_retention_cohort_monthly TO arkhe_cloud_billing_app;

-- 5. Função de refresh concorrente sem bloqueio de leituras (ADR-026)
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

RESET lock_timeout;
