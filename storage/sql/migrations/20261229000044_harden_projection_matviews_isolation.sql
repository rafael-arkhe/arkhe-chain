-- Migração aditiva: blinda as Materialized Views `tenant_usage_daily` e
-- `verification_outcomes` contra leitura cross-tenant, padroniza a agregação
-- diária em UTC e habilita `REFRESH MATERIALIZED VIEW CONCURRENTLY` em ambas.
-- A migração selada `20261017000007_projections.sql` permanece imutável.
--
-- zero-downtime-allow: NON_CONCURRENT_INDEX (índices únicos criados sobre materialized views na migração transacional do sqlx para habilitar REFRESH MATERIALIZED VIEW CONCURRENTLY)
-- zero-downtime-allow: DUPLICATE_INDEX_DEFINITION (recriação do índice único tenant_usage_daily_pk após DROP MATERIALIZED VIEW de tenant_usage_daily para padronização UTC)

SET LOCAL lock_timeout = '5s';

-- 1. Revoga acesso direto inseguro às Materialized Views (MVs não suportam RLS no PostgreSQL).
REVOKE ALL ON public.tenant_usage_daily, public.verification_outcomes
  FROM PUBLIC, arkhe_read, arkhe_append;

-- 2. Recria `tenant_usage_daily` com truncamento diário imutável em UTC (`date_trunc('day', started_at, 'UTC')`).
DROP MATERIALIZED VIEW IF EXISTS public.tenant_usage_daily;

CREATE MATERIALIZED VIEW public.tenant_usage_daily AS
SELECT
  tenant_id,
  date_trunc('day', started_at, 'UTC') AS day,
  count(*) AS operations,
  sum(estimated_cost_usd) AS cost
FROM public.usage_events
GROUP BY tenant_id, date_trunc('day', started_at, 'UTC');

CREATE UNIQUE INDEX tenant_usage_daily_pk
  ON public.tenant_usage_daily (tenant_id, day);

REVOKE ALL ON public.tenant_usage_daily FROM PUBLIC, arkhe_read, arkhe_append;

-- 3. Cria índice único em `verification_outcomes` para habilitar REFRESH MATERIALIZED VIEW CONCURRENTLY.
CREATE UNIQUE INDEX IF NOT EXISTS verification_outcomes_pk
  ON public.verification_outcomes (tenant_id, policy_digest, result);

REVOKE ALL ON public.verification_outcomes FROM PUBLIC, arkhe_read, arkhe_append;

-- 4. RPCs SECURITY DEFINER com isolamento estrito por `arkhe_assert_tenant()` (fail-closed mesmo com MV vazia).
CREATE OR REPLACE FUNCTION public.arkhe_query_tenant_usage_daily(
  p_from timestamptz DEFAULT NULL,
  p_to timestamptz DEFAULT NULL
)
RETURNS TABLE (
  tenant_id text,
  day timestamptz,
  operations bigint,
  cost numeric
)
LANGUAGE plpgsql
STABLE
SECURITY DEFINER
SET search_path = pg_catalog, public
AS $$
DECLARE
  v_tenant text;
BEGIN
  v_tenant := public.arkhe_assert_tenant();
  RETURN QUERY
  SELECT
    u.tenant_id,
    u.day,
    u.operations,
    u.cost
  FROM public.tenant_usage_daily u
  WHERE u.tenant_id = v_tenant
    AND (p_from IS NULL OR u.day >= p_from)
    AND (p_to IS NULL OR u.day <= p_to)
  ORDER BY u.day ASC;
END;
$$;

CREATE OR REPLACE FUNCTION public.arkhe_query_verification_outcomes()
RETURNS TABLE (
  tenant_id text,
  policy_digest bytea,
  result text,
  n bigint
)
LANGUAGE plpgsql
STABLE
SECURITY DEFINER
SET search_path = pg_catalog, public
AS $$
DECLARE
  v_tenant text;
BEGIN
  v_tenant := public.arkhe_assert_tenant();
  RETURN QUERY
  SELECT
    v.tenant_id,
    v.policy_digest,
    v.result,
    v.n
  FROM public.verification_outcomes v
  WHERE v.tenant_id = v_tenant
  ORDER BY v.policy_digest ASC, v.result ASC;
END;
$$;

-- 5. Privilégio mínimo nas RPCs: revoga PUBLIC e concede EXECUTE apenas a `arkhe_read`.
REVOKE ALL ON FUNCTION public.arkhe_query_tenant_usage_daily(timestamptz, timestamptz) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.arkhe_query_tenant_usage_daily(timestamptz, timestamptz) TO arkhe_read;

REVOKE ALL ON FUNCTION public.arkhe_query_verification_outcomes() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.arkhe_query_verification_outcomes() TO arkhe_read;
