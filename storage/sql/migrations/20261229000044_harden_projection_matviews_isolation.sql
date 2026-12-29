-- Contrato inicial (Commit 1): assinaturas das RPCs multi-tenant para projeções
-- materializadas (`tenant_usage_daily` e `verification_outcomes`).
-- A implementação completa (revogação de acesso direto, normalização UTC e índice
-- único em `verification_outcomes`) será concluída no Commit 2.

SET LOCAL lock_timeout = '5s';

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
BEGIN
  RAISE EXCEPTION 'arkhe_query_tenant_usage_daily não implementada';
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
BEGIN
  RAISE EXCEPTION 'arkhe_query_verification_outcomes não implementada';
END;
$$;
