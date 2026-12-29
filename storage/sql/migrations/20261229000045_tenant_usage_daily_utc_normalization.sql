-- Migração zero-downtime: padroniza a agregação diária da view
-- `tenant_usage_daily` (`security_invoker = true, security_barrier = true`)
-- em UTC (`date_trunc('day', started_at, 'UTC')`) para eliminar dependência
-- do `TimeZone` da sessão PostgreSQL, preservando a herança de `FORCE RLS`
-- da tabela base `usage_events` e o privilégio mínimo (`arkhe_read`).

SET LOCAL lock_timeout = '5s';

CREATE OR REPLACE VIEW public.tenant_usage_daily
WITH (security_invoker = true, security_barrier = true) AS
SELECT tenant_id,
       date_trunc('day', started_at, 'UTC') AS day,
       count(*) AS operations,
       sum(estimated_cost_usd) AS cost
FROM public.usage_events
GROUP BY tenant_id, date_trunc('day', started_at, 'UTC');

REVOKE ALL ON public.tenant_usage_daily FROM PUBLIC, arkhe_append;
GRANT SELECT ON public.tenant_usage_daily TO arkhe_read;
