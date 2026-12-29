-- Migração zero-downtime: substitui as Materialized Views `tenant_usage_daily`
-- e `verification_outcomes` por Views convencionais com `security_invoker = true`
-- (PostgreSQL 15+) e `security_barrier = true`, herdando automaticamente o
-- `FORCE ROW LEVEL SECURITY` das tabelas base `usage_events` e `verification_records`.
-- Os índices compostos que atendem as agregações já existem em `20261017000006_indexes.sql`:
--   - `usage_events_tenant_started_idx` em `usage_events (tenant_id, started_at DESC)`
--   - `verification_records_policy_result_idx` em `verification_records (tenant_id, policy_digest, result)`

SET lock_timeout = '5s';

DROP MATERIALIZED VIEW IF EXISTS tenant_usage_daily;
DROP MATERIALIZED VIEW IF EXISTS verification_outcomes;

CREATE VIEW tenant_usage_daily
WITH (security_invoker = true, security_barrier = true) AS
SELECT tenant_id,
       date_trunc('day', started_at) AS day,
       count(*) AS operations,
       sum(estimated_cost_usd) AS cost
FROM usage_events
GROUP BY tenant_id, date_trunc('day', started_at);

CREATE VIEW verification_outcomes
WITH (security_invoker = true, security_barrier = true) AS
SELECT tenant_id,
       policy_digest,
       result,
       count(*) AS n
FROM verification_records
GROUP BY tenant_id, policy_digest, result;

REVOKE ALL ON tenant_usage_daily, verification_outcomes FROM PUBLIC;
GRANT SELECT ON tenant_usage_daily, verification_outcomes TO arkhe_read;
