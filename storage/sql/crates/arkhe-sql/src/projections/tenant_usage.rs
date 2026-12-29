use crate::error::ArkheSqlError;
use chrono::{DateTime, Utc};
use sqlx::{Postgres, Transaction};

/// Nome canônico da view `security_invoker` de uso diário por tenant.
pub const TENANT_USAGE_DAILY_VIEW: &str = "tenant_usage_daily";

/// Nome canônico da view `security_invoker` de desfechos de verificação por tenant.
pub const VERIFICATION_OUTCOMES_VIEW: &str = "verification_outcomes";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TenantUsageDailyRow {
    pub tenant_id: String,
    pub day: DateTime<Utc>,
    pub operations: i64,
    pub cost_usd: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerificationOutcomeRow {
    pub tenant_id: String,
    pub policy_digest: Vec<u8>,
    pub result: String,
    pub count: i64,
}

/// Consulta a view `tenant_usage_daily` (`security_invoker = true, security_barrier = true`)
/// dentro de uma transação com contexto de tenant configurado (`app.tenant_id`), herdando
/// o `FORCE ROW LEVEL SECURITY` da tabela base `usage_events`.
pub async fn list_daily(
    tx: &mut Transaction<'_, Postgres>,
) -> Result<Vec<TenantUsageDailyRow>, ArkheSqlError> {
    list_daily_in_range(tx, None, None).await
}

/// Consulta a view `tenant_usage_daily` com filtro opcional de intervalo `[from, to]` em UTC,
/// herdando o `FORCE ROW LEVEL SECURITY` da tabela base `usage_events`.
pub async fn list_daily_in_range(
    tx: &mut Transaction<'_, Postgres>,
    from: Option<DateTime<Utc>>,
    to: Option<DateTime<Utc>>,
) -> Result<Vec<TenantUsageDailyRow>, ArkheSqlError> {
    let rows: Vec<(String, DateTime<Utc>, i64, String)> = sqlx::query_as(
        r#"
        SELECT tenant_id, day, operations, cost::text
        FROM tenant_usage_daily
        WHERE ($1::timestamptz IS NULL OR day >= $1)
          AND ($2::timestamptz IS NULL OR day <= $2)
        ORDER BY tenant_id, day DESC
        "#,
    )
    .bind(from)
    .bind(to)
    .fetch_all(&mut **tx)
    .await?;

    Ok(rows
        .into_iter()
        .map(
            |(tenant_id, day, operations, cost_usd)| TenantUsageDailyRow {
                tenant_id,
                day,
                operations,
                cost_usd,
            },
        )
        .collect())
}

/// Consulta a view `verification_outcomes` (`security_invoker = true, security_barrier = true`)
/// dentro de uma transação com contexto de tenant configurado (`app.tenant_id`), herdando
/// o `FORCE ROW LEVEL SECURITY` da tabela base `verification_records`.
pub async fn list_verification_outcomes(
    tx: &mut Transaction<'_, Postgres>,
) -> Result<Vec<VerificationOutcomeRow>, ArkheSqlError> {
    let rows: Vec<(String, Vec<u8>, String, i64)> = sqlx::query_as(
        r#"
        SELECT tenant_id, policy_digest, result, n
        FROM verification_outcomes
        ORDER BY tenant_id, policy_digest, result
        "#,
    )
    .fetch_all(&mut **tx)
    .await?;

    Ok(rows
        .into_iter()
        .map(
            |(tenant_id, policy_digest, result, count)| VerificationOutcomeRow {
                tenant_id,
                policy_digest,
                result,
                count,
            },
        )
        .collect())
}
