use chrono::{DateTime, Utc};
use sqlx::{PgPool, Postgres, Transaction};

/// Linha agregada diária (UTC) retornada pela RPC `arkhe_query_tenant_usage_daily`.
#[derive(Debug, Clone, PartialEq, Eq, sqlx::FromRow)]
pub struct TenantUsageDailyRow {
    pub tenant_id: String,
    pub day: DateTime<Utc>,
    pub operations: i64,
    pub cost: String,
}

/// Linha agregada de desfechos de verificação retornada pela RPC `arkhe_query_verification_outcomes`.
#[derive(Debug, Clone, PartialEq, Eq, sqlx::FromRow)]
pub struct VerificationOutcomeRow {
    pub tenant_id: String,
    pub policy_digest: Vec<u8>,
    pub result: String,
    pub n: i64,
}

pub async fn refresh(pool: &PgPool) -> Result<(), sqlx::Error> {
    sqlx::query("REFRESH MATERIALIZED VIEW CONCURRENTLY tenant_usage_daily")
        .execute(pool)
        .await?;
    Ok(())
}

/// Atualiza concorrentemente a Materialized View `verification_outcomes`.
pub async fn refresh_verification_outcomes(pool: &PgPool) -> Result<(), sqlx::Error> {
    sqlx::query("REFRESH MATERIALIZED VIEW CONCURRENTLY public.verification_outcomes")
        .execute(pool)
        .await?;
    Ok(())
}

/// Consulta `tenant_usage_daily` do tenant ativo na transação via RPC `SECURITY DEFINER`.
pub async fn query_tenant_usage_daily(
    tx: &mut Transaction<'_, Postgres>,
    from: Option<DateTime<Utc>>,
    to: Option<DateTime<Utc>>,
) -> Result<Vec<TenantUsageDailyRow>, sqlx::Error> {
    sqlx::query_as::<_, TenantUsageDailyRow>(
        r#"
        SELECT tenant_id, day, operations, cost::text AS cost
        FROM public.arkhe_query_tenant_usage_daily($1, $2)
        "#,
    )
    .bind(from)
    .bind(to)
    .fetch_all(&mut **tx)
    .await
}

/// Consulta `verification_outcomes` do tenant ativo na transação via RPC `SECURITY DEFINER`.
pub async fn query_verification_outcomes(
    tx: &mut Transaction<'_, Postgres>,
) -> Result<Vec<VerificationOutcomeRow>, sqlx::Error> {
    sqlx::query_as::<_, VerificationOutcomeRow>(
        r#"
        SELECT tenant_id, policy_digest, result, n
        FROM public.arkhe_query_verification_outcomes()
        "#,
    )
    .fetch_all(&mut **tx)
    .await
}
