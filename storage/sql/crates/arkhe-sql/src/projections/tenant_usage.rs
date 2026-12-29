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
pub async fn refresh_verification_outcomes(_pool: &PgPool) -> Result<(), sqlx::Error> {
    todo!("implementar REFRESH MATERIALIZED VIEW CONCURRENTLY verification_outcomes")
}

/// Consulta `tenant_usage_daily` do tenant ativo na transação via RPC `SECURITY DEFINER`.
pub async fn query_tenant_usage_daily(
    _tx: &mut Transaction<'_, Postgres>,
    _from: Option<DateTime<Utc>>,
    _to: Option<DateTime<Utc>>,
) -> Result<Vec<TenantUsageDailyRow>, sqlx::Error> {
    todo!("implementar chamada à RPC public.arkhe_query_tenant_usage_daily")
}

/// Consulta `verification_outcomes` do tenant ativo na transação via RPC `SECURITY DEFINER`.
pub async fn query_verification_outcomes(
    _tx: &mut Transaction<'_, Postgres>,
) -> Result<Vec<VerificationOutcomeRow>, sqlx::Error> {
    todo!("implementar chamada à RPC public.arkhe_query_verification_outcomes")
}
