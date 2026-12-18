use crate::error::ArkheSqlError;
use sqlx::{PgConnection, PgPool, Postgres, Transaction};

/// Validates a PostgreSQL role or function identifier against a strict ASCII allowlist.
pub fn validate_sql_identifier(ident: &str) -> Result<&str, ArkheSqlError> {
    let _ = ident;
    Err(ArkheSqlError::InvalidIdentifier(
        "unimplemented".to_string(),
    ))
}

/// Starts a transaction scoped to a restricted PostgreSQL role via `SET LOCAL ROLE`.
pub async fn begin_role_tx<'a>(
    pool: &'a PgPool,
    role: &str,
) -> Result<Transaction<'a, Postgres>, ArkheSqlError> {
    let _ = (pool, role);
    Err(ArkheSqlError::InvalidIdentifier(
        "unimplemented".to_string(),
    ))
}

/// Starts a transaction scoped to a restricted PostgreSQL role and tenant GUC (`app.tenant_id`),
/// immediately invoking the suite's tenant assertion function.
pub async fn begin_tenant_tx<'a>(
    pool: &'a PgPool,
    role: &str,
    tenant_id: &str,
    assert_fn: &str,
) -> Result<Transaction<'a, Postgres>, ArkheSqlError> {
    let _ = (pool, role, tenant_id, assert_fn);
    Err(ArkheSqlError::InvalidIdentifier(
        "unimplemented".to_string(),
    ))
}

/// Tenant context must be transaction-local.
/// Using `set_config(..., true)` avoids leaking tenant identity through pooled connections.
pub async fn set_tenant(
    tx: &mut Transaction<'_, Postgres>,
    tenant_id: &str,
) -> Result<(), ArkheSqlError> {
    if tenant_id.is_empty() {
        return Err(ArkheSqlError::EmptyTenant);
    }

    sqlx::query("SELECT set_config('app.tenant_id', $1, true)")
        .bind(tenant_id)
        .execute(&mut **tx)
        .await?;

    // Force an explicit failure here rather than relying on silent zero-row RLS behavior.
    sqlx::query("SELECT arkhe_assert_tenant()")
        .execute(&mut **tx)
        .await?;

    Ok(())
}

#[allow(dead_code)]
pub async fn assert_tenant_connection(conn: &mut PgConnection) -> Result<(), ArkheSqlError> {
    sqlx::query("SELECT arkhe_assert_tenant()")
        .execute(conn)
        .await?;
    Ok(())
}
