use crate::error::ArkheSqlError;
use sqlx::{PgConnection, PgPool, Postgres, Transaction};

/// Validates a PostgreSQL role or function identifier against a strict ASCII allowlist
/// (`[A-Za-z_][A-Za-z0-9_]{0,62}`) before interpolating into `SET LOCAL ROLE` or `SELECT <fn>()`.
pub fn validate_sql_identifier(ident: &str) -> Result<&str, ArkheSqlError> {
    let mut bytes = ident.bytes();
    let Some(first) = bytes.next() else {
        return Err(ArkheSqlError::InvalidIdentifier(ident.to_string()));
    };
    let valid_first = first.is_ascii_alphabetic() || first == b'_';
    let valid_rest = bytes.all(|b| b.is_ascii_alphanumeric() || b == b'_');
    if !valid_first || !valid_rest || ident.len() > 63 {
        return Err(ArkheSqlError::InvalidIdentifier(ident.to_string()));
    }
    Ok(ident)
}

/// Starts a transaction scoped to a restricted PostgreSQL role via `SET LOCAL ROLE`.
pub async fn begin_role_tx<'a>(
    pool: &'a PgPool,
    role: &str,
) -> Result<Transaction<'a, Postgres>, ArkheSqlError> {
    let role = validate_sql_identifier(role)?;
    let mut tx = pool.begin().await?;
    sqlx::query(sqlx::AssertSqlSafe(format!("SET LOCAL ROLE {role}")))
        .execute(&mut *tx)
        .await?;
    Ok(tx)
}

/// Starts a transaction scoped to a restricted PostgreSQL role and tenant GUC (`app.tenant_id`),
/// immediately invoking the suite's tenant assertion function.
pub async fn begin_tenant_tx<'a>(
    pool: &'a PgPool,
    role: &str,
    tenant_id: &str,
    assert_fn: &str,
) -> Result<Transaction<'a, Postgres>, ArkheSqlError> {
    let role = validate_sql_identifier(role)?;
    let assert_fn = validate_sql_identifier(assert_fn)?;
    if tenant_id.trim().is_empty() {
        return Err(ArkheSqlError::EmptyTenant);
    }

    let mut tx = begin_role_tx(pool, role).await?;

    sqlx::query("SELECT set_config('app.tenant_id', $1, true)")
        .bind(tenant_id)
        .execute(&mut *tx)
        .await?;

    // Force an explicit failure here rather than relying on silent zero-row RLS behavior.
    sqlx::query(sqlx::AssertSqlSafe(format!("SELECT {assert_fn}()")))
        .execute(&mut *tx)
        .await?;

    Ok(tx)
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

#[cfg(test)]
mod tests {
    use super::validate_sql_identifier;

    #[test]
    fn validate_sql_identifier_accepts_safe_identifiers() {
        assert_eq!(
            validate_sql_identifier("arkhe_ritual_app").unwrap(),
            "arkhe_ritual_app"
        );
        assert_eq!(
            validate_sql_identifier("ritual_assert_tenant").unwrap(),
            "ritual_assert_tenant"
        );
        assert_eq!(validate_sql_identifier("_role_1").unwrap(), "_role_1");
    }

    #[test]
    fn validate_sql_identifier_rejects_unsafe_or_malformed_identifiers() {
        for bad in [
            "",
            "1leading_digit",
            "role; DROP TABLE ritual_effects;--",
            "role with space",
            "role-hyphen",
            "public.ritual_assert_tenant",
            "\"quoted\"",
            &"a".repeat(64),
        ] {
            assert!(
                validate_sql_identifier(bad).is_err(),
                "expected identifier {bad:?} to be rejected"
            );
        }
    }
}
