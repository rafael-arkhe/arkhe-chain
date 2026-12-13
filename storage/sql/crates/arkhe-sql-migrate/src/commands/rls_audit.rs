use crate::manifest::ResolvedSuite;
use sqlx::PgPool;

pub async fn run(pool: &PgPool, suite: &ResolvedSuite) -> anyhow::Result<()> {
    if !suite.config.rls_roles.is_empty() {
        let bad_roles: i64 = sqlx::query_scalar(
            r#"
            SELECT count(*)
            FROM pg_roles
            WHERE rolname = ANY($1)
              AND (rolsuper OR rolbypassrls)
            "#,
        )
        .bind(&suite.config.rls_roles)
        .fetch_one(pool)
        .await?;

        anyhow::ensure!(
            bad_roles == 0,
            "suite '{}': runtime/read role bypasses RLS",
            suite.name
        );
    }

    if !suite.config.rls_tables.is_empty() {
        let expected = suite.config.rls_tables.len() as i64;
        let (found_tables, enforced_tables): (i64, i64) = sqlx::query_as(
            r#"
            SELECT
              count(*),
              count(*) FILTER (WHERE c.relrowsecurity AND c.relforcerowsecurity)
            FROM pg_class c
            JOIN pg_namespace n ON n.oid = c.relnamespace
            WHERE n.nspname = 'public'
              AND c.relname = ANY($1)
            "#,
        )
        .bind(&suite.config.rls_tables)
        .fetch_one(pool)
        .await?;

        anyhow::ensure!(
            found_tables == expected,
            "suite '{}': expected {} RLS tables in public schema, found {}",
            suite.name,
            expected,
            found_tables
        );
        anyhow::ensure!(
            enforced_tables == expected,
            "suite '{}': {} tenant table(s) missing ENABLE/FORCE RLS",
            suite.name,
            expected - enforced_tables
        );
    }

    println!(
        "PASS RLS audit for suite '{}' ({} roles checked, {} FORCE RLS tables verified)",
        suite.name,
        suite.config.rls_roles.len(),
        suite.config.rls_tables.len()
    );
    Ok(())
}
