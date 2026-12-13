use crate::manifest::ResolvedSuite;
use sqlx::PgPool;

pub async fn run(pool: &PgPool, suite: &ResolvedSuite) -> anyhow::Result<()> {
    if suite.config.append_only_roles.is_empty() {
        println!(
            "PASS append-only audit for suite '{}' (no append-only roles configured)",
            suite.name
        );
        return Ok(());
    }

    let mutation_grants: i64 = sqlx::query_scalar(
        r#"
        SELECT count(*)
        FROM information_schema.role_table_grants
        WHERE grantee = ANY($1)
          AND table_schema = 'public'
          AND privilege_type IN ('UPDATE','DELETE','TRUNCATE')
        "#,
    )
    .bind(&suite.config.append_only_roles)
    .fetch_one(pool)
    .await?;

    anyhow::ensure!(
        mutation_grants == 0,
        "suite '{}': runtime/read role has mutation grants",
        suite.name
    );
    println!(
        "PASS append-only audit for suite '{}' ({} roles checked)",
        suite.name,
        suite.config.append_only_roles.len()
    );
    Ok(())
}
