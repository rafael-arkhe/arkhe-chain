use crate::manifest::ResolvedSuite;
use sqlx::PgPool;
use std::collections::{BTreeMap, BTreeSet};

pub async fn run(pool: &PgPool, suite: &ResolvedSuite) -> anyhow::Result<()> {
    anyhow::ensure!(
        !suite.config.rls_roles.is_empty(),
        "suite '{}': rls_roles must not be empty (fail-closed)",
        suite.name
    );

    let role_rows: Vec<(String, bool, bool)> = sqlx::query_as(
        r#"
        SELECT rolname, rolsuper, rolbypassrls
        FROM pg_roles
        WHERE rolname = ANY($1)
        "#,
    )
    .bind(&suite.config.rls_roles)
    .fetch_all(pool)
    .await?;

    let found_roles: BTreeMap<String, (bool, bool)> = role_rows
        .into_iter()
        .map(|(name, superuser, bypass)| (name, (superuser, bypass)))
        .collect();

    let mut missing_roles = Vec::new();
    let mut privileged_roles = Vec::new();
    for role in &suite.config.rls_roles {
        match found_roles.get(role) {
            None => missing_roles.push(role.as_str()),
            Some(&(rolsuper, rolbypassrls)) if rolsuper || rolbypassrls => {
                privileged_roles.push(role.as_str());
            }
            Some(_) => {}
        }
    }

    anyhow::ensure!(
        missing_roles.is_empty(),
        "suite '{}': required RLS role(s) missing in pg_roles: {}",
        suite.name,
        missing_roles.join(", ")
    );
    anyhow::ensure!(
        privileged_roles.is_empty(),
        "suite '{}': runtime/read role(s) bypass RLS (rolsuper or rolbypassrls): {}",
        suite.name,
        privileged_roles.join(", ")
    );

    let exempt_set: BTreeSet<&str> = suite
        .config
        .rls_exempt_tables
        .iter()
        .map(String::as_str)
        .collect();
    let declared_rls_set: BTreeSet<&str> =
        suite.config.rls_tables.iter().map(String::as_str).collect();

    let overlap: Vec<&str> = declared_rls_set
        .intersection(&exempt_set)
        .copied()
        .collect();
    anyhow::ensure!(
        overlap.is_empty(),
        "suite '{}': table(s) listed in both rls_tables and rls_exempt_tables: {}",
        suite.name,
        overlap.join(", ")
    );

    // Deny-by-default catalog discovery of every base table in schema `public`
    // (excluding sqlx's internal `_sqlx_migrations` table).
    let table_rows: Vec<(String, bool, bool, bool, bool)> = sqlx::query_as(
        r#"
        SELECT
            c.relname,
            c.relrowsecurity,
            c.relforcerowsecurity,
            EXISTS (
                SELECT 1
                FROM pg_policies p
                WHERE p.schemaname = 'public'
                  AND p.tablename = c.relname
            ) AS has_policies,
            has_table_privilege(
                'public',
                c.oid,
                'SELECT, INSERT, UPDATE, DELETE, TRUNCATE, REFERENCES, TRIGGER'
            ) AS has_public_grants
        FROM pg_class c
        JOIN pg_namespace n ON n.oid = c.relnamespace
        WHERE n.nspname = 'public'
          AND c.relkind IN ('r', 'p')
          AND c.relname <> '_sqlx_migrations'
        ORDER BY c.relname
        "#,
    )
    .fetch_all(pool)
    .await?;

    let discovered_names: BTreeSet<&str> =
        table_rows.iter().map(|(name, ..)| name.as_str()).collect();

    let missing_declared: Vec<&str> = declared_rls_set
        .iter()
        .copied()
        .filter(|name| !discovered_names.contains(name))
        .collect();
    anyhow::ensure!(
        missing_declared.is_empty(),
        "suite '{}': declared rls_tables missing from public schema: {}",
        suite.name,
        missing_declared.join(", ")
    );

    let mut audited_tables = 0usize;
    let mut violations: Vec<String> = Vec::new();

    for (name, relrowsecurity, relforcerowsecurity, has_policies, has_public_grants) in &table_rows
    {
        if exempt_set.contains(name.as_str()) {
            continue;
        }
        audited_tables += 1;

        let mut reasons = Vec::new();
        if !*relrowsecurity {
            reasons.push("missing ENABLE ROW LEVEL SECURITY");
        }
        if !*relforcerowsecurity {
            reasons.push("missing FORCE ROW LEVEL SECURITY");
        }
        if !*has_policies {
            reasons.push("missing pg_policies row");
        }
        if *has_public_grants {
            reasons.push("grants privileges to PUBLIC");
        }
        if !reasons.is_empty() {
            violations.push(format!("{name} ({})", reasons.join("; ")));
        }
    }

    anyhow::ensure!(
        violations.is_empty(),
        "suite '{}': deny-by-default RLS audit failed for table(s): {}",
        suite.name,
        violations.join(", ")
    );
    anyhow::ensure!(
        audited_tables > 0,
        "suite '{}': no non-exempt base tables found in public schema",
        suite.name
    );

    println!(
        "PASS RLS audit for suite '{}' ({} roles verified, {} FORCE RLS tables audited, {} exempt)",
        suite.name,
        suite.config.rls_roles.len(),
        audited_tables,
        exempt_set.len()
    );
    Ok(())
}
