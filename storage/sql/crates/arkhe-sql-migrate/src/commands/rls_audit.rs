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

    // Verify zero PUBLIC table grants in information_schema.role_table_grants
    // across every public table (including RLS-exempt tables).
    let public_grant_rows: Vec<(String, String)> = sqlx::query_as(
        r#"
        SELECT table_name::text, privilege_type::text
        FROM information_schema.role_table_grants
        WHERE table_schema = 'public'
          AND grantee = 'PUBLIC'
          AND table_name <> '_sqlx_migrations'
        ORDER BY table_name, privilege_type
        "#,
    )
    .fetch_all(pool)
    .await?;

    if !public_grant_rows.is_empty() {
        let mut by_table: BTreeMap<String, Vec<String>> = BTreeMap::new();
        for (table, priv_type) in public_grant_rows {
            by_table.entry(table).or_default().push(priv_type);
        }
        let details: Vec<String> = by_table
            .into_iter()
            .map(|(t, privs)| format!("{t} (PUBLIC grants: {})", privs.join(", ")))
            .collect();
        anyhow::bail!(
            "suite '{}': information_schema.role_table_grants found forbidden PUBLIC table grants: {}",
            suite.name,
            details.join(", ")
        );
    }

    let mut audited_tables = 0usize;
    let mut violations: Vec<String> = Vec::new();

    for (name, relrowsecurity, relforcerowsecurity, has_policies, has_public_grants) in &table_rows
    {
        if exempt_set.contains(name.as_str()) {
            if *has_public_grants {
                violations.push(format!("{name} (exempt table grants privileges to PUBLIC)"));
            }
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

    // Verify every non-extension SECURITY DEFINER function in schema `public`
    // locks `search_path` (`pg_catalog` or `pg_catalog, public`) and revokes
    // `EXECUTE` from `PUBLIC`.
    let definer_rows: Vec<(String, Vec<String>, bool)> = sqlx::query_as(
        r#"
        SELECT
            p.oid::regprocedure::text AS signature,
            COALESCE(p.proconfig, ARRAY[]::text[]) AS proconfig,
            has_function_privilege('public', p.oid, 'EXECUTE') AS has_public_execute
        FROM pg_proc p
        JOIN pg_namespace n ON n.oid = p.pronamespace
        WHERE n.nspname = 'public'
          AND p.prosecdef = true
          AND NOT EXISTS (
              SELECT 1
              FROM pg_depend d
              WHERE d.classid = 'pg_proc'::regclass
                AND d.objid = p.oid
                AND d.deptype = 'e'
          )
        ORDER BY signature
        "#,
    )
    .fetch_all(pool)
    .await?;

    let mut definer_violations: Vec<String> = Vec::new();
    for (signature, proconfig, has_public_execute) in &definer_rows {
        let mut reasons = Vec::new();
        if !has_locked_search_path(proconfig) {
            reasons.push("missing locked search_path (expected pg_catalog or pg_catalog, public)");
        }
        if *has_public_execute {
            reasons.push("grants EXECUTE to PUBLIC");
        }
        if !reasons.is_empty() {
            definer_violations.push(format!("{signature} ({})", reasons.join("; ")));
        }
    }

    anyhow::ensure!(
        definer_violations.is_empty(),
        "suite '{}': unsafe SECURITY DEFINER function(s) in pg_proc: {}",
        suite.name,
        definer_violations.join(", ")
    );

    println!(
        "PASS RLS audit for suite '{}' ({} roles verified, {} FORCE RLS tables audited, {} exempt, {} SECURITY DEFINER functions verified)",
        suite.name,
        suite.config.rls_roles.len(),
        audited_tables,
        exempt_set.len(),
        definer_rows.len()
    );
    Ok(())
}

fn has_locked_search_path(proconfig: &[String]) -> bool {
    proconfig.iter().any(|entry| {
        let Some(raw) = entry.strip_prefix("search_path=") else {
            return false;
        };
        let parts: Vec<&str> = raw
            .split(',')
            .map(|part| part.trim().trim_matches('"'))
            .filter(|part| !part.is_empty())
            .collect();
        matches!(parts.as_slice(), ["pg_catalog"] | ["pg_catalog", "public"])
    })
}
