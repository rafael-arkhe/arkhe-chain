//! Live PostgreSQL tests proving `arkhe-sql-migrate rls-audit` operates in
//! deny-by-default mode against `pg_class`, `pg_roles`, `pg_policies`, and
//! `PUBLIC` table privileges.

use sqlx::postgres::PgPoolOptions;
use std::path::PathBuf;
use std::process::Command;

fn replace_db_name(admin_url: &str, db_name: &str) -> String {
    let base = admin_url.split('?').next().unwrap_or(admin_url);
    let prefix = base
        .rsplit_once('/')
        .map(|(lhs, _)| lhs)
        .expect("DATABASE_URL must contain a database path segment");
    format!("{prefix}/{db_name}")
}

fn run_migrate_bin(db_url: &str, args: &[&str]) -> std::process::Output {
    let bin = env!("CARGO_BIN_EXE_arkhe-sql-migrate");
    Command::new(bin)
        .args(args)
        .env("DATABASE_URL", db_url)
        .output()
        .expect("execute arkhe-sql-migrate binary")
}

#[tokio::test]
async fn rls_audit_denies_missing_force_rls_policies_public_grants_and_unexempt_tables() {
    let admin_url =
        match std::env::var("ARKHE_TEST_DATABASE_URL").or_else(|_| std::env::var("DATABASE_URL")) {
            Ok(url) if !url.trim().is_empty() => url,
            _ => {
                eprintln!("skipping rls_audit_deny_by_default test (DATABASE_URL not set)");
                return;
            }
        };

    let admin_pool = PgPoolOptions::new()
        .max_connections(2)
        .connect(&admin_url)
        .await
        .expect("connect admin postgres");

    let test_db = format!("arkhe_rls_audit_test_{}", std::process::id());
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "DROP DATABASE IF EXISTS {test_db}"
    )))
    .execute(&admin_pool)
    .await
    .expect("drop old test db");
    sqlx::query(sqlx::AssertSqlSafe(format!("CREATE DATABASE {test_db}")))
        .execute(&admin_pool)
        .await
        .expect("create test db");

    let test_url = replace_db_name(&admin_url, &test_db);
    let manifest_path =
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../../../config/migrations.lock.json");
    let manifest_arg = manifest_path.to_str().unwrap();

    // 1. Migrate arkhe-custody and confirm baseline rls-audit passes.
    let mig_out = run_migrate_bin(
        &test_url,
        &[
            "--manifest",
            manifest_arg,
            "--suite",
            "arkhe-custody",
            "migrate",
        ],
    );
    assert!(
        mig_out.status.success(),
        "migrate failed: {}",
        String::from_utf8_lossy(&mig_out.stderr)
    );

    let pass_out = run_migrate_bin(
        &test_url,
        &[
            "--manifest",
            manifest_arg,
            "--suite",
            "arkhe-custody",
            "rls-audit",
        ],
    );
    assert!(
        pass_out.status.success(),
        "baseline rls-audit should pass: {}",
        String::from_utf8_lossy(&pass_out.stderr)
    );

    let test_pool = PgPoolOptions::new()
        .max_connections(2)
        .connect(&test_url)
        .await
        .expect("connect test db");

    // 2. Removing FORCE ROW LEVEL SECURITY must fail and name `custody_records`.
    sqlx::query("ALTER TABLE custody_records NO FORCE ROW LEVEL SECURITY")
        .execute(&test_pool)
        .await
        .unwrap();
    let no_force = run_migrate_bin(
        &test_url,
        &[
            "--manifest",
            manifest_arg,
            "--suite",
            "arkhe-custody",
            "rls-audit",
        ],
    );
    assert!(
        !no_force.status.success(),
        "rls-audit must fail without FORCE RLS"
    );
    let stderr = String::from_utf8_lossy(&no_force.stderr);
    assert!(
        stderr.contains("custody_records") && stderr.contains("FORCE ROW LEVEL SECURITY"),
        "expected custody_records FORCE RLS violation, got: {stderr}"
    );
    sqlx::query("ALTER TABLE custody_records FORCE ROW LEVEL SECURITY")
        .execute(&test_pool)
        .await
        .unwrap();

    // 3. Dropping policies must fail and name `custody_records`.
    sqlx::query("DROP POLICY tenant_isolation_custody_records ON custody_records")
        .execute(&test_pool)
        .await
        .unwrap();
    let no_policy = run_migrate_bin(
        &test_url,
        &[
            "--manifest",
            manifest_arg,
            "--suite",
            "arkhe-custody",
            "rls-audit",
        ],
    );
    assert!(
        !no_policy.status.success(),
        "rls-audit must fail without pg_policies"
    );
    let stderr = String::from_utf8_lossy(&no_policy.stderr);
    assert!(
        stderr.contains("custody_records") && stderr.contains("pg_policies"),
        "expected custody_records policy violation, got: {stderr}"
    );
    sqlx::query(
        "CREATE POLICY tenant_isolation_custody_records ON custody_records
         USING (tenant_id = custody_assert_tenant())
         WITH CHECK (tenant_id = custody_assert_tenant())",
    )
    .execute(&test_pool)
    .await
    .unwrap();

    // 4. Granting PUBLIC privileges must fail and name `custody_records`.
    sqlx::query("GRANT SELECT ON custody_records TO PUBLIC")
        .execute(&test_pool)
        .await
        .unwrap();
    let pub_grant = run_migrate_bin(
        &test_url,
        &[
            "--manifest",
            manifest_arg,
            "--suite",
            "arkhe-custody",
            "rls-audit",
        ],
    );
    assert!(
        !pub_grant.status.success(),
        "rls-audit must fail when PUBLIC has grants"
    );
    let stderr = String::from_utf8_lossy(&pub_grant.stderr);
    assert!(
        stderr.contains("custody_records") && stderr.contains("PUBLIC"),
        "expected custody_records PUBLIC grant violation, got: {stderr}"
    );
    sqlx::query("REVOKE ALL ON custody_records FROM PUBLIC")
        .execute(&test_pool)
        .await
        .unwrap();

    // 5. Adding an unexempt table without FORCE RLS must fail and name the rogue table.
    sqlx::query("CREATE TABLE rogue_unprotected_table (id INT PRIMARY KEY)")
        .execute(&test_pool)
        .await
        .unwrap();
    let rogue = run_migrate_bin(
        &test_url,
        &[
            "--manifest",
            manifest_arg,
            "--suite",
            "arkhe-custody",
            "rls-audit",
        ],
    );
    assert!(
        !rogue.status.success(),
        "rls-audit must fail on unexempt rogue table"
    );
    let stderr = String::from_utf8_lossy(&rogue.stderr);
    assert!(
        stderr.contains("rogue_unprotected_table"),
        "expected rogue_unprotected_table in failure output, got: {stderr}"
    );
    sqlx::query("DROP TABLE rogue_unprotected_table")
        .execute(&test_pool)
        .await
        .unwrap();

    // 5b. Adding a SECURITY DEFINER function without locked search_path must fail.
    sqlx::query(
        "CREATE FUNCTION rogue_unsafe_definer() RETURNS integer \
         LANGUAGE sql SECURITY DEFINER AS $$ SELECT 1 $$",
    )
    .execute(&test_pool)
    .await
    .unwrap();
    let unsafe_definer = run_migrate_bin(
        &test_url,
        &[
            "--manifest",
            manifest_arg,
            "--suite",
            "arkhe-custody",
            "rls-audit",
        ],
    );
    assert!(
        !unsafe_definer.status.success(),
        "rls-audit must fail on SECURITY DEFINER function missing locked search_path or revoking PUBLIC EXECUTE"
    );
    let stderr = String::from_utf8_lossy(&unsafe_definer.stderr);
    assert!(
        stderr.contains("rogue_unsafe_definer")
            && stderr.contains("search_path")
            && stderr.contains("PUBLIC"),
        "expected rogue_unsafe_definer search_path and PUBLIC EXECUTE diagnostics, got: {stderr}"
    );
    sqlx::query("DROP FUNCTION rogue_unsafe_definer()")
        .execute(&test_pool)
        .await
        .unwrap();

    // 5c. A SECURITY DEFINER function with locked search_path but PUBLIC EXECUTE must still fail.
    sqlx::query(
        "CREATE FUNCTION rogue_public_definer() RETURNS integer \
         LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog, public AS $$ SELECT 1 $$",
    )
    .execute(&test_pool)
    .await
    .unwrap();
    let public_definer = run_migrate_bin(
        &test_url,
        &[
            "--manifest",
            manifest_arg,
            "--suite",
            "arkhe-custody",
            "rls-audit",
        ],
    );
    assert!(
        !public_definer.status.success(),
        "rls-audit must fail on SECURITY DEFINER function with PUBLIC EXECUTE"
    );
    let stderr = String::from_utf8_lossy(&public_definer.stderr);
    assert!(
        stderr.contains("rogue_public_definer") && stderr.contains("PUBLIC"),
        "expected rogue_public_definer PUBLIC EXECUTE diagnostic, got: {stderr}"
    );
    sqlx::query("DROP FUNCTION rogue_public_definer()")
        .execute(&test_pool)
        .await
        .unwrap();

    // 6. Empty rls_roles in manifest must fail closed.
    let tmp_dir = std::env::temp_dir().join(format!("arkhe-rls-audit-{}", std::process::id()));
    std::fs::create_dir_all(&tmp_dir).unwrap();
    let empty_roles_manifest = tmp_dir.join("empty_roles.lock.json");
    let migrations_dir =
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../../../apps/arkhe-custody/migrations");
    let manifest_json = serde_json::json!({
        "schema_version": 2,
        "default_suite": "arkhe-custody",
        "suites": {
            "arkhe-custody": {
                "directory": migrations_dir.to_str().unwrap(),
                "rls_roles": [],
                "rls_tables": ["custody_records"],
                "rls_exempt_tables": [],
                "append_only_roles": [],
                "migrations": {}
            }
        }
    });
    std::fs::write(
        &empty_roles_manifest,
        serde_json::to_string_pretty(&manifest_json).unwrap(),
    )
    .unwrap();
    let empty_roles_out = run_migrate_bin(
        &test_url,
        &[
            "--manifest",
            empty_roles_manifest.to_str().unwrap(),
            "--suite",
            "arkhe-custody",
            "rls-audit",
        ],
    );
    assert!(
        !empty_roles_out.status.success(),
        "rls-audit must fail closed when rls_roles is empty"
    );
    let stderr = String::from_utf8_lossy(&empty_roles_out.stderr);
    assert!(
        stderr.contains("rls_roles must not be empty"),
        "unexpected empty rls_roles error: {stderr}"
    );

    let _ = std::fs::remove_dir_all(&tmp_dir);
    test_pool.close().await;
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "DROP DATABASE IF EXISTS {test_db}"
    )))
    .execute(&admin_pool)
    .await
    .expect("cleanup test db");
}
