mod commands;
mod manifest;

use clap::{Parser, Subcommand};
use std::path::PathBuf;

#[derive(Parser)]
#[command(name = "arkhe-sql-migrate")]
struct Cli {
    /// Registered migration suite name from config/migrations.lock.json
    #[arg(long, global = true)]
    suite: Option<String>,
    /// Optional path to config/migrations.lock.json
    #[arg(long, global = true)]
    manifest: Option<PathBuf>,
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    Migrate,
    ChecksumVerify,
    RlsAudit,
    AppendOnlyAudit,
    /// Verify migration files and SHA-256 digests against config/migrations.lock.json offline
    VerifyManifest {
        /// Verify every registered suite declared in the manifest
        #[arg(long)]
        all_suites: bool,
    },
    /// Update SHA-256 digests in config/migrations.lock.json for the selected suite
    SyncManifest,
}

const MIGRATE_POOL_MAX_CONNECTIONS: u32 = 5;

async fn connect_migration_pool(database_url: &str) -> Result<sqlx::PgPool, sqlx::Error> {
    arkhe_sql::pool::connect(database_url, MIGRATE_POOL_MAX_CONNECTIONS).await
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let cli = Cli::parse();
    let manifest_path = manifest::resolve_manifest_path(cli.manifest.as_deref())?;
    let loaded_manifest = manifest::MigrationManifest::load(&manifest_path)?;

    match cli.command {
        Command::VerifyManifest { all_suites } => {
            if all_suites {
                for suite_name in loaded_manifest.suites.keys() {
                    let resolved =
                        loaded_manifest.resolve_suite(&manifest_path, Some(suite_name))?;
                    let files = manifest::verify_suite_disk_integrity(&resolved)?;
                    println!(
                        "PASS suite '{}' ({} migrations verified)",
                        resolved.name,
                        files.len()
                    );
                }
            } else {
                let resolved =
                    loaded_manifest.resolve_suite(&manifest_path, cli.suite.as_deref())?;
                let files = manifest::verify_suite_disk_integrity(&resolved)?;
                println!(
                    "PASS suite '{}' ({} migrations verified)",
                    resolved.name,
                    files.len()
                );
            }
            return Ok(());
        }
        Command::SyncManifest => {
            let count = manifest::sync_suite_manifest(&manifest_path, cli.suite.as_deref())?;
            let suite_name = cli
                .suite
                .as_deref()
                .unwrap_or(&loaded_manifest.default_suite);
            println!("Updated manifest for suite '{suite_name}' ({count} migrations)");
            return Ok(());
        }
        _ => {}
    }

    let resolved = loaded_manifest.resolve_suite(&manifest_path, cli.suite.as_deref())?;
    let url = std::env::var("DATABASE_URL")?;
    let pool = connect_migration_pool(&url).await?;

    match cli.command {
        Command::Migrate => commands::migrate::run(&pool, &resolved).await?,
        Command::ChecksumVerify => commands::checksum_verify::run(&pool, &resolved).await?,
        Command::RlsAudit => commands::rls_audit::run(&pool, &resolved).await?,
        Command::AppendOnlyAudit => commands::append_only_audit::run(&pool, &resolved).await?,
        Command::VerifyManifest { .. } | Command::SyncManifest => unreachable!(),
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cli_parses_all_audit_subcommands_and_rejects_unknown() {
        let parsed = Cli::try_parse_from(["arkhe-sql-migrate", "migrate"]).unwrap();
        assert!(matches!(parsed.command, Command::Migrate));
        assert!(parsed.suite.is_none());

        let with_suite =
            Cli::try_parse_from(["arkhe-sql-migrate", "--suite", "arkhe-ask", "migrate"]).unwrap();
        assert!(matches!(with_suite.command, Command::Migrate));
        assert_eq!(with_suite.suite.as_deref(), Some("arkhe-ask"));

        let after_subcmd = Cli::try_parse_from([
            "arkhe-sql-migrate",
            "checksum-verify",
            "--suite",
            "cloud-billing",
        ])
        .unwrap();
        assert!(matches!(after_subcmd.command, Command::ChecksumVerify));
        assert_eq!(after_subcmd.suite.as_deref(), Some("cloud-billing"));

        assert!(matches!(
            Cli::try_parse_from(["arkhe-sql-migrate", "--suite", "storage-sql", "rls-audit"])
                .unwrap()
                .command,
            Command::RlsAudit
        ));
        assert!(matches!(
            Cli::try_parse_from(["arkhe-sql-migrate", "append-only-audit"])
                .unwrap()
                .command,
            Command::AppendOnlyAudit
        ));
        assert!(matches!(
            Cli::try_parse_from(["arkhe-sql-migrate", "verify-manifest", "--all-suites"])
                .unwrap()
                .command,
            Command::VerifyManifest { all_suites: true }
        ));
        assert!(matches!(
            Cli::try_parse_from(["arkhe-sql-migrate", "--suite", "arkhe-ask", "sync-manifest"])
                .unwrap()
                .command,
            Command::SyncManifest
        ));
        assert!(Cli::try_parse_from(["arkhe-sql-migrate", "drop-all"]).is_err());
    }

    #[tokio::test]
    async fn migrate_rejects_staging_database_url_in_production_env() {
        let err = connect_migration_pool(
            "postgres://arkhe:secret@pg-staging.arkhe.internal:5432/arkhe_staging",
        )
        .await
        .expect_err(
            "arkhe-sql-migrate deve rejeitar DATABASE_URL de staging em ambiente Production",
        );
        let msg = err.to_string();
        assert!(
            msg.contains("FAIL_CLOSED") && msg.contains("staging"),
            "erro esperado de validação fail-closed de ambiente, obtido: {msg}"
        );
        assert!(
            !msg.contains("secret"),
            "mensagem de erro não deve vazar credenciais da DATABASE_URL: {msg}"
        );
    }
}
