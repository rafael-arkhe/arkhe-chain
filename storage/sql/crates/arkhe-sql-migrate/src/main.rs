mod commands;
mod manifest;

use clap::{Parser, Subcommand};
use sqlx::postgres::PgConnectOptions;
use std::path::PathBuf;
use std::str::FromStr;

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
    let arkhe_env = std::env::var("ARKHE_ENV").ok();
    validate_migrate_target_env(arkhe_env.as_deref(), &url)?;
    let pool = sqlx::PgPool::connect(&url).await?;

    match cli.command {
        Command::Migrate => commands::migrate::run(&pool, &resolved).await?,
        Command::ChecksumVerify => commands::checksum_verify::run(&pool, &resolved).await?,
        Command::RlsAudit => commands::rls_audit::run(&pool, &resolved).await?,
        Command::AppendOnlyAudit => commands::append_only_audit::run(&pool, &resolved).await?,
        Command::VerifyManifest { .. } | Command::SyncManifest => unreachable!(),
    }
    Ok(())
}

fn is_production_env(arkhe_env: Option<&str>) -> bool {
    !matches!(
        arkhe_env
            .map(str::trim)
            .map(str::to_ascii_lowercase)
            .as_deref(),
        Some("staging" | "stage" | "development" | "dev" | "local" | "test")
    )
}

fn find_non_prod_marker(value: &str) -> Option<&'static str> {
    for raw_token in value.split(|c: char| !c.is_ascii_alphanumeric()) {
        let normalized = raw_token.to_ascii_lowercase();
        let base = normalized.trim_end_matches(|c: char| c.is_ascii_digit());
        match base {
            "staging" => return Some("staging"),
            "stage" => return Some("stage"),
            "dev" => return Some("dev"),
            "development" => return Some("development"),
            "test" => return Some("test"),
            "testing" => return Some("testing"),
            _ => {}
        }
    }
    None
}

/// Valida fail-closed se o alvo de `DATABASE_URL` é compatível com `ARKHE_ENV` antes de
/// estabelecer conexão com o banco de dados.
///
/// Quando `ARKHE_ENV` é `production` (ou ausente/vazio/desconhecido — postura fail-closed),
/// rejeita URLs cujo host ou nome de banco indiquem ambiente não-produção (`staging`, `dev`, `test`).
fn validate_migrate_target_env(arkhe_env: Option<&str>, database_url: &str) -> anyhow::Result<()> {
    if !is_production_env(arkhe_env) {
        return Ok(());
    }

    if database_url.trim().is_empty() {
        anyhow::bail!("FAIL_CLOSED: DATABASE_URL vazia não é permitida em ambiente de produção");
    }

    let opts = PgConnectOptions::from_str(database_url).map_err(|_| {
        anyhow::anyhow!(
            "FAIL_CLOSED: DATABASE_URL inválida em ambiente de produção (credenciais omitidas)"
        )
    })?;

    let env_label = arkhe_env
        .map(str::trim)
        .filter(|v| !v.is_empty())
        .unwrap_or("<ausente>");
    let host = opts.get_host();
    if let Some(marker) = find_non_prod_marker(host) {
        anyhow::bail!(
            "FAIL_CLOSED: ambiente de produção (ARKHE_ENV={env_label}) não pode executar migrações no host não-produção '{host}' (marcador '{marker}')"
        );
    }

    let database = opts.get_database().unwrap_or("");
    if let Some(marker) = find_non_prod_marker(database) {
        anyhow::bail!(
            "FAIL_CLOSED: ambiente de produção (ARKHE_ENV={env_label}) não pode executar migrações no banco de dados não-produção '{database}' (host '{host}', marcador '{marker}')"
        );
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

    #[test]
    fn validate_migrate_target_env_blocks_prod_to_staging() {
        let blocked_urls = [
            "postgres://arkhe:supersecret@db.staging.internal:5432/arkhe_prod",
            "postgresql://arkhe:supersecret@db.prod.internal:5432/arkhe_staging",
            "postgres://arkhe:supersecret@pg-staging01.arkhe.io:5432/arkhe",
            "postgres://arkhe:supersecret@db.dev.internal:5432/arkhe",
            "postgres://arkhe:supersecret@db.prod.internal:5432/arkhe_dev",
            "postgres://arkhe:supersecret@db.test.internal:5432/arkhe",
            "postgres://arkhe:supersecret@127.0.0.1:5432/arkhe_test",
            "host=db.staging.internal port=5432 dbname=arkhe user=arkhe password=supersecret",
        ];

        for env in [
            Some("production"),
            Some("PRODUCTION"),
            Some("prod"),
            None,
            Some(""),
            Some("   "),
            Some("unknown-env"),
        ] {
            for url in blocked_urls {
                let err = validate_migrate_target_env(env, url).expect_err(&format!(
                    "esperava bloqueio fail-closed para ARKHE_ENV={env:?} e url={url}"
                ));
                let msg = err.to_string();
                assert!(
                    msg.contains("FAIL_CLOSED:"),
                    "mensagem de erro deve conter prefixo FAIL_CLOSED:, obtido: {msg}"
                );
                assert!(
                    !msg.contains("supersecret"),
                    "mensagem de erro não deve vazar credenciais da DATABASE_URL: {msg}"
                );
            }
        }
    }

    #[test]
    fn validate_migrate_target_env_allows_valid_targets_without_false_positives() {
        // Produção (ou ARKHE_ENV ausente) apontando para bancos de produção legítimos
        let prod_urls = [
            "postgres://arkhe:secret@db.prod.internal:5432/arkhe",
            "postgres://arkhe:secret@127.0.0.1:6432/arkhe",
            "postgres://dev_user:staging_pass@attestation-db.prod.internal:5432/device_registry",
        ];
        for env in [Some("production"), None] {
            for url in prod_urls {
                validate_migrate_target_env(env, url).unwrap_or_else(|err| {
                    panic!(
                        "esperava liberação para ARKHE_ENV={env:?} e alvo de produção {url}: {err}"
                    )
                });
            }
        }

        // Ambientes não-produção explícitos podem apontar para staging/dev/test
        for env in [
            Some("staging"),
            Some("stage"),
            Some("development"),
            Some("dev"),
            Some("local"),
            Some("test"),
        ] {
            validate_migrate_target_env(
                env,
                "postgres://arkhe:secret@db.staging.internal:5432/arkhe_staging",
            )
            .unwrap_or_else(|err| panic!("esperava liberação para ARKHE_ENV={env:?}: {err}"));
        }
    }

    #[test]
    fn validate_migrate_target_env_rejects_empty_or_invalid_url_in_prod() {
        for bad_url in ["", "   ", "postgres://:invalid:url:::"] {
            let err = validate_migrate_target_env(Some("production"), bad_url)
                .expect_err(&format!("esperava erro fail-closed para url={bad_url:?}"));
            assert!(
                err.to_string().contains("FAIL_CLOSED:"),
                "esperava prefixo FAIL_CLOSED:, obtido: {err}"
            );
        }
    }
}
