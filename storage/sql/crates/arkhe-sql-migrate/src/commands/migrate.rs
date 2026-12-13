use crate::manifest::{verify_suite_disk_integrity, ResolvedSuite};
use sqlx::migrate::Migrator;
use sqlx::PgPool;

pub async fn run(pool: &PgPool, suite: &ResolvedSuite) -> anyhow::Result<()> {
    let files = verify_suite_disk_integrity(suite)?;
    let migrator = Migrator::new(suite.migrations_dir.as_path()).await?;
    migrator.run(pool).await?;
    println!(
        "Applied suite '{}' ({} migrations from {})",
        suite.name,
        files.len(),
        suite.config.directory
    );
    Ok(())
}
