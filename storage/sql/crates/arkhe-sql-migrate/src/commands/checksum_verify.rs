use crate::manifest::{collect_migration_files, verify_suite_disk_integrity, ResolvedSuite};
use sha2::{Digest, Sha384};
use sqlx::PgPool;
use std::collections::BTreeSet;
use std::path::Path;

pub async fn verify_checksums_in_dir(
    migrations_dir: &Path,
    rows: &[(i64, Vec<u8>)],
) -> anyhow::Result<()> {
    let files = collect_migration_files(migrations_dir)?;
    let mut applied_versions = BTreeSet::new();

    for (version, stored) in rows {
        let path = files
            .get(version)
            .ok_or_else(|| anyhow::anyhow!("missing migration file for {version}"))?;
        let bytes = tokio::fs::read(path).await?;
        let digest = Sha384::digest(bytes);

        anyhow::ensure!(
            stored.as_slice() == &digest[..],
            "migration checksum mismatch for {} ({})",
            version,
            path.display()
        );
        applied_versions.insert(*version);
    }

    for (expected_version, path) in &files {
        anyhow::ensure!(
            applied_versions.contains(expected_version),
            "unapplied migration {} ({})",
            expected_version,
            path.display()
        );
    }

    Ok(())
}

pub async fn run(pool: &PgPool, suite: &ResolvedSuite) -> anyhow::Result<()> {
    let files = verify_suite_disk_integrity(suite)?;
    let rows: Vec<(i64, Vec<u8>)> =
        sqlx::query_as("SELECT version, checksum FROM _sqlx_migrations ORDER BY version")
            .fetch_all(pool)
            .await?;

    verify_checksums_in_dir(&suite.migrations_dir, &rows).await?;
    println!(
        "Verified suite '{}' ({} SHA-256 manifest + SHA-384 database checksums)",
        suite.name,
        files.len()
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::manifest::{resolve_manifest_path, MigrationManifest};
    use std::path::PathBuf;

    fn collect_expected_rows(dir: &Path) -> Vec<(i64, Vec<u8>)> {
        let files = collect_migration_files(dir).expect("collect migration files");
        let mut rows = Vec::with_capacity(files.len());
        for (version, path) in files {
            let bytes = std::fs::read(&path).unwrap();
            let digest = Sha384::digest(bytes).to_vec();
            rows.push((version, digest));
        }
        rows
    }

    fn unique_tmp_dir(tag: &str) -> PathBuf {
        let unique = format!(
            "arkhe_sql_migrate_{tag}_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        );
        let dir = std::env::temp_dir().join(unique);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[tokio::test]
    async fn verifies_all_registered_suites_and_rejects_tamper_or_missing() {
        let manifest_path =
            resolve_manifest_path(None).expect("locate config/migrations.lock.json");
        let manifest = MigrationManifest::load(&manifest_path).expect("load manifest");
        assert!(
            manifest.suites.contains_key("storage-sql")
                && manifest.suites.contains_key("arkhe-ask")
                && manifest.suites.contains_key("cloud-billing"),
            "manifest must register storage-sql, arkhe-ask, and cloud-billing suites"
        );

        for suite_name in manifest.suites.keys() {
            let resolved = manifest
                .resolve_suite(&manifest_path, Some(suite_name))
                .expect("resolve suite");
            let files = verify_suite_disk_integrity(&resolved).unwrap_or_else(|err| {
                panic!("suite '{suite_name}' failed disk verification: {err}")
            });
            assert!(
                !files.is_empty(),
                "suite '{suite_name}' must contain at least one migration"
            );
            assert_eq!(
                files.len(),
                resolved.config.migrations.len(),
                "suite '{suite_name}' file count must match manifest"
            );

            let rows = collect_expected_rows(&resolved.migrations_dir);
            verify_checksums_in_dir(&resolved.migrations_dir, &rows)
                .await
                .unwrap_or_else(|err| panic!("suite '{suite_name}' checksum verify failed: {err}"));

            let mut tampered = rows.clone();
            tampered[0].1[0] ^= 0x01;
            let err = verify_checksums_in_dir(&resolved.migrations_dir, &tampered)
                .await
                .unwrap_err();
            assert!(err.to_string().contains("migration checksum mismatch"));

            let missing = vec![(99999999999999i64, vec![0u8; 48])];
            let err_missing = verify_checksums_in_dir(&resolved.migrations_dir, &missing)
                .await
                .unwrap_err();
            assert!(err_missing.to_string().contains("missing migration file"));

            let shorter_prefix = vec![(2026i64, vec![0u8; 48])];
            let err_shorter = verify_checksums_in_dir(&resolved.migrations_dir, &shorter_prefix)
                .await
                .unwrap_err();
            assert!(err_shorter.to_string().contains("missing migration file"));

            if rows.len() > 1 {
                let err_unapplied = verify_checksums_in_dir(&resolved.migrations_dir, &rows[..1])
                    .await
                    .unwrap_err();
                assert!(err_unapplied.to_string().contains("unapplied migration"));
            }
        }
    }

    #[tokio::test]
    async fn rejects_duplicate_numeric_migration_prefixes() {
        let tmp_dir = unique_tmp_dir("dup_test");

        let first = tmp_dir.join("20261212000021_first.sql");
        let second = tmp_dir.join("20261212000021_second.sql");
        std::fs::write(&first, b"SELECT 1;\n").unwrap();
        std::fs::write(&second, b"SELECT 2;\n").unwrap();

        let rows = vec![(20261212000021i64, Sha384::digest(b"SELECT 1;\n").to_vec())];
        let result = verify_checksums_in_dir(&tmp_dir, &rows).await;
        let _ = std::fs::remove_dir_all(&tmp_dir);

        let err = result.unwrap_err().to_string();
        assert!(
            err.contains("duplicate migration version 20261212000021"),
            "unexpected error: {err}"
        );
        assert!(
            err.contains("20261212000021_first.sql") && err.contains("20261212000021_second.sql"),
            "expected both conflicting filenames in error: {err}"
        );
    }

    #[tokio::test]
    async fn rejects_migration_without_numeric_prefix() {
        let tmp_dir = unique_tmp_dir("invalid_test");

        let invalid = tmp_dir.join("20261212000021.sql");
        std::fs::write(&invalid, b"SELECT 1;\n").unwrap();

        let result = verify_checksums_in_dir(&tmp_dir, &[]).await;
        let _ = std::fs::remove_dir_all(&tmp_dir);

        let err = result.unwrap_err().to_string();
        assert!(
            err.contains("20261212000021.sql"),
            "expected invalid filename in error: {err}"
        );
    }

    #[tokio::test]
    async fn rejects_legacy_short_migration_prefix() {
        let tmp_dir = unique_tmp_dir("short_prefix");

        let short = tmp_dir.join("003_legacy.sql");
        std::fs::write(&short, b"SELECT 1;\n").unwrap();

        let result = verify_checksums_in_dir(&tmp_dir, &[]).await;
        let _ = std::fs::remove_dir_all(&tmp_dir);

        let err = result.unwrap_err().to_string();
        assert!(
            err.contains("14-digit") && err.contains("003_legacy.sql"),
            "expected 14-digit prefix error: {err}"
        );
    }
}
