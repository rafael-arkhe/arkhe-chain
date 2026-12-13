use sha2::{Digest, Sha384};
use sqlx::PgPool;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

fn parse_migration_version(file_name: &str) -> anyhow::Result<i64> {
    let (prefix, _) = file_name.split_once('_').ok_or_else(|| {
        anyhow::anyhow!("invalid migration filename without '_' prefix delimiter: {file_name}")
    })?;
    anyhow::ensure!(
        !prefix.is_empty() && prefix.bytes().all(|b| b.is_ascii_digit()),
        "invalid numeric migration prefix in {file_name}"
    );
    prefix
        .parse::<i64>()
        .map_err(|err| anyhow::anyhow!("invalid numeric migration prefix in {file_name}: {err}"))
}

fn collect_migration_files(migrations_dir: &Path) -> anyhow::Result<BTreeMap<i64, PathBuf>> {
    let mut files: BTreeMap<i64, PathBuf> = BTreeMap::new();
    for entry in std::fs::read_dir(migrations_dir)? {
        let path = entry?.path();
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if !name.ends_with(".sql") {
            continue;
        }
        let version = parse_migration_version(name)?;
        if let Some(existing) = files.insert(version, path.clone()) {
            let existing_name = existing
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("<unknown>");
            let (first, second) = if existing_name <= name {
                (existing_name, name)
            } else {
                (name, existing_name)
            };
            anyhow::bail!("duplicate migration version {version}: {first} and {second}");
        }
    }
    Ok(files)
}

pub async fn verify_checksums_in_dir(
    migrations_dir: &Path,
    rows: &[(i64, Vec<u8>)],
) -> anyhow::Result<()> {
    let files = collect_migration_files(migrations_dir)?;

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
    }

    Ok(())
}

pub async fn run(pool: &PgPool) -> anyhow::Result<()> {
    let rows: Vec<(i64, Vec<u8>)> =
        sqlx::query_as("SELECT version, checksum FROM _sqlx_migrations ORDER BY version")
            .fetch_all(pool)
            .await?;

    verify_checksums_in_dir(Path::new("migrations"), &rows).await
}

#[cfg(test)]
mod tests {
    use super::*;

    fn migrations_dir() -> PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../migrations")
    }

    fn migrations_lockfile_path() -> PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../../config/migrations.lock.json")
    }

    fn load_locked_migrations() -> BTreeMap<String, String> {
        let path = migrations_lockfile_path();
        let text = std::fs::read_to_string(&path)
            .unwrap_or_else(|e| panic!("failed to read {}: {e}", path.display()));
        let mut locked = BTreeMap::new();
        for raw_line in text.lines() {
            let line = raw_line.trim().trim_end_matches(',');
            if line.is_empty() || line == "{" || line == "}" {
                continue;
            }
            let (raw_key, raw_val) = line
                .split_once(':')
                .unwrap_or_else(|| panic!("invalid lockfile line: {line}"));
            let key = raw_key
                .trim()
                .strip_prefix('"')
                .and_then(|s| s.strip_suffix('"'))
                .unwrap_or_else(|| panic!("invalid lockfile key: {raw_key}"))
                .to_string();
            let val = raw_val
                .trim()
                .strip_prefix('"')
                .and_then(|s| s.strip_suffix('"'))
                .unwrap_or_else(|| panic!("invalid lockfile value: {raw_val}"))
                .to_string();
            assert!(
                locked.insert(key.clone(), val).is_none(),
                "duplicate entry in migrations.lock.json: {key}"
            );
        }
        assert!(
            !locked.is_empty(),
            "config/migrations.lock.json must not be empty"
        );
        locked
    }

    fn collect_expected_rows(dir: &Path) -> Vec<(i64, Vec<u8>)> {
        let mut rows = Vec::new();
        for entry in std::fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            if !name.ends_with(".sql") {
                continue;
            }
            let version: i64 = name
                .split('_')
                .next()
                .unwrap()
                .parse()
                .expect("numeric migration prefix");
            let bytes = std::fs::read(&path).unwrap();
            let digest = Sha384::digest(bytes).to_vec();
            rows.push((version, digest));
        }
        rows.sort_by_key(|(v, _)| *v);
        rows
    }

    #[tokio::test]
    async fn verifies_all_published_migrations_and_rejects_tamper_or_missing() {
        use sha2::Sha256;

        let dir = migrations_dir();
        let locked = load_locked_migrations();
        let mut actual_sha256: BTreeMap<String, String> = BTreeMap::new();
        for entry in std::fs::read_dir(&dir).unwrap() {
            let path = entry.unwrap().path();
            let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            if !name.ends_with(".sql") {
                continue;
            }
            let bytes = std::fs::read(&path).unwrap();
            actual_sha256.insert(name.to_string(), hex::encode(Sha256::digest(&bytes)));
        }
        assert_eq!(
            actual_sha256, locked,
            "storage/sql/migrations must match config/migrations.lock.json"
        );

        let rows = collect_expected_rows(&dir);
        assert_eq!(
            rows.len(),
            locked.len(),
            "expected all {} locked SQL migrations from config/migrations.lock.json",
            locked.len()
        );
        verify_checksums_in_dir(&dir, &rows).await.unwrap();

        let mut tampered = rows.clone();
        tampered[0].1[0] ^= 0x01;
        let err = verify_checksums_in_dir(&dir, &tampered).await.unwrap_err();
        assert!(err.to_string().contains("migration checksum mismatch"));

        let missing = vec![(99999999999999i64, vec![0u8; 48])];
        let err_missing = verify_checksums_in_dir(&dir, &missing).await.unwrap_err();
        assert!(err_missing.to_string().contains("missing migration file"));

        let shorter_prefix = vec![(2026i64, vec![0u8; 48])];
        let err_shorter = verify_checksums_in_dir(&dir, &shorter_prefix)
            .await
            .unwrap_err();
        assert!(err_shorter.to_string().contains("missing migration file"));
    }

    #[tokio::test]
    async fn rejects_duplicate_numeric_migration_prefixes() {
        let unique = format!(
            "arkhe_sql_migrate_dup_test_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        );
        let tmp_dir = std::env::temp_dir().join(unique);
        std::fs::create_dir_all(&tmp_dir).unwrap();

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
        let unique = format!(
            "arkhe_sql_migrate_invalid_test_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        );
        let tmp_dir = std::env::temp_dir().join(unique);
        std::fs::create_dir_all(&tmp_dir).unwrap();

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
}
