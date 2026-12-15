use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

pub const SUPPORTED_SCHEMA_VERSION: u32 = 2;

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct MigrationManifest {
    pub schema_version: u32,
    pub default_suite: String,
    pub suites: BTreeMap<String, SuiteConfig>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct SuiteConfig {
    pub directory: String,
    #[serde(default)]
    pub rls_roles: Vec<String>,
    #[serde(default)]
    pub rls_tables: Vec<String>,
    #[serde(default)]
    pub rls_exempt_tables: Vec<String>,
    #[serde(default)]
    pub append_only_roles: Vec<String>,
    pub migrations: BTreeMap<String, String>,
}

#[derive(Debug, Clone)]
pub struct ResolvedSuite {
    pub name: String,
    pub config: SuiteConfig,
    pub migrations_dir: PathBuf,
}

pub fn resolve_manifest_path(override_path: Option<&Path>) -> anyhow::Result<PathBuf> {
    if let Some(path) = override_path {
        anyhow::ensure!(
            path.is_file(),
            "migration manifest not found at {}",
            path.display()
        );
        return Ok(path.to_path_buf());
    }

    if let Ok(env_path) = std::env::var("ARKHE_MIGRATIONS_MANIFEST") {
        let path = PathBuf::from(env_path);
        anyhow::ensure!(
            path.is_file(),
            "ARKHE_MIGRATIONS_MANIFEST points to missing file: {}",
            path.display()
        );
        return Ok(path);
    }

    if let Ok(cwd) = std::env::current_dir() {
        for ancestor in cwd.ancestors() {
            let candidate = ancestor.join("config/migrations.lock.json");
            if candidate.is_file() {
                return Ok(candidate);
            }
        }
    }

    let fallback =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../../config/migrations.lock.json");
    if fallback.is_file() {
        return Ok(fallback);
    }

    anyhow::bail!("could not locate config/migrations.lock.json; pass --manifest <path>")
}

pub fn repo_root_from_manifest(manifest_path: &Path) -> anyhow::Result<PathBuf> {
    let parent = manifest_path.parent().ok_or_else(|| {
        anyhow::anyhow!("manifest path has no parent: {}", manifest_path.display())
    })?;
    if parent.file_name().and_then(|n| n.to_str()) == Some("config") {
        if let Some(grandparent) = parent.parent() {
            return Ok(grandparent.to_path_buf());
        }
    }
    Ok(parent.to_path_buf())
}

impl MigrationManifest {
    pub fn load(path: &Path) -> anyhow::Result<Self> {
        let raw = std::fs::read_to_string(path).map_err(|err| {
            anyhow::anyhow!(
                "failed to read migration manifest {}: {err}",
                path.display()
            )
        })?;
        let manifest: Self = serde_json::from_str(&raw).map_err(|err| {
            anyhow::anyhow!(
                "failed to parse migration manifest {}: {err}",
                path.display()
            )
        })?;
        anyhow::ensure!(
            manifest.schema_version == SUPPORTED_SCHEMA_VERSION,
            "unsupported migration manifest schema_version {} (expected {})",
            manifest.schema_version,
            SUPPORTED_SCHEMA_VERSION
        );
        anyhow::ensure!(
            !manifest.suites.is_empty(),
            "migration manifest declares no suites"
        );
        anyhow::ensure!(
            manifest.suites.contains_key(&manifest.default_suite),
            "default_suite '{}' is not declared in suites",
            manifest.default_suite
        );
        Ok(manifest)
    }

    pub fn resolve_suite(
        &self,
        manifest_path: &Path,
        suite_name: Option<&str>,
    ) -> anyhow::Result<ResolvedSuite> {
        let name = suite_name.unwrap_or(&self.default_suite);
        let config = self.suites.get(name).cloned().ok_or_else(|| {
            let available: Vec<&str> = self.suites.keys().map(String::as_str).collect();
            anyhow::anyhow!(
                "unknown migration suite '{name}'; available suites: {}",
                available.join(", ")
            )
        })?;
        let repo_root = repo_root_from_manifest(manifest_path)?;
        let migrations_dir = repo_root.join(&config.directory);
        anyhow::ensure!(
            migrations_dir.is_dir(),
            "migration directory for suite '{name}' does not exist: {}",
            migrations_dir.display()
        );
        Ok(ResolvedSuite {
            name: name.to_string(),
            config,
            migrations_dir,
        })
    }
}

pub fn parse_migration_version(file_name: &str) -> anyhow::Result<i64> {
    let (prefix, _) = file_name.split_once('_').ok_or_else(|| {
        anyhow::anyhow!("invalid migration filename without '_' prefix delimiter: {file_name}")
    })?;
    anyhow::ensure!(
        prefix.len() == 14 && prefix.bytes().all(|b| b.is_ascii_digit()),
        "migration prefix must be a 14-digit YYYYMMDDNNNNNN timestamp in {file_name}"
    );
    prefix
        .parse::<i64>()
        .map_err(|err| anyhow::anyhow!("invalid numeric migration prefix in {file_name}: {err}"))
}

pub fn collect_migration_files(migrations_dir: &Path) -> anyhow::Result<BTreeMap<i64, PathBuf>> {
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

pub fn verify_suite_disk_integrity(
    suite: &ResolvedSuite,
) -> anyhow::Result<BTreeMap<i64, PathBuf>> {
    let files = collect_migration_files(&suite.migrations_dir)?;
    let mut actual: BTreeMap<String, String> = BTreeMap::new();

    for path in files.values() {
        let name = path
            .file_name()
            .and_then(|n| n.to_str())
            .ok_or_else(|| anyhow::anyhow!("non-UTF-8 migration filename: {}", path.display()))?;
        let bytes = std::fs::read(path)?;
        let digest = hex::encode(Sha256::digest(&bytes));
        actual.insert(name.to_string(), digest);
    }

    for (expected_name, expected_sha) in &suite.config.migrations {
        match actual.get(expected_name) {
            None => anyhow::bail!(
                "suite '{}': locked migration missing from disk: {expected_name}",
                suite.name
            ),
            Some(actual_sha) if actual_sha != expected_sha => anyhow::bail!(
                "suite '{}': SHA-256 mismatch for {expected_name} (expected {expected_sha}, got {actual_sha})",
                suite.name
            ),
            Some(_) => {}
        }
    }

    for actual_name in actual.keys() {
        if !suite.config.migrations.contains_key(actual_name) {
            anyhow::bail!(
                "suite '{}': unregistered migration file on disk: {actual_name}",
                suite.name
            );
        }
    }

    Ok(files)
}

pub fn sync_suite_manifest(
    manifest_path: &Path,
    suite_name: Option<&str>,
) -> anyhow::Result<usize> {
    let mut manifest = MigrationManifest::load(manifest_path)?;
    let resolved = manifest.resolve_suite(manifest_path, suite_name)?;
    let files = collect_migration_files(&resolved.migrations_dir)?;

    let mut updated = BTreeMap::new();
    for path in files.values() {
        let name = path
            .file_name()
            .and_then(|n| n.to_str())
            .ok_or_else(|| anyhow::anyhow!("non-UTF-8 migration filename: {}", path.display()))?;
        let bytes = std::fs::read(path)?;
        updated.insert(name.to_string(), hex::encode(Sha256::digest(&bytes)));
    }

    let count = updated.len();
    if let Some(entry) = manifest.suites.get_mut(&resolved.name) {
        entry.migrations = updated;
    }

    let mut serialized = serde_json::to_string_pretty(&manifest)?;
    serialized.push('\n');
    std::fs::write(manifest_path, serialized)?;
    Ok(count)
}
