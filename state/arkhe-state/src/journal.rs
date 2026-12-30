//! Append-only WAL journal checkpoint store (`Kind::Journal`).
//!
//! Appends newline-delimited, BLAKE3-checksummed [`JournalEntry`] records with
//! monotonic transaction IDs ([`Tx`]) and per-operation monotonic fencing
//! tokens, calling `sync_all()` on every append. Recovery replays all valid
//! entries and tolerates a single torn trailing line from a crash mid-write
//! while failing closed on mid-file corruption.

use crate::{FencedCheckpoint, StateError};
use serde::{Deserialize, Serialize};
use sqlx::{postgres::PgConnectOptions, PgPool, Row};
use std::{
    collections::BTreeMap,
    fs::{self, File, OpenOptions},
    io::{BufRead, BufReader, Write},
    path::{Path, PathBuf},
    time::Duration,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct Tx(pub u64);

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JournalEntry {
    pub tx: Tx,
    pub checkpoint: FencedCheckpoint,
    pub entry_checksum: String,
}

impl JournalEntry {
    pub fn new(tx: Tx, checkpoint: FencedCheckpoint) -> Self {
        let entry_checksum = Self::compute_checksum(tx, &checkpoint);
        Self {
            tx,
            checkpoint,
            entry_checksum,
        }
    }

    pub fn compute_checksum(tx: Tx, checkpoint: &FencedCheckpoint) -> String {
        let mut hasher = blake3::Hasher::new();
        hasher.update(b"AKG:STATE:JOURNAL:v1\0");
        hasher.update(&tx.0.to_le_bytes());
        hasher.update(checkpoint.checksum.as_bytes());
        hasher.update(checkpoint.operation_id.as_bytes());
        hasher.update(&checkpoint.fence.to_le_bytes());
        hasher.finalize().to_hex().to_string()
    }

    pub fn verify(&self) -> Result<(), StateError> {
        self.checkpoint.verify_checksum()?;
        let expected = Self::compute_checksum(self.tx, &self.checkpoint);
        if self.entry_checksum != expected {
            return Err(StateError::Corrupted(format!(
                "journal entry tx={} checksum mismatch",
                self.tx.0
            )));
        }
        Ok(())
    }
}

/// Durable append-only journal store backed by a WAL file.
#[derive(Debug, Clone)]
pub struct JournalStore {
    path: PathBuf,
}

impl JournalStore {
    /// Open or create a journal store. If `path` is a directory, uses
    /// `<path>/journal.wal`; otherwise treats `path` as the WAL file itself.
    pub fn open(path: impl AsRef<Path>) -> Result<Self, StateError> {
        let path = path.as_ref();
        let wal_path = if path.is_dir() {
            path.join("journal.wal")
        } else {
            if let Some(parent) = path.parent() {
                if !parent.as_os_str().is_empty() {
                    fs::create_dir_all(parent)?;
                }
            }
            path.to_path_buf()
        };
        if !wal_path.exists() {
            File::create(&wal_path)?.sync_all()?;
        }
        Ok(Self { path: wal_path })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Append a fenced checkpoint to the WAL, assigning the next monotonic [`Tx`]
    /// and rejecting stale fences.
    pub fn append(&self, checkpoint: &FencedCheckpoint) -> Result<Tx, StateError> {
        checkpoint.verify_checksum()?;
        let (latest_map, last_tx) = self.replay_internal()?;

        if let Some(existing) = latest_map.get(&checkpoint.operation_id) {
            if checkpoint.fence < existing.fence
                || (checkpoint.fence == existing.fence && checkpoint.step < existing.step)
            {
                return Err(StateError::StaleFence {
                    operation_id: checkpoint.operation_id.clone(),
                    existing_fence: existing.fence,
                    attempted_fence: checkpoint.fence,
                });
            }
        }

        let next_tx = Tx(last_tx.map_or(1, |t| t.0 + 1));
        let entry = JournalEntry::new(next_tx, checkpoint.clone());
        let mut line = serde_json::to_vec(&entry)?;
        line.push(b'\n');

        let mut file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.path)?;
        file.write_all(&line)?;
        file.sync_all()?;
        Ok(next_tx)
    }

    /// Replay the journal and return the latest recovered [`FencedCheckpoint`]
    /// for every operation.
    pub fn recover(&self) -> Result<Vec<FencedCheckpoint>, StateError> {
        let (latest_map, _) = self.replay_internal()?;
        Ok(latest_map.into_values().collect())
    }

    fn replay_internal(
        &self,
    ) -> Result<(BTreeMap<String, FencedCheckpoint>, Option<Tx>), StateError> {
        let file = File::open(&self.path)?;
        let reader = BufReader::new(file);
        let lines: Vec<String> = reader.lines().collect::<Result<_, _>>()?;
        let total = lines.len();

        let mut latest: BTreeMap<String, FencedCheckpoint> = BTreeMap::new();
        let mut last_tx: Option<Tx> = None;

        for (idx, line) in lines.iter().enumerate() {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            let entry: JournalEntry = match serde_json::from_str(trimmed) {
                Ok(e) => e,
                Err(err) => {
                    // Tolerate a single torn trailing line from an unclean crash,
                    // but fail closed on mid-file corruption.
                    if idx + 1 == total {
                        break;
                    }
                    return Err(StateError::Corrupted(format!(
                        "mid-journal corruption at line {}: {err}",
                        idx + 1
                    )));
                }
            };
            entry.verify()?;
            if let Some(prev) = last_tx {
                if entry.tx <= prev {
                    return Err(StateError::Corrupted(format!(
                        "non-monotonic journal tx {} after {}",
                        entry.tx.0, prev.0
                    )));
                }
            }
            if let Some(existing) = latest.get(&entry.checkpoint.operation_id) {
                if entry.checkpoint.fence < existing.fence {
                    return Err(StateError::Corrupted(format!(
                        "regressive fence in journal for {}",
                        entry.checkpoint.operation_id
                    )));
                }
            }
            last_tx = Some(entry.tx);
            latest.insert(entry.checkpoint.operation_id.clone(), entry.checkpoint);
        }

        Ok((latest, last_tx))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DispatchStatus {
    Uncertain,
    Completed,
    ReconciliationRequired,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FencedDispatchRecord {
    pub caller: String,
    pub operation_id: [u8; 32],
    pub binding_digest: [u8; 32],
    pub fence: Tx,
    pub status: DispatchStatus,
    pub has_receipt: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JournalResumeState {
    pub tenant_id: String,
    pub highest_fence: Tx,
    pub active: Vec<FencedDispatchRecord>,
    pub completed_operations: Vec<(String, [u8; 32])>,
}

impl JournalResumeState {
    /// Returns `true` if `(caller, operation_id)` is already `COMPLETED`,
    /// `UNCERTAIN`, or `RECONCILIATION_REQUIRED` and MUST NOT be re-executed
    /// blindly on worker recovery.
    pub fn should_skip_execution(&self, caller: &str, operation_id: &[u8; 32]) -> bool {
        self.active
            .iter()
            .any(|r| r.caller == caller && &r.operation_id == operation_id)
            || self
                .completed_operations
                .iter()
                .any(|(c, op)| c == caller && op == operation_id)
    }

    /// Returns active `UNCERTAIN` dispatches that require bounded upstream
    /// status probing or manual reconciliation.
    pub fn uncertain_dispatches(&self) -> impl Iterator<Item = &FencedDispatchRecord> {
        self.active
            .iter()
            .filter(|r| r.status == DispatchStatus::Uncertain)
    }
}

/// Read active fenced dispatch state for `tenant_id` from PostgreSQL under
/// least-privilege `arkhe_read` and FORCE RLS tenant scoping.
pub async fn load_fenced_journal_state(
    pool: &PgPool,
    tenant_id: &str,
) -> Result<JournalResumeState, String> {
    if tenant_id.trim().is_empty() {
        return Err("tenant_id is required for journal resume".into());
    }
    let mut tx = pool.begin().await.map_err(|e| e.to_string())?;
    sqlx::query("SET LOCAL ROLE arkhe_read")
        .execute(&mut *tx)
        .await
        .map_err(|e| e.to_string())?;
    sqlx::query("SELECT set_config('app.tenant_id', $1, true)")
        .bind(tenant_id)
        .execute(&mut *tx)
        .await
        .map_err(|e| e.to_string())?;

    let rows = sqlx::query(
        "SELECT
             d.requested_by AS caller,
             d.operation_id,
             a.admission_digest AS binding_digest,
             d.fence,
             d.state,
             (d.receipt IS NOT NULL) AS has_receipt,
             (e.operation_id IS NOT NULL) AS escalated
         FROM broker_daemon_dispatches d
         JOIN broker_admissions a
           ON a.tenant_id = d.tenant_id
          AND a.requested_by = d.requested_by
          AND a.operation_id = d.operation_id
         LEFT JOIN broker_reconciliation_escalations e
           ON e.tenant_id = d.tenant_id
          AND e.requested_by = d.requested_by
          AND e.operation_id = d.operation_id
         WHERE d.tenant_id = $1
         ORDER BY d.fence ASC, a.created_at ASC",
    )
    .bind(tenant_id)
    .fetch_all(&mut *tx)
    .await
    .map_err(|e| e.to_string())?;
    tx.commit().await.map_err(|e| e.to_string())?;

    let mut highest_fence = 0u64;
    let mut active = Vec::new();
    let mut completed_operations = Vec::new();

    for row in rows {
        let caller: String = row.try_get("caller").map_err(|e| e.to_string())?;
        let op_bytes: Vec<u8> = row.try_get("operation_id").map_err(|e| e.to_string())?;
        let binding_bytes: Vec<u8> = row.try_get("binding_digest").map_err(|e| e.to_string())?;
        let fence_raw: i64 = row.try_get("fence").map_err(|e| e.to_string())?;
        let state_raw: String = row.try_get("state").map_err(|e| e.to_string())?;
        let has_receipt: bool = row.try_get("has_receipt").map_err(|e| e.to_string())?;
        let escalated: bool = row.try_get("escalated").map_err(|e| e.to_string())?;

        let operation_id: [u8; 32] = op_bytes
            .try_into()
            .map_err(|_| "operation_id must be 32 bytes".to_string())?;
        let binding_digest: [u8; 32] = binding_bytes
            .try_into()
            .map_err(|_| "binding_digest must be 32 bytes".to_string())?;
        let fence = u64::try_from(fence_raw)
            .map_err(|_| format!("negative dispatch fence: {fence_raw}"))?;
        if fence > highest_fence {
            highest_fence = fence;
        }

        let mapped = if escalated {
            Some(DispatchStatus::ReconciliationRequired)
        } else {
            match state_raw.as_str() {
                "SUCCEEDED" => Some(DispatchStatus::Completed),
                "UNCERTAIN" | "LEASED" | "RUNNING" => Some(DispatchStatus::Uncertain),
                "DEAD" => Some(DispatchStatus::ReconciliationRequired),
                // READY / RETRY have not executed externally; FAILED is confirmed non-executed.
                "READY" | "RETRY" | "FAILED" => None,
                other => return Err(format!("unknown broker_daemon_dispatches state: {other}")),
            }
        };

        if let Some(status) = mapped {
            if status == DispatchStatus::Completed {
                completed_operations.push((caller, operation_id));
            } else {
                active.push(FencedDispatchRecord {
                    caller,
                    operation_id,
                    binding_digest,
                    fence: Tx(fence),
                    status,
                    has_receipt,
                });
            }
        }
    }

    Ok(JournalResumeState {
        tenant_id: tenant_id.to_string(),
        highest_fence: Tx(highest_fence),
        active,
        completed_operations,
    })
}

/// Retorna a configuração canônica de pool PostgreSQL do journal de retomada,
/// aplicando `statement_cache_capacity(0)` (compatível com PgBouncer em `poolMode: transaction`),
/// `max_connections(2)`, `acquire_timeout(5s)` e guarda fail-closed `ARKHE_ENV` vs `DATABASE_URL`
/// via `arkhe-sql-pool`.
pub fn journal_pool_config() -> arkhe_sql_pool::PgPoolConfig {
    arkhe_sql_pool::PgPoolConfig::from_env_or_defaults(2, Duration::from_secs(5))
        .with_statement_cache_capacity(0)
}

/// Constrói [`PgConnectOptions`] com `statement_cache_capacity(0)` para
/// compatibilidade com PgBouncer em `poolMode: transaction`, aplicando a guarda
/// *fail-closed* `ARKHE_ENV` vs `DATABASE_URL` para o ambiente informado.
pub fn pg_connect_options_for_env(
    env: arkhe_sql_pool::RuntimeDbEnv,
    url: &str,
) -> Result<PgConnectOptions, String> {
    journal_pool_config()
        .with_runtime_env(env)
        .connect_options(url)
        .map_err(|e| e.to_string())
}

/// Constrói [`PgConnectOptions`] validando fail-closed `ARKHE_ENV` vs `url` via `arkhe-sql-pool`
/// e aplicando `statement_cache_capacity(0)` para compatibilidade com PgBouncer em
/// `poolMode: transaction`.
pub fn pg_connect_options(url: &str) -> Result<PgConnectOptions, String> {
    pg_connect_options_for_env(arkhe_sql_pool::RuntimeDbEnv::from_env(), url)
}

pub async fn load_fenced_journal_state_from_url(
    url: &str,
    tenant_id: &str,
) -> Result<JournalResumeState, String> {
    let pool = journal_pool_config()
        .connect(url)
        .await
        .map_err(|e| e.to_string())?;
    let result = load_fenced_journal_state(&pool, tenant_id).await;
    pool.close().await;
    result
}

#[cfg(test)]
mod pgbouncer_pool_tests {
    use super::*;
    use arkhe_sql_pool::RuntimeDbEnv;

    #[test]
    fn journal_pg_connect_options_disables_statement_cache_for_pgbouncer() {
        let prod_opts = journal_pool_config()
            .with_runtime_env(RuntimeDbEnv::Production)
            .connect_options("postgres://arkhe:secret@arkhe-postgres-pooler-rw:6432/arkhe")
            .expect("PgConnectOptions válido em Production");
        assert!(
            format!("{prod_opts:?}").contains("statement_cache_capacity: 0"),
            "journal::pg_connect_options deve desabilitar statement_cache_capacity para PgBouncer, obtido: {prod_opts:?}"
        );

        let dev_opts = journal_pool_config()
            .with_runtime_env(RuntimeDbEnv::Development)
            .connect_options("postgres://arkhe:secret@127.0.0.1:6432/arkhe")
            .expect("PgConnectOptions válido em Development");
        assert!(
            format!("{dev_opts:?}").contains("statement_cache_capacity: 0"),
            "journal_pool_config em Development deve manter statement_cache_capacity: 0, obtido: {dev_opts:?}"
        );
    }

    #[test]
    fn journal_pg_connect_options_rejects_local_and_staging_urls_in_production() {
        let cfg = journal_pool_config().with_runtime_env(RuntimeDbEnv::Production);
        for url in [
            "postgres://arkhe:secret@127.0.0.1:6432/arkhe",
            "postgres://arkhe:secret@localhost:5432/arkhe",
            "postgres://arkhe:secret@pg-staging.arkhe.internal:5432/arkhe_staging",
            "postgres://arkhe_dev:secret@pg.arkhe.internal:5432/arkhe",
        ] {
            let err = cfg.connect_options(url).expect_err(&format!(
                "Production deve rejeitar fail-closed a URL: {url}"
            ));
            let msg = err.to_string();
            assert!(
                msg.contains("FAIL_CLOSED"),
                "erro deve indicar bloqueio FAIL_CLOSED para {url}, obtido: {msg}"
            );
        }

        // Quando ARKHE_ENV está ausente (padrão fail-closed = Production),
        // pg_connect_options também rejeita URL de staging.
        if std::env::var(arkhe_sql_pool::ENV_ARKHE_ENV).is_err() {
            let err = pg_connect_options("postgres://arkhe:secret@127.0.0.1:6432/arkhe")
                .expect_err("pg_connect_options deve rejeitar 127.0.0.1 sob padrão Production");
            assert!(
                err.contains("FAIL_CLOSED"),
                "erro esperado com FAIL_CLOSED, obtido: {err}"
            );
        }
    }

    #[test]
    fn journal_pg_connect_options_rejects_production_url_in_staging_and_development() {
        for env in [RuntimeDbEnv::Staging, RuntimeDbEnv::Development] {
            let err = journal_pool_config()
                .with_runtime_env(env)
                .connect_options("postgres://arkhe:secret@pg-prod.arkhe.internal:5432/arkhe_prod")
                .expect_err(&format!("{env} deve rejeitar URL produtiva fail-closed"));
            let msg = err.to_string();
            assert!(
                msg.contains("FAIL_CLOSED"),
                "erro esperado com FAIL_CLOSED em {env}, obtido: {msg}"
            );
        }
    }

    #[tokio::test]
    async fn load_fenced_journal_state_from_url_fails_closed_on_env_mismatch() {
        let env = RuntimeDbEnv::from_env();
        let mismatched_url = match env {
            RuntimeDbEnv::Production => {
                "postgres://arkhe:secret@pg-staging.arkhe.internal:5432/arkhe_staging"
            }
            RuntimeDbEnv::Staging | RuntimeDbEnv::Development => {
                "postgres://arkhe:secret@pg-prod.arkhe.internal:5432/arkhe_prod"
            }
        };
        let err = load_fenced_journal_state_from_url(mismatched_url, "tenant-fail-closed")
            .await
            .expect_err(
                "load_fenced_journal_state_from_url deve falhar fechado em mismatch de ambiente",
            );
        assert!(
            err.contains("FAIL_CLOSED"),
            "erro esperado com FAIL_CLOSED antes de conectar, obtido: {err}"
        );
    }

    #[test]
    fn pg_connect_options_for_env_rejects_staging_and_local_in_production() {
        let secret = "s3cr3t-prod-guard-token";
        let forbidden_urls = [
            format!("postgres://arkhe:{secret}@pg-staging.arkhe.internal:6432/arkhe"),
            format!("postgres://arkhe:{secret}@pg.arkhe.internal:6432/arkhe_homologacao"),
            format!("postgres://arkhe:{secret}@pg-preprod.arkhe.internal:6432/arkhe"),
            format!("postgres://arkhe:{secret}@localhost:6432/arkhe"),
            format!("postgres://arkhe:{secret}@127.0.0.1:6432/arkhe"),
        ];

        for url in &forbidden_urls {
            let err = pg_connect_options_for_env(RuntimeDbEnv::Production, url).expect_err(
                &format!("Production deve rejeitar fail-closed a URL não produtiva: {url}"),
            );
            assert!(
                err.contains("FAIL_CLOSED:"),
                "erro deve indicar bloqueio FAIL_CLOSED, obtido: {err}"
            );
            assert!(
                !err.contains(secret),
                "mensagem de erro não pode vazar senha da DATABASE_URL: {err}"
            );
        }
    }

    #[test]
    fn pg_connect_options_for_env_rejects_production_in_staging() {
        let secret = "s3cr3t-staging-guard-token";
        let prod_urls = [
            format!("postgres://arkhe:{secret}@pg-prod.arkhe.internal:6432/arkhe"),
            format!("postgres://arkhe:{secret}@pg.arkhe.internal:6432/arkhe_production"),
            format!("postgres://arkhe_prod:{secret}@pg-staging.arkhe.internal:6432/arkhe_staging"),
        ];

        for env in [RuntimeDbEnv::Staging, RuntimeDbEnv::Development] {
            for url in &prod_urls {
                let err = pg_connect_options_for_env(env, url).expect_err(&format!(
                    "{env} deve rejeitar fail-closed a URL produtiva: {url}"
                ));
                assert!(
                    err.contains("FAIL_CLOSED:"),
                    "erro em {env} deve indicar bloqueio FAIL_CLOSED, obtido: {err}"
                );
                assert!(
                    !err.contains(secret),
                    "mensagem de erro em {env} não pode vazar senha da DATABASE_URL: {err}"
                );
            }
        }
    }

    #[test]
    fn pg_connect_options_for_env_preserves_statement_cache_zero_for_valid_urls() {
        let cases = [
            (
                RuntimeDbEnv::Production,
                "postgres://arkhe:secret@arkhe-postgres-pooler-rw:6432/arkhe",
            ),
            (
                RuntimeDbEnv::Staging,
                "postgres://arkhe:secret@pg-staging.arkhe.internal:6432/arkhe_staging",
            ),
            (
                RuntimeDbEnv::Development,
                "postgres://arkhe_dev:secret@127.0.0.1:6432/arkhe_test",
            ),
        ];

        for (env, url) in cases {
            let opts = pg_connect_options_for_env(env, url)
                .unwrap_or_else(|e| panic!("URL válida em {env} deveria ser aceita: {e}"));
            assert!(
                format!("{opts:?}").contains("statement_cache_capacity: 0"),
                "pg_connect_options_for_env({env:?}) deve preservar statement_cache_capacity: 0, obtido: {opts:?}"
            );
        }
    }
}
