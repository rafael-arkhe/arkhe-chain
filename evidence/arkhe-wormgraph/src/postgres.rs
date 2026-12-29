//! Persistent, tenant-scoped implementation. Callers own evidence admission;
//! this store does not convert untrusted input into verified evidence.
use crate::episodic::{AnchoredReceiptRecord, EpisodicReceiptQuery, EpisodicReceiptReader};
#[cfg(feature = "evm-anchor")]
use crate::evm_anchor::{EvmAnchorSubmission, EvmCheckpointAnchor};
use crate::regenerate::{
    advance_peaks, anchor_checkpoint, AnchoredCheckpoint, CheckpointAnchor, CheckpointBinding,
    MmrSnapshot, OrderedRecordSource, SequencedRecord, SourceError, DEFAULT_STREAM_ID,
};
use arkhe_core::{
    evidence::{EvidenceCommitter, EvidenceEnvelope, EvidenceReader, WorkEvidenceCommitter},
    work::WorkIntent,
    worker::WorkerExecutionRecord,
    CanonicalEncode, Digest32,
};
use async_trait::async_trait;
use sqlx::{postgres::PgRow, PgPool, Postgres, Row, Transaction};
use std::collections::{HashMap, HashSet};

pub const MAX_COHORT_RESOLUTIONS: usize = 100_000;

pub mod calibration;
pub mod memo;
pub mod replica;

pub struct PgWormGraph {
    pool: PgPool,
    tenant: String,
    stream_id: String,
    writer_epoch: Option<u64>,
    calibration_full_scans: std::sync::atomic::AtomicU64,
    calibration_delta_rows_loaded: std::sync::atomic::AtomicU64,
}
impl PgWormGraph {
    /// Configuração canônica do pool de runtime compatível com PgBouncer (`poolMode: transaction`).
    pub fn pool_config() -> arkhe_sql::pool::PgPoolConfig {
        arkhe_sql::pool::PgPoolConfig::from_env_or_defaults(5, std::time::Duration::from_secs(5))
    }

    /// Configuração canônica do pool lazy offline compatível com PgBouncer (`poolMode: transaction`).
    pub fn lazy_pool_config() -> arkhe_sql::pool::PgPoolConfig {
        arkhe_sql::pool::PgPoolConfig::from_env_or_defaults(
            1,
            std::time::Duration::from_millis(100),
        )
    }

    /// Configuração canônica do pool de migração compatível com PgBouncer (`poolMode: transaction`).
    pub fn migrate_pool_config() -> arkhe_sql::pool::PgPoolConfig {
        arkhe_sql::pool::PgPoolConfig::from_env(1)
    }

    /// Deployment-only entry point. Runtime requests never run migrations.
    pub async fn migrate(url: &str) -> Result<(), String> {
        let pool = Self::migrate_pool_config()
            .connect(url)
            .await
            .map_err(|e| e.to_string())?;
        sqlx::migrate!("../../storage/sql/migrations")
            .run(&pool)
            .await
            .map_err(|e| {
                // Pre-flight checks put the actionable list in DETAIL and HINT.
                let db = match &e {
                    sqlx::migrate::MigrateError::Execute(sqlx::Error::Database(db))
                    | sqlx::migrate::MigrateError::ExecuteMigration(sqlx::Error::Database(db), _) => {
                        db.try_downcast_ref::<sqlx::postgres::PgDatabaseError>()
                    }
                    _ => None,
                };
                match db {
                    Some(pg) => format!(
                        "{e}\nDETAIL: {}\nHINT: {}",
                        pg.detail().unwrap_or("-"),
                        pg.hint().unwrap_or("-")
                    ),
                    None => e.to_string(),
                }
            })?;
        pool.close().await;
        Ok(())
    }
    pub async fn connect(url: &str, tenant: &str) -> Result<Self, String> {
        Self::connect_with_stream(url, tenant, DEFAULT_STREAM_ID).await
    }

    /// Constrói um `PgWormGraph` com pool preguiçoso sem conectar ao banco.
    /// Destinado apenas a testes unitários offline de roteamento HTTP.
    #[doc(hidden)]
    pub fn connect_lazy_unverified(url: &str, tenant: &str) -> Result<Self, String> {
        if tenant.trim().is_empty() {
            return Err("tenant is required".into());
        }
        let pool = Self::lazy_pool_config()
            .connect_lazy(url)
            .map_err(|e| e.to_string())?;
        Ok(Self {
            pool,
            tenant: tenant.into(),
            stream_id: DEFAULT_STREAM_ID.into(),
            writer_epoch: None,
            calibration_full_scans: std::sync::atomic::AtomicU64::new(0),
            calibration_delta_rows_loaded: std::sync::atomic::AtomicU64::new(0),
        })
    }

    pub async fn connect_with_stream(
        url: &str,
        tenant: &str,
        stream_id: &str,
    ) -> Result<Self, String> {
        if tenant.trim().is_empty() {
            return Err("tenant is required".into());
        }
        if stream_id.trim().is_empty() {
            return Err("stream is required".into());
        }
        let pool = Self::pool_config()
            .connect(url)
            .await
            .map_err(|e| e.to_string())?;
        let privileged: bool = sqlx::query_scalar(
            "SELECT rolsuper OR rolbypassrls OR rolcreaterole OR rolcreatedb FROM pg_roles WHERE rolname = current_user"
        ).fetch_one(&pool).await.map_err(|e| e.to_string())?;
        if privileged {
            return Err(
                "runtime database role must not have administrative or RLS-bypass privileges"
                    .into(),
            );
        }
        let graph = Self {
            pool,
            tenant: tenant.into(),
            stream_id: stream_id.into(),
            writer_epoch: match std::env::var("ARKHE_WRITER_EPOCH") {
                Ok(value) => {
                    let epoch: u64 = value.parse().map_err(|_| "invalid ARKHE_WRITER_EPOCH")?;
                    if epoch == 0 || epoch > i64::MAX as u64 {
                        return Err("invalid ARKHE_WRITER_EPOCH".into());
                    }
                    Some(epoch)
                }
                Err(std::env::VarError::NotPresent) => None,
                Err(_) => return Err("invalid ARKHE_WRITER_EPOCH encoding".into()),
            },
            calibration_full_scans: std::sync::atomic::AtomicU64::new(0),
            calibration_delta_rows_loaded: std::sync::atomic::AtomicU64::new(0),
        };
        // Check role memberships, schema availability, and tenant context before serving.
        for role in ["arkhe_append", "arkhe_read"] {
            let mut tx = graph.begin(role).await?;
            sqlx::query("SELECT record_hash FROM wormgraph_records LIMIT 0")
                .execute(&mut *tx)
                .await
                .map_err(|e| e.to_string())?;
            tx.commit().await.map_err(|e| e.to_string())?;
        }
        Ok(graph)
    }
    /// Opt-in writer identity. SQL additionally binds the database session login
    /// to the fence owner, so claiming another epoch alone cannot impersonate it.
    pub async fn connect_fenced(
        url: &str,
        tenant: &str,
        stream: &str,
        epoch: u64,
    ) -> Result<Self, String> {
        if epoch == 0 || epoch > i64::MAX as u64 {
            return Err("invalid writer epoch".into());
        }
        let mut graph = Self::connect_with_stream(url, tenant, stream).await?;
        graph.writer_epoch = Some(epoch);
        Ok(graph)
    }
    async fn begin(&self, role: &str) -> Result<Transaction<'_, Postgres>, String> {
        let mut tx = self.pool.begin().await.map_err(|e| e.to_string())?;
        let stmt = match role {
            "arkhe_append" => "SET LOCAL ROLE arkhe_append",
            "arkhe_read" => "SET LOCAL ROLE arkhe_read",
            _ => return Err("invalid storage role".into()),
        };
        sqlx::query(stmt)
            .execute(&mut *tx)
            .await
            .map_err(|e| e.to_string())?;
        arkhe_sql::tenant::set_tenant(&mut tx, &self.tenant)
            .await
            .map_err(|e| e.to_string())?;
        if role == "arkhe_append" {
            sqlx::query("SELECT set_config('arkhe.writer_epoch', $1, true)")
                .bind(self.writer_epoch.map(|v| v.to_string()).unwrap_or_default())
                .execute(&mut *tx)
                .await
                .map_err(|e| e.to_string())?;
        }
        Ok(tx)
    }
    pub async fn health(&self) -> Result<(), String> {
        let mut tx = self.begin("arkhe_read").await?;
        sqlx::query("SELECT record_hash FROM wormgraph_records LIMIT 0")
            .execute(&mut *tx)
            .await
            .map_err(|e| e.to_string())?;
        tx.commit().await.map_err(|e| e.to_string())
    }

    pub fn tenant(&self) -> &str {
        &self.tenant
    }

    pub async fn load_checkpoint(
        &self,
        stream_id: &str,
        leaf_count: u64,
    ) -> Result<Option<CheckpointBinding>, String> {
        if stream_id != self.stream_id {
            return Err("checkpoint stream does not match configured stream".into());
        }
        let leaf_count = i64::try_from(leaf_count)
            .map_err(|_| "checkpoint leaf_count exceeds bigint".to_string())?;
        let mut tx = self.begin("arkhe_read").await?;
        let row = sqlx::query(
            "SELECT leaf_count, mmr_size, mmr_root, peaks, profile_digest, covered_up_to_hash
             FROM mmr_checkpoints
             WHERE tenant_id=$1 AND stream_id=$2 AND leaf_count=$3",
        )
        .bind(&self.tenant)
        .bind(stream_id)
        .bind(leaf_count)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| e.to_string())?;
        tx.commit().await.map_err(|e| e.to_string())?;

        row.map(|row| checkpoint_from_row(&row, &self.tenant, stream_id))
            .transpose()
    }

    pub async fn load_latest_checkpoint(
        &self,
        stream_id: &str,
    ) -> Result<Option<CheckpointBinding>, String> {
        if stream_id != self.stream_id {
            return Err("checkpoint stream does not match configured stream".into());
        }
        let mut tx = self.begin("arkhe_read").await?;
        let row = sqlx::query(
            "SELECT leaf_count, mmr_size, mmr_root, peaks, profile_digest, covered_up_to_hash
             FROM mmr_checkpoints
             WHERE tenant_id=$1 AND stream_id=$2
             ORDER BY leaf_count DESC
             LIMIT 1",
        )
        .bind(&self.tenant)
        .bind(stream_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| e.to_string())?;
        tx.commit().await.map_err(|e| e.to_string())?;

        row.map(|row| checkpoint_from_row(&row, &self.tenant, stream_id))
            .transpose()
    }

    pub async fn load_anchored_checkpoint<A: CheckpointAnchor + ?Sized>(
        &self,
        stream_id: &str,
        leaf_count: u64,
        anchor: &A,
    ) -> Result<AnchoredCheckpoint, String> {
        let checkpoint = self
            .load_checkpoint(stream_id, leaf_count)
            .await?
            .ok_or_else(|| "checkpoint not found".to_string())?;
        anchor_checkpoint(checkpoint, anchor)
            .await
            .map_err(|error| error.0)
    }

    pub async fn load_latest_anchored_checkpoint<A: CheckpointAnchor + ?Sized>(
        &self,
        stream_id: &str,
        anchor: &A,
    ) -> Result<AnchoredCheckpoint, String> {
        let checkpoint = self
            .load_latest_checkpoint(stream_id)
            .await?
            .ok_or_else(|| "checkpoint not found".to_string())?;
        anchor_checkpoint(checkpoint, anchor)
            .await
            .map_err(|error| error.0)
    }

    pub async fn canonical_object(
        &self,
        kind: &str,
        digest: Digest32,
    ) -> Result<Option<Vec<u8>>, String> {
        let mut tx = self.begin("arkhe_read").await?;
        let result = sqlx::query_scalar("SELECT canonical_bytes FROM work_objects WHERE tenant_id=$1 AND object_type=$2 AND object_digest=$3")
            .bind(&self.tenant).bind(kind).bind(digest.0.to_vec())
            .fetch_optional(&mut *tx).await.map_err(|e| e.to_string())?;
        tx.commit().await.map_err(|e| e.to_string())?;
        Ok(result)
    }
    async fn persist_checkpoint_in_tx(
        &self,
        tx: &mut Transaction<'_, Postgres>,
        snapshot: &MmrSnapshot,
        covered_up_to: Digest32,
    ) -> Result<(), String> {
        let profile = hex::decode(arkhe_mmr::PROFILE_DIGEST_HEX).map_err(|e| e.to_string())?;
        let peaks: Vec<Vec<u8>> = snapshot.peaks.iter().map(|p| p.0.to_vec()).collect();
        let covered = covered_up_to.0.to_vec();
        let res = sqlx::query(
            "INSERT INTO mmr_checkpoints(\
                tenant_id,stream_id,leaf_count,mmr_size,mmr_root,peaks,profile_digest,covered_up_to_hash\
             ) VALUES($1,$2,$3,$4,$5,$6,$7,$8) \
             ON CONFLICT(tenant_id,stream_id,leaf_count) DO NOTHING",
        )
        .bind(&self.tenant)
        .bind(&self.stream_id)
        .bind(snapshot.leaf_count as i64)
        .bind(snapshot.mmr_size as i64)
        .bind(snapshot.root.0.to_vec())
        .bind(&peaks)
        .bind(&profile)
        .bind(&covered)
        .execute(&mut **tx)
        .await
        .map_err(|e| e.to_string())?;

        if res.rows_affected() == 0 {
            let row = sqlx::query(
                "SELECT mmr_root,peaks,profile_digest,covered_up_to_hash,mmr_size \
                 FROM mmr_checkpoints \
                 WHERE tenant_id=$1 AND stream_id=$2 AND leaf_count=$3",
            )
            .bind(&self.tenant)
            .bind(&self.stream_id)
            .bind(snapshot.leaf_count as i64)
            .fetch_one(&mut **tx)
            .await
            .map_err(|e| e.to_string())?;
            if row
                .try_get::<Vec<u8>, _>("mmr_root")
                .map_err(|e| e.to_string())?
                != snapshot.root.0
                || row
                    .try_get::<Vec<Vec<u8>>, _>("peaks")
                    .map_err(|e| e.to_string())?
                    != peaks
                || row
                    .try_get::<Vec<u8>, _>("profile_digest")
                    .map_err(|e| e.to_string())?
                    != profile
                || row
                    .try_get::<Vec<u8>, _>("covered_up_to_hash")
                    .map_err(|e| e.to_string())?
                    != covered
                || row
                    .try_get::<i64, _>("mmr_size")
                    .map_err(|e| e.to_string())?
                    != snapshot.mmr_size as i64
            {
                return Err("conflicting graph checkpoint".into());
            }
        }
        Ok(())
    }

    /// Advance the tenant's persisted MMR peaks by the newly committed `record_hash`
    /// in `O(log N)` time inside the caller's transaction (which must already hold
    /// the tenant WormGraph advisory lock).
    ///
    /// - Steady state: 1 indexed lookup + 1 `advance_peaks` + 1 checkpoint insert.
    /// - Idempotent replay (`rec_seq <= cp_seq`): returns existing checkpoint snapshot
    ///   without mutating `mmr_checkpoints`.
    /// - Legacy pre-migration tenant with uncheckpointed rows: bounded incremental
    ///   catch-up over only the uncheckpointed tail (capped at 1,000,000 leaves).
    pub(crate) async fn advance_checkpoint_in_tx(
        &self,
        tx: &mut Transaction<'_, Postgres>,
        record_hash: Digest32,
    ) -> Result<MmrSnapshot, String> {
        const MAX_CHECKPOINT_LEAVES: u64 = 1_000_000;

        let state = sqlx::query(
            "WITH cp AS (
                 SELECT leaf_count, mmr_size, mmr_root, peaks, profile_digest, covered_up_to_hash
                 FROM mmr_checkpoints
                 WHERE tenant_id = $1 AND stream_id = $2
                 ORDER BY leaf_count DESC
                 LIMIT 1
             ),
             cp_rec AS (
                 SELECT r.append_sequence AS cp_seq
                 FROM cp
                 JOIN wormgraph_records r
                   ON r.tenant_id = $1 AND r.record_hash = cp.covered_up_to_hash
             ),
             cur_rec AS (
                 SELECT append_sequence AS rec_seq
                 FROM wormgraph_records
                 WHERE tenant_id = $1 AND record_hash = $3
             )
             SELECT
                 cp.leaf_count,
                 cp.mmr_size,
                 cp.mmr_root,
                 cp.peaks,
                 cp.profile_digest,
                 cp.covered_up_to_hash,
                 cp_rec.cp_seq,
                 cur_rec.rec_seq,
                 (SELECT r.append_sequence
                  FROM wormgraph_records r
                  WHERE r.tenant_id = $1
                    AND r.append_sequence < cur_rec.rec_seq
                  ORDER BY r.append_sequence DESC
                  LIMIT 1) AS prev_seq,
                 (SELECT r.append_sequence
                  FROM wormgraph_records r
                  WHERE r.tenant_id = $1
                  ORDER BY r.append_sequence DESC
                  LIMIT 1) AS max_seq
             FROM cur_rec
             LEFT JOIN cp ON TRUE
             LEFT JOIN cp_rec ON TRUE",
        )
        .bind(&self.tenant)
        .bind(&self.stream_id)
        .bind(record_hash.0.as_slice())
        .fetch_optional(&mut **tx)
        .await
        .map_err(|e| e.to_string())?
        .ok_or_else(|| "committed envelope missing from wormgraph_records".to_string())?;

        let cp_leaf_count: Option<i64> = state.try_get("leaf_count").map_err(|e| e.to_string())?;
        let cp_seq: Option<i64> = state.try_get("cp_seq").map_err(|e| e.to_string())?;
        let rec_seq: i64 = state.try_get("rec_seq").map_err(|e| e.to_string())?;
        let prev_seq: Option<i64> = state.try_get("prev_seq").map_err(|e| e.to_string())?;
        let max_seq: i64 = state.try_get("max_seq").map_err(|e| e.to_string())?;

        let (prev_leaf_count, prev_peaks, existing_snapshot) = if let Some(lc) = cp_leaf_count {
            let mmr_size: i64 = state.try_get("mmr_size").map_err(|e| e.to_string())?;
            let root: Vec<u8> = state.try_get("mmr_root").map_err(|e| e.to_string())?;
            let raw_peaks: Vec<Vec<u8>> = state.try_get("peaks").map_err(|e| e.to_string())?;
            let profile_digest: Vec<u8> =
                state.try_get("profile_digest").map_err(|e| e.to_string())?;
            let covered_up_to: Vec<u8> = state
                .try_get("covered_up_to_hash")
                .map_err(|e| e.to_string())?;
            let binding = CheckpointBinding {
                tenant_id: self.tenant.clone(),
                stream_id: self.stream_id.clone(),
                leaf_count: non_negative_u64(lc, "leaf_count")?,
                mmr_size: non_negative_u64(mmr_size, "mmr_size")?,
                root: digest_from_bytes(&root, "mmr_root")?,
                peaks: raw_peaks
                    .iter()
                    .map(|p| digest_from_bytes(p, "peaks"))
                    .collect::<Result<Vec<_>, _>>()?,
                profile_digest: digest_from_bytes(&profile_digest, "profile_digest")?,
                covered_up_to: digest_from_bytes(&covered_up_to, "covered_up_to_hash")?,
            };
            binding
                .validate()
                .map_err(|reason| format!("invalid checkpoint: {reason:?}"))?;
            let snap = MmrSnapshot {
                leaf_count: binding.leaf_count,
                mmr_size: binding.mmr_size,
                root: binding.root,
                peaks: binding.peaks.clone(),
            };
            (binding.leaf_count, binding.peaks, Some(snap))
        } else {
            (0u64, Vec::new(), None)
        };

        // Fast path 1: idempotent replay of an already-checkpointed record.
        if let (Some(cp_s), Some(snap)) = (cp_seq, existing_snapshot.as_ref()) {
            if rec_seq <= cp_s && max_seq <= cp_s {
                return Ok(snap.clone());
            }
        }

        // Fast path 2: steady-state delta of exactly one newly appended leaf.
        if prev_seq == cp_seq && rec_seq == max_seq && (cp_leaf_count.is_none() || cp_seq.is_some())
        {
            let snapshot = advance_peaks(prev_leaf_count, &prev_peaks, record_hash)
                .map_err(|e| format!("checkpoint advance failed: {e:?}"))?;
            self.persist_checkpoint_in_tx(tx, &snapshot, record_hash)
                .await?;
            return Ok(snapshot);
        }

        // Bounded legacy catch-up fallback for pre-migration tenants with uncheckpointed rows.
        if prev_leaf_count >= MAX_CHECKPOINT_LEAVES {
            return Err("graph checkpoint limit exceeded".into());
        }
        let remaining_limit = (MAX_CHECKPOINT_LEAVES - prev_leaf_count + 1) as i64;
        let tail_rows: Vec<Vec<u8>> = sqlx::query_scalar(
            "SELECT record_hash
             FROM wormgraph_records
             WHERE tenant_id = $1
               AND ($2::bigint IS NULL OR append_sequence > $2)
             ORDER BY append_sequence ASC
             LIMIT $3",
        )
        .bind(&self.tenant)
        .bind(cp_seq)
        .bind(remaining_limit)
        .fetch_all(&mut **tx)
        .await
        .map_err(|e| e.to_string())?;

        if tail_rows.is_empty() {
            return existing_snapshot.ok_or_else(|| "missing checkpoint coverage".to_string());
        }
        if prev_leaf_count + tail_rows.len() as u64 > MAX_CHECKPOINT_LEAVES {
            return Err("graph checkpoint limit exceeded".into());
        }

        let mut cur_leaf_count = prev_leaf_count;
        let mut cur_peaks = prev_peaks;
        let mut last_snapshot: Option<MmrSnapshot> = None;
        let mut prev_snapshot: Option<(MmrSnapshot, Digest32)> = None;
        let mut last_hash = record_hash;
        let tail_len = tail_rows.len();

        for (idx, raw) in tail_rows.into_iter().enumerate() {
            let h = digest_from_bytes(&raw, "record_hash")?;
            let snap = advance_peaks(cur_leaf_count, &cur_peaks, h)
                .map_err(|e| format!("checkpoint advance failed: {e:?}"))?;
            cur_leaf_count = snap.leaf_count;
            cur_peaks = snap.peaks.clone();
            if tail_len >= 2 && idx + 2 == tail_len {
                prev_snapshot = Some((snap.clone(), h));
            }
            last_hash = h;
            last_snapshot = Some(snap);
        }

        if let Some((penultimate, pen_hash)) = prev_snapshot {
            self.persist_checkpoint_in_tx(tx, &penultimate, pen_hash)
                .await?;
        }
        let tip = last_snapshot.ok_or_else(|| "missing checkpoint coverage".to_string())?;
        self.persist_checkpoint_in_tx(tx, &tip, last_hash).await?;
        Ok(tip)
    }

    async fn insert_envelope(
        &self,
        tx: &mut Transaction<'_, Postgres>,
        evidence: &EvidenceEnvelope,
    ) -> Result<MmrSnapshot, String> {
        let json = serde_json::to_value(evidence).map_err(|e| e.to_string())?;
        let parents = digest_slices(&evidence.causal_parents);
        sqlx::query("SELECT public.arkhe_wormgraph_commit_envelope($1, $2, $3, $4)")
            .bind(&self.tenant)
            .bind(evidence.record_hash.0.as_slice())
            .bind(&json)
            .bind(&parents)
            .execute(&mut **tx)
            .await
            .map_err(map_commit_error)?;
        self.advance_checkpoint_in_tx(tx, evidence.record_hash)
            .await
    }
    /// Only a trusted admission verifier may call this after provenance checks.
    /// Canonical WER and envelope commit atomically and idempotently.
    pub async fn commit_verified_worker(
        &self,
        worker: &WorkerExecutionRecord,
    ) -> Result<Digest32, String> {
        let hash = worker.digest();
        let evidence = EvidenceEnvelope {
            record_hash: hash,
            kind: "WorkerExecutionRecord".into(),
            subject: worker.input_digest,
            payload_digest: hash,
            policy_digest: None,
            causal_parents: worker.evidence_refs.clone(),
        };
        let worker_bytes = worker.canonical_bytes();
        let worker_digest = worker.object_digest();
        let json = serde_json::to_value(&evidence).map_err(|e| e.to_string())?;
        let parents = digest_slices(&evidence.causal_parents);
        let mut tx = self.begin("arkhe_append").await?;
        sqlx::query("SELECT public.arkhe_wormgraph_commit_verified_worker($1, $2, $3, $4, $5, $6)")
            .bind(&self.tenant)
            .bind(worker_digest.0.as_slice())
            .bind(&worker_bytes)
            .bind(evidence.record_hash.0.as_slice())
            .bind(&json)
            .bind(&parents)
            .execute(&mut *tx)
            .await
            .map_err(map_commit_error)?;
        self.advance_checkpoint_in_tx(&mut tx, evidence.record_hash)
            .await?;
        tx.commit().await.map_err(|e| e.to_string())?;
        Ok(hash)
    }
    /// Commit a protected-intent authorization after `ContainmentGate::authorize_admitted`
    /// or `authorize_routed_admitted` succeeds. The referenced analysis/review
    /// records must already be admitted in `wormgraph_records`.
    pub async fn commit_protected_work(
        &self,
        intent: &WorkIntent,
        evidence: EvidenceEnvelope,
    ) -> Result<Digest32, String> {
        if evidence.kind != "work-authorization"
            || evidence.subject != intent.digest()
            || evidence.policy_digest.is_none()
            || evidence.causal_parents.is_empty()
        {
            return Err("inconsistent protected work admission".into());
        }
        let context_refs = digest_slices(&intent.context_refs);
        let intent_bytes = intent.canonical_bytes();
        let intent_digest = intent.object_digest();
        let json = serde_json::to_value(&evidence).map_err(|e| e.to_string())?;
        let causal_parents = digest_slices(&evidence.causal_parents);
        let mut tx = self.begin("arkhe_append").await?;
        sqlx::query(
            "SELECT public.arkhe_wormgraph_commit_protected_work($1, $2, $3, $4, $5, $6, $7)",
        )
        .bind(&self.tenant)
        .bind(&context_refs)
        .bind(intent_digest.0.as_slice())
        .bind(&intent_bytes)
        .bind(evidence.record_hash.0.as_slice())
        .bind(&json)
        .bind(&causal_parents)
        .execute(&mut *tx)
        .await
        .map_err(map_commit_error)?;
        self.advance_checkpoint_in_tx(&mut tx, evidence.record_hash)
            .await?;
        tx.commit().await.map_err(|e| e.to_string())?;
        Ok(evidence.record_hash)
    }
    /// Store an untrusted authenticated policy request JSON bound to a worker digest
    /// for later cryptographic verification by `ContainmentGate`.
    pub async fn commit_authenticated_policy_request(
        &self,
        worker_digest: Digest32,
        request_json: &[u8],
    ) -> Result<(), String> {
        let mut tx = self.begin("arkhe_append").await?;
        sqlx::query(
            "SELECT public.arkhe_wormgraph_commit_authenticated_policy_request($1, $2, $3)",
        )
        .bind(&self.tenant)
        .bind(worker_digest.0.as_slice())
        .bind(request_json)
        .execute(&mut *tx)
        .await
        .map_err(map_commit_error)?;
        tx.commit().await.map_err(|e| e.to_string())
    }
    /// Admit a formal proof bound to an already-admitted worker record and its input.
    pub async fn commit_formal_proof(
        &self,
        worker: &WorkerExecutionRecord,
        policy_digest: Digest32,
        proof: &arkhe_core::formal_proof::ProofCarryingOutput,
    ) -> Result<Digest32, String> {
        let digest = proof.digest();
        let bytes = serde_json::to_vec(proof).map_err(|e| e.to_string())?;
        let worker_digest = worker.digest();
        let evidence = EvidenceEnvelope {
            record_hash: digest,
            kind: "FormalProof".into(),
            subject: worker_digest,
            payload_digest: digest,
            policy_digest: Some(policy_digest),
            causal_parents: vec![worker_digest, worker.input_digest],
        };
        let json = serde_json::to_value(&evidence).map_err(|e| e.to_string())?;
        let causal_parents = digest_slices(&evidence.causal_parents);
        let mut tx = self.begin("arkhe_append").await?;
        sqlx::query("SELECT public.arkhe_wormgraph_commit_formal_proof($1, $2, $3, $4, $5, $6)")
            .bind(&self.tenant)
            .bind(worker_digest.0.as_slice())
            .bind(&bytes)
            .bind(evidence.record_hash.0.as_slice())
            .bind(&json)
            .bind(&causal_parents)
            .execute(&mut *tx)
            .await
            .map_err(map_commit_error)?;
        self.advance_checkpoint_in_tx(&mut tx, evidence.record_hash)
            .await?;
        tx.commit().await.map_err(|e| e.to_string())?;
        Ok(digest)
    }

    /// Read-only cohort query using the `arkhe_read` role (enforcing RLS and
    /// tenant binding via `arkhe_sql::tenant::set_tenant`). Loads tenant-scoped
    /// prediction envelopes (`subject == cohort`) followed by their matching
    /// outcome envelopes (`subject == prediction.record_hash`), bounded by
    /// `MAX_COHORT_RESOLUTIONS` (`100_000` samples).
    pub async fn load_cohort_envelopes(
        &self,
        cohort: Digest32,
        prediction_kind: &str,
        outcome_kind: &str,
        max_samples: usize,
    ) -> Result<Vec<EvidenceEnvelope>, String> {
        if cohort == Digest32::ZERO {
            return Err("cohort digest must be non-zero".into());
        }
        if prediction_kind.trim().is_empty() || outcome_kind.trim().is_empty() {
            return Err("prediction_kind and outcome_kind are required".into());
        }
        if max_samples == 0 || max_samples > MAX_COHORT_RESOLUTIONS {
            return Err("cohort sample limit out of bounds".into());
        }
        let limit = i64::try_from(max_samples)
            .map_err(|_| "cohort sample limit exceeds bigint".to_string())?
            + 1;
        let cohort_json = serde_json::to_value(cohort).map_err(|e| e.to_string())?;

        let mut tx = self.begin("arkhe_read").await?;
        let prediction_rows = sqlx::query(
            "SELECT record_hash, envelope
             FROM wormgraph_records
             WHERE tenant_id = $1
               AND envelope->>'kind' = $2
               AND envelope->'subject' = $3
             ORDER BY append_sequence ASC
             LIMIT $4",
        )
        .bind(&self.tenant)
        .bind(prediction_kind)
        .bind(&cohort_json)
        .bind(limit)
        .fetch_all(&mut *tx)
        .await
        .map_err(|e| e.to_string())?;

        if prediction_rows.len() > max_samples {
            return Err("cohort prediction count exceeds MAX_RESOLUTIONS bound".into());
        }

        let mut envelopes = Vec::with_capacity(prediction_rows.len() * 2);
        let mut prediction_subjects = Vec::with_capacity(prediction_rows.len());
        for row in prediction_rows {
            let envelope = envelope_from_row(&row)?;
            prediction_subjects
                .push(serde_json::to_value(envelope.record_hash).map_err(|e| e.to_string())?);
            envelopes.push(envelope);
        }

        if prediction_subjects.is_empty() {
            tx.commit().await.map_err(|e| e.to_string())?;
            return Ok(envelopes);
        }

        let outcome_rows = sqlx::query(
            "SELECT record_hash, envelope
             FROM wormgraph_records
             WHERE tenant_id = $1
               AND envelope->>'kind' = $2
               AND envelope->'subject' = ANY($3)
             ORDER BY append_sequence ASC
             LIMIT $4",
        )
        .bind(&self.tenant)
        .bind(outcome_kind)
        .bind(&prediction_subjects)
        .bind(limit)
        .fetch_all(&mut *tx)
        .await
        .map_err(|e| e.to_string())?;

        if outcome_rows.len() > max_samples {
            return Err("cohort outcome count exceeds MAX_RESOLUTIONS bound".into());
        }

        for row in outcome_rows {
            envelopes.push(envelope_from_row(&row)?);
        }

        tx.commit().await.map_err(|e| e.to_string())?;
        Ok(envelopes)
    }

    /// Batch-read canonical objects of a single type for the active tenant
    /// using the `arkhe_read` role.
    pub async fn load_canonical_objects(
        &self,
        object_type: &str,
        digests: &[Digest32],
    ) -> Result<HashMap<Digest32, Vec<u8>>, String> {
        if digests.is_empty() {
            return Ok(HashMap::new());
        }
        if digests.len() > MAX_COHORT_RESOLUTIONS {
            return Err("canonical object batch exceeds MAX_RESOLUTIONS bound".into());
        }
        let slices = digest_slices(digests);
        let mut tx = self.begin("arkhe_read").await?;
        let rows = sqlx::query(
            "SELECT object_digest, canonical_bytes
             FROM work_objects
             WHERE tenant_id = $1
               AND object_type = $2
               AND object_digest = ANY($3)",
        )
        .bind(&self.tenant)
        .bind(object_type)
        .bind(&slices)
        .fetch_all(&mut *tx)
        .await
        .map_err(|e| e.to_string())?;
        tx.commit().await.map_err(|e| e.to_string())?;

        let mut out = HashMap::with_capacity(rows.len());
        for row in rows {
            let digest_bytes: Vec<u8> = row.try_get("object_digest").map_err(|e| e.to_string())?;
            let canonical_bytes: Vec<u8> =
                row.try_get("canonical_bytes").map_err(|e| e.to_string())?;
            let digest = digest_from_bytes(&digest_bytes, "object_digest")?;
            out.insert(digest, canonical_bytes);
        }
        Ok(out)
    }

    /// Atomically commit a calibration record's canonical payload bytes into
    /// `work_objects` and its verified `EvidenceEnvelope` into `wormgraph_records`.
    pub async fn commit_calibration_record(
        &self,
        object_type: &str,
        envelope: EvidenceEnvelope,
        canonical_payload: &[u8],
    ) -> Result<Digest32, String> {
        if !matches!(object_type, "CalibrationPrediction" | "CalibrationOutcome") {
            return Err("unsupported calibration object_type".into());
        }
        if canonical_payload.is_empty() {
            return Err("calibration payload must not be empty".into());
        }
        let mut tx = self.begin("arkhe_append").await?;
        sqlx::query("SELECT public.arkhe_wormgraph_insert_work_object($1, $2, $3, $4)")
            .bind(&self.tenant)
            .bind(object_type)
            .bind(envelope.record_hash.0.as_slice())
            .bind(canonical_payload)
            .execute(&mut *tx)
            .await
            .map_err(map_commit_error)?;
        self.insert_envelope(&mut tx, &envelope).await?;
        tx.commit().await.map_err(|e| e.to_string())?;
        Ok(envelope.record_hash)
    }

    /// Persiste o hash da transação EVM que ancorou um checkpoint `AKG-MMR-v2` on-chain.
    pub async fn record_evm_anchor_tx(
        &self,
        leaf_count: u64,
        mmr_root: Digest32,
        action_gate_receipt_hash: Option<Digest32>,
        evm_tx_hash: &str,
        evm_block_number: Option<u64>,
    ) -> Result<(), String> {
        if leaf_count == 0 {
            return Err("leaf_count must be > 0".into());
        }
        if !evm_tx_hash.starts_with("0x") || evm_tx_hash.len() != 66 {
            return Err("evm_tx_hash must be a 0x-prefixed 32-byte hex string".into());
        }
        let leaf_i64 = i64::try_from(leaf_count).map_err(|_| "leaf_count exceeds bigint")?;
        let block_i64 = evm_block_number
            .map(|b| i64::try_from(b).map_err(|_| "evm_block_number exceeds bigint"))
            .transpose()?;
        let receipt_bytes = action_gate_receipt_hash.map(|d| d.0.to_vec());

        let mut tx = self.begin("arkhe_append").await?;
        sqlx::query(
            "INSERT INTO mmr_checkpoint_evm_anchors
                 (tenant_id, stream_id, leaf_count, mmr_root, action_gate_receipt_hash, evm_tx_hash, evm_block_number)
             VALUES ($1, $2, $3, $4, $5, $6, $7)
             ON CONFLICT (tenant_id, stream_id, leaf_count) DO NOTHING",
        )
        .bind(&self.tenant)
        .bind(&self.stream_id)
        .bind(leaf_i64)
        .bind(mmr_root.0.as_slice())
        .bind(receipt_bytes)
        .bind(evm_tx_hash)
        .bind(block_i64)
        .execute(&mut *tx)
        .await
        .map_err(|e| e.to_string())?;
        tx.commit().await.map_err(|e| e.to_string())?;
        Ok(())
    }

    /// Lista checkpoints `mmr_checkpoints` ainda sem registro correspondente em
    /// `mmr_checkpoint_evm_anchors`, ordenados de forma monotônica por `leaf_count ASC`.
    pub async fn list_unanchored_checkpoints(
        &self,
        limit: usize,
    ) -> Result<Vec<CheckpointBinding>, String> {
        if limit == 0 {
            return Ok(Vec::new());
        }
        let limit_i64 = i64::try_from(limit).map_err(|_| "limit exceeds bigint")?;
        let mut tx = self.begin("arkhe_read").await?;
        let rows = sqlx::query(
            "SELECT c.leaf_count, c.mmr_size, c.mmr_root, c.peaks, c.profile_digest, c.covered_up_to_hash
             FROM mmr_checkpoints c
             LEFT JOIN mmr_checkpoint_evm_anchors a
               ON a.tenant_id = c.tenant_id
              AND a.stream_id = c.stream_id
              AND a.leaf_count = c.leaf_count
             WHERE c.tenant_id = $1
               AND c.stream_id = $2
               AND a.leaf_count IS NULL
             ORDER BY c.leaf_count ASC
             LIMIT $3",
        )
        .bind(&self.tenant)
        .bind(&self.stream_id)
        .bind(limit_i64)
        .fetch_all(&mut *tx)
        .await
        .map_err(|e| e.to_string())?;
        tx.commit().await.map_err(|e| e.to_string())?;

        let mut bindings = Vec::with_capacity(rows.len());
        for row in rows {
            let leaf_count: i64 = row.try_get("leaf_count").map_err(|e| e.to_string())?;
            let mmr_size: i64 = row.try_get("mmr_size").map_err(|e| e.to_string())?;
            let root: Vec<u8> = row.try_get("mmr_root").map_err(|e| e.to_string())?;
            let raw_peaks: Vec<Vec<u8>> = row.try_get("peaks").map_err(|e| e.to_string())?;
            let profile: Vec<u8> = row.try_get("profile_digest").map_err(|e| e.to_string())?;
            let covered: Vec<u8> = row
                .try_get("covered_up_to_hash")
                .map_err(|e| e.to_string())?;
            let binding = CheckpointBinding {
                tenant_id: self.tenant.clone(),
                stream_id: self.stream_id.clone(),
                leaf_count: non_negative_u64(leaf_count, "leaf_count")?,
                mmr_size: non_negative_u64(mmr_size, "mmr_size")?,
                root: digest_from_bytes(&root, "mmr_root")?,
                peaks: raw_peaks
                    .iter()
                    .map(|p| digest_from_bytes(p, "peaks"))
                    .collect::<Result<Vec<_>, _>>()?,
                profile_digest: digest_from_bytes(&profile, "profile_digest")?,
                covered_up_to: digest_from_bytes(&covered, "covered_up_to_hash")?,
            };
            binding
                .validate()
                .map_err(|reason| format!("invalid stored checkpoint binding: {reason:?}"))?;
            bindings.push(binding);
        }
        Ok(bindings)
    }

    /// Insere o envelope no PostgreSQL, gera o novo `MmrSnapshot` e submete sua raiz
    /// para `WormGraphCheckpointAnchor.sol`, persistindo o hash da transação EVM.
    #[cfg(feature = "evm-anchor")]
    pub async fn insert_envelope_and_anchor(
        &self,
        evidence: &EvidenceEnvelope,
        anchor: &EvmCheckpointAnchor,
        action_gate_receipt_hash: Digest32,
    ) -> Result<(MmrSnapshot, EvmAnchorSubmission), String> {
        let mut tx = self.begin("arkhe_append").await?;
        let snapshot = self.insert_envelope(&mut tx, evidence).await?;
        tx.commit().await.map_err(|e| e.to_string())?;

        let profile_bytes =
            hex::decode(arkhe_mmr::PROFILE_DIGEST_HEX).map_err(|e| e.to_string())?;
        let profile_digest = digest_from_bytes(&profile_bytes, "profile_digest")?;
        let binding = CheckpointBinding {
            tenant_id: self.tenant.clone(),
            stream_id: self.stream_id.clone(),
            leaf_count: snapshot.leaf_count,
            mmr_size: snapshot.mmr_size,
            root: snapshot.root,
            peaks: snapshot.peaks.clone(),
            profile_digest,
            covered_up_to: evidence.record_hash,
        };
        let submission = anchor
            .submit(&binding, action_gate_receipt_hash)
            .await
            .map_err(|e| e.0)?;
        self.record_evm_anchor_tx(
            binding.leaf_count,
            binding.root,
            if action_gate_receipt_hash == Digest32::ZERO {
                None
            } else {
                Some(action_gate_receipt_hash)
            },
            &submission.tx_hash,
            submission.block_number,
        )
        .await?;
        Ok((snapshot, submission))
    }

    /// Drena checkpoints pendentes no PostgreSQL e ancora cada raiz monotônica
    /// em `WormGraphCheckpointAnchor.sol`, persistindo os hashes de transação EVM.
    #[cfg(feature = "evm-anchor")]
    pub async fn flush_pending_evm_anchors(
        &self,
        anchor: &EvmCheckpointAnchor,
        action_gate_receipt_hash: Digest32,
        max_batch: usize,
    ) -> Result<Vec<EvmAnchorFlushResult>, String> {
        let pending = self.list_unanchored_checkpoints(max_batch).await?;
        let mut flushed = Vec::with_capacity(pending.len());
        for binding in pending {
            let submission = anchor
                .submit(&binding, action_gate_receipt_hash)
                .await
                .map_err(|e| e.0)?;
            self.record_evm_anchor_tx(
                binding.leaf_count,
                binding.root,
                if action_gate_receipt_hash == Digest32::ZERO {
                    None
                } else {
                    Some(action_gate_receipt_hash)
                },
                &submission.tx_hash,
                submission.block_number,
            )
            .await?;
            flushed.push(EvmAnchorFlushResult {
                leaf_count: binding.leaf_count,
                mmr_root: binding.root,
                submission,
            });
        }
        Ok(flushed)
    }
}

/// Resultado de um checkpoint drenado pelo worker assíncrono de ancoragem EVM.
#[cfg(feature = "evm-anchor")]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EvmAnchorFlushResult {
    pub leaf_count: u64,
    pub mmr_root: Digest32,
    pub submission: EvmAnchorSubmission,
}

/// Worker assíncrono dedicado a drenar checkpoints `AKG-MMR-v2` do PostgreSQL
/// para `WormGraphCheckpointAnchor.sol` em lotes monotônicos.
#[cfg(feature = "evm-anchor")]
pub struct PgEvmAnchorFlusher {
    graph: PgWormGraph,
    anchor: EvmCheckpointAnchor,
    max_batch: usize,
}

#[cfg(feature = "evm-anchor")]
impl PgEvmAnchorFlusher {
    pub fn new(graph: PgWormGraph, anchor: EvmCheckpointAnchor, max_batch: usize) -> Self {
        Self {
            graph,
            anchor,
            max_batch: max_batch.max(1),
        }
    }

    pub async fn flush_once(
        &self,
        action_gate_receipt_hash: Digest32,
    ) -> Result<Vec<EvmAnchorFlushResult>, String> {
        self.graph
            .flush_pending_evm_anchors(&self.anchor, action_gate_receipt_hash, self.max_batch)
            .await
    }
}

#[async_trait]
impl EpisodicReceiptReader for PgWormGraph {
    async fn query_receipts(
        &self,
        query: &EpisodicReceiptQuery,
    ) -> Result<Vec<AnchoredReceiptRecord>, String> {
        if query.limit == 0 {
            return Ok(Vec::new());
        }
        let limit_i64 = i64::try_from(query.limit).map_err(|_| "query limit exceeds bigint")?;
        let parent_bytes = query.causal_parent.map(|d| d.0.to_vec());

        let mut tx = self.begin("arkhe_read").await?;
        let rows = sqlx::query(
            "SELECT
                 r.record_hash,
                 r.envelope,
                 c.leaf_count,
                 c.mmr_root,
                 a.action_gate_receipt_hash,
                 a.evm_tx_hash,
                 a.evm_block_number
             FROM wormgraph_records r
             LEFT JOIN mmr_checkpoints c
               ON c.tenant_id = r.tenant_id
              AND c.stream_id = $2
              AND c.covered_up_to_hash = r.record_hash
             LEFT JOIN mmr_checkpoint_evm_anchors a
               ON a.tenant_id = c.tenant_id
              AND a.stream_id = c.stream_id
              AND a.leaf_count = c.leaf_count
             WHERE r.tenant_id = $1
               AND ($3::text IS NULL OR r.envelope->>'goal' = $3)
               AND ($4::text IS NULL OR r.envelope->>'anchor_state' = $4)
               AND ($5::bytea IS NULL OR $5 = ANY(r.causal_parents))
               AND (NOT $6::boolean OR (a.evm_tx_hash IS NOT NULL AND c.mmr_root IS NOT NULL))
             ORDER BY r.append_sequence DESC
             LIMIT $7",
        )
        .bind(&self.tenant)
        .bind(&self.stream_id)
        .bind(query.goal.as_deref())
        .bind(query.anchor_state.as_deref())
        .bind(parent_bytes)
        .bind(query.require_onchain_finality)
        .bind(limit_i64)
        .fetch_all(&mut *tx)
        .await
        .map_err(|e| e.to_string())?;
        tx.commit().await.map_err(|e| e.to_string())?;

        let mut out = Vec::with_capacity(rows.len());
        for row in rows {
            let envelope = envelope_from_row(&row)?;
            let raw_env: serde_json::Value = row.try_get("envelope").map_err(|e| e.to_string())?;
            let leaf_count: Option<i64> = row.try_get("leaf_count").map_err(|e| e.to_string())?;
            let mmr_root: Option<Vec<u8>> = row.try_get("mmr_root").map_err(|e| e.to_string())?;
            let action_gate_receipt_hash: Option<Vec<u8>> = row
                .try_get("action_gate_receipt_hash")
                .map_err(|e| e.to_string())?;
            let evm_tx_hash: Option<String> =
                row.try_get("evm_tx_hash").map_err(|e| e.to_string())?;
            let evm_block_number: Option<i64> =
                row.try_get("evm_block_number").map_err(|e| e.to_string())?;

            let mmr_root_hex = mmr_root
                .as_deref()
                .map(|b| digest_from_bytes(b, "mmr_root").map(|d| d.to_hex()))
                .transpose()?;
            let receipt_hex = action_gate_receipt_hash
                .as_deref()
                .map(|b| digest_from_bytes(b, "action_gate_receipt_hash").map(|d| d.to_hex()))
                .transpose()?;
            let finalized_onchain = evm_tx_hash.is_some() && mmr_root_hex.is_some();

            out.push(AnchoredReceiptRecord {
                record_hash: envelope.record_hash.to_hex(),
                kind: envelope.kind,
                goal: raw_env
                    .get("goal")
                    .and_then(|v| v.as_str())
                    .map(String::from),
                anchor_state: raw_env
                    .get("anchor_state")
                    .and_then(|v| v.as_str())
                    .map(String::from),
                action: raw_env
                    .get("action")
                    .and_then(|v| v.as_str())
                    .map(String::from),
                outcome: raw_env
                    .get("outcome")
                    .and_then(|v| v.as_str())
                    .map(String::from),
                prereg_manifest_hash: raw_env
                    .get("prereg_manifest_hash")
                    .and_then(|v| v.as_str())
                    .map(String::from),
                causal_parents: envelope
                    .causal_parents
                    .iter()
                    .map(Digest32::to_hex)
                    .collect(),
                mmr_leaf_count: leaf_count
                    .map(|lc| non_negative_u64(lc, "leaf_count"))
                    .transpose()?,
                mmr_root: mmr_root_hex,
                action_gate_receipt_hash: receipt_hex,
                evm_tx_hash,
                evm_block_number: evm_block_number
                    .map(|b| non_negative_u64(b, "evm_block_number"))
                    .transpose()?,
                finalized_onchain,
            });
        }
        Ok(out)
    }
}

fn envelope_from_row(row: &PgRow) -> Result<EvidenceEnvelope, String> {
    let raw_hash: Vec<u8> = row.try_get("record_hash").map_err(|e| e.to_string())?;
    let expected_hash = digest_from_bytes(&raw_hash, "record_hash")?;
    let value: serde_json::Value = row.try_get("envelope").map_err(|e| e.to_string())?;
    let envelope: EvidenceEnvelope = serde_json::from_value(value).map_err(|e| e.to_string())?;
    if envelope.record_hash != expected_hash {
        return Err("stored envelope has inconsistent record hash".into());
    }
    Ok(envelope)
}

#[async_trait]
impl OrderedRecordSource for PgWormGraph {
    async fn prefix(
        &self,
        tenant_id: &str,
        stream_id: &str,
        limit: u64,
    ) -> Result<Vec<SequencedRecord>, SourceError> {
        if tenant_id != self.tenant {
            return Err(SourceError("tenant does not match store".into()));
        }
        if stream_id != self.stream_id {
            return Err(SourceError(
                "wormgraph_records has no stream dimension; configured stream does not match"
                    .into(),
            ));
        }
        let limit =
            i64::try_from(limit).map_err(|_| SourceError("record limit exceeds bigint".into()))?;
        let mut tx = self.begin("arkhe_read").await.map_err(SourceError)?;
        let rows = sqlx::query(
            "SELECT append_sequence, record_hash
             FROM wormgraph_records
             WHERE tenant_id=$1
             ORDER BY append_sequence ASC
             LIMIT $2",
        )
        .bind(&self.tenant)
        .bind(limit)
        .fetch_all(&mut *tx)
        .await
        .map_err(|error| SourceError(error.to_string()))?;
        tx.commit()
            .await
            .map_err(|error| SourceError(error.to_string()))?;

        rows.iter()
            .map(|row| {
                let sequence: i64 = row
                    .try_get("append_sequence")
                    .map_err(|error| SourceError(error.to_string()))?;
                let sequence = u64::try_from(sequence)
                    .map_err(|_| SourceError("negative append_sequence".into()))?;
                let hash: Vec<u8> = row
                    .try_get("record_hash")
                    .map_err(|error| SourceError(error.to_string()))?;
                let record_hash = digest_from_bytes(&hash, "record_hash").map_err(SourceError)?;
                Ok(SequencedRecord {
                    append_sequence: sequence,
                    record_hash,
                })
            })
            .collect()
    }
}

fn checkpoint_from_row(
    row: &PgRow,
    tenant_id: &str,
    stream_id: &str,
) -> Result<CheckpointBinding, String> {
    let leaf_count: i64 = row.try_get("leaf_count").map_err(|e| e.to_string())?;
    let mmr_size: i64 = row.try_get("mmr_size").map_err(|e| e.to_string())?;
    let root: Vec<u8> = row.try_get("mmr_root").map_err(|e| e.to_string())?;
    let raw_peaks: Vec<Vec<u8>> = row.try_get("peaks").map_err(|e| e.to_string())?;
    let profile_digest: Vec<u8> = row.try_get("profile_digest").map_err(|e| e.to_string())?;
    let covered_up_to: Vec<u8> = row
        .try_get("covered_up_to_hash")
        .map_err(|e| e.to_string())?;

    let checkpoint = CheckpointBinding {
        tenant_id: tenant_id.into(),
        stream_id: stream_id.into(),
        leaf_count: non_negative_u64(leaf_count, "leaf_count")?,
        mmr_size: non_negative_u64(mmr_size, "mmr_size")?,
        root: digest_from_bytes(&root, "mmr_root")?,
        peaks: raw_peaks
            .iter()
            .map(|peak| digest_from_bytes(peak, "peaks"))
            .collect::<Result<Vec<_>, _>>()?,
        profile_digest: digest_from_bytes(&profile_digest, "profile_digest")?,
        covered_up_to: digest_from_bytes(&covered_up_to, "covered_up_to_hash")?,
    };
    checkpoint
        .validate()
        .map_err(|reason| format!("invalid checkpoint: {reason:?}"))?;
    Ok(checkpoint)
}

fn non_negative_u64(value: i64, field: &str) -> Result<u64, String> {
    u64::try_from(value).map_err(|_| format!("negative {field}"))
}

fn digest_from_bytes(bytes: &[u8], field: &str) -> Result<Digest32, String> {
    let bytes: [u8; 32] = bytes
        .try_into()
        .map_err(|_| format!("{field} must be 32 bytes"))?;
    Ok(Digest32(bytes))
}

fn digest_slices(refs: &[Digest32]) -> Vec<&[u8]> {
    refs.iter().map(|d| d.0.as_slice()).collect()
}

fn map_commit_error(error: sqlx::Error) -> String {
    if let sqlx::Error::Database(db) = &error {
        if let Some(pg) = db.try_downcast_ref::<sqlx::postgres::PgDatabaseError>() {
            match pg.code() {
                "AK001" => return "evidence parent is not readable in this tenant".into(),
                "AK002" => {
                    return "object digest already bound to different canonical bytes".into();
                }
                "AK003" => return "same record_hash bound to different envelope".into(),
                "AK004" => {
                    return "authenticated policy request already bound to different bytes".into();
                }
                "AK005" => return "formal proof already bound to different bytes".into(),
                _ => {}
            }
        }
    }
    error.to_string()
}

#[async_trait]
impl EvidenceReader for PgWormGraph {
    async fn authenticated_policy_request(
        &self,
        worker: Digest32,
    ) -> Result<Option<Vec<u8>>, String> {
        self.canonical_object("AuthenticatedPolicyRequest", worker)
            .await
    }

    async fn formal_proof(
        &self,
        worker_digest: Digest32,
    ) -> Result<Option<arkhe_core::formal_proof::ProofCarryingOutput>, String> {
        let Some(bytes) = self.canonical_object("FormalProof", worker_digest).await? else {
            return Ok(None);
        };
        serde_json::from_slice(&bytes)
            .map(Some)
            .map_err(|e| format!("invalid stored formal proof JSON: {e}"))
    }

    async fn get(&self, hash: Digest32) -> Result<Option<EvidenceEnvelope>, String> {
        let mut tx = self.begin("arkhe_read").await?;
        let value: Option<serde_json::Value> = sqlx::query_scalar(
            "SELECT envelope FROM wormgraph_records WHERE tenant_id=$1 AND record_hash=$2",
        )
        .bind(&self.tenant)
        .bind(hash.0.to_vec())
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| e.to_string())?;
        tx.commit().await.map_err(|e| e.to_string())?;
        let envelope: Option<EvidenceEnvelope> = value
            .map(serde_json::from_value)
            .transpose()
            .map_err(|e| e.to_string())?;
        if envelope.as_ref().is_some_and(|e| e.record_hash != hash) {
            return Err("stored envelope has inconsistent record hash".into());
        }
        Ok(envelope)
    }

    async fn get_batch(
        &self,
        hashes: &[Digest32],
    ) -> Result<HashMap<Digest32, EvidenceEnvelope>, String> {
        if hashes.is_empty() {
            return Ok(HashMap::new());
        }
        let mut seen = HashSet::with_capacity(hashes.len());
        let unique: Vec<Digest32> = hashes.iter().copied().filter(|h| seen.insert(*h)).collect();
        let envelopes = self.load_envelopes(&unique).await?;
        let mut results = HashMap::with_capacity(envelopes.len());
        for envelope in envelopes {
            results.insert(envelope.record_hash, envelope);
        }
        Ok(results)
    }

    async fn find_by_policy_digest(
        &self,
        kind: &str,
        subject: Digest32,
        policy_digest: Digest32,
    ) -> Result<Option<EvidenceEnvelope>, String> {
        let subject_json = serde_json::to_value(subject).map_err(|e| e.to_string())?;
        let policy_json = serde_json::to_value(policy_digest).map_err(|e| e.to_string())?;
        let mut tx = self.begin("arkhe_read").await?;
        let row = sqlx::query(
            "SELECT record_hash, envelope
             FROM wormgraph_records
             WHERE tenant_id = $1
               AND envelope->>'kind' = $2
               AND envelope->'subject' = $3
               AND envelope->'policy_digest' = $4
             ORDER BY append_sequence ASC
             LIMIT 1",
        )
        .bind(&self.tenant)
        .bind(kind)
        .bind(&subject_json)
        .bind(&policy_json)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| e.to_string())?;
        tx.commit().await.map_err(|e| e.to_string())?;
        let envelope = row.as_ref().map(envelope_from_row).transpose()?;
        if let Some(ref env) = envelope {
            if env.kind != kind
                || env.subject != subject
                || env.policy_digest != Some(policy_digest)
            {
                return Err("stored envelope does not match policy_digest lookup".into());
            }
        }
        Ok(envelope)
    }
}
#[async_trait]
impl EvidenceCommitter for PgWormGraph {
    async fn append_verified(&self, evidence: EvidenceEnvelope) -> Result<Digest32, String> {
        let mut tx = self.begin("arkhe_append").await?;
        self.insert_envelope(&mut tx, &evidence).await?;
        tx.commit().await.map_err(|e| e.to_string())?;
        Ok(evidence.record_hash)
    }
}
#[async_trait]
impl crate::absence::AdmissionLog for PgWormGraph {
    /// Admission time is `work_objects.created_at`, set by the database. An
    /// identical WER re-committed later keeps its first admission time.
    async fn admissions(
        &self,
        from_unix: u64,
        until_unix: u64,
    ) -> Result<Vec<arkhe_core::expectation::Admission>, String> {
        let bound = |v: u64| i64::try_from(v).map_err(|_| "admission range out of bounds");
        let limit = crate::absence::MAX_ADMISSIONS_PER_AUDIT as i64 + 1;
        let mut tx = self.begin("arkhe_read").await?;
        let rows: Vec<(i64, Vec<u8>)> = sqlx::query_as(
            "SELECT floor(EXTRACT(EPOCH FROM created_at))::bigint, canonical_bytes FROM work_objects \
             WHERE tenant_id=$1 AND object_type='WorkerExecutionRecord' \
             AND created_at >= to_timestamp($2) AND created_at < to_timestamp($3) \
             ORDER BY created_at LIMIT $4",
        )
        .bind(&self.tenant)
        .bind(bound(from_unix)?)
        .bind(bound(until_unix)?)
        .bind(limit)
        .fetch_all(&mut *tx)
        .await
        .map_err(|e| e.to_string())?;
        tx.commit().await.map_err(|e| e.to_string())?;
        if rows.len() as i64 >= limit {
            return Err("admission log exceeds the per-audit bound".into());
        }
        rows.into_iter()
            .map(|(at, bytes)| {
                let at = u64::try_from(at).map_err(|_| "admission before the Unix epoch")?;
                arkhe_core::expectation::Admission::from_wer_bytes(at, &bytes)
                    .ok_or_else(|| "stored WorkerExecutionRecord lacks module_id".to_string())
            })
            .collect()
    }
}
#[async_trait]
impl WorkEvidenceCommitter for PgWormGraph {
    async fn commit_work(
        &self,
        intent: &WorkIntent,
        worker: &WorkerExecutionRecord,
        evidence: EvidenceEnvelope,
    ) -> Result<Digest32, String> {
        if worker.input_digest != intent.digest()
            || evidence.kind != "work-authorization"
            || evidence.subject != intent.digest()
            || evidence.payload_digest != worker.digest()
            || evidence.policy_digest.is_none()
            || evidence.causal_parents != worker.evidence_refs
        {
            return Err("inconsistent work admission".into());
        }
        let context_refs = digest_slices(&intent.context_refs);
        let intent_bytes = intent.canonical_bytes();
        let intent_digest = intent.object_digest();
        let worker_bytes = worker.canonical_bytes();
        let worker_digest = worker.object_digest();
        let json = serde_json::to_value(&evidence).map_err(|e| e.to_string())?;
        let causal_parents = digest_slices(&evidence.causal_parents);
        let mut tx = self.begin("arkhe_append").await?;
        sqlx::query(
            "SELECT public.arkhe_wormgraph_commit_work($1, $2, $3, $4, $5, $6, $7, $8, $9)",
        )
        .bind(&self.tenant)
        .bind(&context_refs)
        .bind(intent_digest.0.as_slice())
        .bind(&intent_bytes)
        .bind(worker_digest.0.as_slice())
        .bind(&worker_bytes)
        .bind(evidence.record_hash.0.as_slice())
        .bind(&json)
        .bind(&causal_parents)
        .execute(&mut *tx)
        .await
        .map_err(map_commit_error)?;
        self.advance_checkpoint_in_tx(&mut tx, evidence.record_hash)
            .await?;
        tx.commit().await.map_err(|e| e.to_string())?;
        Ok(evidence.record_hash)
    }
}

#[cfg(test)]
fn dedupe_digests(refs: &[Digest32]) -> Vec<Vec<u8>> {
    let mut seen = HashSet::with_capacity(refs.len());
    let mut unique = Vec::with_capacity(refs.len());
    for digest in refs {
        if seen.insert(*digest) {
            unique.push(digest.0.to_vec());
        }
    }
    unique
}

#[cfg(test)]
fn unverified_parents(parents: &[Digest32], verified: &[Digest32]) -> Vec<Digest32> {
    if verified.is_empty() {
        return parents.to_vec();
    }
    let verified_set: HashSet<Digest32> = verified.iter().copied().collect();
    parents
        .iter()
        .copied()
        .filter(|digest| !verified_set.contains(digest))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn digest(byte: u8) -> Digest32 {
        let mut bytes = [0u8; 32];
        bytes[31] = byte;
        Digest32(bytes)
    }

    #[test]
    fn dedupe_digests_preserves_unique_entries_and_removes_duplicates() {
        assert!(dedupe_digests(&[]).is_empty());

        let a = digest(1);
        let b = digest(2);
        let c = digest(3);
        let deduped = dedupe_digests(&[a, b, a, c, b, a]);
        assert_eq!(deduped, vec![a.0.to_vec(), b.0.to_vec(), c.0.to_vec()]);
    }

    #[test]
    fn unverified_parents_filters_already_verified_digests() {
        let a = digest(1);
        let b = digest(2);
        let c = digest(3);

        assert_eq!(unverified_parents(&[a, b], &[]), vec![a, b]);
        assert!(unverified_parents(&[a, b], &[b, a]).is_empty());
        assert_eq!(unverified_parents(&[a, b, c, b], &[a, b]), vec![c]);
        assert_eq!(unverified_parents(&[c], &[a, b]), vec![c]);
    }

    #[tokio::test]
    async fn pg_wormgraph_pool_config_disables_statement_cache_by_default() {
        for cfg in [
            PgWormGraph::pool_config(),
            PgWormGraph::lazy_pool_config(),
            PgWormGraph::migrate_pool_config(),
        ] {
            assert_eq!(cfg.statement_cache_capacity, 0);
            let opts = cfg
                .with_runtime_env(arkhe_sql::pool::RuntimeDbEnv::Development)
                .connect_options("postgres://arkhe:secret@127.0.0.1:6432/arkhe")
                .expect("PgConnectOptions válido");
            assert!(
                format!("{opts:?}").contains("statement_cache_capacity: 0"),
                "PgWormGraph deve desabilitar statement_cache_capacity por padrão, obtido: {opts:?}"
            );
        }

        let lazy = PgWormGraph::connect_lazy_unverified(
            "postgres://arkhe:secret@arkhe-postgres-pooler-rw:6432/arkhe",
            "tenant-pgbouncer",
        )
        .expect("connect_lazy_unverified deve construir pool válido");
        let lazy_opts = format!("{:?}", lazy.pool.connect_options());
        assert!(
            lazy_opts.contains("statement_cache_capacity: 0"),
            "connect_lazy_unverified deve aplicar statement_cache_capacity: 0 no pool, obtido: {lazy_opts}"
        );
    }
}
