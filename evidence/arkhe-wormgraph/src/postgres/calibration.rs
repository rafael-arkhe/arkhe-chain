//! Append-only, tenant-isolated PostgreSQL persistence for calibration pairs
//! and materialized `CalibrationReport` projection snapshots.

use super::{digest_from_bytes, digest_slices, map_commit_error, PgWormGraph};
use arkhe_core::{
    evidence::EvidenceEnvelope, worker::WorkerExecutionRecord, CanonicalEncode, Digest32,
};
use sqlx::{postgres::PgRow, Postgres, Row, Transaction};
use std::sync::atomic::Ordering;

pub const CALIBRATION_PREDICTION_KIND: &str = "arkhe/calibration-prediction/v1";
pub const CALIBRATION_OUTCOME_KIND: &str = "arkhe/calibration-outcome/v1";
pub const CALIBRATION_REPORT_KIND: &str = "arkhe/calibration-report/v1";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CalibrationPairRow {
    pub cohort_digest: Digest32,
    pub prediction_ref: Digest32,
    pub outcome_ref: Digest32,
    pub predicted_bps: u16,
    pub observed: bool,
    pub predicted_at: i64,
    pub resolved_at: i64,
    pub policy_digest: Option<Digest32>,
    pub source: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SequencedCalibrationPair {
    pub pair_sequence: u64,
    pub pair: CalibrationPairRow,
    pub prediction_envelope: EvidenceEnvelope,
    pub outcome_envelope: EvidenceEnvelope,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CalibrationSnapshotRow {
    pub cohort_digest: Digest32,
    pub snapshot_sequence: u64,
    pub report_digest: Digest32,
    pub history_digest: Digest32,
    pub worker_record_hash: Digest32,
    pub sample_count: u32,
    pub minimum_samples: u32,
    pub status: String,
    pub last_pair_sequence: u64,
    pub accumulator_state: Option<serde_json::Value>,
}

#[derive(Debug, Clone)]
pub struct CalibrationCheckpointData {
    pub snapshot: CalibrationSnapshotRow,
    pub report_bytes: Vec<u8>,
    pub report_envelope: EvidenceEnvelope,
    pub worker_envelope: EvidenceEnvelope,
}

#[derive(Debug, Clone)]
pub struct CalibrationCommitPayload {
    pub report_digest: Digest32,
    pub report_bytes: Vec<u8>,
    pub report_envelope: EvidenceEnvelope,
    pub worker_record: WorkerExecutionRecord,
    pub snapshot: CalibrationSnapshotRow,
}

#[derive(Debug, Clone)]
#[allow(clippy::large_enum_variant)]
pub enum CalibrationAdvanceDecision {
    Unchanged,
    Commit(CalibrationCommitPayload),
}

impl PgWormGraph {
    /// Idempotently persist a host-authenticated `PREDICTION_KIND` envelope and
    /// its canonical payload bytes in `work_objects` and `wormgraph_records`.
    pub async fn commit_calibration_prediction(
        &self,
        prediction_envelope: &EvidenceEnvelope,
        payload_bytes: &[u8],
    ) -> Result<Digest32, String> {
        if prediction_envelope.kind != CALIBRATION_PREDICTION_KIND {
            return Err("invalid calibration prediction envelope kind".into());
        }
        if prediction_envelope.record_hash == Digest32::ZERO
            || prediction_envelope.subject == Digest32::ZERO
            || payload_bytes.is_empty()
        {
            return Err("invalid calibration prediction record or payload".into());
        }
        let mut tx = self.begin("arkhe_append").await?;
        insert_work_object_tx(
            &self.tenant,
            &mut tx,
            "CalibrationPrediction",
            prediction_envelope.record_hash,
            payload_bytes,
        )
        .await?;
        self.insert_envelope(&mut tx, prediction_envelope).await?;
        tx.commit().await.map_err(|e| e.to_string())?;
        Ok(prediction_envelope.record_hash)
    }

    /// Atomically and idempotently persist a host-authenticated `OUTCOME_KIND`
    /// envelope, its canonical payload bytes, and the resolved `calibration_pairs` row.
    pub async fn commit_calibration_outcome_and_pair(
        &self,
        outcome_envelope: &EvidenceEnvelope,
        payload_bytes: &[u8],
        pair: &CalibrationPairRow,
    ) -> Result<Digest32, String> {
        validate_outcome_and_pair(outcome_envelope, payload_bytes, pair)?;
        let mut tx = self.begin("arkhe_append").await?;
        lock_calibration_cohort_tx(&self.tenant, pair.cohort_digest, &mut tx).await?;
        insert_work_object_tx(
            &self.tenant,
            &mut tx,
            "CalibrationOutcome",
            outcome_envelope.record_hash,
            payload_bytes,
        )
        .await?;
        self.insert_envelope(&mut tx, outcome_envelope).await?;
        insert_calibration_pair_tx(&self.tenant, &mut tx, pair).await?;
        tx.commit().await.map_err(|e| e.to_string())?;
        Ok(outcome_envelope.record_hash)
    }

    /// Atomically and idempotently persist a resolved prediction + outcome pair
    /// (both envelopes, canonical payloads, and the `calibration_pairs` row).
    pub async fn commit_calibration_pair(
        &self,
        prediction_envelope: &EvidenceEnvelope,
        prediction_payload_bytes: &[u8],
        outcome_envelope: &EvidenceEnvelope,
        outcome_payload_bytes: &[u8],
        pair: &CalibrationPairRow,
    ) -> Result<(Digest32, Digest32), String> {
        if prediction_envelope.kind != CALIBRATION_PREDICTION_KIND
            || prediction_envelope.record_hash != pair.prediction_ref
            || prediction_envelope.subject != pair.cohort_digest
            || prediction_envelope.policy_digest != pair.policy_digest
            || prediction_payload_bytes.is_empty()
        {
            return Err("inconsistent calibration prediction and pair metadata".into());
        }
        validate_outcome_and_pair(outcome_envelope, outcome_payload_bytes, pair)?;

        let mut tx = self.begin("arkhe_append").await?;
        lock_calibration_cohort_tx(&self.tenant, pair.cohort_digest, &mut tx).await?;
        insert_work_object_tx(
            &self.tenant,
            &mut tx,
            "CalibrationPrediction",
            prediction_envelope.record_hash,
            prediction_payload_bytes,
        )
        .await?;
        self.insert_envelope(&mut tx, prediction_envelope).await?;
        insert_work_object_tx(
            &self.tenant,
            &mut tx,
            "CalibrationOutcome",
            outcome_envelope.record_hash,
            outcome_payload_bytes,
        )
        .await?;
        self.insert_envelope(&mut tx, outcome_envelope).await?;
        insert_calibration_pair_tx(&self.tenant, &mut tx, pair).await?;
        tx.commit().await.map_err(|e| e.to_string())?;
        Ok((
            prediction_envelope.record_hash,
            outcome_envelope.record_hash,
        ))
    }

    /// Load all resolved calibration pairs and their admitted WormGraph envelopes
    /// for a cohort (used for offline verification / inspection).
    pub async fn load_calibration_pairs(
        &self,
        cohort: Digest32,
    ) -> Result<Vec<(CalibrationPairRow, EvidenceEnvelope, EvidenceEnvelope)>, String> {
        self.calibration_full_scans.fetch_add(1, Ordering::Relaxed);
        let mut tx = self.begin("arkhe_read").await?;
        let rows = sqlx::query(
            "SELECT p.cohort_digest, p.prediction_ref, p.outcome_ref, p.predicted_bps,
                    p.observed, p.predicted_at, p.resolved_at, p.policy_digest, p.source,
                    pred.envelope AS prediction_envelope,
                    outc.envelope AS outcome_envelope
             FROM public.calibration_pairs p
             JOIN public.wormgraph_records pred
               ON pred.tenant_id = p.tenant_id AND pred.record_hash = p.prediction_ref
             JOIN public.wormgraph_records outc
               ON outc.tenant_id = p.tenant_id AND outc.record_hash = p.outcome_ref
             WHERE p.tenant_id = $1 AND p.cohort_digest = $2
             ORDER BY p.prediction_ref ASC",
        )
        .bind(&self.tenant)
        .bind(cohort.0.as_slice())
        .fetch_all(&mut *tx)
        .await
        .map_err(|e| e.to_string())?;
        tx.commit().await.map_err(|e| e.to_string())?;

        rows.iter().map(pair_and_envelopes_from_row).collect()
    }

    /// Load all resolved calibration pairs, their monotonic `pair_sequence` cursors,
    /// and their admitted WormGraph envelopes for a cohort in sequence order.
    pub async fn load_calibration_pairs_with_sequence(
        &self,
        cohort: Digest32,
    ) -> Result<Vec<SequencedCalibrationPair>, String> {
        let mut tx = self.begin("arkhe_read").await?;
        let rows = sqlx::query(
            "SELECT p.pair_sequence, p.cohort_digest, p.prediction_ref, p.outcome_ref,
                    p.predicted_bps, p.observed, p.predicted_at, p.resolved_at,
                    p.policy_digest, p.source,
                    pred.envelope AS prediction_envelope,
                    outc.envelope AS outcome_envelope
             FROM public.calibration_pairs p
             JOIN public.wormgraph_records pred
               ON pred.tenant_id = p.tenant_id AND pred.record_hash = p.prediction_ref
             JOIN public.wormgraph_records outc
               ON outc.tenant_id = p.tenant_id AND outc.record_hash = p.outcome_ref
             WHERE p.tenant_id = $1 AND p.cohort_digest = $2
             ORDER BY p.pair_sequence ASC",
        )
        .bind(&self.tenant)
        .bind(cohort.0.as_slice())
        .fetch_all(&mut *tx)
        .await
        .map_err(|e| e.to_string())?;
        tx.commit().await.map_err(|e| e.to_string())?;

        rows.iter().map(sequenced_pair_from_row).collect()
    }

    /// Load only calibration pairs appended after `after_sequence` for a cohort,
    /// using the `(tenant_id, cohort_digest, pair_sequence)` index for O(delta) reads.
    pub async fn load_calibration_pairs_since(
        &self,
        cohort: Digest32,
        after_sequence: u64,
    ) -> Result<Vec<SequencedCalibrationPair>, String> {
        let after_sequence = i64::try_from(after_sequence)
            .map_err(|_| "pair_sequence cursor exceeds bigint".to_string())?;
        let mut tx = self.begin("arkhe_read").await?;
        let rows = sqlx::query(
            "SELECT p.pair_sequence, p.cohort_digest, p.prediction_ref, p.outcome_ref,
                    p.predicted_bps, p.observed, p.predicted_at, p.resolved_at,
                    p.policy_digest, p.source,
                    pred.envelope AS prediction_envelope,
                    outc.envelope AS outcome_envelope
             FROM public.calibration_pairs p
             JOIN public.wormgraph_records pred
               ON pred.tenant_id = p.tenant_id AND pred.record_hash = p.prediction_ref
             JOIN public.wormgraph_records outc
               ON outc.tenant_id = p.tenant_id AND outc.record_hash = p.outcome_ref
             WHERE p.tenant_id = $1
               AND p.cohort_digest = $2
               AND p.pair_sequence > $3
             ORDER BY p.pair_sequence ASC",
        )
        .bind(&self.tenant)
        .bind(cohort.0.as_slice())
        .bind(after_sequence)
        .fetch_all(&mut *tx)
        .await
        .map_err(|e| e.to_string())?;
        tx.commit().await.map_err(|e| e.to_string())?;

        rows.iter().map(sequenced_pair_from_row).collect()
    }

    /// Cursor query: load only resolved calibration pairs with `pair_sequence > after_sequence`
    /// in monotonic `pair_sequence ASC` order using `idx_calibration_pairs_tenant_cohort_seq`.
    pub async fn load_calibration_pairs_after(
        &self,
        cohort: Digest32,
        after_sequence: u64,
    ) -> Result<Vec<SequencedCalibrationPair>, String> {
        let mut tx = self.begin("arkhe_read").await?;
        let pairs =
            load_calibration_pairs_after_tx(&self.tenant, &mut tx, cohort, after_sequence).await?;
        tx.commit().await.map_err(|e| e.to_string())?;
        self.calibration_delta_rows_loaded
            .fetch_add(pairs.len() as u64, Ordering::Relaxed);
        Ok(pairs)
    }

    /// Atomically serialize cohort reconciliation under a per-(tenant, cohort)
    /// advisory lock, load only the latest checkpoint and delta pairs after its
    /// `last_pair_sequence` watermark, invoke `compute`, and persist any new
    /// checkpoint snapshot in the same transaction.
    pub async fn advance_calibration_cohort<F, E>(
        &self,
        cohort: Digest32,
        compute: F,
    ) -> Result<CalibrationCheckpointData, E>
    where
        F: FnOnce(
            Option<&CalibrationCheckpointData>,
            &[SequencedCalibrationPair],
        ) -> Result<CalibrationAdvanceDecision, E>,
        E: From<String>,
    {
        let mut tx = self.begin("arkhe_append").await.map_err(E::from)?;
        lock_calibration_cohort_tx(&self.tenant, cohort, &mut tx)
            .await
            .map_err(E::from)?;

        let latest = load_latest_calibration_checkpoint_tx(&self.tenant, &mut tx, cohort)
            .await
            .map_err(E::from)?;

        let after_sequence = match latest.as_ref() {
            Some(cp) if cp.snapshot.accumulator_state.is_some() => cp.snapshot.last_pair_sequence,
            _ => 0,
        };

        let delta_pairs =
            load_calibration_pairs_after_tx(&self.tenant, &mut tx, cohort, after_sequence)
                .await
                .map_err(E::from)?;
        self.calibration_delta_rows_loaded
            .fetch_add(delta_pairs.len() as u64, Ordering::Relaxed);

        match compute(latest.as_ref(), &delta_pairs)? {
            CalibrationAdvanceDecision::Unchanged => {
                let cp = latest.ok_or_else(|| {
                    E::from(
                        "cannot return Unchanged without existing calibration checkpoint".into(),
                    )
                })?;
                tx.commit().await.map_err(|e| E::from(e.to_string()))?;
                Ok(cp)
            }
            CalibrationAdvanceDecision::Commit(payload) => {
                let (committed, worker_envelope) = self
                    .commit_calibration_snapshot_tx(
                        &mut tx,
                        payload.report_digest,
                        &payload.report_bytes,
                        &payload.report_envelope,
                        &payload.worker_record,
                        &payload.snapshot,
                    )
                    .await
                    .map_err(E::from)?;
                tx.commit().await.map_err(|e| E::from(e.to_string()))?;
                Ok(CalibrationCheckpointData {
                    snapshot: committed,
                    report_bytes: payload.report_bytes,
                    report_envelope: payload.report_envelope,
                    worker_envelope,
                })
            }
        }
    }

    /// Atomically and idempotently persist a canonical `CalibrationReport`, its
    /// `WorkerExecutionRecord`, their WormGraph envelopes, and the append-only
    /// `calibration_snapshots` projection row.
    pub async fn commit_calibration_snapshot(
        &self,
        report_digest: Digest32,
        report_bytes: &[u8],
        report_envelope: &EvidenceEnvelope,
        worker_record: &WorkerExecutionRecord,
        snapshot: &CalibrationSnapshotRow,
    ) -> Result<CalibrationSnapshotRow, String> {
        let mut tx = self.begin("arkhe_append").await?;
        lock_calibration_cohort_tx(&self.tenant, snapshot.cohort_digest, &mut tx).await?;
        let (committed, _) = self
            .commit_calibration_snapshot_tx(
                &mut tx,
                report_digest,
                report_bytes,
                report_envelope,
                worker_record,
                snapshot,
            )
            .await?;
        tx.commit().await.map_err(|e| e.to_string())?;
        Ok(committed)
    }

    async fn commit_calibration_snapshot_tx(
        &self,
        tx: &mut Transaction<'_, Postgres>,
        report_digest: Digest32,
        report_bytes: &[u8],
        report_envelope: &EvidenceEnvelope,
        worker_record: &WorkerExecutionRecord,
        snapshot: &CalibrationSnapshotRow,
    ) -> Result<(CalibrationSnapshotRow, EvidenceEnvelope), String> {
        if report_digest == Digest32::ZERO || report_bytes.is_empty() {
            return Err("invalid calibration report digest or bytes".into());
        }
        if report_envelope.kind != CALIBRATION_REPORT_KIND
            || report_envelope.record_hash != report_digest
            || report_envelope.payload_digest != report_digest
            || report_envelope.subject != snapshot.cohort_digest
        {
            return Err("inconsistent calibration report envelope".into());
        }
        let worker_hash = worker_record.digest();
        if worker_record.output_digest != report_digest
            || worker_record.input_digest != snapshot.history_digest
            || snapshot.report_digest != report_digest
            || snapshot.worker_record_hash != worker_hash
        {
            return Err("inconsistent calibration snapshot worker binding".into());
        }

        let worker_envelope = EvidenceEnvelope {
            record_hash: worker_hash,
            kind: "WorkerExecutionRecord".into(),
            subject: worker_record.input_digest,
            payload_digest: worker_hash,
            policy_digest: None,
            causal_parents: worker_record.evidence_refs.clone(),
        };
        let worker_bytes = worker_record.canonical_bytes();
        let worker_digest = worker_record.object_digest();
        let worker_env_json = serde_json::to_value(&worker_envelope).map_err(|e| e.to_string())?;
        let worker_parents = digest_slices(&worker_envelope.causal_parents);

        sqlx::query("SELECT public.arkhe_wormgraph_commit_verified_worker($1, $2, $3, $4, $5, $6)")
            .bind(&self.tenant)
            .bind(worker_digest.0.as_slice())
            .bind(&worker_bytes)
            .bind(worker_envelope.record_hash.0.as_slice())
            .bind(&worker_env_json)
            .bind(&worker_parents)
            .execute(&mut **tx)
            .await
            .map_err(map_commit_error)?;

        insert_work_object_tx(
            &self.tenant,
            tx,
            "CalibrationReport",
            report_digest,
            report_bytes,
        )
        .await?;
        self.insert_envelope(tx, report_envelope).await?;

        let sample_count = i32::try_from(snapshot.sample_count)
            .map_err(|_| "sample_count exceeds integer".to_string())?;
        let minimum_samples = i32::try_from(snapshot.minimum_samples)
            .map_err(|_| "minimum_samples exceeds integer".to_string())?;
        let last_pair_sequence = i64::try_from(snapshot.last_pair_sequence)
            .map_err(|_| "last_pair_sequence exceeds bigint".to_string())?;

        let inserted: Option<i64> = sqlx::query_scalar(
            "INSERT INTO public.calibration_snapshots (
                 tenant_id, cohort_digest, report_digest, history_digest,
                 worker_record_hash, sample_count, minimum_samples, status,
                 last_pair_sequence, accumulator_state
             )
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
             ON CONFLICT (tenant_id, cohort_digest, report_digest) DO NOTHING
             RETURNING snapshot_sequence",
        )
        .bind(&self.tenant)
        .bind(snapshot.cohort_digest.0.as_slice())
        .bind(snapshot.report_digest.0.as_slice())
        .bind(snapshot.history_digest.0.as_slice())
        .bind(snapshot.worker_record_hash.0.as_slice())
        .bind(sample_count)
        .bind(minimum_samples)
        .bind(&snapshot.status)
        .bind(last_pair_sequence)
        .bind(&snapshot.accumulator_state)
        .fetch_optional(&mut **tx)
        .await
        .map_err(|e| e.to_string())?;

        let sequence = match inserted {
            Some(seq) => {
                u64::try_from(seq).map_err(|_| "negative snapshot_sequence".to_string())?
            }
            None => {
                let existing = sqlx::query(
                    "SELECT cohort_digest, snapshot_sequence, report_digest, history_digest,
                            worker_record_hash, sample_count, minimum_samples, status,
                            last_pair_sequence, accumulator_state
                     FROM public.calibration_snapshots
                     WHERE tenant_id = $1 AND cohort_digest = $2 AND report_digest = $3",
                )
                .bind(&self.tenant)
                .bind(snapshot.cohort_digest.0.as_slice())
                .bind(snapshot.report_digest.0.as_slice())
                .fetch_one(&mut **tx)
                .await
                .map_err(|e| e.to_string())?;
                let existing_row = snapshot_from_row(&existing)?;
                if existing_row.history_digest != snapshot.history_digest
                    || existing_row.worker_record_hash != snapshot.worker_record_hash
                    || existing_row.sample_count != snapshot.sample_count
                    || existing_row.minimum_samples != snapshot.minimum_samples
                    || existing_row.status != snapshot.status
                    || existing_row.last_pair_sequence != snapshot.last_pair_sequence
                    || existing_row.accumulator_state != snapshot.accumulator_state
                {
                    return Err(
                        "calibration snapshot already bound to different projection metadata"
                            .into(),
                    );
                }
                existing_row.snapshot_sequence
            }
        };

        let mut committed = snapshot.clone();
        committed.snapshot_sequence = sequence;
        Ok((committed, worker_envelope))
    }

    /// Constant-time O(1) lookup of the latest materialized `CalibrationReport`
    /// snapshot, its canonical bytes, and its WormGraph envelope for a cohort.
    pub async fn load_latest_calibration_snapshot(
        &self,
        cohort: Digest32,
    ) -> Result<Option<(CalibrationSnapshotRow, Vec<u8>, EvidenceEnvelope)>, String> {
        let mut tx = self.begin("arkhe_read").await?;
        let row = sqlx::query(
            "SELECT s.cohort_digest, s.snapshot_sequence, s.report_digest, s.history_digest,
                    s.worker_record_hash, s.sample_count, s.minimum_samples, s.status,
                    s.last_pair_sequence, s.accumulator_state,
                    w.canonical_bytes, r.envelope
             FROM public.calibration_snapshots s
             JOIN public.work_objects w
               ON w.tenant_id = s.tenant_id
              AND w.object_type = 'CalibrationReport'
              AND w.object_digest = s.report_digest
             JOIN public.wormgraph_records r
               ON r.tenant_id = s.tenant_id
              AND r.record_hash = s.report_digest
             WHERE s.tenant_id = $1 AND s.cohort_digest = $2
             ORDER BY s.snapshot_sequence DESC
             LIMIT 1",
        )
        .bind(&self.tenant)
        .bind(cohort.0.as_slice())
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| e.to_string())?;
        tx.commit().await.map_err(|e| e.to_string())?;

        match row {
            None => Ok(None),
            Some(row) => {
                let snapshot = snapshot_from_row(&row)?;
                let bytes: Vec<u8> = row.try_get("canonical_bytes").map_err(|e| e.to_string())?;
                let env_val: serde_json::Value =
                    row.try_get("envelope").map_err(|e| e.to_string())?;
                let envelope: EvidenceEnvelope =
                    serde_json::from_value(env_val).map_err(|e| e.to_string())?;
                if envelope.record_hash != snapshot.report_digest {
                    return Err("stored calibration report envelope has inconsistent hash".into());
                }
                Ok(Some((snapshot, bytes, envelope)))
            }
        }
    }

    /// Constant-time O(1) lookup of only the latest snapshot metadata row for a
    /// cohort (avoiding `work_objects` and `wormgraph_records` joins on write paths).
    pub async fn load_latest_calibration_snapshot_summary(
        &self,
        cohort: Digest32,
    ) -> Result<Option<CalibrationSnapshotRow>, String> {
        let mut tx = self.begin("arkhe_read").await?;
        let row = sqlx::query(
            "SELECT cohort_digest, snapshot_sequence, report_digest, history_digest,
                    worker_record_hash, sample_count, minimum_samples, status,
                    last_pair_sequence, accumulator_state
             FROM public.calibration_snapshots
             WHERE tenant_id = $1 AND cohort_digest = $2
             ORDER BY snapshot_sequence DESC
             LIMIT 1",
        )
        .bind(&self.tenant)
        .bind(cohort.0.as_slice())
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| e.to_string())?;
        tx.commit().await.map_err(|e| e.to_string())?;

        row.as_ref().map(snapshot_from_row).transpose()
    }

    /// List all cohorts in the current tenant whose append-only `calibration_pairs`
    /// count exceeds their latest materialized `calibration_snapshots.sample_count`
    /// (or that have no snapshot yet). Used for startup recovery after unclean shutdown.
    pub async fn list_stale_calibration_cohorts(&self) -> Result<Vec<Digest32>, String> {
        let mut tx = self.begin("arkhe_read").await?;
        let rows = sqlx::query(
            "SELECT p.cohort_digest
             FROM (
                 SELECT cohort_digest, COUNT(*)::bigint AS pair_count
                 FROM public.calibration_pairs
                 WHERE tenant_id = $1
                 GROUP BY cohort_digest
             ) p
             LEFT JOIN LATERAL (
                 SELECT s.sample_count
                 FROM public.calibration_snapshots s
                 WHERE s.tenant_id = $1 AND s.cohort_digest = p.cohort_digest
                 ORDER BY s.snapshot_sequence DESC
                 LIMIT 1
             ) latest ON TRUE
             WHERE latest.sample_count IS NULL OR p.pair_count > latest.sample_count
             ORDER BY p.cohort_digest ASC",
        )
        .bind(&self.tenant)
        .fetch_all(&mut *tx)
        .await
        .map_err(|e| e.to_string())?;
        tx.commit().await.map_err(|e| e.to_string())?;

        rows.iter()
            .map(|row| {
                let raw: Vec<u8> = row.try_get("cohort_digest").map_err(|e| e.to_string())?;
                digest_from_bytes(&raw, "cohort_digest")
            })
            .collect()
    }

    /// Return all historical snapshots for a cohort in append order for auditability.
    pub async fn list_calibration_snapshots(
        &self,
        cohort: Digest32,
    ) -> Result<Vec<CalibrationSnapshotRow>, String> {
        let mut tx = self.begin("arkhe_read").await?;
        let rows = sqlx::query(
            "SELECT cohort_digest, snapshot_sequence, report_digest, history_digest,
                    worker_record_hash, sample_count, minimum_samples, status,
                    last_pair_sequence, accumulator_state
             FROM public.calibration_snapshots
             WHERE tenant_id = $1 AND cohort_digest = $2
             ORDER BY snapshot_sequence ASC",
        )
        .bind(&self.tenant)
        .bind(cohort.0.as_slice())
        .fetch_all(&mut *tx)
        .await
        .map_err(|e| e.to_string())?;
        tx.commit().await.map_err(|e| e.to_string())?;

        rows.iter().map(snapshot_from_row).collect()
    }

    /// Batch-fetch admitted `EvidenceEnvelope` records by hash for building an
    /// immutable `EvidenceReader` snapshot in constant time on the hot path.
    pub async fn load_envelopes(
        &self,
        hashes: &[Digest32],
    ) -> Result<Vec<EvidenceEnvelope>, String> {
        if hashes.is_empty() {
            return Ok(Vec::new());
        }
        let raw_hashes = digest_slices(hashes);
        let mut tx = self.begin("arkhe_read").await?;
        let rows = sqlx::query(
            "SELECT record_hash, envelope
             FROM public.wormgraph_records
             WHERE tenant_id = $1 AND record_hash = ANY($2)",
        )
        .bind(&self.tenant)
        .bind(&raw_hashes)
        .fetch_all(&mut *tx)
        .await
        .map_err(|e| e.to_string())?;
        tx.commit().await.map_err(|e| e.to_string())?;

        rows.iter()
            .map(|row| {
                let hash_bytes: Vec<u8> = row.try_get("record_hash").map_err(|e| e.to_string())?;
                let expected = digest_from_bytes(&hash_bytes, "record_hash")?;
                let val: serde_json::Value = row.try_get("envelope").map_err(|e| e.to_string())?;
                let env: EvidenceEnvelope =
                    serde_json::from_value(val).map_err(|e| e.to_string())?;
                if env.record_hash != expected {
                    return Err("stored envelope has inconsistent record hash".into());
                }
                Ok(env)
            })
            .collect()
    }
}

fn validate_outcome_and_pair(
    outcome_envelope: &EvidenceEnvelope,
    payload_bytes: &[u8],
    pair: &CalibrationPairRow,
) -> Result<(), String> {
    if outcome_envelope.kind != CALIBRATION_OUTCOME_KIND {
        return Err("invalid calibration outcome envelope kind".into());
    }
    if outcome_envelope.record_hash == Digest32::ZERO
        || outcome_envelope.record_hash != pair.outcome_ref
        || outcome_envelope.subject != pair.prediction_ref
        || !outcome_envelope
            .causal_parents
            .contains(&pair.prediction_ref)
        || outcome_envelope.policy_digest != pair.policy_digest
        || payload_bytes.is_empty()
    {
        return Err("inconsistent calibration outcome and pair metadata".into());
    }
    if pair.cohort_digest == Digest32::ZERO
        || pair.prediction_ref == Digest32::ZERO
        || pair.predicted_bps > 10_000
        || pair.predicted_at < 0
        || pair.resolved_at <= pair.predicted_at
        || !matches!(pair.source.as_str(), "native" | "intra")
    {
        return Err("invalid calibration pair fields".into());
    }
    Ok(())
}

async fn insert_work_object_tx(
    tenant: &str,
    tx: &mut Transaction<'_, Postgres>,
    object_type: &str,
    object_digest: Digest32,
    canonical_bytes: &[u8],
) -> Result<(), String> {
    sqlx::query("SELECT public.arkhe_wormgraph_insert_work_object($1, $2, $3, $4)")
        .bind(tenant)
        .bind(object_type)
        .bind(object_digest.0.as_slice())
        .bind(canonical_bytes)
        .execute(&mut **tx)
        .await
        .map_err(map_commit_error)?;
    Ok(())
}

async fn insert_calibration_pair_tx(
    tenant: &str,
    tx: &mut Transaction<'_, Postgres>,
    pair: &CalibrationPairRow,
) -> Result<(), String> {
    let policy_bytes = pair.policy_digest.map(|d| d.0.to_vec());
    let result = sqlx::query(
        "INSERT INTO public.calibration_pairs (
             tenant_id, cohort_digest, prediction_ref, outcome_ref,
             predicted_bps, observed, predicted_at, resolved_at, policy_digest, source
         )
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
         ON CONFLICT (tenant_id, cohort_digest, prediction_ref) DO NOTHING",
    )
    .bind(tenant)
    .bind(pair.cohort_digest.0.as_slice())
    .bind(pair.prediction_ref.0.as_slice())
    .bind(pair.outcome_ref.0.as_slice())
    .bind(i32::from(pair.predicted_bps))
    .bind(pair.observed)
    .bind(pair.predicted_at)
    .bind(pair.resolved_at)
    .bind(policy_bytes.as_deref())
    .bind(&pair.source)
    .execute(&mut **tx)
    .await
    .map_err(|e| e.to_string())?;

    if result.rows_affected() == 0 {
        let existing = sqlx::query(
            "SELECT cohort_digest, prediction_ref, outcome_ref, predicted_bps,
                    observed, predicted_at, resolved_at, policy_digest, source
             FROM public.calibration_pairs
             WHERE tenant_id = $1 AND cohort_digest = $2 AND prediction_ref = $3",
        )
        .bind(tenant)
        .bind(pair.cohort_digest.0.as_slice())
        .bind(pair.prediction_ref.0.as_slice())
        .fetch_one(&mut **tx)
        .await
        .map_err(|e| e.to_string())?;
        let stored = pair_from_row(&existing)?;
        if stored != *pair {
            return Err("calibration pair already bound to different outcome or metadata".into());
        }
    }
    Ok(())
}

fn pair_and_envelopes_from_row(
    row: &PgRow,
) -> Result<(CalibrationPairRow, EvidenceEnvelope, EvidenceEnvelope), String> {
    let pair = pair_from_row(row)?;
    let pred_val: serde_json::Value = row
        .try_get("prediction_envelope")
        .map_err(|e| e.to_string())?;
    let out_val: serde_json::Value = row.try_get("outcome_envelope").map_err(|e| e.to_string())?;
    let pred_env: EvidenceEnvelope = serde_json::from_value(pred_val).map_err(|e| e.to_string())?;
    let out_env: EvidenceEnvelope = serde_json::from_value(out_val).map_err(|e| e.to_string())?;
    if pred_env.record_hash != pair.prediction_ref || out_env.record_hash != pair.outcome_ref {
        return Err("stored calibration pair envelope digest mismatch".into());
    }
    Ok((pair, pred_env, out_env))
}

fn sequenced_pair_from_row(row: &PgRow) -> Result<SequencedCalibrationPair, String> {
    let seq: i64 = row.try_get("pair_sequence").map_err(|e| e.to_string())?;
    let pair_sequence = u64::try_from(seq).map_err(|_| "negative pair_sequence".to_string())?;
    let (pair, prediction_envelope, outcome_envelope) = pair_and_envelopes_from_row(row)?;
    Ok(SequencedCalibrationPair {
        pair_sequence,
        pair,
        prediction_envelope,
        outcome_envelope,
    })
}

fn pair_from_row(row: &PgRow) -> Result<CalibrationPairRow, String> {
    let cohort: Vec<u8> = row.try_get("cohort_digest").map_err(|e| e.to_string())?;
    let pred: Vec<u8> = row.try_get("prediction_ref").map_err(|e| e.to_string())?;
    let outc: Vec<u8> = row.try_get("outcome_ref").map_err(|e| e.to_string())?;
    let predicted_bps: i32 = row.try_get("predicted_bps").map_err(|e| e.to_string())?;
    let observed: bool = row.try_get("observed").map_err(|e| e.to_string())?;
    let predicted_at: i64 = row.try_get("predicted_at").map_err(|e| e.to_string())?;
    let resolved_at: i64 = row.try_get("resolved_at").map_err(|e| e.to_string())?;
    let policy_raw: Option<Vec<u8>> = row.try_get("policy_digest").map_err(|e| e.to_string())?;
    let source: String = row.try_get("source").map_err(|e| e.to_string())?;

    let predicted_bps = u16::try_from(predicted_bps)
        .map_err(|_| "stored predicted_bps out of range".to_string())?;
    let policy_digest = policy_raw
        .as_deref()
        .map(|b| digest_from_bytes(b, "policy_digest"))
        .transpose()?;

    Ok(CalibrationPairRow {
        cohort_digest: digest_from_bytes(&cohort, "cohort_digest")?,
        prediction_ref: digest_from_bytes(&pred, "prediction_ref")?,
        outcome_ref: digest_from_bytes(&outc, "outcome_ref")?,
        predicted_bps,
        observed,
        predicted_at,
        resolved_at,
        policy_digest,
        source,
    })
}

fn snapshot_from_row(row: &PgRow) -> Result<CalibrationSnapshotRow, String> {
    let cohort: Vec<u8> = row.try_get("cohort_digest").map_err(|e| e.to_string())?;
    let seq: i64 = row
        .try_get("snapshot_sequence")
        .map_err(|e| e.to_string())?;
    let report: Vec<u8> = row.try_get("report_digest").map_err(|e| e.to_string())?;
    let history: Vec<u8> = row.try_get("history_digest").map_err(|e| e.to_string())?;
    let worker: Vec<u8> = row
        .try_get("worker_record_hash")
        .map_err(|e| e.to_string())?;
    let sample_count: i32 = row.try_get("sample_count").map_err(|e| e.to_string())?;
    let minimum_samples: i32 = row.try_get("minimum_samples").map_err(|e| e.to_string())?;
    let status: String = row.try_get("status").map_err(|e| e.to_string())?;
    let last_pair_seq: i64 = row
        .try_get("last_pair_sequence")
        .map_err(|e| e.to_string())?;
    let accumulator_state: Option<serde_json::Value> = row
        .try_get("accumulator_state")
        .map_err(|e| e.to_string())?;

    Ok(CalibrationSnapshotRow {
        cohort_digest: digest_from_bytes(&cohort, "cohort_digest")?,
        snapshot_sequence: u64::try_from(seq).map_err(|_| "negative snapshot_sequence")?,
        report_digest: digest_from_bytes(&report, "report_digest")?,
        history_digest: digest_from_bytes(&history, "history_digest")?,
        worker_record_hash: digest_from_bytes(&worker, "worker_record_hash")?,
        sample_count: u32::try_from(sample_count).map_err(|_| "negative sample_count")?,
        minimum_samples: u32::try_from(minimum_samples).map_err(|_| "negative minimum_samples")?,
        status,
        last_pair_sequence: u64::try_from(last_pair_seq)
            .map_err(|_| "negative last_pair_sequence")?,
        accumulator_state,
    })
}

async fn lock_calibration_cohort_tx(
    tenant: &str,
    cohort: Digest32,
    tx: &mut Transaction<'_, Postgres>,
) -> Result<(), String> {
    let lock_key = format!("arkhe:calibration:cohort:{tenant}:{}", cohort.to_hex());
    sqlx::query("SELECT pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtextextended($1, 0))")
        .bind(lock_key)
        .execute(&mut **tx)
        .await
        .map_err(|e| e.to_string())?;
    Ok(())
}

fn pair_envelopes_from_row(
    row: &PgRow,
    pair: &CalibrationPairRow,
) -> Result<(EvidenceEnvelope, EvidenceEnvelope), String> {
    let pred_val: serde_json::Value = row
        .try_get("prediction_envelope")
        .map_err(|e| e.to_string())?;
    let out_val: serde_json::Value = row.try_get("outcome_envelope").map_err(|e| e.to_string())?;
    let pred_env: EvidenceEnvelope = serde_json::from_value(pred_val).map_err(|e| e.to_string())?;
    let out_env: EvidenceEnvelope = serde_json::from_value(out_val).map_err(|e| e.to_string())?;
    if pred_env.record_hash != pair.prediction_ref || out_env.record_hash != pair.outcome_ref {
        return Err("stored calibration pair envelope digest mismatch".into());
    }
    Ok((pred_env, out_env))
}

async fn load_calibration_pairs_after_tx(
    tenant: &str,
    tx: &mut Transaction<'_, Postgres>,
    cohort: Digest32,
    after_sequence: u64,
) -> Result<Vec<SequencedCalibrationPair>, String> {
    let after_seq =
        i64::try_from(after_sequence).map_err(|_| "after_sequence exceeds bigint".to_string())?;
    let rows = sqlx::query(
        "SELECT p.pair_sequence, p.cohort_digest, p.prediction_ref, p.outcome_ref, p.predicted_bps,
                p.observed, p.predicted_at, p.resolved_at, p.policy_digest, p.source,
                pred.envelope AS prediction_envelope,
                outc.envelope AS outcome_envelope
         FROM public.calibration_pairs p
         JOIN public.wormgraph_records pred
           ON pred.tenant_id = p.tenant_id AND pred.record_hash = p.prediction_ref
         JOIN public.wormgraph_records outc
           ON outc.tenant_id = p.tenant_id AND outc.record_hash = p.outcome_ref
         WHERE p.tenant_id = $1 AND p.cohort_digest = $2 AND p.pair_sequence > $3
         ORDER BY p.pair_sequence ASC",
    )
    .bind(tenant)
    .bind(cohort.0.as_slice())
    .bind(after_seq)
    .fetch_all(&mut **tx)
    .await
    .map_err(|e| e.to_string())?;

    rows.iter()
        .map(|row| {
            let seq: i64 = row.try_get("pair_sequence").map_err(|e| e.to_string())?;
            let pair_sequence = u64::try_from(seq).map_err(|_| "negative pair_sequence")?;
            let pair = pair_from_row(row)?;
            let (prediction_envelope, outcome_envelope) = pair_envelopes_from_row(row, &pair)?;
            Ok(SequencedCalibrationPair {
                pair_sequence,
                pair,
                prediction_envelope,
                outcome_envelope,
            })
        })
        .collect()
}

async fn load_latest_calibration_checkpoint_tx(
    tenant: &str,
    tx: &mut Transaction<'_, Postgres>,
    cohort: Digest32,
) -> Result<Option<CalibrationCheckpointData>, String> {
    let row = sqlx::query(
        "SELECT s.cohort_digest, s.snapshot_sequence, s.report_digest, s.history_digest,
                s.worker_record_hash, s.sample_count, s.minimum_samples, s.status,
                s.last_pair_sequence, s.accumulator_state,
                w.canonical_bytes, r.envelope AS report_envelope, wr.envelope AS worker_envelope
         FROM public.calibration_snapshots s
         JOIN public.work_objects w
           ON w.tenant_id = s.tenant_id
          AND w.object_type = 'CalibrationReport'
          AND w.object_digest = s.report_digest
         JOIN public.wormgraph_records r
           ON r.tenant_id = s.tenant_id
          AND r.record_hash = s.report_digest
         JOIN public.wormgraph_records wr
           ON wr.tenant_id = s.tenant_id
          AND wr.record_hash = s.worker_record_hash
         WHERE s.tenant_id = $1 AND s.cohort_digest = $2
         ORDER BY s.snapshot_sequence DESC
         LIMIT 1",
    )
    .bind(tenant)
    .bind(cohort.0.as_slice())
    .fetch_optional(&mut **tx)
    .await
    .map_err(|e| e.to_string())?;

    match row {
        None => Ok(None),
        Some(row) => {
            let snapshot = snapshot_from_row(&row)?;
            let report_bytes: Vec<u8> =
                row.try_get("canonical_bytes").map_err(|e| e.to_string())?;
            let report_env_val: serde_json::Value =
                row.try_get("report_envelope").map_err(|e| e.to_string())?;
            let worker_env_val: serde_json::Value =
                row.try_get("worker_envelope").map_err(|e| e.to_string())?;
            let report_envelope: EvidenceEnvelope =
                serde_json::from_value(report_env_val).map_err(|e| e.to_string())?;
            let worker_envelope: EvidenceEnvelope =
                serde_json::from_value(worker_env_val).map_err(|e| e.to_string())?;
            if report_envelope.record_hash != snapshot.report_digest {
                return Err("stored calibration report envelope has inconsistent hash".into());
            }
            if worker_envelope.record_hash != snapshot.worker_record_hash {
                return Err("stored calibration worker envelope has inconsistent hash".into());
            }
            Ok(Some(CalibrationCheckpointData {
                snapshot,
                report_bytes,
                report_envelope,
                worker_envelope,
            }))
        }
    }
}
