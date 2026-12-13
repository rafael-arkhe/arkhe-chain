//! Host calibration projection service and authenticated HTTP endpoints.
//!
//! Validates incoming predictions and outcomes through `HostAdmission::admit`,
//! persists them idempotently into `PgWormGraph` and `calibration_pairs`,
//! materializes canonical `CalibrationReport` snapshots via
//! `arkhe_metacognition::self_model::calibrate_history`, and serves constant-time
//! unified assessments via `arkhe_metacognition::assess_with_snapshot`.

use crate::{
    http_error::{resolve_locale, HttpApiError},
    http_routes,
};
use arkhe_cognition_sdk::{
    CanonicalEncode, Digest32, EvidenceEnvelope, EvidenceReader as SnapshotReader, HostAdmission,
    PresentedEvidence,
};
use arkhe_core::{canonical::encode_value, worker::WorkerExecutionRecord};
use arkhe_l10n::Locale;
use arkhe_metacognition::{
    assess_with_snapshot,
    self_model::{
        advance_calibration_accumulator, calibration_worker_record, outcome_payload_digest,
        prediction_payload_digest, CalibrationReport, CohortAccumulator, HistoryStatus,
        ResolvedPrediction, CALIBRATION_REPORT_KIND, OUTCOME_KIND, PREDICTION_KIND,
    },
    CalibrationSnapshotContext, SelfAssessment,
};
use arkhe_wormgraph::postgres::{
    calibration::{
        CalibrationAdvanceDecision, CalibrationCommitPayload, CalibrationPairRow,
        CalibrationSnapshotRow,
    },
    PgWormGraph,
};
use axum::{
    extract::{Path, State},
    http::{HeaderMap, StatusCode},
    routing::{get, post},
    Json, Router,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{collections::HashSet, sync::Arc};

pub const DEFAULT_MINIMUM_SAMPLES: u32 = 20;

const PAYLOAD_DOMAIN: &[u8] = b"AKG:METACOG:PAYLOAD:v1\0";
const COHORT_DOMAIN: &[u8] = b"AKG:CALIBRATION:COHORT:v1\0";
const RECORD_DOMAIN: &[u8] = b"AKG:CALIBRATION:RECORD:v1\0";
const POLICY_DOMAIN: &[u8] = b"AKG:CALIBRATION:POLICY:v1\0";

/// Derive a deterministic cohort digest from a non-empty cohort identifier.
pub fn cohort_digest_for_id(cohort_id: &str) -> Result<Digest32, String> {
    let trimmed = cohort_id.trim();
    if trimmed.is_empty() || trimmed != cohort_id {
        return Err("cohort_id must be non-empty without surrounding whitespace".into());
    }
    Ok(Digest32::blake3(COHORT_DOMAIN, cohort_id.as_bytes()))
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum CalibrationError {
    #[error("invalid calibration input: {0}")]
    InvalidInput(String),
    #[error("calibration conflict: {0}")]
    Conflict(String),
    #[error("calibration record not found: {0}")]
    NotFound(String),
    #[error("calibration storage error: {0}")]
    Storage(String),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PredictionSubmission {
    pub cohort_id: String,
    pub request_key: String,
    pub predicted_bps: u16,
    pub predicted_at: i64,
    #[serde(default)]
    pub policy_id: Option<String>,
    #[serde(default = "default_source")]
    pub source: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OutcomeSubmission {
    pub prediction_ref: String,
    pub observed: bool,
    pub resolved_at: i64,
    #[serde(default = "default_source")]
    pub source: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResolvedPairSubmission {
    pub cohort_id: String,
    pub request_key: String,
    pub predicted_bps: u16,
    pub observed: bool,
    pub predicted_at: i64,
    pub resolved_at: i64,
    #[serde(default)]
    pub policy_id: Option<String>,
    #[serde(default = "default_source")]
    pub source: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AssessRequest {
    pub cohort_id: String,
    pub input_digest: String,
    pub output_digest: String,
    pub predicted_bps: u16,
    #[serde(default)]
    pub evidence_refs: Vec<String>,
}

fn default_source() -> String {
    "native".into()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct StoredPredictionMetadata {
    cohort_id: String,
    cohort_digest: String,
    request_key: String,
    predicted_bps: u16,
    predicted_at: i64,
    policy_id: Option<String>,
    policy_digest: Option<String>,
    source: String,
    record_bytes_hex: String,
    payload_bytes_hex: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PredictionReceipt {
    pub cohort_digest: Digest32,
    pub prediction_ref: Digest32,
    pub payload_digest: Digest32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SnapshotSummary {
    pub cohort_digest: Digest32,
    pub snapshot_sequence: u64,
    pub report_digest: Digest32,
    pub history_digest: Digest32,
    pub worker_record_hash: Digest32,
    pub sample_count: u32,
    pub minimum_samples: u32,
    pub status: HistoryStatus,
}

#[derive(Debug, Clone)]
pub struct MaterializedSnapshot {
    pub summary: SnapshotSummary,
    pub report: CalibrationReport,
    pub report_envelope: EvidenceEnvelope,
    pub worker_record: WorkerExecutionRecord,
}

#[derive(Debug, Clone)]
pub struct PairReceipt {
    pub cohort_digest: Digest32,
    pub prediction_ref: Digest32,
    pub outcome_ref: Digest32,
    pub snapshot: MaterializedSnapshot,
}

#[derive(Debug, Clone)]
pub struct ProjectionAssessment {
    pub assessment: SelfAssessment,
    pub worker_record: WorkerExecutionRecord,
    pub snapshot_digest: Option<Digest32>,
    pub history_digest: Option<Digest32>,
    pub sample_count: Option<u32>,
}

pub struct CalibrationProjectionService {
    store: Arc<PgWormGraph>,
    minimum_samples: u32,
}

impl CalibrationProjectionService {
    pub fn new(store: Arc<PgWormGraph>, minimum_samples: u32) -> Result<Self, CalibrationError> {
        if minimum_samples == 0
            || minimum_samples as usize > arkhe_metacognition::self_model::MAX_RESOLUTIONS
        {
            return Err(CalibrationError::InvalidInput(
                "minimum_samples must be between 1 and MAX_RESOLUTIONS".into(),
            ));
        }
        Ok(Self {
            store,
            minimum_samples,
        })
    }

    pub fn store(&self) -> &Arc<PgWormGraph> {
        &self.store
    }

    pub fn minimum_samples(&self) -> u32 {
        self.minimum_samples
    }

    /// Validate a prediction via `HostAdmission::admit` and persist it idempotently.
    pub async fn ingest_prediction(
        &self,
        req: &PredictionSubmission,
    ) -> Result<PredictionReceipt, CalibrationError> {
        validate_source(&req.source)?;
        if req.request_key.trim().is_empty() {
            return Err(CalibrationError::InvalidInput(
                "request_key is required".into(),
            ));
        }
        let cohort_digest =
            cohort_digest_for_id(&req.cohort_id).map_err(CalibrationError::InvalidInput)?;
        let (policy_digest, policy_bytes) = derive_policy(req.policy_id.as_deref())?;
        let payload_digest =
            prediction_payload_digest(cohort_digest, req.predicted_bps, req.predicted_at)
                .map_err(|e| CalibrationError::InvalidInput(e.into()))?;
        let payload_bytes = encode_value(&json!({
            "type": PREDICTION_KIND,
            "input_digest": cohort_digest,
            "predicted_bps": req.predicted_bps,
            "predicted_at": req.predicted_at,
        }));
        let record_bytes = encode_value(&json!({
            "kind": PREDICTION_KIND,
            "cohort": cohort_digest,
            "request_key": req.request_key,
            "payload_digest": payload_digest,
            "policy_digest": policy_digest,
        }));
        let prediction_ref = Digest32::blake3(RECORD_DOMAIN, &record_bytes);

        let envelope = EvidenceEnvelope {
            record_hash: prediction_ref,
            kind: PREDICTION_KIND.into(),
            subject: cohort_digest,
            payload_digest,
            policy_digest,
            causal_parents: vec![],
        };

        let mut admission = HostAdmission::default();
        admission
            .admit(vec![PresentedEvidence {
                envelope: envelope.clone(),
                payload_domain: PAYLOAD_DOMAIN,
                payload: &payload_bytes,
                record_domain: RECORD_DOMAIN,
                record_bytes: &record_bytes,
                subject_domain: COHORT_DOMAIN,
                subject_bytes: req.cohort_id.as_bytes(),
                policy_domain: if policy_digest.is_some() {
                    POLICY_DOMAIN
                } else {
                    b""
                },
                policy: &policy_bytes,
            }])
            .map_err(|e| CalibrationError::InvalidInput(e.into()))?;

        let stored_meta = StoredPredictionMetadata {
            cohort_id: req.cohort_id.clone(),
            cohort_digest: cohort_digest.to_hex(),
            request_key: req.request_key.clone(),
            predicted_bps: req.predicted_bps,
            predicted_at: req.predicted_at,
            policy_id: req.policy_id.clone(),
            policy_digest: policy_digest.map(|d| d.to_hex()),
            source: req.source.clone(),
            record_bytes_hex: hex::encode(&record_bytes),
            payload_bytes_hex: hex::encode(&payload_bytes),
        };
        let meta_bytes = serde_json::to_vec(&stored_meta)
            .map_err(|e| CalibrationError::Storage(e.to_string()))?;

        self.store
            .commit_calibration_prediction(&envelope, &meta_bytes)
            .await
            .map_err(map_storage_err)?;

        Ok(PredictionReceipt {
            cohort_digest,
            prediction_ref,
            payload_digest,
        })
    }

    /// Validate an outcome against its persisted prediction via `HostAdmission::admit`,
    /// commit the resolved pair idempotently, and materialize the updated cohort snapshot.
    pub async fn ingest_outcome(
        &self,
        req: &OutcomeSubmission,
    ) -> Result<PairReceipt, CalibrationError> {
        validate_source(&req.source)?;
        let prediction_ref = parse_digest(&req.prediction_ref)
            .map_err(|_| CalibrationError::InvalidInput("invalid prediction_ref digest".into()))?;
        let pred_meta_bytes = self
            .store
            .canonical_object("CalibrationPrediction", prediction_ref)
            .await
            .map_err(CalibrationError::Storage)?
            .ok_or_else(|| {
                CalibrationError::NotFound("referenced prediction does not exist".into())
            })?;
        let pred_meta: StoredPredictionMetadata = serde_json::from_slice(&pred_meta_bytes)
            .map_err(|e| CalibrationError::Storage(format!("corrupt prediction metadata: {e}")))?;
        let cohort_digest = parse_digest(&pred_meta.cohort_digest)
            .map_err(|_| CalibrationError::Storage("corrupt cohort_digest".into()))?;
        let (policy_digest, policy_bytes) = derive_policy(pred_meta.policy_id.as_deref())?;
        let pred_record_bytes = hex::decode(&pred_meta.record_bytes_hex)
            .map_err(|_| CalibrationError::Storage("corrupt prediction record bytes".into()))?;
        let pred_payload_bytes = hex::decode(&pred_meta.payload_bytes_hex)
            .map_err(|_| CalibrationError::Storage("corrupt prediction payload bytes".into()))?;

        if req.resolved_at <= pred_meta.predicted_at {
            return Err(CalibrationError::InvalidInput(
                "resolved_at must be strictly greater than predicted_at".into(),
            ));
        }

        let pred_payload_digest = prediction_payload_digest(
            cohort_digest,
            pred_meta.predicted_bps,
            pred_meta.predicted_at,
        )
        .map_err(|e| CalibrationError::InvalidInput(e.into()))?;
        let pred_envelope = EvidenceEnvelope {
            record_hash: prediction_ref,
            kind: PREDICTION_KIND.into(),
            subject: cohort_digest,
            payload_digest: pred_payload_digest,
            policy_digest,
            causal_parents: vec![],
        };

        let out_payload_digest =
            outcome_payload_digest(prediction_ref, req.observed, req.resolved_at)
                .map_err(|e| CalibrationError::InvalidInput(e.into()))?;
        let out_payload_bytes = encode_value(&json!({
            "type": OUTCOME_KIND,
            "input_digest": prediction_ref,
            "observed": u8::from(req.observed),
            "resolved_at": req.resolved_at,
        }));
        let out_record_bytes = encode_value(&json!({
            "kind": OUTCOME_KIND,
            "prediction_ref": prediction_ref,
            "payload_digest": out_payload_digest,
            "policy_digest": policy_digest,
        }));
        let outcome_ref = Digest32::blake3(RECORD_DOMAIN, &out_record_bytes);

        let out_envelope = EvidenceEnvelope {
            record_hash: outcome_ref,
            kind: OUTCOME_KIND.into(),
            subject: prediction_ref,
            payload_digest: out_payload_digest,
            policy_digest,
            causal_parents: vec![prediction_ref],
        };

        let mut admission = HostAdmission::default();
        let policy_dom: &[u8] = if policy_digest.is_some() {
            POLICY_DOMAIN
        } else {
            b""
        };
        admission
            .admit(vec![
                PresentedEvidence {
                    envelope: pred_envelope,
                    payload_domain: PAYLOAD_DOMAIN,
                    payload: &pred_payload_bytes,
                    record_domain: RECORD_DOMAIN,
                    record_bytes: &pred_record_bytes,
                    subject_domain: COHORT_DOMAIN,
                    subject_bytes: pred_meta.cohort_id.as_bytes(),
                    policy_domain: policy_dom,
                    policy: &policy_bytes,
                },
                PresentedEvidence {
                    envelope: out_envelope.clone(),
                    payload_domain: PAYLOAD_DOMAIN,
                    payload: &out_payload_bytes,
                    record_domain: RECORD_DOMAIN,
                    record_bytes: &out_record_bytes,
                    subject_domain: RECORD_DOMAIN,
                    subject_bytes: &pred_record_bytes,
                    policy_domain: policy_dom,
                    policy: &policy_bytes,
                },
            ])
            .map_err(|e| CalibrationError::InvalidInput(e.into()))?;

        let pair = CalibrationPairRow {
            cohort_digest,
            prediction_ref,
            outcome_ref,
            predicted_bps: pred_meta.predicted_bps,
            observed: req.observed,
            predicted_at: pred_meta.predicted_at,
            resolved_at: req.resolved_at,
            policy_digest,
            source: req.source.clone(),
        };

        self.store
            .commit_calibration_outcome_and_pair(&out_envelope, &out_payload_bytes, &pair)
            .await
            .map_err(map_storage_err)?;

        let snapshot = self.reconcile_cohort(cohort_digest).await?;
        Ok(PairReceipt {
            cohort_digest,
            prediction_ref,
            outcome_ref,
            snapshot,
        })
    }

    /// Atomically validate via `HostAdmission::admit`, ingest a resolved
    /// prediction+outcome pair idempotently (supporting native & Intra outbox
    /// replay), and materialize the updated cohort `CalibrationReport` snapshot.
    pub async fn ingest_pair(
        &self,
        req: &ResolvedPairSubmission,
    ) -> Result<PairReceipt, CalibrationError> {
        validate_source(&req.source)?;
        if req.request_key.trim().is_empty() {
            return Err(CalibrationError::InvalidInput(
                "request_key is required".into(),
            ));
        }
        if req.resolved_at <= req.predicted_at {
            return Err(CalibrationError::InvalidInput(
                "resolved_at must be strictly greater than predicted_at".into(),
            ));
        }
        let cohort_digest =
            cohort_digest_for_id(&req.cohort_id).map_err(CalibrationError::InvalidInput)?;
        let (policy_digest, policy_bytes) = derive_policy(req.policy_id.as_deref())?;

        let pred_payload_digest =
            prediction_payload_digest(cohort_digest, req.predicted_bps, req.predicted_at)
                .map_err(|e| CalibrationError::InvalidInput(e.into()))?;
        let pred_payload_bytes = encode_value(&json!({
            "type": PREDICTION_KIND,
            "input_digest": cohort_digest,
            "predicted_bps": req.predicted_bps,
            "predicted_at": req.predicted_at,
        }));
        let pred_record_bytes = encode_value(&json!({
            "kind": PREDICTION_KIND,
            "cohort": cohort_digest,
            "request_key": req.request_key,
            "payload_digest": pred_payload_digest,
            "policy_digest": policy_digest,
        }));
        let prediction_ref = Digest32::blake3(RECORD_DOMAIN, &pred_record_bytes);
        let pred_envelope = EvidenceEnvelope {
            record_hash: prediction_ref,
            kind: PREDICTION_KIND.into(),
            subject: cohort_digest,
            payload_digest: pred_payload_digest,
            policy_digest,
            causal_parents: vec![],
        };

        let out_payload_digest =
            outcome_payload_digest(prediction_ref, req.observed, req.resolved_at)
                .map_err(|e| CalibrationError::InvalidInput(e.into()))?;
        let out_payload_bytes = encode_value(&json!({
            "type": OUTCOME_KIND,
            "input_digest": prediction_ref,
            "observed": u8::from(req.observed),
            "resolved_at": req.resolved_at,
        }));
        let out_record_bytes = encode_value(&json!({
            "kind": OUTCOME_KIND,
            "prediction_ref": prediction_ref,
            "payload_digest": out_payload_digest,
            "policy_digest": policy_digest,
        }));
        let outcome_ref = Digest32::blake3(RECORD_DOMAIN, &out_record_bytes);
        let out_envelope = EvidenceEnvelope {
            record_hash: outcome_ref,
            kind: OUTCOME_KIND.into(),
            subject: prediction_ref,
            payload_digest: out_payload_digest,
            policy_digest,
            causal_parents: vec![prediction_ref],
        };

        let mut admission = HostAdmission::default();
        let policy_dom: &[u8] = if policy_digest.is_some() {
            POLICY_DOMAIN
        } else {
            b""
        };
        admission
            .admit(vec![
                PresentedEvidence {
                    envelope: pred_envelope.clone(),
                    payload_domain: PAYLOAD_DOMAIN,
                    payload: &pred_payload_bytes,
                    record_domain: RECORD_DOMAIN,
                    record_bytes: &pred_record_bytes,
                    subject_domain: COHORT_DOMAIN,
                    subject_bytes: req.cohort_id.as_bytes(),
                    policy_domain: policy_dom,
                    policy: &policy_bytes,
                },
                PresentedEvidence {
                    envelope: out_envelope.clone(),
                    payload_domain: PAYLOAD_DOMAIN,
                    payload: &out_payload_bytes,
                    record_domain: RECORD_DOMAIN,
                    record_bytes: &out_record_bytes,
                    subject_domain: RECORD_DOMAIN,
                    subject_bytes: &pred_record_bytes,
                    policy_domain: policy_dom,
                    policy: &policy_bytes,
                },
            ])
            .map_err(|e| CalibrationError::InvalidInput(e.into()))?;

        let stored_meta = StoredPredictionMetadata {
            cohort_id: req.cohort_id.clone(),
            cohort_digest: cohort_digest.to_hex(),
            request_key: req.request_key.clone(),
            predicted_bps: req.predicted_bps,
            predicted_at: req.predicted_at,
            policy_id: req.policy_id.clone(),
            policy_digest: policy_digest.map(|d| d.to_hex()),
            source: req.source.clone(),
            record_bytes_hex: hex::encode(&pred_record_bytes),
            payload_bytes_hex: hex::encode(&pred_payload_bytes),
        };
        let meta_bytes = serde_json::to_vec(&stored_meta)
            .map_err(|e| CalibrationError::Storage(e.to_string()))?;

        let pair = CalibrationPairRow {
            cohort_digest,
            prediction_ref,
            outcome_ref,
            predicted_bps: req.predicted_bps,
            observed: req.observed,
            predicted_at: req.predicted_at,
            resolved_at: req.resolved_at,
            policy_digest,
            source: req.source.clone(),
        };

        self.store
            .commit_calibration_pair(
                &pred_envelope,
                &meta_bytes,
                &out_envelope,
                &out_payload_bytes,
                &pair,
            )
            .await
            .map_err(map_storage_err)?;

        let snapshot = self.reconcile_cohort(cohort_digest).await?;
        Ok(PairReceipt {
            cohort_digest,
            prediction_ref,
            outcome_ref,
            snapshot,
        })
    }

    /// Incrementally reconcile/advance the canonical `CalibrationReport` snapshot
    /// for a cohort from its latest persisted `CohortAccumulator` checkpoint and
    /// only delta `calibration_pairs` after `last_pair_sequence`, falling back to
    /// deterministic full rebuild from sequence 1 when no checkpoint exists.
    pub async fn reconcile_cohort(
        &self,
        cohort_digest: Digest32,
    ) -> Result<MaterializedSnapshot, CalibrationError> {
        let minimum_samples = self.minimum_samples;
        let checkpoint = self
            .store
            .advance_calibration_cohort::<_, CalibrationError>(
                cohort_digest,
                |latest, delta_rows| {
                    // Fast path: existing incremental checkpoint with no new pairs and unchanged threshold.
                    if let Some(cp) = latest {
                        if cp.snapshot.accumulator_state.is_some()
                            && delta_rows.is_empty()
                            && cp.snapshot.minimum_samples == minimum_samples
                        {
                            return Ok(CalibrationAdvanceDecision::Unchanged);
                        }
                    }

                    let (prev_acc, prev_snapshot_digest, prev_report_env, prev_watermark) =
                        match latest {
                            Some(cp) => match &cp.snapshot.accumulator_state {
                                Some(acc_json) => {
                                    let acc: CohortAccumulator =
                                        serde_json::from_value(acc_json.clone()).map_err(|e| {
                                            CalibrationError::Storage(format!(
                                                "corrupt CohortAccumulator JSON: {e}"
                                            ))
                                        })?;
                                    (
                                        Some(acc),
                                        Some(cp.snapshot.report_digest),
                                        Some(cp.report_envelope.clone()),
                                        cp.snapshot.last_pair_sequence,
                                    )
                                }
                                // Legacy snapshot without accumulator_state: rebuild from sequence 1.
                                None => (None, None, None, 0),
                            },
                            None => (None, None, None, 0),
                        };

                    let mut samples = Vec::with_capacity(delta_rows.len());
                    let mut envelopes = Vec::with_capacity(
                        delta_rows.len() * 2 + usize::from(prev_report_env.is_some()),
                    );
                    let mut seen_hashes = HashSet::with_capacity(envelopes.capacity());
                    if let Some(env) = prev_report_env {
                        if seen_hashes.insert(env.record_hash) {
                            envelopes.push(env);
                        }
                    }
                    let mut last_pair_sequence = prev_watermark;
                    for row in delta_rows {
                        last_pair_sequence = last_pair_sequence.max(row.pair_sequence);
                        samples.push(ResolvedPrediction {
                            prediction_ref: row.pair.prediction_ref,
                            outcome_ref: row.pair.outcome_ref,
                            predicted_bps: row.pair.predicted_bps,
                            observed: row.pair.observed,
                            predicted_at: row.pair.predicted_at,
                            resolved_at: row.pair.resolved_at,
                        });
                        if seen_hashes.insert(row.prediction_envelope.record_hash) {
                            envelopes.push(row.prediction_envelope.clone());
                        }
                        if seen_hashes.insert(row.outcome_envelope.record_hash) {
                            envelopes.push(row.outcome_envelope.clone());
                        }
                    }

                    let reader = SnapshotReader::from_snapshot(envelopes).map_err(|e| {
                        CalibrationError::Storage(format!("snapshot build failed: {e}"))
                    })?;
                    let (next_acc, report, worker_record) = advance_calibration_accumulator(
                        prev_acc.as_ref(),
                        prev_snapshot_digest,
                        cohort_digest,
                        minimum_samples,
                        &samples,
                        &reader,
                    )
                    .map_err(|e| CalibrationError::InvalidInput(e.into()))?;

                    let report_digest = report.object_digest();
                    let report_bytes = serde_json::to_vec(&report)
                        .map_err(|e| CalibrationError::Storage(e.to_string()))?;
                    let accumulator_state = serde_json::to_value(&next_acc)
                        .map_err(|e| CalibrationError::Storage(e.to_string()))?;
                    let report_envelope = EvidenceEnvelope {
                        record_hash: report_digest,
                        kind: CALIBRATION_REPORT_KIND.into(),
                        subject: cohort_digest,
                        payload_digest: report_digest,
                        policy_digest: None,
                        causal_parents: vec![worker_record.digest()],
                    };

                    let status_str = match report.status() {
                        HistoryStatus::InsufficientHistory => "InsufficientHistory",
                        HistoryStatus::DescriptiveMetricsAvailable => "DescriptiveMetricsAvailable",
                    };
                    let row = CalibrationSnapshotRow {
                        cohort_digest,
                        snapshot_sequence: 0,
                        report_digest,
                        history_digest: report.history_digest(),
                        worker_record_hash: worker_record.digest(),
                        sample_count: report.count(),
                        minimum_samples: report.minimum_samples(),
                        status: status_str.into(),
                        last_pair_sequence,
                        accumulator_state: Some(accumulator_state),
                    };

                    Ok(CalibrationAdvanceDecision::Commit(
                        CalibrationCommitPayload {
                            report_digest,
                            report_bytes,
                            report_envelope,
                            worker_record,
                            snapshot: row,
                        },
                    ))
                },
            )
            .await?;

        let report: CalibrationReport =
            serde_json::from_slice(&checkpoint.report_bytes).map_err(|e| {
                CalibrationError::Storage(format!("corrupt CalibrationReport JSON: {e}"))
            })?;
        let worker_record = calibration_worker_record(
            checkpoint.snapshot.history_digest,
            checkpoint.snapshot.report_digest,
            checkpoint.worker_envelope.causal_parents.clone(),
        );
        if worker_record.digest() != checkpoint.snapshot.worker_record_hash {
            return Err(CalibrationError::Storage(
                "reconstructed calibration worker record digest mismatch".into(),
            ));
        }

        Ok(MaterializedSnapshot {
            summary: SnapshotSummary {
                cohort_digest: checkpoint.snapshot.cohort_digest,
                snapshot_sequence: checkpoint.snapshot.snapshot_sequence,
                report_digest: checkpoint.snapshot.report_digest,
                history_digest: checkpoint.snapshot.history_digest,
                worker_record_hash: checkpoint.snapshot.worker_record_hash,
                sample_count: checkpoint.snapshot.sample_count,
                minimum_samples: checkpoint.snapshot.minimum_samples,
                status: report.status(),
            },
            report,
            report_envelope: checkpoint.report_envelope,
            worker_record,
        })
    }

    /// Constant-time O(1) lookup of the latest materialized snapshot for a cohort.
    pub async fn latest_snapshot(
        &self,
        cohort_digest: Digest32,
    ) -> Result<Option<(SnapshotSummary, CalibrationReport, EvidenceEnvelope)>, CalibrationError>
    {
        let Some((row, bytes, envelope)) = self
            .store
            .load_latest_calibration_snapshot(cohort_digest)
            .await
            .map_err(CalibrationError::Storage)?
        else {
            return Ok(None);
        };
        let report: CalibrationReport = serde_json::from_slice(&bytes).map_err(|e| {
            CalibrationError::Storage(format!("corrupt CalibrationReport JSON: {e}"))
        })?;
        let summary = SnapshotSummary {
            cohort_digest: row.cohort_digest,
            snapshot_sequence: row.snapshot_sequence,
            report_digest: row.report_digest,
            history_digest: row.history_digest,
            worker_record_hash: row.worker_record_hash,
            sample_count: row.sample_count,
            minimum_samples: row.minimum_samples,
            status: report.status(),
        };
        Ok(Some((summary, report, envelope)))
    }

    /// Hot-path unified assessment: fetches ONLY the latest cohort snapshot and
    /// candidate `evidence_refs` envelopes in constant time (never scanning
    /// `calibration_pairs`) and invokes `arkhe_metacognition::assess_with_snapshot`.
    pub async fn assess_with_projection(
        &self,
        cohort_digest: Digest32,
        input_digest: Digest32,
        output_digest: Digest32,
        predicted_bps: u16,
        evidence_refs: Vec<Digest32>,
    ) -> Result<ProjectionAssessment, CalibrationError> {
        let latest = self.latest_snapshot(cohort_digest).await?;
        let candidate_envelopes = self
            .store
            .load_envelopes(&evidence_refs)
            .await
            .map_err(CalibrationError::Storage)?;

        let mut seen = HashSet::new();
        let mut snapshot_envelopes = Vec::with_capacity(candidate_envelopes.len() + 1);
        let (report_opt, snapshot_digest, history_digest, sample_count) = match latest {
            Some((summary, report, env)) => {
                if seen.insert(env.record_hash) {
                    snapshot_envelopes.push(env);
                }
                (
                    Some(report),
                    Some(summary.report_digest),
                    Some(summary.history_digest),
                    Some(summary.sample_count),
                )
            }
            None => (None, None, None, None),
        };
        for env in candidate_envelopes {
            if seen.insert(env.record_hash) {
                snapshot_envelopes.push(env);
            }
        }

        let reader = SnapshotReader::from_snapshot(snapshot_envelopes)
            .map_err(|e| CalibrationError::Storage(format!("snapshot build failed: {e}")))?;
        let (assessment, worker_record) = assess_with_snapshot(
            input_digest,
            output_digest,
            evidence_refs,
            Some(CalibrationSnapshotContext {
                report: report_opt.as_ref(),
                predicted_bps,
                evidence: &reader,
            }),
        );

        Ok(ProjectionAssessment {
            assessment,
            worker_record,
            snapshot_digest,
            history_digest,
            sample_count,
        })
    }
}

fn validate_source(source: &str) -> Result<(), CalibrationError> {
    if matches!(source, "native" | "intra") {
        Ok(())
    } else {
        Err(CalibrationError::InvalidInput(
            "source must be 'native' or 'intra'".into(),
        ))
    }
}

fn derive_policy(policy_id: Option<&str>) -> Result<(Option<Digest32>, Vec<u8>), CalibrationError> {
    match policy_id {
        None => Ok((None, Vec::new())),
        Some(id) => {
            if id.trim().is_empty() || id.trim() != id {
                return Err(CalibrationError::InvalidInput(
                    "policy_id must be non-empty without surrounding whitespace".into(),
                ));
            }
            let bytes = id.as_bytes().to_vec();
            Ok((Some(Digest32::blake3(POLICY_DOMAIN, &bytes)), bytes))
        }
    }
}

fn parse_digest(s: &str) -> Result<Digest32, ()> {
    let bytes = hex::decode(s).map_err(|_| ())?;
    let arr: [u8; 32] = bytes.try_into().map_err(|_| ())?;
    Ok(Digest32(arr))
}

fn map_storage_err(err: String) -> CalibrationError {
    if err.contains("conflict") || err.contains("already bound") {
        CalibrationError::Conflict(err)
    } else {
        CalibrationError::Storage(err)
    }
}

impl From<String> for CalibrationError {
    fn from(err: String) -> Self {
        map_storage_err(err)
    }
}

// ---------------------------------------------------------------------------
// Authenticated HTTP endpoint adapter
// ---------------------------------------------------------------------------

pub struct CalibrationEndpoint {
    pub service: Arc<CalibrationProjectionService>,
    pub token: String,
}

fn authenticate(
    headers: &HeaderMap,
    endpoint: &CalibrationEndpoint,
    locale: Locale,
) -> Result<(), HttpApiError> {
    let expected = format!("Bearer {}", endpoint.token);
    if headers.get("authorization").and_then(|v| v.to_str().ok()) != Some(&expected) {
        return Err(HttpApiError::new(
            StatusCode::UNAUTHORIZED,
            locale,
            "AUTH_REQUIRED",
            "http.error.AUTH_REQUIRED",
        ));
    }
    Ok(())
}

fn map_http_error(err: CalibrationError, locale: Locale) -> HttpApiError {
    match err {
        CalibrationError::InvalidInput(detail) => HttpApiError::new(
            StatusCode::BAD_REQUEST,
            locale,
            "INVALID_DIGEST",
            "http.error.INVALID_DIGEST",
        )
        .with_field("detail", Value::String(detail)),
        CalibrationError::Conflict(detail) => HttpApiError::new(
            StatusCode::CONFLICT,
            locale,
            "DISPATCH_RESERVATION_REJECTED",
            "http.error.DISPATCH_RESERVATION_REJECTED",
        )
        .with_field("detail", Value::String(detail)),
        CalibrationError::NotFound(detail) => HttpApiError::new(
            StatusCode::NOT_FOUND,
            locale,
            "EVIDENCE_NOT_FOUND",
            "http.error.EVIDENCE_NOT_FOUND",
        )
        .with_field("detail", Value::String(detail)),
        CalibrationError::Storage(detail) => HttpApiError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            locale,
            "EVIDENCE_COMMIT_FAILED",
            "http.error.EVIDENCE_COMMIT_FAILED",
        )
        .with_field("detail", Value::String(detail)),
    }
}

async fn submit_prediction(
    State(ep): State<Arc<CalibrationEndpoint>>,
    headers: HeaderMap,
    Json(req): Json<PredictionSubmission>,
) -> Result<Json<Value>, HttpApiError> {
    let locale = resolve_locale(&headers);
    authenticate(&headers, &ep, locale)?;
    let receipt = ep
        .service
        .ingest_prediction(&req)
        .await
        .map_err(|e| map_http_error(e, locale))?;
    Ok(Json(json!({
        "cohort_digest": receipt.cohort_digest.to_hex(),
        "prediction_ref": receipt.prediction_ref.to_hex(),
        "payload_digest": receipt.payload_digest.to_hex(),
    })))
}

async fn submit_outcome(
    State(ep): State<Arc<CalibrationEndpoint>>,
    headers: HeaderMap,
    Json(req): Json<OutcomeSubmission>,
) -> Result<Json<Value>, HttpApiError> {
    let locale = resolve_locale(&headers);
    authenticate(&headers, &ep, locale)?;
    let receipt = ep
        .service
        .ingest_outcome(&req)
        .await
        .map_err(|e| map_http_error(e, locale))?;
    Ok(Json(pair_receipt_json(&receipt)))
}

async fn submit_pair(
    State(ep): State<Arc<CalibrationEndpoint>>,
    headers: HeaderMap,
    Json(req): Json<ResolvedPairSubmission>,
) -> Result<Json<Value>, HttpApiError> {
    let locale = resolve_locale(&headers);
    authenticate(&headers, &ep, locale)?;
    let receipt = ep
        .service
        .ingest_pair(&req)
        .await
        .map_err(|e| map_http_error(e, locale))?;
    Ok(Json(pair_receipt_json(&receipt)))
}

async fn get_cohort_snapshot(
    State(ep): State<Arc<CalibrationEndpoint>>,
    headers: HeaderMap,
    Path(cohort_hex): Path<String>,
) -> Result<Json<Value>, HttpApiError> {
    let locale = resolve_locale(&headers);
    authenticate(&headers, &ep, locale)?;
    let cohort_digest = parse_digest(&cohort_hex).map_err(|_| {
        HttpApiError::new(
            StatusCode::BAD_REQUEST,
            locale,
            "INVALID_DIGEST",
            "http.error.INVALID_DIGEST",
        )
    })?;
    let Some((summary, report, _)) = ep
        .service
        .latest_snapshot(cohort_digest)
        .await
        .map_err(|e| map_http_error(e, locale))?
    else {
        return Err(HttpApiError::new(
            StatusCode::NOT_FOUND,
            locale,
            "EVIDENCE_NOT_FOUND",
            "http.error.EVIDENCE_NOT_FOUND",
        ));
    };
    Ok(Json(json!({
        "cohort_digest": summary.cohort_digest.to_hex(),
        "snapshot_sequence": summary.snapshot_sequence,
        "report_digest": summary.report_digest.to_hex(),
        "history_digest": summary.history_digest.to_hex(),
        "worker_record_hash": summary.worker_record_hash.to_hex(),
        "sample_count": summary.sample_count,
        "minimum_samples": summary.minimum_samples,
        "status": summary.status,
        "report": report,
    })))
}

async fn assess_handler(
    State(ep): State<Arc<CalibrationEndpoint>>,
    headers: HeaderMap,
    Json(req): Json<AssessRequest>,
) -> Result<Json<Value>, HttpApiError> {
    let locale = resolve_locale(&headers);
    authenticate(&headers, &ep, locale)?;
    let cohort_digest = cohort_digest_for_id(&req.cohort_id)
        .map_err(|e| map_http_error(CalibrationError::InvalidInput(e), locale))?;
    let input_digest = parse_digest(&req.input_digest).map_err(|_| {
        map_http_error(
            CalibrationError::InvalidInput("invalid input_digest".into()),
            locale,
        )
    })?;
    let output_digest = parse_digest(&req.output_digest).map_err(|_| {
        map_http_error(
            CalibrationError::InvalidInput("invalid output_digest".into()),
            locale,
        )
    })?;
    let mut evidence_refs = Vec::with_capacity(req.evidence_refs.len());
    for raw in &req.evidence_refs {
        evidence_refs.push(parse_digest(raw).map_err(|_| {
            map_http_error(
                CalibrationError::InvalidInput("invalid evidence_ref digest".into()),
                locale,
            )
        })?);
    }

    let result = ep
        .service
        .assess_with_projection(
            cohort_digest,
            input_digest,
            output_digest,
            req.predicted_bps,
            evidence_refs,
        )
        .await
        .map_err(|e| map_http_error(e, locale))?;

    Ok(Json(json!({
        "confidence_bps": result.assessment.confidence_bps,
        "evidence_coverage_bps": result.assessment.evidence_coverage_bps,
        "uncertainty": result.assessment.uncertainty,
        "snapshot_digest": result.snapshot_digest.map(|d| d.to_hex()),
        "history_digest": result.history_digest.map(|d| d.to_hex()),
        "sample_count": result.sample_count,
        "worker_record_digest": result.worker_record.digest().to_hex(),
    })))
}

fn pair_receipt_json(receipt: &PairReceipt) -> Value {
    json!({
        "cohort_digest": receipt.cohort_digest.to_hex(),
        "prediction_ref": receipt.prediction_ref.to_hex(),
        "outcome_ref": receipt.outcome_ref.to_hex(),
        "snapshot_sequence": receipt.snapshot.summary.snapshot_sequence,
        "report_digest": receipt.snapshot.summary.report_digest.to_hex(),
        "history_digest": receipt.snapshot.summary.history_digest.to_hex(),
        "worker_record_hash": receipt.snapshot.summary.worker_record_hash.to_hex(),
        "sample_count": receipt.snapshot.summary.sample_count,
        "minimum_samples": receipt.snapshot.summary.minimum_samples,
        "status": receipt.snapshot.summary.status,
    })
}

pub fn router(endpoint: Arc<CalibrationEndpoint>) -> Router {
    http_routes::calibration_routes(
        post(submit_prediction),
        post(submit_outcome),
        post(submit_pair),
        get(get_cohort_snapshot),
        post(assess_handler),
    )
    .with_state(endpoint)
}
