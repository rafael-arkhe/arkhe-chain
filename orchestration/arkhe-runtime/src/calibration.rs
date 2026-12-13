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
        calibrate_history, outcome_payload_digest, prediction_payload_digest, CalibrationReport,
        HistoryStatus, ResolvedPrediction, CALIBRATION_REPORT_KIND, OUTCOME_KIND, PREDICTION_KIND,
    },
    CalibrationSnapshotContext, SelfAssessment,
};
use arkhe_wormgraph::postgres::{
    calibration::{CalibrationPairRow, CalibrationSnapshotRow, SequencedCalibrationPair},
    PgWormGraph,
};
use async_trait::async_trait;
use axum::{
    extract::{Path, State},
    http::{HeaderMap, StatusCode},
    routing::{get, post},
    Json, Router,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{
    collections::{HashMap, HashSet},
    sync::{Arc, Mutex as StdMutex},
};
use tokio::sync::Mutex as AsyncMutex;

pub const DEFAULT_MINIMUM_SAMPLES: u32 = 20;
pub const DEFAULT_CACHE_MAX_COHORTS: usize = 256;
pub const DEFAULT_CACHE_MAX_MEMORY_BYTES: usize = 64 * 1024 * 1024;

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

/// Tenant-scoped key for cached cohort projection state.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct CohortCacheKey {
    pub tenant_id: String,
    pub cohort_digest: Digest32,
}

/// Configuration for the bounded in-memory per-cohort projection LRU cache.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CalibrationCacheConfig {
    /// Maximum number of `(tenant_id, cohort_digest)` entries retained in memory.
    pub max_cohorts: usize,
    /// Approximate memory cap in bytes across all cached cohorts.
    pub max_memory_bytes: usize,
}

impl Default for CalibrationCacheConfig {
    fn default() -> Self {
        Self {
            max_cohorts: DEFAULT_CACHE_MAX_COHORTS,
            max_memory_bytes: DEFAULT_CACHE_MAX_MEMORY_BYTES,
        }
    }
}

/// Observable cache and database-read counters for `CalibrationProjectionService`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct CalibrationCacheStats {
    pub cached_cohorts: usize,
    pub approx_memory_bytes: usize,
    pub cache_hits: u64,
    pub cache_misses: u64,
    pub full_loads: u64,
    pub delta_loads: u64,
    pub full_rows_read: u64,
    pub delta_rows_read: u64,
    pub evictions: u64,
}

#[derive(Debug, Default)]
struct CachedCohortState {
    hydrated: bool,
    last_sequence: u64,
    samples: Vec<ResolvedPrediction>,
    envelopes: Vec<EvidenceEnvelope>,
    seen_predictions: HashSet<Digest32>,
    approx_bytes: usize,
}

impl CachedCohortState {
    fn replace_from_full(&mut self, rows: Vec<SequencedCalibrationPair>) {
        self.samples.clear();
        self.envelopes.clear();
        self.seen_predictions.clear();
        self.last_sequence = 0;
        self.approx_bytes = 0;
        self.samples.reserve(rows.len());
        self.envelopes.reserve(rows.len() * 2);
        self.seen_predictions.reserve(rows.len());
        self.merge_delta(rows);
        self.hydrated = true;
    }

    fn merge_delta(&mut self, rows: Vec<SequencedCalibrationPair>) -> usize {
        let mut appended = 0usize;
        for row in rows {
            if row.pair_sequence > self.last_sequence {
                self.last_sequence = row.pair_sequence;
            }
            if !self.seen_predictions.insert(row.pair.prediction_ref) {
                continue;
            }
            self.approx_bytes = self.approx_bytes.saturating_add(estimate_pair_bytes(
                &row.prediction_envelope,
                &row.outcome_envelope,
            ));
            self.samples.push(ResolvedPrediction {
                prediction_ref: row.pair.prediction_ref,
                outcome_ref: row.pair.outcome_ref,
                predicted_bps: row.pair.predicted_bps,
                observed: row.pair.observed,
                predicted_at: row.pair.predicted_at,
                resolved_at: row.pair.resolved_at,
            });
            self.envelopes.push(row.prediction_envelope);
            self.envelopes.push(row.outcome_envelope);
            appended += 1;
        }
        appended
    }
}

fn estimate_envelope_bytes(env: &EvidenceEnvelope) -> usize {
    std::mem::size_of::<EvidenceEnvelope>()
        + env.kind.capacity()
        + env.causal_parents.capacity() * std::mem::size_of::<Digest32>()
}

fn estimate_pair_bytes(pred_env: &EvidenceEnvelope, out_env: &EvidenceEnvelope) -> usize {
    std::mem::size_of::<ResolvedPrediction>()
        + std::mem::size_of::<Digest32>()
        + estimate_envelope_bytes(pred_env)
        + estimate_envelope_bytes(out_env)
}

struct CacheSlot {
    entry: Arc<AsyncMutex<CachedCohortState>>,
    last_access: u64,
    approx_bytes: usize,
}

#[derive(Default)]
struct LruCacheInner {
    clock: u64,
    entries: HashMap<CohortCacheKey, CacheSlot>,
    total_bytes: usize,
    cache_hits: u64,
    cache_misses: u64,
    full_loads: u64,
    delta_loads: u64,
    full_rows_read: u64,
    delta_rows_read: u64,
    evictions: u64,
}

impl LruCacheInner {
    fn evict_lru_except(&mut self, protect: &CohortCacheKey, max_cohorts: usize, max_bytes: usize) {
        while self.entries.len() > max_cohorts || self.total_bytes > max_bytes {
            let victim = self
                .entries
                .iter()
                .filter(|(k, _)| *k != protect)
                .min_by_key(|(_, slot)| slot.last_access)
                .map(|(k, _)| k.clone());
            let Some(victim_key) = victim else {
                break;
            };
            if let Some(removed) = self.entries.remove(&victim_key) {
                self.total_bytes = self.total_bytes.saturating_sub(removed.approx_bytes);
                self.evictions += 1;
            }
        }
    }
}

/// Bounded, tenant-keyed in-memory LRU cache of validated cohort pairs and envelopes.
pub struct CohortProjectionCache {
    config: CalibrationCacheConfig,
    inner: StdMutex<LruCacheInner>,
}

impl CohortProjectionCache {
    pub fn new(config: CalibrationCacheConfig) -> Result<Self, CalibrationError> {
        if config.max_cohorts == 0 || config.max_memory_bytes == 0 {
            return Err(CalibrationError::InvalidInput(
                "calibration cache max_cohorts and max_memory_bytes must be greater than zero"
                    .into(),
            ));
        }
        Ok(Self {
            config,
            inner: StdMutex::new(LruCacheInner::default()),
        })
    }

    pub fn config(&self) -> CalibrationCacheConfig {
        self.config
    }

    pub fn stats(&self) -> CalibrationCacheStats {
        let guard = self
            .inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        CalibrationCacheStats {
            cached_cohorts: guard.entries.len(),
            approx_memory_bytes: guard.total_bytes,
            cache_hits: guard.cache_hits,
            cache_misses: guard.cache_misses,
            full_loads: guard.full_loads,
            delta_loads: guard.delta_loads,
            full_rows_read: guard.full_rows_read,
            delta_rows_read: guard.delta_rows_read,
            evictions: guard.evictions,
        }
    }

    fn get_or_insert(&self, key: &CohortCacheKey) -> Arc<AsyncMutex<CachedCohortState>> {
        let mut guard = self
            .inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        guard.clock = guard.clock.wrapping_add(1);
        let now = guard.clock;
        if let Some(slot) = guard.entries.get_mut(key) {
            slot.last_access = now;
            return Arc::clone(&slot.entry);
        }
        let entry = Arc::new(AsyncMutex::new(CachedCohortState::default()));
        guard.entries.insert(
            key.clone(),
            CacheSlot {
                entry: Arc::clone(&entry),
                last_access: now,
                approx_bytes: 0,
            },
        );
        guard.evict_lru_except(key, self.config.max_cohorts, self.config.max_memory_bytes);
        entry
    }

    fn record_full_load(&self, rows_read: usize) {
        let mut guard = self
            .inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        guard.cache_misses += 1;
        guard.full_loads += 1;
        guard.full_rows_read += rows_read as u64;
    }

    fn record_delta_load(&self, rows_read: usize) {
        let mut guard = self
            .inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        guard.cache_hits += 1;
        guard.delta_loads += 1;
        guard.delta_rows_read += rows_read as u64;
    }

    fn record_fallback_full_load(&self, rows_read: usize) {
        let mut guard = self
            .inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        guard.full_loads += 1;
        guard.full_rows_read += rows_read as u64;
    }

    fn update_entry_bytes(
        &self,
        key: &CohortCacheKey,
        entry: &Arc<AsyncMutex<CachedCohortState>>,
        new_bytes: usize,
    ) {
        let mut guard = self
            .inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        guard.clock = guard.clock.wrapping_add(1);
        let now = guard.clock;
        if let Some(slot) = guard.entries.get_mut(key) {
            if !Arc::ptr_eq(&slot.entry, entry) {
                return;
            }
            let old_bytes = slot.approx_bytes;
            slot.approx_bytes = new_bytes;
            slot.last_access = now;
            guard.total_bytes = guard
                .total_bytes
                .saturating_sub(old_bytes)
                .saturating_add(new_bytes);
            guard.evict_lru_except(key, self.config.max_cohorts, self.config.max_memory_bytes);
            if guard.total_bytes > self.config.max_memory_bytes {
                if let Some(removed) = guard.entries.remove(key) {
                    guard.total_bytes = guard.total_bytes.saturating_sub(removed.approx_bytes);
                    guard.evictions += 1;
                }
            }
        }
    }
}

#[async_trait]
trait CalibrationProjectionStore: Send + Sync {
    fn tenant(&self) -> &str;

    async fn load_calibration_pairs_full(
        &self,
        cohort: Digest32,
    ) -> Result<Vec<SequencedCalibrationPair>, String>;

    async fn load_calibration_pairs_since(
        &self,
        cohort: Digest32,
        after_sequence: u64,
    ) -> Result<Vec<SequencedCalibrationPair>, String>;

    async fn commit_calibration_snapshot(
        &self,
        report_digest: Digest32,
        report_bytes: &[u8],
        report_envelope: &EvidenceEnvelope,
        worker_record: &WorkerExecutionRecord,
        snapshot: &CalibrationSnapshotRow,
    ) -> Result<CalibrationSnapshotRow, String>;
}

#[async_trait]
impl CalibrationProjectionStore for PgWormGraph {
    fn tenant(&self) -> &str {
        PgWormGraph::tenant(self)
    }

    async fn load_calibration_pairs_full(
        &self,
        cohort: Digest32,
    ) -> Result<Vec<SequencedCalibrationPair>, String> {
        self.load_calibration_pairs_with_sequence(cohort).await
    }

    async fn load_calibration_pairs_since(
        &self,
        cohort: Digest32,
        after_sequence: u64,
    ) -> Result<Vec<SequencedCalibrationPair>, String> {
        PgWormGraph::load_calibration_pairs_since(self, cohort, after_sequence).await
    }

    async fn commit_calibration_snapshot(
        &self,
        report_digest: Digest32,
        report_bytes: &[u8],
        report_envelope: &EvidenceEnvelope,
        worker_record: &WorkerExecutionRecord,
        snapshot: &CalibrationSnapshotRow,
    ) -> Result<CalibrationSnapshotRow, String> {
        PgWormGraph::commit_calibration_snapshot(
            self,
            report_digest,
            report_bytes,
            report_envelope,
            worker_record,
            snapshot,
        )
        .await
    }
}

pub struct CalibrationProjectionService {
    store: Arc<PgWormGraph>,
    minimum_samples: u32,
    cache: Arc<CohortProjectionCache>,
}

impl CalibrationProjectionService {
    pub fn new(store: Arc<PgWormGraph>, minimum_samples: u32) -> Result<Self, CalibrationError> {
        Self::with_cache_config(store, minimum_samples, CalibrationCacheConfig::default())
    }

    pub fn with_cache_config(
        store: Arc<PgWormGraph>,
        minimum_samples: u32,
        cache_config: CalibrationCacheConfig,
    ) -> Result<Self, CalibrationError> {
        let cache = Arc::new(CohortProjectionCache::new(cache_config)?);
        Self::with_shared_cache(store, minimum_samples, cache)
    }

    pub fn with_shared_cache(
        store: Arc<PgWormGraph>,
        minimum_samples: u32,
        cache: Arc<CohortProjectionCache>,
    ) -> Result<Self, CalibrationError> {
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
            cache,
        })
    }

    pub fn store(&self) -> &Arc<PgWormGraph> {
        &self.store
    }

    pub fn minimum_samples(&self) -> u32 {
        self.minimum_samples
    }

    pub fn cache(&self) -> &Arc<CohortProjectionCache> {
        &self.cache
    }

    pub fn cache_stats(&self) -> CalibrationCacheStats {
        self.cache.stats()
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

        let snapshot = self
            .reconcile_cohort_for_prediction(cohort_digest, Some(prediction_ref))
            .await?;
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

        let snapshot = self
            .reconcile_cohort_for_prediction(cohort_digest, Some(prediction_ref))
            .await?;
        Ok(PairReceipt {
            cohort_digest,
            prediction_ref,
            outcome_ref,
            snapshot,
        })
    }

    /// Reconcile/rebuild the canonical `CalibrationReport` snapshot for a cohort
    /// from its persisted append-only `calibration_pairs` and `wormgraph_records`,
    /// using the per-cohort in-memory LRU cache and delta sequence reads when warm.
    pub async fn reconcile_cohort(
        &self,
        cohort_digest: Digest32,
    ) -> Result<MaterializedSnapshot, CalibrationError> {
        self.reconcile_cohort_for_prediction(cohort_digest, None)
            .await
    }

    async fn reconcile_cohort_for_prediction(
        &self,
        cohort_digest: Digest32,
        expected_prediction_ref: Option<Digest32>,
    ) -> Result<MaterializedSnapshot, CalibrationError> {
        reconcile_cohort_with_store(
            self.store.as_ref(),
            &self.cache,
            self.minimum_samples,
            cohort_digest,
            expected_prediction_ref,
        )
        .await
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

async fn reconcile_cohort_with_store<S: CalibrationProjectionStore + ?Sized>(
    store: &S,
    cache: &CohortProjectionCache,
    minimum_samples: u32,
    cohort_digest: Digest32,
    expected_prediction_ref: Option<Digest32>,
) -> Result<MaterializedSnapshot, CalibrationError> {
    let key = CohortCacheKey {
        tenant_id: store.tenant().to_owned(),
        cohort_digest,
    };
    let entry_arc = cache.get_or_insert(&key);
    let mut state = entry_arc.lock().await;

    if !state.hydrated {
        let rows = store
            .load_calibration_pairs_full(cohort_digest)
            .await
            .map_err(CalibrationError::Storage)?;
        cache.record_full_load(rows.len());
        state.replace_from_full(rows);
    } else {
        let delta = store
            .load_calibration_pairs_since(cohort_digest, state.last_sequence)
            .await
            .map_err(CalibrationError::Storage)?;
        cache.record_delta_load(delta.len());
        state.merge_delta(delta);

        if let Some(expected_pred) = expected_prediction_ref {
            if !state.seen_predictions.contains(&expected_pred) {
                let rows = store
                    .load_calibration_pairs_full(cohort_digest)
                    .await
                    .map_err(CalibrationError::Storage)?;
                cache.record_fallback_full_load(rows.len());
                state.replace_from_full(rows);
            }
        }
    }

    let reader = SnapshotReader::from_snapshot(state.envelopes.clone())
        .map_err(|e| CalibrationError::Storage(format!("snapshot build failed: {e}")))?;
    let (report, worker_record) =
        calibrate_history(cohort_digest, minimum_samples, &state.samples, &reader)
            .map_err(|e| CalibrationError::InvalidInput(e.into()))?;

    let report_digest = report.object_digest();
    let report_bytes =
        serde_json::to_vec(&report).map_err(|e| CalibrationError::Storage(e.to_string()))?;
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
    };
    let committed = store
        .commit_calibration_snapshot(
            report_digest,
            &report_bytes,
            &report_envelope,
            &worker_record,
            &row,
        )
        .await
        .map_err(map_storage_err)?;

    let approx_bytes = state.approx_bytes;
    drop(state);
    cache.update_entry_bytes(&key, &entry_arc, approx_bytes);

    Ok(MaterializedSnapshot {
        summary: SnapshotSummary {
            cohort_digest: committed.cohort_digest,
            snapshot_sequence: committed.snapshot_sequence,
            report_digest: committed.report_digest,
            history_digest: committed.history_digest,
            worker_record_hash: committed.worker_record_hash,
            sample_count: committed.sample_count,
            minimum_samples: committed.minimum_samples,
            status: report.status(),
        },
        report,
        report_envelope,
        worker_record,
    })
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    struct SpyCalibrationStore {
        tenant_id: String,
        rows: StdMutex<HashMap<Digest32, Vec<SequencedCalibrationPair>>>,
        next_seq: AtomicU64,
        next_snapshot_seq: AtomicU64,
        full_load_calls: AtomicU64,
        delta_load_calls: AtomicU64,
        last_delta_cursor: AtomicU64,
        last_delta_rows: AtomicU64,
    }

    impl SpyCalibrationStore {
        fn new(tenant_id: &str) -> Self {
            Self {
                tenant_id: tenant_id.into(),
                rows: StdMutex::new(HashMap::new()),
                next_seq: AtomicU64::new(1),
                next_snapshot_seq: AtomicU64::new(1),
                full_load_calls: AtomicU64::new(0),
                delta_load_calls: AtomicU64::new(0),
                last_delta_cursor: AtomicU64::new(0),
                last_delta_rows: AtomicU64::new(0),
            }
        }

        fn insert_pair_with_seq(
            &self,
            cohort_digest: Digest32,
            request_key: &str,
            predicted_bps: u16,
            observed: bool,
            predicted_at: i64,
            resolved_at: i64,
            pair_sequence: u64,
        ) -> Digest32 {
            let pred_payload_digest =
                prediction_payload_digest(cohort_digest, predicted_bps, predicted_at).unwrap();
            let pred_record_bytes = encode_value(&json!({
                "kind": PREDICTION_KIND,
                "cohort": cohort_digest,
                "request_key": request_key,
                "payload_digest": pred_payload_digest,
                "policy_digest": Option::<Digest32>::None,
            }));
            let prediction_ref = Digest32::blake3(RECORD_DOMAIN, &pred_record_bytes);
            let prediction_envelope = EvidenceEnvelope {
                record_hash: prediction_ref,
                kind: PREDICTION_KIND.into(),
                subject: cohort_digest,
                payload_digest: pred_payload_digest,
                policy_digest: None,
                causal_parents: vec![],
            };

            let out_payload_digest =
                outcome_payload_digest(prediction_ref, observed, resolved_at).unwrap();
            let out_record_bytes = encode_value(&json!({
                "kind": OUTCOME_KIND,
                "prediction_ref": prediction_ref,
                "payload_digest": out_payload_digest,
                "policy_digest": Option::<Digest32>::None,
            }));
            let outcome_ref = Digest32::blake3(RECORD_DOMAIN, &out_record_bytes);
            let outcome_envelope = EvidenceEnvelope {
                record_hash: outcome_ref,
                kind: OUTCOME_KIND.into(),
                subject: prediction_ref,
                payload_digest: out_payload_digest,
                policy_digest: None,
                causal_parents: vec![prediction_ref],
            };

            let pair = CalibrationPairRow {
                cohort_digest,
                prediction_ref,
                outcome_ref,
                predicted_bps,
                observed,
                predicted_at,
                resolved_at,
                policy_digest: None,
                source: "native".into(),
            };

            let mut guard = self.rows.lock().unwrap();
            let list = guard.entry(cohort_digest).or_default();
            if !list.iter().any(|p| p.pair.prediction_ref == prediction_ref) {
                list.push(SequencedCalibrationPair {
                    pair_sequence,
                    pair,
                    prediction_envelope,
                    outcome_envelope,
                });
                list.sort_by_key(|p| p.pair_sequence);
            }
            prediction_ref
        }

        fn push_pair(
            &self,
            cohort_digest: Digest32,
            request_key: &str,
            predicted_bps: u16,
            observed: bool,
            predicted_at: i64,
            resolved_at: i64,
        ) -> Digest32 {
            let seq = self.next_seq.fetch_add(1, Ordering::SeqCst);
            self.insert_pair_with_seq(
                cohort_digest,
                request_key,
                predicted_bps,
                observed,
                predicted_at,
                resolved_at,
                seq,
            )
        }
    }

    #[async_trait]
    impl CalibrationProjectionStore for SpyCalibrationStore {
        fn tenant(&self) -> &str {
            &self.tenant_id
        }

        async fn load_calibration_pairs_full(
            &self,
            cohort: Digest32,
        ) -> Result<Vec<SequencedCalibrationPair>, String> {
            self.full_load_calls.fetch_add(1, Ordering::SeqCst);
            let guard = self.rows.lock().unwrap();
            Ok(guard.get(&cohort).cloned().unwrap_or_default())
        }

        async fn load_calibration_pairs_since(
            &self,
            cohort: Digest32,
            after_sequence: u64,
        ) -> Result<Vec<SequencedCalibrationPair>, String> {
            self.delta_load_calls.fetch_add(1, Ordering::SeqCst);
            self.last_delta_cursor
                .store(after_sequence, Ordering::SeqCst);
            let guard = self.rows.lock().unwrap();
            let delta: Vec<_> = guard
                .get(&cohort)
                .map(|rows| {
                    rows.iter()
                        .filter(|r| r.pair_sequence > after_sequence)
                        .cloned()
                        .collect()
                })
                .unwrap_or_default();
            self.last_delta_rows
                .store(delta.len() as u64, Ordering::SeqCst);
            Ok(delta)
        }

        async fn commit_calibration_snapshot(
            &self,
            _report_digest: Digest32,
            _report_bytes: &[u8],
            _report_envelope: &EvidenceEnvelope,
            _worker_record: &WorkerExecutionRecord,
            snapshot: &CalibrationSnapshotRow,
        ) -> Result<CalibrationSnapshotRow, String> {
            let mut committed = snapshot.clone();
            committed.snapshot_sequence = self.next_snapshot_seq.fetch_add(1, Ordering::SeqCst);
            Ok(committed)
        }
    }

    #[tokio::test]
    async fn warm_reconcile_calls_delta_load_instead_of_full_load() {
        let store = SpyCalibrationStore::new("tenant-a");
        let cache = CohortProjectionCache::new(CalibrationCacheConfig::default()).unwrap();
        let cohort = cohort_digest_for_id("cohort-warm-delta").unwrap();

        let p1 = store.push_pair(cohort, "k1", 7000, true, 10, 20);
        let snap1 = reconcile_cohort_with_store(&store, &cache, 2, cohort, Some(p1))
            .await
            .unwrap();
        assert_eq!(snap1.summary.sample_count, 1);
        assert_eq!(store.full_load_calls.load(Ordering::SeqCst), 1);
        assert_eq!(store.delta_load_calls.load(Ordering::SeqCst), 0);

        let p2 = store.push_pair(cohort, "k2", 7500, false, 30, 40);
        let snap2 = reconcile_cohort_with_store(&store, &cache, 2, cohort, Some(p2))
            .await
            .unwrap();
        assert_eq!(snap2.summary.sample_count, 2);
        assert_eq!(
            snap2.summary.status,
            HistoryStatus::DescriptiveMetricsAvailable
        );
        assert_eq!(store.full_load_calls.load(Ordering::SeqCst), 1);
        assert_eq!(store.delta_load_calls.load(Ordering::SeqCst), 1);
        assert_eq!(store.last_delta_cursor.load(Ordering::SeqCst), 1);
        assert_eq!(store.last_delta_rows.load(Ordering::SeqCst), 1);

        // Cold rebuild must yield the exact same report_digest and history_digest.
        let cold_cache = CohortProjectionCache::new(CalibrationCacheConfig::default()).unwrap();
        let cold_snap = reconcile_cohort_with_store(&store, &cold_cache, 2, cohort, None)
            .await
            .unwrap();
        assert_eq!(snap2.summary.report_digest, cold_snap.summary.report_digest);
        assert_eq!(
            snap2.summary.history_digest,
            cold_snap.summary.history_digest
        );
    }

    #[tokio::test]
    async fn lru_eviction_by_cohort_cap_and_memory_cap() {
        let store = SpyCalibrationStore::new("tenant-lru");
        let cache = CohortProjectionCache::new(CalibrationCacheConfig {
            max_cohorts: 2,
            max_memory_bytes: DEFAULT_CACHE_MAX_MEMORY_BYTES,
        })
        .unwrap();
        let c1 = cohort_digest_for_id("cohort-1").unwrap();
        let c2 = cohort_digest_for_id("cohort-2").unwrap();
        let c3 = cohort_digest_for_id("cohort-3").unwrap();

        store.push_pair(c1, "k1", 7000, true, 10, 20);
        store.push_pair(c2, "k2", 7100, true, 10, 20);
        store.push_pair(c3, "k3", 7200, true, 10, 20);

        reconcile_cohort_with_store(&store, &cache, 2, c1, None)
            .await
            .unwrap();
        reconcile_cohort_with_store(&store, &cache, 2, c2, None)
            .await
            .unwrap();
        // Touch c1 so c2 becomes least recently used.
        reconcile_cohort_with_store(&store, &cache, 2, c1, None)
            .await
            .unwrap();
        assert_eq!(store.full_load_calls.load(Ordering::SeqCst), 2);
        assert_eq!(store.delta_load_calls.load(Ordering::SeqCst), 1);

        // Inserting c3 evicts c2.
        reconcile_cohort_with_store(&store, &cache, 2, c3, None)
            .await
            .unwrap();
        assert_eq!(cache.stats().cached_cohorts, 2);
        assert_eq!(cache.stats().evictions, 1);

        // c1 is still warm (delta load), while c2 was evicted (full load).
        let full_before_c1 = store.full_load_calls.load(Ordering::SeqCst);
        reconcile_cohort_with_store(&store, &cache, 2, c1, None)
            .await
            .unwrap();
        assert_eq!(store.full_load_calls.load(Ordering::SeqCst), full_before_c1);

        reconcile_cohort_with_store(&store, &cache, 2, c2, None)
            .await
            .unwrap();
        assert_eq!(
            store.full_load_calls.load(Ordering::SeqCst),
            full_before_c1 + 1
        );

        // Memory-cap eviction: allow only ~1 pair in memory so a second cohort evicts the first.
        let tiny_cache = CohortProjectionCache::new(CalibrationCacheConfig {
            max_cohorts: 16,
            max_memory_bytes: 900,
        })
        .unwrap();
        reconcile_cohort_with_store(&store, &tiny_cache, 2, c1, None)
            .await
            .unwrap();
        assert_eq!(tiny_cache.stats().cached_cohorts, 1);
        reconcile_cohort_with_store(&store, &tiny_cache, 2, c2, None)
            .await
            .unwrap();
        assert!(tiny_cache.stats().evictions >= 1);
        assert!(tiny_cache.stats().approx_memory_bytes <= 900);
    }

    #[tokio::test]
    async fn tenant_isolation_keys_cache_by_tenant_and_cohort() {
        let shared_cache = CohortProjectionCache::new(CalibrationCacheConfig::default()).unwrap();
        let store_a = SpyCalibrationStore::new("tenant-alpha");
        let store_b = SpyCalibrationStore::new("tenant-beta");
        let shared_cohort = cohort_digest_for_id("shared-cohort-id").unwrap();

        store_a.push_pair(shared_cohort, "a1", 9000, true, 10, 20);
        store_a.push_pair(shared_cohort, "a2", 9100, true, 30, 40);
        store_b.push_pair(shared_cohort, "b1", 1000, false, 10, 20);

        let snap_a = reconcile_cohort_with_store(&store_a, &shared_cache, 2, shared_cohort, None)
            .await
            .unwrap();
        let snap_b = reconcile_cohort_with_store(&store_b, &shared_cache, 2, shared_cohort, None)
            .await
            .unwrap();

        assert_eq!(snap_a.summary.sample_count, 2);
        assert_eq!(snap_b.summary.sample_count, 1);
        assert_ne!(snap_a.summary.history_digest, snap_b.summary.history_digest);
        assert_eq!(shared_cache.stats().cached_cohorts, 2);
    }

    #[tokio::test]
    async fn concurrent_writes_and_out_of_order_sequence_preserve_consistency() {
        let store = Arc::new(SpyCalibrationStore::new("tenant-concurrent"));
        let cache =
            Arc::new(CohortProjectionCache::new(CalibrationCacheConfig::default()).unwrap());
        let cohort = cohort_digest_for_id("cohort-concurrent").unwrap();

        // Hydrate with pair at sequence 5.
        let p5 = store.insert_pair_with_seq(cohort, "k5", 7000, true, 10, 20, 5);
        let snap = reconcile_cohort_with_store(store.as_ref(), &cache, 2, cohort, Some(p5))
            .await
            .unwrap();
        assert_eq!(snap.summary.sample_count, 1);

        // Simulate an earlier-allocated sequence (seq 4) committing after seq 5 was cached.
        let p4 = store.insert_pair_with_seq(cohort, "k4", 7200, false, 15, 25, 4);
        let snap_after_gap =
            reconcile_cohort_with_store(store.as_ref(), &cache, 2, cohort, Some(p4))
                .await
                .unwrap();
        assert_eq!(snap_after_gap.summary.sample_count, 2);
        assert_eq!(store.full_load_calls.load(Ordering::SeqCst), 2);

        // Concurrent warm writes on the same cohort must deduplicate cleanly.
        let mut handles = Vec::new();
        for i in 0..8u64 {
            let s = Arc::clone(&store);
            let c = Arc::clone(&cache);
            handles.push(tokio::spawn(async move {
                let pred = s.insert_pair_with_seq(
                    cohort,
                    &format!("conc-{i}"),
                    7500,
                    i % 2 == 0,
                    100 + i as i64,
                    200 + i as i64,
                    10 + i,
                );
                reconcile_cohort_with_store(s.as_ref(), &c, 2, cohort, Some(pred))
                    .await
                    .unwrap()
            }));
        }
        for h in handles {
            h.await.unwrap();
        }
        let final_warm = reconcile_cohort_with_store(store.as_ref(), &cache, 2, cohort, None)
            .await
            .unwrap();
        assert_eq!(final_warm.summary.sample_count, 10);

        let fresh_cache = CohortProjectionCache::new(CalibrationCacheConfig::default()).unwrap();
        let final_cold = reconcile_cohort_with_store(store.as_ref(), &fresh_cache, 2, cohort, None)
            .await
            .unwrap();
        assert_eq!(
            final_warm.summary.report_digest,
            final_cold.summary.report_digest
        );
        assert_eq!(
            final_warm.summary.history_digest,
            final_cold.summary.history_digest
        );
    }
}
