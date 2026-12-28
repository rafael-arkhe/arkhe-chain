//! Host calibration projection service and authenticated HTTP endpoints.
//!
//! Validates incoming predictions and outcomes through `HostAdmission::admit`,
//! persists them idempotently into `PgWormGraph` and `calibration_pairs`,
//! materializes canonical `CalibrationReport` snapshots via
//! `arkhe_metacognition::self_model::calibrate_history`, and serves constant-time
//! unified assessments via `arkhe_metacognition::assess_with_snapshot`.

use crate::{
    http_auth::{AuthenticatedActor, SCOPE_CALIBRATION_READ, SCOPE_CALIBRATION_WRITE},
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
    calibration::{CalibrationPairRow, CalibrationSnapshotRow},
    PgWormGraph,
};
use axum::{
    extract::{Extension, Path, Request, State},
    http::{HeaderMap, StatusCode},
    middleware::{self, Next},
    response::Response,
    routing::{get, post},
    Json, Router,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{
    collections::{HashMap, HashSet},
    future::Future,
    pin::Pin,
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc, Mutex, Weak,
    },
    time::Duration,
};
use tokio::{sync::Notify, task::JoinHandle};

pub const DEFAULT_MINIMUM_SAMPLES: u32 = 20;
pub const DEFAULT_DEBOUNCE_WINDOW: Duration = Duration::from_millis(50);
pub const DEFAULT_RETRY_DELAY: Duration = Duration::from_millis(250);
pub const DEFAULT_MAX_CONCURRENT_COHORTS: usize = 4;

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
    pub reconciliation_pending: bool,
    pub latest_snapshot: Option<SnapshotSummary>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CalibrationReconcilerConfig {
    pub minimum_samples: u32,
    pub debounce_window: Duration,
    pub retry_delay: Duration,
    pub max_concurrent_cohorts: usize,
}

impl CalibrationReconcilerConfig {
    pub fn new(minimum_samples: u32) -> Self {
        Self {
            minimum_samples,
            debounce_window: DEFAULT_DEBOUNCE_WINDOW,
            retry_delay: DEFAULT_RETRY_DELAY,
            max_concurrent_cohorts: DEFAULT_MAX_CONCURRENT_COHORTS,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReconcilerStats {
    pub reconcile_executions: u64,
    pub reconcile_failures: u64,
    pub pending_cohorts: usize,
    pub in_flight_cohorts: usize,
}

#[derive(Debug, Clone)]
pub struct ProjectionAssessment {
    pub assessment: SelfAssessment,
    pub worker_record: WorkerExecutionRecord,
    pub snapshot_digest: Option<Digest32>,
    pub history_digest: Option<Digest32>,
    pub sample_count: Option<u32>,
}

type ReconcileFuture = Pin<Box<dyn Future<Output = Result<(), CalibrationError>> + Send>>;
type ReconcileFn = Arc<dyn Fn(Digest32) -> ReconcileFuture + Send + Sync>;
type CohortLockMap = Arc<Mutex<HashMap<Digest32, Weak<tokio::sync::Mutex<()>>>>>;

/// Guard RAII que mantém a referência forte do mutex por coorte e remove a chave
/// do mapa em `O(1)` no `Drop` assim que o último portador libera o lock.
struct CohortLockEntry {
    cohort_digest: Digest32,
    locks: CohortLockMap,
    mutex: Option<Arc<tokio::sync::Mutex<()>>>,
}

impl CohortLockEntry {
    fn acquire(locks: &CohortLockMap, cohort_digest: Digest32) -> Self {
        let mutex = {
            let mut map = locks.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(existing) = map.get(&cohort_digest).and_then(Weak::upgrade) {
                existing
            } else {
                let fresh = Arc::new(tokio::sync::Mutex::new(()));
                map.insert(cohort_digest, Arc::downgrade(&fresh));
                fresh
            }
        };
        Self {
            cohort_digest,
            locks: Arc::clone(locks),
            mutex: Some(mutex),
        }
    }

    async fn lock(&self) -> tokio::sync::MutexGuard<'_, ()> {
        self.mutex
            .as_ref()
            .expect("mutex de CohortLockEntry presente até o Drop")
            .lock()
            .await
    }
}

impl Drop for CohortLockEntry {
    fn drop(&mut self) {
        let mut map = self.locks.lock().unwrap_or_else(|e| e.into_inner());
        drop(self.mutex.take());
        if map
            .get(&self.cohort_digest)
            .is_some_and(|weak| weak.strong_count() == 0)
        {
            map.remove(&self.cohort_digest);
        }
    }
}

struct SchedulerState {
    dirty: HashMap<Digest32, tokio::time::Instant>,
    in_flight: HashSet<Digest32>,
    shutdown: bool,
    last_shutdown_error: Option<CalibrationError>,
}

struct SchedulerInner {
    debounce_window: Duration,
    retry_delay: Duration,
    max_concurrent_cohorts: usize,
    state: Mutex<SchedulerState>,
    cohort_locks: CohortLockMap,
    wake_notify: Notify,
    idle_notify: Notify,
    reconcile_executions: Arc<AtomicU64>,
    reconcile_failures: AtomicU64,
    reconcile_fn: ReconcileFn,
}

struct CoalescedCohortScheduler {
    inner: Arc<SchedulerInner>,
    worker_handle: tokio::sync::Mutex<Option<JoinHandle<()>>>,
}

impl CoalescedCohortScheduler {
    fn new(
        debounce_window: Duration,
        retry_delay: Duration,
        max_concurrent_cohorts: usize,
        cohort_locks: CohortLockMap,
        reconcile_executions: Arc<AtomicU64>,
        reconcile_fn: ReconcileFn,
    ) -> Self {
        let inner = Arc::new(SchedulerInner {
            debounce_window,
            retry_delay,
            max_concurrent_cohorts: max_concurrent_cohorts.max(1),
            state: Mutex::new(SchedulerState {
                dirty: HashMap::new(),
                in_flight: HashSet::new(),
                shutdown: false,
                last_shutdown_error: None,
            }),
            cohort_locks,
            wake_notify: Notify::new(),
            idle_notify: Notify::new(),
            reconcile_executions,
            reconcile_failures: AtomicU64::new(0),
            reconcile_fn,
        });
        let worker_handle = match tokio::runtime::Handle::try_current() {
            Ok(handle) => {
                let worker_inner = Arc::clone(&inner);
                Some(handle.spawn(run_worker_loop(worker_inner)))
            }
            Err(_) => None,
        };
        Self {
            inner,
            worker_handle: tokio::sync::Mutex::new(worker_handle),
        }
    }

    fn enqueue(&self, cohort_digest: Digest32) {
        let now = tokio::time::Instant::now();
        {
            let mut state = self.inner.state.lock().unwrap_or_else(|e| e.into_inner());
            let deadline = if state.shutdown {
                now
            } else {
                now + self.inner.debounce_window
            };
            state.dirty.entry(cohort_digest).or_insert(deadline);
        }
        self.inner.wake_notify.notify_one();
    }

    fn take_dirty(&self, cohort_digest: Digest32) {
        let mut state = self.inner.state.lock().unwrap_or_else(|e| e.into_inner());
        state.dirty.remove(&cohort_digest);
    }

    fn cohort_lock(&self, cohort_digest: Digest32) -> CohortLockEntry {
        CohortLockEntry::acquire(&self.inner.cohort_locks, cohort_digest)
    }

    #[cfg(test)]
    fn active_cohort_lock_count(&self) -> usize {
        self.inner
            .cohort_locks
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .len()
    }

    fn record_execution(&self) {
        self.inner
            .reconcile_executions
            .fetch_add(1, Ordering::Relaxed);
    }

    fn stats(&self) -> ReconcilerStats {
        let state = self.inner.state.lock().unwrap_or_else(|e| e.into_inner());
        ReconcilerStats {
            reconcile_executions: self.inner.reconcile_executions.load(Ordering::Relaxed),
            reconcile_failures: self.inner.reconcile_failures.load(Ordering::Relaxed),
            pending_cohorts: state.dirty.len(),
            in_flight_cohorts: state.in_flight.len(),
        }
    }

    async fn wait_for_idle(&self, timeout: Duration) -> Result<(), CalibrationError> {
        let deadline = tokio::time::Instant::now() + timeout;
        loop {
            let notified = self.inner.idle_notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            {
                let state = self.inner.state.lock().unwrap_or_else(|e| e.into_inner());
                if state.dirty.is_empty() && state.in_flight.is_empty() {
                    return Ok(());
                }
            }
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            if remaining.is_zero() {
                return Err(CalibrationError::Storage(
                    "timed out waiting for background calibration reconciliation".into(),
                ));
            }
            if tokio::time::timeout(remaining, notified).await.is_err() {
                return Err(CalibrationError::Storage(
                    "timed out waiting for background calibration reconciliation".into(),
                ));
            }
        }
    }

    async fn flush_all<F, Fut>(&self, mut reconcile: F) -> Result<usize, CalibrationError>
    where
        F: FnMut(Digest32) -> Fut,
        Fut: Future<Output = Result<(), CalibrationError>>,
    {
        let mut reconciled = 0usize;
        loop {
            let batch: Vec<Digest32> = {
                let mut state = self.inner.state.lock().unwrap_or_else(|e| e.into_inner());
                let ready: Vec<Digest32> = state
                    .dirty
                    .keys()
                    .copied()
                    .filter(|c| !state.in_flight.contains(c))
                    .collect();
                for c in &ready {
                    state.dirty.remove(c);
                }
                ready
            };

            if !batch.is_empty() {
                for cohort in batch {
                    reconcile(cohort).await?;
                    reconciled += 1;
                }
                continue;
            }

            let notified = self.inner.idle_notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            {
                let state = self.inner.state.lock().unwrap_or_else(|e| e.into_inner());
                if state.dirty.is_empty() && state.in_flight.is_empty() {
                    return Ok(reconciled);
                }
            }
            notified.await;
        }
    }

    async fn shutdown(&self) -> Result<(), CalibrationError> {
        {
            let mut state = self.inner.state.lock().unwrap_or_else(|e| e.into_inner());
            state.shutdown = true;
            let now = tokio::time::Instant::now();
            for deadline in state.dirty.values_mut() {
                *deadline = now;
            }
        }
        self.inner.wake_notify.notify_waiters();

        let handle = self.worker_handle.lock().await.take();
        if let Some(handle) = handle {
            if let Err(err) = handle.await {
                return Err(CalibrationError::Storage(format!(
                    "calibration reconciler worker join failed: {err}"
                )));
            }
        }

        // Drain any cohorts enqueued concurrently during shutdown or when no
        // background worker task was spawned.
        let mut remaining_error = None;
        loop {
            let next = {
                let mut state = self.inner.state.lock().unwrap_or_else(|e| e.into_inner());
                state.dirty.keys().next().copied().inspect(|c| {
                    state.dirty.remove(c);
                })
            };
            let Some(cohort) = next else {
                break;
            };
            if let Err(err) = (self.inner.reconcile_fn)(cohort).await {
                self.inner
                    .reconcile_failures
                    .fetch_add(1, Ordering::Relaxed);
                remaining_error = Some(err);
            }
        }

        let worker_error = {
            let mut state = self.inner.state.lock().unwrap_or_else(|e| e.into_inner());
            state.last_shutdown_error.take()
        };
        if let Some(err) = worker_error.or(remaining_error) {
            return Err(err);
        }
        Ok(())
    }
}

impl Drop for CoalescedCohortScheduler {
    fn drop(&mut self) {
        {
            let mut state = self.inner.state.lock().unwrap_or_else(|e| e.into_inner());
            state.shutdown = true;
            let now = tokio::time::Instant::now();
            for deadline in state.dirty.values_mut() {
                *deadline = now;
            }
        }
        self.inner.wake_notify.notify_waiters();
    }
}

async fn run_worker_loop(inner: Arc<SchedulerInner>) {
    loop {
        let mut to_dispatch = Vec::new();
        let next_deadline: Option<tokio::time::Instant>;
        let should_exit: bool;

        {
            let mut state = inner.state.lock().unwrap_or_else(|e| e.into_inner());
            let now = tokio::time::Instant::now();
            let capacity = inner
                .max_concurrent_cohorts
                .saturating_sub(state.in_flight.len());

            if capacity > 0 {
                let mut ready: Vec<(Digest32, tokio::time::Instant)> = state
                    .dirty
                    .iter()
                    .filter(|(cohort, deadline)| {
                        !state.in_flight.contains(cohort) && (state.shutdown || **deadline <= now)
                    })
                    .map(|(cohort, deadline)| (*cohort, *deadline))
                    .collect();
                ready.sort_by_key(|(_, deadline)| *deadline);
                for (cohort, _) in ready.into_iter().take(capacity) {
                    state.dirty.remove(&cohort);
                    state.in_flight.insert(cohort);
                    to_dispatch.push(cohort);
                }
            }

            if !to_dispatch.is_empty() {
                next_deadline = None;
                should_exit = false;
            } else if state.shutdown && state.dirty.is_empty() && state.in_flight.is_empty() {
                next_deadline = None;
                should_exit = true;
            } else if state.in_flight.len() >= inner.max_concurrent_cohorts {
                // Wait for an in-flight task to free capacity before dispatching more.
                next_deadline = None;
                should_exit = false;
            } else {
                next_deadline = state
                    .dirty
                    .iter()
                    .filter(|(cohort, _)| !state.in_flight.contains(cohort))
                    .map(|(_, deadline)| *deadline)
                    .min();
                should_exit = false;
            }
        }

        if should_exit {
            inner.idle_notify.notify_waiters();
            break;
        }

        if !to_dispatch.is_empty() {
            for cohort in to_dispatch {
                let task_inner = Arc::clone(&inner);
                tokio::spawn(async move {
                    let result = (task_inner.reconcile_fn)(cohort).await;
                    let mut state = task_inner.state.lock().unwrap_or_else(|e| e.into_inner());
                    state.in_flight.remove(&cohort);
                    if let Err(err) = result {
                        task_inner
                            .reconcile_failures
                            .fetch_add(1, Ordering::Relaxed);
                        tracing::warn!(
                            cohort_digest = %cohort.to_hex(),
                            error = %err,
                            shutdown = state.shutdown,
                            "background cohort calibration reconciliation failed"
                        );
                        if state.shutdown {
                            state.last_shutdown_error = Some(err);
                        } else {
                            let retry_at = tokio::time::Instant::now() + task_inner.retry_delay;
                            state
                                .dirty
                                .entry(cohort)
                                .and_modify(|existing| {
                                    if *existing < retry_at {
                                        *existing = retry_at;
                                    }
                                })
                                .or_insert(retry_at);
                        }
                    }
                    let is_idle = state.dirty.is_empty() && state.in_flight.is_empty();
                    drop(state);
                    task_inner.wake_notify.notify_one();
                    if is_idle {
                        task_inner.idle_notify.notify_waiters();
                    }
                });
            }
            continue;
        }

        match next_deadline {
            Some(deadline) => {
                tokio::select! {
                    _ = inner.wake_notify.notified() => {}
                    _ = tokio::time::sleep_until(deadline) => {}
                }
            }
            None => {
                inner.wake_notify.notified().await;
            }
        }
    }
}

pub struct CalibrationProjectionService {
    store: Arc<PgWormGraph>,
    minimum_samples: u32,
    scheduler: Arc<CoalescedCohortScheduler>,
}

impl CalibrationProjectionService {
    pub fn new(store: Arc<PgWormGraph>, minimum_samples: u32) -> Result<Self, CalibrationError> {
        Self::with_config(store, CalibrationReconcilerConfig::new(minimum_samples))
    }

    pub fn with_config(
        store: Arc<PgWormGraph>,
        config: CalibrationReconcilerConfig,
    ) -> Result<Self, CalibrationError> {
        if config.minimum_samples == 0
            || config.minimum_samples as usize > arkhe_metacognition::self_model::MAX_RESOLUTIONS
        {
            return Err(CalibrationError::InvalidInput(
                "minimum_samples must be between 1 and MAX_RESOLUTIONS".into(),
            ));
        }
        if config.max_concurrent_cohorts == 0 {
            return Err(CalibrationError::InvalidInput(
                "max_concurrent_cohorts must be at least 1".into(),
            ));
        }

        let cohort_locks: CohortLockMap = Arc::new(Mutex::new(HashMap::new()));
        let reconcile_executions = Arc::new(AtomicU64::new(0));
        let worker_store = Arc::clone(&store);
        let worker_min_samples = config.minimum_samples;
        let worker_locks = Arc::clone(&cohort_locks);
        let worker_executions = Arc::clone(&reconcile_executions);

        let reconcile_fn: ReconcileFn = Arc::new(move |cohort_digest: Digest32| {
            let store = Arc::clone(&worker_store);
            let locks = Arc::clone(&worker_locks);
            let executions = Arc::clone(&worker_executions);
            Box::pin(async move {
                let lock = CohortLockEntry::acquire(&locks, cohort_digest);
                let _guard = lock.lock().await;
                executions.fetch_add(1, Ordering::Relaxed);
                reconcile_cohort_store(&store, worker_min_samples, cohort_digest).await?;
                Ok(())
            })
        });

        let scheduler = Arc::new(CoalescedCohortScheduler::new(
            config.debounce_window,
            config.retry_delay,
            config.max_concurrent_cohorts,
            cohort_locks,
            reconcile_executions,
            reconcile_fn,
        ));

        Ok(Self {
            store,
            minimum_samples: config.minimum_samples,
            scheduler,
        })
    }

    pub fn store(&self) -> &Arc<PgWormGraph> {
        &self.store
    }

    pub fn minimum_samples(&self) -> u32 {
        self.minimum_samples
    }

    pub fn stats(&self) -> ReconcilerStats {
        self.scheduler.stats()
    }

    /// Enqueue a cohort into the deduplicated, debounced background reconciliation scheduler.
    pub fn enqueue_cohort(&self, cohort_digest: Digest32) {
        self.scheduler.enqueue(cohort_digest);
    }

    /// Synchronously reconcile a specific cohort (clearing any pending dirty flag
    /// and serializing with any in-flight background reconciliation for that cohort).
    pub async fn flush_cohort(
        &self,
        cohort_digest: Digest32,
    ) -> Result<MaterializedSnapshot, CalibrationError> {
        self.scheduler.take_dirty(cohort_digest);
        self.reconcile_cohort(cohort_digest).await
    }

    /// Drain and reconcile all currently queued/dirty cohorts synchronously.
    /// Useful for startup recovery, deterministic testing, and controlled draining.
    pub async fn flush_all(&self) -> Result<usize, CalibrationError> {
        self.scheduler
            .flush_all(|cohort| async move {
                self.reconcile_cohort(cohort).await?;
                Ok(())
            })
            .await
    }

    /// Discover all cohorts in this tenant whose `calibration_pairs` count exceeds
    /// their latest materialized snapshot (e.g. after an unclean restart) and
    /// reconcile them synchronously.
    pub async fn recover_pending_cohorts(&self) -> Result<usize, CalibrationError> {
        let stale = self
            .store
            .list_stale_calibration_cohorts()
            .await
            .map_err(CalibrationError::Storage)?;
        for cohort in &stale {
            self.enqueue_cohort(*cohort);
        }
        self.flush_all().await
    }

    /// Await natural background convergence until no cohorts are dirty or in-flight.
    pub async fn wait_for_idle(&self, timeout: Duration) -> Result<(), CalibrationError> {
        self.scheduler.wait_for_idle(timeout).await
    }

    /// Gracefully shut down the background reconciliation worker, draining all
    /// queued cohorts and updating `calibration_snapshots` before returning.
    pub async fn shutdown(&self) -> Result<(), CalibrationError> {
        self.scheduler.shutdown().await
    }

    /// Constant-time O(1) lookup of only the latest materialized snapshot summary.
    pub async fn latest_snapshot_summary(
        &self,
        cohort_digest: Digest32,
    ) -> Result<Option<SnapshotSummary>, CalibrationError> {
        let Some(row) = self
            .store
            .load_latest_calibration_snapshot_summary(cohort_digest)
            .await
            .map_err(CalibrationError::Storage)?
        else {
            return Ok(None);
        };
        let status = parse_history_status(&row.status)?;
        Ok(Some(SnapshotSummary {
            cohort_digest: row.cohort_digest,
            snapshot_sequence: row.snapshot_sequence,
            report_digest: row.report_digest,
            history_digest: row.history_digest,
            worker_record_hash: row.worker_record_hash,
            sample_count: row.sample_count,
            minimum_samples: row.minimum_samples,
            status,
        }))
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

        self.enqueue_cohort(cohort_digest);
        let latest_snapshot = self.latest_snapshot_summary(cohort_digest).await?;
        Ok(PairReceipt {
            cohort_digest,
            prediction_ref,
            outcome_ref,
            reconciliation_pending: true,
            latest_snapshot,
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

        self.enqueue_cohort(cohort_digest);
        let latest_snapshot = self.latest_snapshot_summary(cohort_digest).await?;
        Ok(PairReceipt {
            cohort_digest,
            prediction_ref,
            outcome_ref,
            reconciliation_pending: true,
            latest_snapshot,
        })
    }

    /// Reconcile/rebuild the canonical `CalibrationReport` snapshot for a cohort
    /// from its persisted append-only `calibration_pairs` and `wormgraph_records`.
    /// Serialized per cohort so concurrent direct and background reconciliations
    /// never execute simultaneously for the same cohort.
    pub async fn reconcile_cohort(
        &self,
        cohort_digest: Digest32,
    ) -> Result<MaterializedSnapshot, CalibrationError> {
        let lock = self.scheduler.cohort_lock(cohort_digest);
        let _guard = lock.lock().await;
        self.scheduler.record_execution();
        reconcile_cohort_store(&self.store, self.minimum_samples, cohort_digest).await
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

async fn reconcile_cohort_store(
    store: &PgWormGraph,
    minimum_samples: u32,
    cohort_digest: Digest32,
) -> Result<MaterializedSnapshot, CalibrationError> {
    let rows = store
        .load_calibration_pairs(cohort_digest)
        .await
        .map_err(CalibrationError::Storage)?;

    let mut samples = Vec::with_capacity(rows.len());
    let mut envelopes = Vec::with_capacity(rows.len() * 2);
    for (pair, pred_env, out_env) in rows {
        samples.push(ResolvedPrediction {
            prediction_ref: pair.prediction_ref,
            outcome_ref: pair.outcome_ref,
            predicted_bps: pair.predicted_bps,
            observed: pair.observed,
            predicted_at: pair.predicted_at,
            resolved_at: pair.resolved_at,
        });
        envelopes.push(pred_env);
        envelopes.push(out_env);
    }

    let reader = SnapshotReader::from_snapshot(envelopes)
        .map_err(|e| CalibrationError::Storage(format!("snapshot build failed: {e}")))?;
    let (report, worker_record) =
        calibrate_history(cohort_digest, minimum_samples, &samples, &reader)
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
        last_pair_sequence: 0,
        accumulator_state: None,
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

fn parse_history_status(status: &str) -> Result<HistoryStatus, CalibrationError> {
    match status {
        "InsufficientHistory" => Ok(HistoryStatus::InsufficientHistory),
        "DescriptiveMetricsAvailable" => Ok(HistoryStatus::DescriptiveMetricsAvailable),
        other => Err(CalibrationError::Storage(format!(
            "unknown calibration snapshot status: {other}"
        ))),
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
    pub delegation_key: Option<Vec<u8>>,
    pub allow_static_dev_token: bool,
    pub jti_replay_cache: Arc<crate::http_auth::JtiReplayCache>,
    pub fencing_epoch_guard: Arc<crate::http_auth::FencingEpochGuard>,
}

impl CalibrationEndpoint {
    /// Constrói `CalibrationEndpoint` com a política unificada de autenticação HMAC delegada.
    pub fn with_auth(
        service: Arc<CalibrationProjectionService>,
        auth: crate::http_auth::HttpAuthPolicy,
    ) -> Self {
        Self {
            service,
            token: auth.static_dev_token,
            delegation_key: auth.delegation_key,
            allow_static_dev_token: auth.allow_static_dev_token,
            jti_replay_cache: auth.jti_replay_cache,
            fencing_epoch_guard: auth.fencing_epoch_guard,
        }
    }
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

async fn require_calibration_auth(
    State(ep): State<Arc<CalibrationEndpoint>>,
    mut request: Request,
    next: Next,
) -> Result<Response, HttpApiError> {
    let locale = resolve_locale(request.headers());
    let auth = crate::http_auth::authenticate_delegated_bearer(
        request.headers(),
        crate::http_auth::DelegatedAuthPolicy {
            delegation_key: ep.delegation_key.as_deref(),
            allow_static_dev_token: ep.allow_static_dev_token,
            static_token: &ep.token,
            static_actor: "calibration-static-dev",
            jti_replay_cache: &ep.jti_replay_cache,
            fencing_epoch_guard: &ep.fencing_epoch_guard,
            require_fencing_epoch: crate::http_auth::is_mutating_http_method(request.method()),
        },
        locale,
    )?;
    request.extensions_mut().insert(auth);
    Ok(next.run(request).await)
}

async fn submit_prediction(
    State(ep): State<Arc<CalibrationEndpoint>>,
    Extension(auth): Extension<AuthenticatedActor>,
    headers: HeaderMap,
    Json(req): Json<PredictionSubmission>,
) -> Result<Json<Value>, HttpApiError> {
    let locale = resolve_locale(&headers);
    auth.require_scope(SCOPE_CALIBRATION_WRITE, locale)?;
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
    Extension(auth): Extension<AuthenticatedActor>,
    headers: HeaderMap,
    Json(req): Json<OutcomeSubmission>,
) -> Result<Json<Value>, HttpApiError> {
    let locale = resolve_locale(&headers);
    auth.require_scope(SCOPE_CALIBRATION_WRITE, locale)?;
    let receipt = ep
        .service
        .ingest_outcome(&req)
        .await
        .map_err(|e| map_http_error(e, locale))?;
    Ok(Json(pair_receipt_json(&receipt)))
}

async fn submit_pair(
    State(ep): State<Arc<CalibrationEndpoint>>,
    Extension(auth): Extension<AuthenticatedActor>,
    headers: HeaderMap,
    Json(req): Json<ResolvedPairSubmission>,
) -> Result<Json<Value>, HttpApiError> {
    let locale = resolve_locale(&headers);
    auth.require_scope(SCOPE_CALIBRATION_WRITE, locale)?;
    let receipt = ep
        .service
        .ingest_pair(&req)
        .await
        .map_err(|e| map_http_error(e, locale))?;
    Ok(Json(pair_receipt_json(&receipt)))
}

async fn get_cohort_snapshot(
    State(ep): State<Arc<CalibrationEndpoint>>,
    Extension(auth): Extension<AuthenticatedActor>,
    headers: HeaderMap,
    Path(cohort_hex): Path<String>,
) -> Result<Json<Value>, HttpApiError> {
    let locale = resolve_locale(&headers);
    auth.require_scope(SCOPE_CALIBRATION_READ, locale)?;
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
    Extension(auth): Extension<AuthenticatedActor>,
    headers: HeaderMap,
    Json(req): Json<AssessRequest>,
) -> Result<Json<Value>, HttpApiError> {
    let locale = resolve_locale(&headers);
    auth.require_scope(SCOPE_CALIBRATION_READ, locale)?;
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
    let mut obj = json!({
        "cohort_digest": receipt.cohort_digest.to_hex(),
        "prediction_ref": receipt.prediction_ref.to_hex(),
        "outcome_ref": receipt.outcome_ref.to_hex(),
        "reconciliation_pending": receipt.reconciliation_pending,
    });
    if let Some(summary) = &receipt.latest_snapshot {
        if let Some(map) = obj.as_object_mut() {
            map.insert("snapshot_sequence".into(), json!(summary.snapshot_sequence));
            map.insert(
                "report_digest".into(),
                json!(summary.report_digest.to_hex()),
            );
            map.insert(
                "history_digest".into(),
                json!(summary.history_digest.to_hex()),
            );
            map.insert(
                "worker_record_hash".into(),
                json!(summary.worker_record_hash.to_hex()),
            );
            map.insert("sample_count".into(), json!(summary.sample_count));
            map.insert("minimum_samples".into(), json!(summary.minimum_samples));
            map.insert("status".into(), json!(summary.status));
        }
    }
    obj
}

pub(crate) fn router_raw(endpoint: Arc<CalibrationEndpoint>) -> Router {
    http_routes::calibration_routes_raw(
        post(submit_prediction),
        post(submit_outcome),
        post(submit_pair),
        get(get_cohort_snapshot),
        post(assess_handler),
    )
    .route_layer(middleware::from_fn_with_state(
        endpoint.clone(),
        require_calibration_auth,
    ))
    .with_state(endpoint)
}

pub fn router(endpoint: Arc<CalibrationEndpoint>) -> Router {
    http_routes::calibration_routes(
        post(submit_prediction),
        post(submit_outcome),
        post(submit_pair),
        get(get_cohort_snapshot),
        post(assess_handler),
    )
    .route_layer(middleware::from_fn_with_state(
        endpoint.clone(),
        require_calibration_auth,
    ))
    .with_state(endpoint)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicUsize;

    fn make_test_scheduler(
        debounce_window: Duration,
        retry_delay: Duration,
        max_concurrent_cohorts: usize,
        reconcile_fn: ReconcileFn,
    ) -> CoalescedCohortScheduler {
        CoalescedCohortScheduler::new(
            debounce_window,
            retry_delay,
            max_concurrent_cohorts,
            Arc::new(Mutex::new(HashMap::new())),
            Arc::new(AtomicU64::new(0)),
            reconcile_fn,
        )
    }

    #[tokio::test]
    async fn scheduler_coalesces_burst_and_serializes_per_cohort() {
        let cohort = cohort_digest_for_id("burst-cohort").unwrap();
        let active = Arc::new(AtomicUsize::new(0));
        let max_active = Arc::new(AtomicUsize::new(0));
        let calls = Arc::new(AtomicUsize::new(0));

        let active_c = Arc::clone(&active);
        let max_active_c = Arc::clone(&max_active);
        let calls_c = Arc::clone(&calls);

        let scheduler = make_test_scheduler(
            Duration::from_millis(60),
            Duration::from_millis(20),
            4,
            Arc::new(move |_cohort| {
                let active = Arc::clone(&active_c);
                let max_active = Arc::clone(&max_active_c);
                let calls = Arc::clone(&calls_c);
                Box::pin(async move {
                    let cur = active.fetch_add(1, Ordering::SeqCst) + 1;
                    max_active.fetch_max(cur, Ordering::SeqCst);
                    calls.fetch_add(1, Ordering::SeqCst);
                    tokio::time::sleep(Duration::from_millis(25)).await;
                    active.fetch_sub(1, Ordering::SeqCst);
                    Ok(())
                })
            }),
        );

        for _ in 0..20 {
            scheduler.enqueue(cohort);
        }
        scheduler
            .wait_for_idle(Duration::from_secs(2))
            .await
            .unwrap();
        scheduler.shutdown().await.unwrap();

        assert_eq!(calls.load(Ordering::SeqCst), 1);
        assert_eq!(max_active.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn scheduler_retries_failed_cohort_without_dropping_notification() {
        let cohort = cohort_digest_for_id("retry-cohort").unwrap();
        let attempts = Arc::new(AtomicUsize::new(0));
        let attempts_c = Arc::clone(&attempts);

        let scheduler = make_test_scheduler(
            Duration::from_millis(15),
            Duration::from_millis(25),
            2,
            Arc::new(move |_cohort| {
                let attempts = Arc::clone(&attempts_c);
                Box::pin(async move {
                    let n = attempts.fetch_add(1, Ordering::SeqCst) + 1;
                    if n == 1 {
                        Err(CalibrationError::Storage("transient db error".into()))
                    } else {
                        Ok(())
                    }
                })
            }),
        );

        scheduler.enqueue(cohort);
        scheduler
            .wait_for_idle(Duration::from_secs(2))
            .await
            .unwrap();
        assert_eq!(attempts.load(Ordering::SeqCst), 2);
        assert_eq!(scheduler.stats().reconcile_failures, 1);
        scheduler.shutdown().await.unwrap();
    }

    #[tokio::test]
    async fn scheduler_requeues_write_arriving_during_in_flight_reconcile() {
        let cohort = cohort_digest_for_id("inflight-cohort").unwrap();
        let calls = Arc::new(AtomicUsize::new(0));
        let started = Arc::new(Notify::new());
        let gate = Arc::new(Notify::new());

        let calls_c = Arc::clone(&calls);
        let started_c = Arc::clone(&started);
        let gate_c = Arc::clone(&gate);

        let scheduler = make_test_scheduler(
            Duration::from_millis(10),
            Duration::from_millis(20),
            2,
            Arc::new(move |_cohort| {
                let calls = Arc::clone(&calls_c);
                let started = Arc::clone(&started_c);
                let gate = Arc::clone(&gate_c);
                Box::pin(async move {
                    let n = calls.fetch_add(1, Ordering::SeqCst) + 1;
                    if n == 1 {
                        started.notify_one();
                        gate.notified().await;
                    }
                    Ok(())
                })
            }),
        );

        scheduler.enqueue(cohort);
        started.notified().await;
        // Enqueue again while the first reconciliation is in-flight.
        scheduler.enqueue(cohort);
        // Release the first reconciliation; the second must run after it completes.
        gate.notify_one();
        scheduler
            .wait_for_idle(Duration::from_secs(2))
            .await
            .unwrap();
        assert_eq!(calls.load(Ordering::SeqCst), 2);
        scheduler.shutdown().await.unwrap();
    }

    #[tokio::test]
    async fn scheduler_shutdown_drains_long_debounced_cohort_immediately() {
        let cohort = cohort_digest_for_id("shutdown-drain-cohort").unwrap();
        let calls = Arc::new(AtomicUsize::new(0));
        let calls_c = Arc::clone(&calls);

        let scheduler = make_test_scheduler(
            Duration::from_secs(60),
            Duration::from_secs(60),
            2,
            Arc::new(move |_cohort| {
                let calls = Arc::clone(&calls_c);
                Box::pin(async move {
                    calls.fetch_add(1, Ordering::SeqCst);
                    Ok(())
                })
            }),
        );

        scheduler.enqueue(cohort);
        assert_eq!(calls.load(Ordering::SeqCst), 0);
        scheduler.shutdown().await.unwrap();
        assert_eq!(calls.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn scheduler_prunes_idle_cohort_locks_after_reconciliation() {
        const COHORT_COUNT: usize = 200;
        let cohort_locks: CohortLockMap = Arc::new(Mutex::new(HashMap::new()));
        let reconciled = Arc::new(AtomicUsize::new(0));

        let worker_locks = Arc::clone(&cohort_locks);
        let worker_reconciled = Arc::clone(&reconciled);

        let scheduler = Arc::new(CoalescedCohortScheduler::new(
            Duration::from_millis(5),
            Duration::from_millis(20),
            8,
            Arc::clone(&cohort_locks),
            Arc::new(AtomicU64::new(0)),
            Arc::new(move |cohort| {
                let locks = Arc::clone(&worker_locks);
                let reconciled = Arc::clone(&worker_reconciled);
                Box::pin(async move {
                    let lock = CohortLockEntry::acquire(&locks, cohort);
                    let _guard = lock.lock().await;
                    reconciled.fetch_add(1, Ordering::SeqCst);
                    Ok(())
                })
            }),
        ));

        for i in 0..COHORT_COUNT {
            let cohort = cohort_digest_for_id(&format!("prune-cohort-{i}")).unwrap();
            scheduler.enqueue(cohort);
        }

        scheduler
            .wait_for_idle(Duration::from_secs(5))
            .await
            .unwrap();
        assert_eq!(reconciled.load(Ordering::SeqCst), COHORT_COUNT);
        assert_eq!(
            scheduler.active_cohort_lock_count(),
            0,
            "todos os locks ociosos devem ser podados em O(1) após a reconciliação"
        );

        // Verifica também o caminho direto `scheduler.cohort_lock` sob contenção concorrente:
        // a entrada permanece no mapa enquanto houver portadores ativos e é removida no último Drop.
        let shared_cohort = cohort_digest_for_id("prune-cohort-contended").unwrap();
        let first = scheduler.cohort_lock(shared_cohort);
        let second = scheduler.cohort_lock(shared_cohort);
        assert_eq!(scheduler.active_cohort_lock_count(), 1);
        {
            let _guard = first.lock().await;
            assert_eq!(scheduler.active_cohort_lock_count(), 1);
        }
        drop(first);
        assert_eq!(
            scheduler.active_cohort_lock_count(),
            1,
            "lock ainda possui um portador ativo e não pode ser podado prematuramente"
        );
        {
            let _guard = second.lock().await;
        }
        drop(second);
        assert_eq!(
            scheduler.active_cohort_lock_count(),
            0,
            "lock deve ser removido imediatamente após o último portador soltar"
        );

        // Garante exclusão mútua concorrente no mesmo coorte entre múltiplos chamadores
        // diretos e poda imediata após a conclusão das tarefas.
        let concurrent_cohort = cohort_digest_for_id("prune-cohort-concurrent").unwrap();
        let active = Arc::new(AtomicUsize::new(0));
        let max_active = Arc::new(AtomicUsize::new(0));
        let mut handles = Vec::new();
        for _ in 0..8 {
            let sched = Arc::clone(&scheduler);
            let active = Arc::clone(&active);
            let max_active = Arc::clone(&max_active);
            handles.push(tokio::spawn(async move {
                let lock = sched.cohort_lock(concurrent_cohort);
                let _guard = lock.lock().await;
                let cur = active.fetch_add(1, Ordering::SeqCst) + 1;
                max_active.fetch_max(cur, Ordering::SeqCst);
                tokio::time::sleep(Duration::from_millis(5)).await;
                active.fetch_sub(1, Ordering::SeqCst);
            }));
        }
        for handle in handles {
            handle.await.unwrap();
        }
        assert_eq!(max_active.load(Ordering::SeqCst), 1);
        assert_eq!(scheduler.active_cohort_lock_count(), 0);

        scheduler.shutdown().await.unwrap();
        assert_eq!(cohort_locks.lock().unwrap().len(), 0);
    }

    #[test]
    fn pair_receipt_json_omits_snapshot_fields_when_pending_without_prior_snapshot() {
        let cohort = cohort_digest_for_id("json-cohort").unwrap();
        let pred = Digest32::blake3(b"test", b"pred");
        let out = Digest32::blake3(b"test", b"out");
        let receipt = PairReceipt {
            cohort_digest: cohort,
            prediction_ref: pred,
            outcome_ref: out,
            reconciliation_pending: true,
            latest_snapshot: None,
        };
        let val = pair_receipt_json(&receipt);
        assert_eq!(val["cohort_digest"], cohort.to_hex());
        assert_eq!(val["prediction_ref"], pred.to_hex());
        assert_eq!(val["outcome_ref"], out.to_hex());
        assert_eq!(val["reconciliation_pending"], true);
        assert!(val.get("sample_count").is_none());
        assert!(val.get("report_digest").is_none());
    }

    #[tokio::test]
    async fn calibration_write_rejects_evidence_read_scope() {
        use arkhe_runtime_client::{
            sign_delegated_runtime_token, DelegatedRuntimeTokenClaims, RUNTIME_SCOPE_EVIDENCE_READ,
            RUNTIME_TOKEN_AUDIENCE,
        };
        use axum::{
            body::{to_bytes, Body},
            http::{header, Method, Request},
        };
        use std::time::{SystemTime, UNIX_EPOCH};
        use tower::ServiceExt;

        let store = Arc::new(
            PgWormGraph::connect_lazy_unverified(
                "postgres://arkhe_test:test@127.0.0.1:1/arkhe_test",
                "tenant-calibration-scope",
            )
            .expect("lazy pool"),
        );
        let service = Arc::new(
            CalibrationProjectionService::new(store, DEFAULT_MINIMUM_SAMPLES)
                .expect("calibration service"),
        );
        let delegation_key = b"calibration-scope-test-key-32bytes".to_vec();
        let app = router(Arc::new(CalibrationEndpoint {
            service,
            token: "static-dev-unused".into(),
            delegation_key: Some(delegation_key.clone()),
            allow_static_dev_token: false,
            jti_replay_cache: Arc::new(crate::http_auth::JtiReplayCache::default()),
            fencing_epoch_guard: Arc::new(crate::http_auth::FencingEpochGuard::default()),
        }));

        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64;
        let make_read_only_token = |jti: &str| {
            sign_delegated_runtime_token(
                &DelegatedRuntimeTokenClaims {
                    tenant_id: "tenant-calibration-scope".into(),
                    iss: "arkhe-control-plane".into(),
                    aud: RUNTIME_TOKEN_AUDIENCE.into(),
                    scope: RUNTIME_SCOPE_EVIDENCE_READ.into(),
                    iat: now - 5,
                    exp: now + 120,
                    jti: jti.into(),
                },
                &delegation_key,
            )
            .unwrap()
        };

        let cohort_hex = cohort_digest_for_id("scope-cohort").unwrap().to_hex();
        let write_cases: [(&str, Value); 3] = [
            (
                "/v1/calibration/predictions",
                json!({
                    "cohort_id": "scope-cohort",
                    "request_key": "req-1",
                    "predicted_bps": 7500,
                    "predicted_at": now,
                }),
            ),
            (
                "/v1/calibration/outcomes",
                json!({
                    "prediction_ref": Digest32([0x11; 32]).to_hex(),
                    "observed": true,
                    "resolved_at": now,
                }),
            ),
            (
                "/v1/calibration/pairs",
                json!({
                    "cohort_id": "scope-cohort",
                    "request_key": "req-pair-1",
                    "predicted_bps": 7500,
                    "observed": true,
                    "predicted_at": now - 10,
                    "resolved_at": now,
                }),
            ),
        ];

        for (idx, (uri, payload)) in write_cases.into_iter().enumerate() {
            let read_only_token = make_read_only_token(&format!("jti-cal-evidence-read-{idx}"));
            let resp = app
                .clone()
                .oneshot(
                    Request::builder()
                        .method(Method::POST)
                        .uri(uri)
                        .header(header::CONTENT_TYPE, "application/json")
                        .header(header::AUTHORIZATION, format!("Bearer {read_only_token}"))
                        .header(
                            crate::http_auth::HEADER_FENCING_EPOCH,
                            (idx + 1).to_string(),
                        )
                        .body(Body::from(serde_json::to_vec(&payload).unwrap()))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(
                resp.status(),
                StatusCode::FORBIDDEN,
                "token evidence:read deve ser bloqueado em {uri}"
            );
            let body: Value =
                serde_json::from_slice(&to_bytes(resp.into_body(), 4096).await.unwrap()).unwrap();
            assert_eq!(body["code"], "INSUFFICIENT_SCOPE");
            assert_eq!(body["required_scope"], SCOPE_CALIBRATION_WRITE);
        }

        // Rotas de leitura de calibração também exigem `calibration:read` (não `evidence:read`).
        let snap_token = make_read_only_token("jti-cal-evidence-read-snap");
        let snap_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri(format!("/v1/calibration/cohorts/{cohort_hex}/snapshot"))
                    .header(header::AUTHORIZATION, format!("Bearer {snap_token}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(snap_resp.status(), StatusCode::FORBIDDEN);
        let snap_body: Value =
            serde_json::from_slice(&to_bytes(snap_resp.into_body(), 4096).await.unwrap()).unwrap();
        assert_eq!(snap_body["code"], "INSUFFICIENT_SCOPE");
        assert_eq!(snap_body["required_scope"], SCOPE_CALIBRATION_READ);

        let assess_token = make_read_only_token("jti-cal-evidence-read-assess");
        let assess_resp = app
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/v1/calibration/assess")
                    .header(header::CONTENT_TYPE, "application/json")
                    .header(header::AUTHORIZATION, format!("Bearer {assess_token}"))
                    .header(crate::http_auth::HEADER_FENCING_EPOCH, "4")
                    .body(Body::from(
                        serde_json::to_vec(&json!({
                            "cohort_id": "scope-cohort",
                            "input_digest": Digest32([0x11; 32]).to_hex(),
                            "output_digest": Digest32([0x22; 32]).to_hex(),
                            "predicted_bps": 7500,
                            "evidence_refs": [],
                        }))
                        .unwrap(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(assess_resp.status(), StatusCode::FORBIDDEN);
        let assess_body: Value =
            serde_json::from_slice(&to_bytes(assess_resp.into_body(), 4096).await.unwrap())
                .unwrap();
        assert_eq!(assess_body["code"], "INSUFFICIENT_SCOPE");
        assert_eq!(assess_body["required_scope"], SCOPE_CALIBRATION_READ);
    }
}
