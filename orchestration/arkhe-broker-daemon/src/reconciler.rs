//! Asynchronous reconciliation worker for `UNCERTAIN` broker dispatches.
//!
//! - On startup, resumes uncertain checkpoints from `arkhe-state`
//!   (`Kind::Atomic` or `Kind::Journal`) and ensures every recovered in-flight
//!   operation is marked `UNCERTAIN` (never re-dispatched).
//! - Periodically queries upstream providers via [`ProviderIdempotencyClient`]
//!   to resolve `UNCERTAIN` entries without duplicate external dispatch.
//! - Escalates unresolved entries to `manual_reconciliation_requests`.

use crate::queue::{BrokerDispatchStore, UncertainJob};
use arkhe_core::Digest32;
use arkhe_state::{
    atomic::Step, persist_checkpoint, resume_uncertain, CheckpointStatus, FencedCheckpoint,
    Kind as StateKind,
};
use async_trait::async_trait;
use std::{
    collections::HashMap,
    path::PathBuf,
    sync::{Arc, Mutex},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

/// Outcome of querying an external provider's idempotency API for an uncertain operation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProviderQueryOutcome {
    /// Upstream confirmed the effect already executed and returned its receipt.
    ConfirmedCompleted { receipt: Vec<u8> },
    /// Upstream confirmed the effect was never executed.
    ConfirmedNotExecuted,
    /// Upstream still reports the request as in-flight/unknown; retry reconciliation later.
    StillPending,
    /// Outcome cannot be determined automatically; escalate immediately to manual review.
    Unresolvable { reason: String },
}

/// Provider-side idempotency status query interface held exclusively by the broker daemon.
#[async_trait]
pub trait ProviderIdempotencyClient: Send + Sync {
    async fn query_idempotency(
        &self,
        caller: &str,
        operation_id: Digest32,
        action: &str,
        scope: &str,
    ) -> Result<ProviderQueryOutcome, String>;

    /// Job-aware idempotency query allowing payment/channel adapters to inspect
    /// `job.payload` (e.g. AP2 `PaymentExecution` network & metadata) during
    /// crash reconciliation. Defaults to [`Self::query_idempotency`].
    async fn query_idempotency_for_job(
        &self,
        job: &UncertainJob,
    ) -> Result<ProviderQueryOutcome, String> {
        self.query_idempotency(&job.requested_by, job.operation_id, &job.action, &job.scope)
            .await
    }
}

/// Summary of one reconciliation sweep.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct ReconcileReport {
    pub recovered_from_state: usize,
    pub resolved_completed: usize,
    pub resolved_failed: usize,
    pub escalated_manual: usize,
    pub still_pending: usize,
}

/// Asynchronous reconciler resolving `UNCERTAIN` dispatches via provider
/// idempotency checks and escalating unresolvable entries to manual review.
pub struct ReconcilerWorker<S: BrokerDispatchStore, P: ProviderIdempotencyClient> {
    store: Arc<S>,
    provider: Arc<P>,
    state_kind: StateKind,
    state_path: PathBuf,
    max_attempts: u32,
    attempt_counts: Mutex<HashMap<(String, Digest32), u32>>,
}

impl<S: BrokerDispatchStore + 'static, P: ProviderIdempotencyClient + 'static>
    ReconcilerWorker<S, P>
{
    pub fn new(
        store: Arc<S>,
        provider: Arc<P>,
        state_kind: StateKind,
        state_path: PathBuf,
        max_attempts: u32,
    ) -> Self {
        Self {
            store,
            provider,
            state_kind,
            state_path,
            max_attempts: max_attempts.max(1),
            attempt_counts: Mutex::new(HashMap::new()),
        }
    }

    /// Run `arkhe_state::resume_uncertain` on daemon startup and ensure every
    /// recovered in-flight/preempted checkpoint is marked `UNCERTAIN` in the
    /// dispatch store so it is reconciled rather than re-dispatched.
    pub async fn recover_on_startup(&self) -> Result<Vec<FencedCheckpoint>, String> {
        let uncertain =
            resume_uncertain(self.state_kind, &self.state_path).map_err(|e| e.to_string())?;
        for cp in &uncertain {
            if let Ok(raw) = hex::decode(&cp.operation_id) {
                if let Ok(arr) = <[u8; 32]>::try_from(raw) {
                    let op_id = Digest32(arr);
                    let _ = self
                        .store
                        .mark_uncertain_recovered(
                            &cp.caller,
                            op_id,
                            cp.fence as i64,
                            "recovered in-flight checkpoint from arkhe-state after restart",
                        )
                        .await?;
                }
            }
        }
        Ok(uncertain)
    }

    /// Execute one reconciliation sweep over all non-escalated `UNCERTAIN` jobs.
    pub async fn reconcile_once(&self) -> Result<ReconcileReport, String> {
        let mut report = ReconcileReport::default();
        let uncertain_jobs = self.store.list_uncertain().await?;
        let now = unix_now();

        for job in uncertain_jobs {
            self.reconcile_job(&job, now, &mut report).await?;
        }
        Ok(report)
    }

    async fn reconcile_job(
        &self,
        job: &UncertainJob,
        now: i64,
        report: &mut ReconcileReport,
    ) -> Result<(), String> {
        let key = (job.requested_by.clone(), job.operation_id);
        let outcome = self.provider.query_idempotency_for_job(job).await;

        match outcome {
            Ok(ProviderQueryOutcome::ConfirmedCompleted { receipt }) => {
                if self.store.reconcile_succeeded(job, &receipt).await? {
                    let next_fence = (job.fence as u64).saturating_add(1);
                    let cp = FencedCheckpoint::new(
                        job.operation_id.to_hex(),
                        &job.requested_by,
                        next_fence,
                        Step(1),
                        CheckpointStatus::Completed,
                        job.operation_id.to_hex(),
                        Some(receipt),
                        Some("reconciled via provider idempotency query".into()),
                        now,
                    );
                    persist_checkpoint(self.state_kind, &self.state_path, &cp)
                        .map_err(|e| e.to_string())?;
                    self.attempt_counts.lock().unwrap().remove(&key);
                    report.resolved_completed += 1;
                }
            }
            Ok(ProviderQueryOutcome::ConfirmedNotExecuted) => {
                let reason = "provider idempotency confirmed not executed";
                if self.store.reconcile_failed(job, reason).await? {
                    let next_fence = (job.fence as u64).saturating_add(1);
                    let cp = FencedCheckpoint::new(
                        job.operation_id.to_hex(),
                        &job.requested_by,
                        next_fence,
                        Step(1),
                        CheckpointStatus::Failed,
                        job.operation_id.to_hex(),
                        None,
                        Some(reason.into()),
                        now,
                    );
                    persist_checkpoint(self.state_kind, &self.state_path, &cp)
                        .map_err(|e| e.to_string())?;
                    self.attempt_counts.lock().unwrap().remove(&key);
                    report.resolved_failed += 1;
                }
            }
            Ok(ProviderQueryOutcome::Unresolvable { reason }) => {
                self.store
                    .escalate_manual_reconciliation(job, &reason)
                    .await?;
                self.attempt_counts.lock().unwrap().remove(&key);
                report.escalated_manual += 1;
            }
            Ok(ProviderQueryOutcome::StillPending) => {
                let attempts = {
                    let mut counts = self.attempt_counts.lock().unwrap();
                    let entry = counts.entry(key.clone()).or_insert(0);
                    *entry += 1;
                    *entry
                };
                if attempts >= self.max_attempts {
                    self.store
                        .escalate_manual_reconciliation(
                            job,
                            &format!(
                                "provider status remained pending after {attempts} reconciliation attempts"
                            ),
                        )
                        .await?;
                    self.attempt_counts.lock().unwrap().remove(&key);
                    report.escalated_manual += 1;
                } else {
                    report.still_pending += 1;
                }
            }
            Err(err) => {
                let attempts = {
                    let mut counts = self.attempt_counts.lock().unwrap();
                    let entry = counts.entry(key.clone()).or_insert(0);
                    *entry += 1;
                    *entry
                };
                if attempts >= self.max_attempts {
                    self.store
                        .escalate_manual_reconciliation(
                            job,
                            &format!(
                                "provider idempotency query failed after {attempts} attempts: {err}"
                            ),
                        )
                        .await?;
                    self.attempt_counts.lock().unwrap().remove(&key);
                    report.escalated_manual += 1;
                } else {
                    report.still_pending += 1;
                }
            }
        }
        Ok(())
    }

    /// Spawn the asynchronous reconciliation background loop.
    pub fn spawn_loop(
        self: Arc<Self>,
        interval: Duration,
        mut shutdown: tokio::sync::watch::Receiver<bool>,
    ) -> tokio::task::JoinHandle<()> {
        tokio::spawn(async move {
            loop {
                if *shutdown.borrow() {
                    break;
                }
                tokio::select! {
                    res = shutdown.changed() => {
                        if res.is_err() || *shutdown.borrow() {
                            break;
                        }
                    }
                    _ = tokio::time::sleep(interval) => {
                        let _ = self.reconcile_once().await;
                    }
                }
            }
        })
    }

    /// Spawn the reconciliation background loop under a shared [`arkhe_supervisor::WorkerSupervisor`].
    pub fn spawn_supervised(
        self: Arc<Self>,
        supervisor: &mut arkhe_supervisor::WorkerSupervisor,
        interval: Duration,
    ) {
        let worker = self;
        supervisor.spawn("reconcile_task", move |shutdown| async move {
            loop {
                tokio::select! {
                    _ = shutdown.cancelled() => {
                        break;
                    }
                    _ = tokio::time::sleep(interval) => {
                        if let Err(err) = worker.reconcile_once().await {
                            tracing::warn!(
                                worker = "reconcile_task",
                                error = %err,
                                "reconciliation sweep failed"
                            );
                        }
                    }
                }
            }
        });
    }
}

fn unix_now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}
