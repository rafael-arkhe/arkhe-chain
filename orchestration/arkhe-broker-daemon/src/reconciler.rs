//! Asynchronous reconciliation worker for `UNCERTAIN` broker dispatches.
//!
//! - On startup, resumes uncertain checkpoints from `arkhe-state`
//!   (`Kind::Atomic` or `Kind::Journal`) and ensures every recovered in-flight
//!   operation is marked `UNCERTAIN` (never re-dispatched).
//! - Periodically queries upstream providers via [`ProviderIdempotencyClient`]
//!   to resolve `UNCERTAIN` entries without duplicate external dispatch.
//! - Escalates unresolved entries to `manual_reconciliation_requests`.

use crate::{
    queue::{BrokerDispatchStore, PersistentRiskLedger, UncertainJob},
    temporal_guard::{
        DefaultTemporalReconciliationGuard, TemporalGuardDecision, TemporalReconciliationGuard,
    },
};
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
use tokio::{sync::Semaphore, task::JoinSet};
use tracing::Instrument;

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
    /// Jobs adiados pela guarda temporal (ex.: Pix Automático na janela noturna pós-21h BRT).
    pub deferred_temporal_guard: usize,
}

/// Default maximum number of concurrent reconciliation tasks (provider probes + store updates).
/// Kept at 4 so reconciliation does not starve the 8-connection PostgreSQL dispatch pool.
pub const DEFAULT_RECONCILE_CONCURRENCY: usize = 4;

/// Default maximum number of `UNCERTAIN` jobs fetched per reconciliation sweep.
pub const DEFAULT_RECONCILE_BATCH_LIMIT: usize = 64;

enum JobReconcileResult {
    Completed(FencedCheckpoint),
    Failed(FencedCheckpoint),
    EscalatedManual,
    StillPending,
    DeferredTemporalGuard,
    Noop,
}

/// Asynchronous reconciler resolving `UNCERTAIN` dispatches via provider
/// idempotency checks and escalating unresolvable entries to manual review.
pub struct ReconcilerWorker<S: BrokerDispatchStore, P: ProviderIdempotencyClient> {
    store: Arc<S>,
    provider: Arc<P>,
    temporal_guard: Arc<dyn TemporalReconciliationGuard>,
    risk_ledger: Option<Arc<dyn PersistentRiskLedger>>,
    state_kind: StateKind,
    state_path: PathBuf,
    max_attempts: u32,
    max_concurrency: usize,
    batch_limit: usize,
    attempt_counts: Arc<Mutex<HashMap<(String, Digest32), u32>>>,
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
            temporal_guard: Arc::new(DefaultTemporalReconciliationGuard),
            risk_ledger: None,
            state_kind,
            state_path,
            max_attempts: max_attempts.max(1),
            max_concurrency: DEFAULT_RECONCILE_CONCURRENCY,
            batch_limit: DEFAULT_RECONCILE_BATCH_LIMIT,
            attempt_counts: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    /// Substitui a guarda temporal Stripe/Pix utilizada antes de sondar provedores externos.
    pub fn with_temporal_guard(
        mut self,
        temporal_guard: Arc<dyn TemporalReconciliationGuard>,
    ) -> Self {
        self.temporal_guard = temporal_guard;
        self
    }

    /// Associa o [`PersistentRiskLedger`] durável para liberar reservas `RESERVED`
    /// quando o provedor confirmar `ProviderQueryOutcome::ConfirmedNotExecuted`.
    pub fn with_risk_ledger(mut self, risk_ledger: Arc<dyn PersistentRiskLedger>) -> Self {
        self.risk_ledger = Some(risk_ledger);
        self
    }

    /// Override the maximum number of concurrent provider probes / store updates per sweep.
    pub fn with_concurrency(mut self, max_concurrency: usize) -> Self {
        self.max_concurrency = max_concurrency.max(1);
        self
    }

    /// Override the maximum number of `UNCERTAIN` jobs fetched per reconciliation sweep.
    pub fn with_batch_limit(mut self, batch_limit: usize) -> Self {
        self.batch_limit = batch_limit.max(1);
        self
    }

    /// Run `arkhe_state::resume_uncertain` on daemon startup and ensure every
    /// recovered in-flight/preempted checkpoint is marked `UNCERTAIN` in the
    /// dispatch store so it is reconciled rather than re-dispatched.
    pub async fn recover_on_startup(&self) -> Result<Vec<FencedCheckpoint>, String> {
        let uncertain =
            resume_uncertain(self.state_kind, &self.state_path).map_err(|e| e.to_string())?;
        let semaphore = Arc::new(Semaphore::new(self.max_concurrency));
        let mut join_set: JoinSet<Result<bool, String>> = JoinSet::new();

        for cp in &uncertain {
            if let Ok(raw) = hex::decode(&cp.operation_id) {
                if let Ok(arr) = <[u8; 32]>::try_from(raw) {
                    let op_id = Digest32(arr);
                    let store = Arc::clone(&self.store);
                    let sem = Arc::clone(&semaphore);
                    let caller = cp.caller.clone();
                    let fence = cp.fence as i64;
                    join_set.spawn(async move {
                        let _permit = sem
                            .acquire_owned()
                            .await
                            .map_err(|_| "reconciler recovery semaphore closed".to_owned())?;
                        store
                            .mark_uncertain_recovered(
                                &caller,
                                op_id,
                                fence,
                                "recovered in-flight checkpoint from arkhe-state after restart",
                            )
                            .await
                    });
                }
            }
        }

        while let Some(res) = join_set.join_next().await {
            match res {
                Ok(Ok(_)) => {}
                Ok(Err(err)) => {
                    join_set.abort_all();
                    return Err(err);
                }
                Err(join_err) => {
                    join_set.abort_all();
                    return Err(format!("startup recovery task failed: {join_err}"));
                }
            }
        }

        Ok(uncertain)
    }

    /// Execute one bounded concurrent reconciliation sweep over non-escalated `UNCERTAIN` jobs.
    pub async fn reconcile_once(&self) -> Result<ReconcileReport, String> {
        self.reconcile_once_at(unix_now()).await
    }

    /// Executa uma varredura de conciliação usando um instante Unix explícito (`now_unix`),
    /// aplicando a guarda temporal Stripe 24h e Pix Automático pós-21h/MED 2.0 antes de
    /// consultar provedores externos.
    pub async fn reconcile_once_at(&self, now: i64) -> Result<ReconcileReport, String> {
        let mut report = ReconcileReport::default();
        let uncertain_jobs = self.store.list_uncertain_limited(self.batch_limit).await?;
        let semaphore = Arc::new(Semaphore::new(self.max_concurrency));
        let mut join_set: JoinSet<Result<JobReconcileResult, String>> = JoinSet::new();

        for job in uncertain_jobs {
            let store = Arc::clone(&self.store);
            let provider = Arc::clone(&self.provider);
            let temporal_guard = Arc::clone(&self.temporal_guard);
            let risk_ledger = self.risk_ledger.clone();
            let attempt_counts = Arc::clone(&self.attempt_counts);
            let max_attempts = self.max_attempts;
            let sem = Arc::clone(&semaphore);
            let parent_span = tracing::Span::current();
            join_set.spawn(
                async move {
                    let _permit = sem
                        .acquire_owned()
                        .await
                        .map_err(|_| "reconciler semaphore closed".to_owned())?;
                    reconcile_job_task(
                        store,
                        provider,
                        temporal_guard,
                        risk_ledger,
                        attempt_counts,
                        max_attempts,
                        job,
                        now,
                    )
                    .await
                }
                .instrument(parent_span),
            );
        }

        // Drain completed tasks sequentially so `arkhe-state` `JournalStore::append`
        // always writes strictly monotonic `Tx` values without concurrent WAL races.
        while let Some(res) = join_set.join_next().await {
            match res {
                Ok(Ok(JobReconcileResult::Completed(cp))) => {
                    if let Err(err) = persist_checkpoint(self.state_kind, &self.state_path, &cp) {
                        join_set.abort_all();
                        return Err(err.to_string());
                    }
                    report.resolved_completed += 1;
                }
                Ok(Ok(JobReconcileResult::Failed(cp))) => {
                    if let Err(err) = persist_checkpoint(self.state_kind, &self.state_path, &cp) {
                        join_set.abort_all();
                        return Err(err.to_string());
                    }
                    report.resolved_failed += 1;
                }
                Ok(Ok(JobReconcileResult::EscalatedManual)) => {
                    report.escalated_manual += 1;
                }
                Ok(Ok(JobReconcileResult::StillPending)) => {
                    report.still_pending += 1;
                }
                Ok(Ok(JobReconcileResult::DeferredTemporalGuard)) => {
                    report.deferred_temporal_guard += 1;
                }
                Ok(Ok(JobReconcileResult::Noop)) => {}
                Ok(Err(err)) => {
                    join_set.abort_all();
                    return Err(err);
                }
                Err(join_err) => {
                    join_set.abort_all();
                    return Err(format!("reconciliation task failed: {join_err}"));
                }
            }
        }
        Ok(report)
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
                        if let Err(err) = self.reconcile_once().await {
                            tracing::warn!(
                                worker = "reconcile_loop",
                                error = %err,
                                "reconciliation sweep failed"
                            );
                        }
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

#[allow(clippy::too_many_arguments)]
async fn reconcile_job_task<S: BrokerDispatchStore, P: ProviderIdempotencyClient>(
    store: Arc<S>,
    provider: Arc<P>,
    temporal_guard: Arc<dyn TemporalReconciliationGuard>,
    risk_ledger: Option<Arc<dyn PersistentRiskLedger>>,
    attempt_counts: Arc<Mutex<HashMap<(String, Digest32), u32>>>,
    max_attempts: u32,
    job: UncertainJob,
    now: i64,
) -> Result<JobReconcileResult, String> {
    let key = (job.requested_by.clone(), job.operation_id);

    // Substitui a sondagem/replay cego anterior pela guarda temporal fail-closed
    // (Stripe 24h -> nova chave SINGLE_USE + novo Candidate Act; Pix Automático pós-21h BRT + MED 2.0).
    let ctx = temporal_guard.extract_context(&job.scope, &job.payload, now);
    match temporal_guard.evaluate_reconciliation(&ctx) {
        TemporalGuardDecision::Allow => {}
        TemporalGuardDecision::RequireNewSingleUseAndCandidateAct { reason, .. }
        | TemporalGuardDecision::EscalateMed2Hold { reason, .. } => {
            store.escalate_manual_reconciliation(&job, &reason).await?;
            attempt_counts
                .lock()
                .map_err(|_| "reconciler attempt_counts mutex poisoned".to_owned())?
                .remove(&key);
            return Ok(JobReconcileResult::EscalatedManual);
        }
        TemporalGuardDecision::DeferPixPost21h { .. } => {
            return Ok(JobReconcileResult::DeferredTemporalGuard);
        }
    }

    let outcome = provider.query_idempotency_for_job(&job).await;

    match outcome {
        Ok(ProviderQueryOutcome::ConfirmedCompleted { receipt }) => {
            if store.reconcile_succeeded(&job, &receipt).await? {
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
                attempt_counts
                    .lock()
                    .map_err(|_| "reconciler attempt_counts mutex poisoned".to_owned())?
                    .remove(&key);
                Ok(JobReconcileResult::Completed(cp))
            } else {
                Ok(JobReconcileResult::Noop)
            }
        }
        Ok(ProviderQueryOutcome::ConfirmedNotExecuted) => {
            let reason = "provider idempotency confirmed not executed";
            if store.reconcile_failed(&job, reason).await? {
                if let Some(ledger) = &risk_ledger {
                    let channel_id = job
                        .payload
                        .get("channel_id")
                        .and_then(|v| v.as_str())
                        .unwrap_or("");
                    let currency = job
                        .payload
                        .get("payment_execution")
                        .and_then(|v| v.get("currency"))
                        .and_then(|v| v.as_str())
                        .or_else(|| job.payload.get("currency").and_then(|v| v.as_str()))
                        .unwrap_or("");
                    ledger
                        .release_exposure(
                            &job.tenant_id,
                            channel_id,
                            currency,
                            job.operation_id,
                            reason,
                        )
                        .await
                        .map_err(|e| e.to_string())?;
                }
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
                attempt_counts
                    .lock()
                    .map_err(|_| "reconciler attempt_counts mutex poisoned".to_owned())?
                    .remove(&key);
                Ok(JobReconcileResult::Failed(cp))
            } else {
                Ok(JobReconcileResult::Noop)
            }
        }
        Ok(ProviderQueryOutcome::Unresolvable { reason }) => {
            store.escalate_manual_reconciliation(&job, &reason).await?;
            attempt_counts
                .lock()
                .map_err(|_| "reconciler attempt_counts mutex poisoned".to_owned())?
                .remove(&key);
            Ok(JobReconcileResult::EscalatedManual)
        }
        Ok(ProviderQueryOutcome::StillPending) => {
            let attempts = {
                let mut counts = attempt_counts
                    .lock()
                    .map_err(|_| "reconciler attempt_counts mutex poisoned".to_owned())?;
                let entry = counts.entry(key.clone()).or_insert(0);
                *entry += 1;
                *entry
            };
            if attempts >= max_attempts {
                store
                    .escalate_manual_reconciliation(
                        &job,
                        &format!(
                            "provider status remained pending after {attempts} reconciliation attempts"
                        ),
                    )
                    .await?;
                attempt_counts
                    .lock()
                    .map_err(|_| "reconciler attempt_counts mutex poisoned".to_owned())?
                    .remove(&key);
                Ok(JobReconcileResult::EscalatedManual)
            } else {
                Ok(JobReconcileResult::StillPending)
            }
        }
        Err(err) => {
            let attempts = {
                let mut counts = attempt_counts
                    .lock()
                    .map_err(|_| "reconciler attempt_counts mutex poisoned".to_owned())?;
                let entry = counts.entry(key.clone()).or_insert(0);
                *entry += 1;
                *entry
            };
            if attempts >= max_attempts {
                store
                    .escalate_manual_reconciliation(
                        &job,
                        &format!(
                            "provider idempotency query failed after {attempts} attempts: {err}"
                        ),
                    )
                    .await?;
                attempt_counts
                    .lock()
                    .map_err(|_| "reconciler attempt_counts mutex poisoned".to_owned())?
                    .remove(&key);
                Ok(JobReconcileResult::EscalatedManual)
            } else {
                Ok(JobReconcileResult::StillPending)
            }
        }
    }
}

fn unix_now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}
