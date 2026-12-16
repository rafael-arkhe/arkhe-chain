//! Bounded-shutdown background worker supervisor for `arkhe-provenance-mcp`.
//!
//! Tracks all background tasks (`entitlement_subscriber`, `entitlement_reconciler`,
//! `spill_drainer`, `meter_sync_worker`, `quota_alert_evaluator`, `meter_event_consumer`,
//! `api_key_invalidation_listener`, `api_key_last_used_flusher`),
//! coordinates graceful shutdown via a shared `watch` channel, runs one final bounded
//! spill drain attempt when the broker is healthy, and awaits every worker within a
//! configurable termination grace period.

use std::sync::Arc;
use std::time::Duration;
use tokio::sync::watch;
use tokio::task::JoinHandle;
use tokio::time::Instant;

/// Default grace period for background workers to finish in-flight work on shutdown.
pub const DEFAULT_SHUTDOWN_GRACE_PERIOD: Duration = Duration::from_secs(15);

/// Maximum time spent on the final health-checked spill drain during shutdown.
const MAX_FINAL_SPILL_DRAIN_BUDGET: Duration = Duration::from_secs(3);

struct SupervisedWorker {
    name: String,
    handle: JoinHandle<()>,
}

/// Summary emitted by [`WorkerSupervisor::shutdown`].
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct ShutdownReport {
    pub completed: usize,
    pub panicked: usize,
    pub aborted: usize,
    pub final_spill_drained: usize,
}

/// Supervises all background tasks spawned by `arkhe-provenance-mcp serve`.
pub struct WorkerSupervisor {
    shutdown_tx: watch::Sender<bool>,
    shutdown_rx: watch::Receiver<bool>,
    workers: Vec<SupervisedWorker>,
    meter_publisher: Option<Arc<arkhe_platform::MeterPublisher>>,
    grace_period: Duration,
}

impl WorkerSupervisor {
    pub fn new(grace_period: Duration) -> Self {
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        Self {
            shutdown_tx,
            shutdown_rx,
            workers: Vec::new(),
            meter_publisher: None,
            grace_period,
        }
    }

    pub fn from_env() -> Self {
        let grace_secs: u64 = std::env::var("ARKHE_SHUTDOWN_GRACE_SECS")
            .ok()
            .and_then(|v| v.parse().ok())
            .filter(|&s| s > 0)
            .unwrap_or(DEFAULT_SHUTDOWN_GRACE_PERIOD.as_secs());
        Self::new(Duration::from_secs(grace_secs))
    }

    pub fn shutdown_receiver(&self) -> watch::Receiver<bool> {
        self.shutdown_rx.clone()
    }

    pub fn set_meter_publisher(&mut self, publisher: Arc<arkhe_platform::MeterPublisher>) {
        self.meter_publisher = Some(publisher);
    }

    pub fn register(&mut self, name: impl Into<String>, handle: JoinHandle<()>) {
        self.workers.push(SupervisedWorker {
            name: name.into(),
            handle,
        });
    }

    pub fn worker_count(&self) -> usize {
        self.workers.len()
    }

    pub fn grace_period(&self) -> Duration {
        self.grace_period
    }

    /// Signal shutdown to all supervised workers, perform one final bounded spill drain
    /// attempt if `meter_publisher` uses `BoundedSpill` and the broker is healthy, and
    /// await every registered worker within `grace_period` (aborting any stragglers).
    pub async fn shutdown(self) -> ShutdownReport {
        let mut report = ShutdownReport::default();
        let deadline = Instant::now() + self.grace_period;

        let _ = self.shutdown_tx.send(true);

        if let Some(publisher) = &self.meter_publisher {
            if matches!(
                publisher.policy(),
                arkhe_platform::BrokerOutagePolicy::BoundedSpill { .. }
            ) {
                let drain_budget = (self.grace_period / 3)
                    .min(MAX_FINAL_SPILL_DRAIN_BUDGET)
                    .max(Duration::from_millis(50));
                let drain_res = tokio::time::timeout(drain_budget, async {
                    if publisher.broker().health_check().await.is_ok() {
                        publisher.drain_spill().await.unwrap_or(0)
                    } else {
                        0
                    }
                })
                .await;
                match drain_res {
                    Ok(drained) => {
                        report.final_spill_drained = drained;
                        if drained > 0 {
                            tracing::info!(
                                drained,
                                "completed final spill drain during graceful shutdown"
                            );
                        }
                    }
                    Err(_) => {
                        tracing::warn!(
                            budget_ms = drain_budget.as_millis() as u64,
                            "final spill drain exceeded shutdown budget; proceeding with worker shutdown"
                        );
                    }
                }
            }
        }

        for worker in self.workers {
            let mut handle = worker.handle;
            match tokio::time::timeout_at(deadline, &mut handle).await {
                Ok(Ok(())) => {
                    report.completed += 1;
                }
                Ok(Err(err)) => {
                    tracing::error!(
                        worker = %worker.name,
                        error = %err,
                        "supervised background worker exited with join error"
                    );
                    report.panicked += 1;
                }
                Err(_) => {
                    tracing::warn!(
                        worker = %worker.name,
                        grace_ms = self.grace_period.as_millis() as u64,
                        "supervised background worker exceeded shutdown grace period; aborting"
                    );
                    handle.abort();
                    let _ = handle.await;
                    report.aborted += 1;
                }
            }
        }

        report
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use arkhe_platform::{BrokerOutagePolicy, InMemoryBroker, MeterPublisher, MeterUsageEvent};
    use std::sync::atomic::{AtomicUsize, Ordering};

    #[tokio::test]
    async fn supervisor_signals_shutdown_drains_healthy_spill_and_awaits_workers() {
        let broker = Arc::new(InMemoryBroker::new());
        broker.set_reachable(false);
        let spill_dir = std::env::temp_dir().join(format!(
            "arkhe-supervisor-spill-{}-{}",
            std::process::id(),
            chrono::Utc::now().timestamp_nanos_opt().unwrap_or(0)
        ));
        let _ = std::fs::remove_dir_all(&spill_dir);
        let publisher = Arc::new(MeterPublisher::new(
            broker.clone(),
            BrokerOutagePolicy::BoundedSpill {
                path: spill_dir.clone(),
                max_events: 10,
            },
        ));
        let ev = MeterUsageEvent::new_now(
            "acme".into(),
            "acme-prod".into(),
            "sup-drain-1".into(),
            "ab".repeat(32),
            "PASS".into(),
        );
        publisher.publish(&ev).await.unwrap();
        broker.set_reachable(true);

        let mut supervisor = WorkerSupervisor::new(Duration::from_secs(2));
        supervisor.set_meter_publisher(publisher);

        let cleaned_up = Arc::new(AtomicUsize::new(0));
        for i in 0..3 {
            let mut rx = supervisor.shutdown_receiver();
            let flag = Arc::clone(&cleaned_up);
            supervisor.register(
                format!("worker-{i}"),
                tokio::spawn(async move {
                    let _ = rx.changed().await;
                    flag.fetch_add(1, Ordering::SeqCst);
                }),
            );
        }
        assert_eq!(supervisor.worker_count(), 3);

        let report = supervisor.shutdown().await;
        assert_eq!(report.completed, 3);
        assert_eq!(report.panicked, 0);
        assert_eq!(report.aborted, 0);
        assert_eq!(report.final_spill_drained, 1);
        assert_eq!(cleaned_up.load(Ordering::SeqCst), 3);
        assert_eq!(broker.published_meter_count(), 1);
        assert!(!spill_dir.exists());
    }

    #[tokio::test]
    async fn supervisor_aborts_straggler_past_grace_period() {
        let mut supervisor = WorkerSupervisor::new(Duration::from_millis(80));
        let mut rx = supervisor.shutdown_receiver();
        supervisor.register(
            "responsive",
            tokio::spawn(async move {
                let _ = rx.changed().await;
            }),
        );
        supervisor.register(
            "hung-worker",
            tokio::spawn(async move {
                tokio::time::sleep(Duration::from_secs(30)).await;
            }),
        );

        let start = Instant::now();
        let report = supervisor.shutdown().await;
        assert_eq!(report.completed, 1);
        assert_eq!(report.aborted, 1);
        assert!(
            start.elapsed() < Duration::from_secs(1),
            "shutdown must complete within bounded grace period"
        );
    }
}
