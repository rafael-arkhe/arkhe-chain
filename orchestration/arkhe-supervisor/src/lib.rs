//! Shared background worker supervision for Arkhe daemons.
//!
//! Provides:
//! - [`shutdown_signal`]: unified `SIGINT` + Unix `SIGTERM` shutdown future.
//! - [`ShutdownToken`]: lightweight cloneable cancellation token.
//! - [`BackoffPolicy`] and [`BackoffState`]: capped exponential retry delay with jitter.
//! - [`WorkerSupervisor`] and [`DrainReport`]: named `JoinHandle` lifecycle tracking
//!   with bounded graceful drain.
//! - [`lifecycle`]: runners padronizados para servidores HTTP Axum (`http`) e IPC Unix (`unix-ipc`).

#[cfg(any(feature = "http", all(unix, feature = "unix-ipc")))]
pub mod lifecycle;

#[cfg(feature = "http")]
pub use lifecycle::{serve_http_with_lifecycle, HttpLifecycleReport};
#[cfg(all(unix, feature = "unix-ipc"))]
pub use lifecycle::{serve_unix_ipc_with_lifecycle, SocketCleanupGuard, UnixIpcLifecycleReport};

use std::collections::hash_map::RandomState;
use std::future::Future;
use std::hash::{BuildHasher, Hasher};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::sync::watch;
use tokio::task::JoinHandle;

/// Unified process shutdown future listening for `SIGINT` (`Ctrl-C`) and Unix `SIGTERM`.
pub async fn shutdown_signal() {
    #[cfg(unix)]
    {
        let mut terminate =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
                .expect("SIGTERM handler");
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {
                tracing::info!(signal = "SIGINT", "shutdown signal received");
            }
            _ = terminate.recv() => {
                tracing::info!(signal = "SIGTERM", "shutdown signal received");
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
        tracing::info!(signal = "SIGINT", "shutdown signal received");
    }
}

/// Disparador de cancelamento emparelhado com [`ShutdownToken`].
#[derive(Clone, Debug)]
pub struct ShutdownTrigger {
    tx: watch::Sender<bool>,
}

impl ShutdownTrigger {
    /// Sinaliza cancelamento para todos os [`ShutdownToken`] associados.
    pub fn trigger(&self) {
        let _ = self.tx.send(true);
    }

    /// Retorna um [`ShutdownToken`] conectado a este disparador.
    pub fn token(&self) -> ShutdownToken {
        ShutdownToken {
            rx: self.tx.subscribe(),
        }
    }
}

/// Cloneable cancellation token propagated to supervised background workers.
#[derive(Clone, Debug)]
pub struct ShutdownToken {
    rx: watch::Receiver<bool>,
}

impl ShutdownToken {
    /// Cria um par independente `(ShutdownTrigger, ShutdownToken)` sem exigir `WorkerSupervisor`.
    pub fn pair() -> (ShutdownTrigger, Self) {
        let (tx, rx) = watch::channel(false);
        (ShutdownTrigger { tx }, Self { rx })
    }

    /// Cria um [`ShutdownToken`] automaticamente cancelado ao receber `SIGINT` ou Unix `SIGTERM`.
    pub fn with_os_signals() -> Self {
        let (trigger, token) = Self::pair();
        tokio::spawn(async move {
            shutdown_signal().await;
            trigger.trigger();
        });
        token
    }

    /// Returns `true` if shutdown has already been triggered.
    pub fn is_cancelled(&self) -> bool {
        *self.rx.borrow()
    }

    /// Resolves once shutdown is triggered (or immediately if already triggered).
    pub async fn cancelled(&self) {
        let mut rx = self.rx.clone();
        if *rx.borrow_and_update() {
            return;
        }
        while rx.changed().await.is_ok() {
            if *rx.borrow() {
                return;
            }
        }
    }

    /// Owned version of [`Self::cancelled`] suitable for `axum::serve(...).with_graceful_shutdown(...)`.
    pub async fn cancelled_owned(self) {
        self.cancelled().await;
    }

    /// Returns a `watch::Receiver<bool>` mirroring this token for legacy integrations.
    pub fn subscribe(&self) -> watch::Receiver<bool> {
        self.rx.clone()
    }
}

/// Capped exponential backoff policy with optional symmetric jitter.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct BackoffPolicy {
    pub base_delay: Duration,
    pub max_delay: Duration,
    pub multiplier: f64,
    pub jitter_ratio: f64,
}

impl Default for BackoffPolicy {
    fn default() -> Self {
        Self {
            base_delay: Duration::from_millis(250),
            max_delay: Duration::from_secs(30),
            multiplier: 2.0,
            jitter_ratio: 0.2,
        }
    }
}

impl BackoffPolicy {
    /// Create a backoff policy with the given base and maximum delays.
    pub fn new(base_delay: Duration, max_delay: Duration) -> Self {
        let effective_max = max_delay.max(base_delay);
        Self {
            base_delay,
            max_delay: effective_max,
            multiplier: 2.0,
            jitter_ratio: 0.2,
        }
    }

    /// Set the exponential multiplier (clamped to `>= 1.0`).
    pub fn with_multiplier(mut self, multiplier: f64) -> Self {
        self.multiplier = if multiplier.is_finite() && multiplier >= 1.0 {
            multiplier
        } else {
            1.0
        };
        self
    }

    /// Set the jitter ratio in `0.0..=1.0` (e.g., `0.2` applies up to ±20% jitter, capped at `max_delay`).
    pub fn with_jitter_ratio(mut self, jitter_ratio: f64) -> Self {
        self.jitter_ratio = if jitter_ratio.is_finite() {
            jitter_ratio.clamp(0.0, 1.0)
        } else {
            0.0
        };
        self
    }

    /// Create a stateful tracker for sequential retry attempts.
    pub fn state(&self) -> BackoffState {
        BackoffState {
            policy: *self,
            attempts: 0,
        }
    }

    /// Compute the delay for a 0-based retry attempt using a pseudo-random jitter sample.
    pub fn delay_for_attempt(&self, attempt: u32) -> Duration {
        self.delay_for_attempt_with_unit(attempt, next_jitter_unit())
    }

    /// Deterministic delay calculation for testing, where `unit` is clamped to `[0.0, 1.0]`.
    ///
    /// - `unit = 0.0` yields the lower jitter bound `raw * (1.0 - jitter_ratio)`.
    /// - `unit = 0.5` yields the unjittered capped delay `raw`.
    /// - `unit = 1.0` yields `min(raw * (1.0 + jitter_ratio), max_delay)`.
    pub fn delay_for_attempt_with_unit(&self, attempt: u32, unit: f64) -> Duration {
        let base_secs = self.base_delay.as_secs_f64();
        let max_secs = self.max_delay.as_secs_f64().max(base_secs);
        let mult = if self.multiplier.is_finite() && self.multiplier >= 1.0 {
            self.multiplier
        } else {
            1.0
        };
        let exp = attempt.min(62) as i32;
        let raw_secs = (base_secs * mult.powi(exp)).min(max_secs);

        let ratio = if self.jitter_ratio.is_finite() {
            self.jitter_ratio.clamp(0.0, 1.0)
        } else {
            0.0
        };
        if ratio == 0.0 || raw_secs == 0.0 {
            return Duration::from_secs_f64(raw_secs.clamp(0.0, max_secs));
        }

        let u = if unit.is_finite() {
            unit.clamp(0.0, 1.0)
        } else {
            0.5
        };
        // Map unit [0.0, 1.0] -> [-1.0, +1.0]
        let signed = (u * 2.0) - 1.0;
        let jittered = (raw_secs * (1.0 + signed * ratio)).clamp(0.0, max_secs);
        Duration::from_secs_f64(jittered)
    }

    /// Sleep for `delay` or return early if `shutdown` is triggered.
    /// Returns `true` if shutdown was triggered during the sleep.
    pub async fn sleep_or_shutdown(&self, delay: Duration, shutdown: &ShutdownToken) -> bool {
        if shutdown.is_cancelled() {
            return true;
        }
        tokio::select! {
            _ = shutdown.cancelled() => true,
            _ = tokio::time::sleep(delay) => shutdown.is_cancelled(),
        }
    }
}

/// Stateful exponential backoff tracker for a single worker loop.
#[derive(Clone, Copy, Debug)]
pub struct BackoffState {
    policy: BackoffPolicy,
    attempts: u32,
}

impl BackoffState {
    /// Return the next backoff delay and increment the attempt counter.
    pub fn next_delay(&mut self) -> Duration {
        let delay = self.policy.delay_for_attempt(self.attempts);
        self.attempts = self.attempts.saturating_add(1);
        delay
    }

    /// Reset the attempt counter after a successful iteration.
    pub fn reset(&mut self) {
        self.attempts = 0;
    }

    /// Number of consecutive failed attempts recorded since the last reset.
    pub fn attempts(&self) -> u32 {
        self.attempts
    }
}

/// Zero-dependency pseudo-random float in `[0.0, 1.0]` for retry jitter.
fn next_jitter_unit() -> f64 {
    static COUNTER: AtomicU64 = AtomicU64::new(1);
    let seq = COUNTER.fetch_add(1, Ordering::Relaxed);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0);
    let mut hasher = RandomState::new().build_hasher();
    hasher.write_u64(seq ^ nanos);
    let bits = hasher.finish();
    // Use top 53 bits for uniform f64 in [0.0, 1.0]
    ((bits >> 11) as f64) / (((1u64 << 53) - 1) as f64)
}

/// Summary of a [`WorkerSupervisor::drain`] operation.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DrainReport {
    pub completed: Vec<String>,
    pub panicked: Vec<String>,
    pub timed_out: Vec<String>,
}

impl DrainReport {
    /// Returns `true` if all supervised workers exited cleanly without panic or timeout.
    pub fn is_clean(&self) -> bool {
        self.panicked.is_empty() && self.timed_out.is_empty()
    }
}

struct SupervisedTask {
    name: String,
    handle: JoinHandle<()>,
}

/// Coordinates named Tokio background workers with unified cancellation and bounded drain.
pub struct WorkerSupervisor {
    shutdown_tx: watch::Sender<bool>,
    shutdown_rx: watch::Receiver<bool>,
    drain_timeout: Duration,
    tasks: Vec<SupervisedTask>,
}

impl Default for WorkerSupervisor {
    fn default() -> Self {
        Self::new(Duration::from_secs(10))
    }
}

impl WorkerSupervisor {
    /// Create a new supervisor enforcing `drain_timeout` on shutdown.
    pub fn new(drain_timeout: Duration) -> Self {
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        Self {
            shutdown_tx,
            shutdown_rx,
            drain_timeout,
            tasks: Vec::new(),
        }
    }

    /// Obtain a cloneable [`ShutdownToken`] connected to this supervisor.
    pub fn shutdown_token(&self) -> ShutdownToken {
        ShutdownToken {
            rx: self.shutdown_rx.clone(),
        }
    }

    /// Signal all workers to begin graceful shutdown.
    pub fn trigger_shutdown(&self) {
        let _ = self.shutdown_tx.send(true);
    }

    /// Spawn a named background worker receiving a [`ShutdownToken`].
    pub fn spawn<F, Fut>(&mut self, name: impl Into<String>, task: F)
    where
        F: FnOnce(ShutdownToken) -> Fut,
        Fut: Future<Output = ()> + Send + 'static,
    {
        let name = name.into();
        let token = self.shutdown_token();
        let worker_name = name.clone();
        let fut = task(token);
        let handle = tokio::spawn(async move {
            tracing::info!(worker = %worker_name, "supervised worker started");
            fut.await;
            tracing::info!(worker = %worker_name, "supervised worker stopped");
        });
        self.tasks.push(SupervisedTask { name, handle });
    }

    /// Track an already-spawned [`JoinHandle`] under this supervisor.
    pub fn track(&mut self, name: impl Into<String>, handle: JoinHandle<()>) {
        self.tasks.push(SupervisedTask {
            name: name.into(),
            handle,
        });
    }

    /// Number of registered workers.
    pub fn task_count(&self) -> usize {
        self.tasks.len()
    }

    /// Trigger shutdown and drain all tracked tasks concurrently within `drain_timeout`.
    /// Any task that does not finish before the deadline is aborted.
    pub async fn drain(self) -> DrainReport {
        self.trigger_shutdown();
        let deadline = tokio::time::Instant::now() + self.drain_timeout;
        let mut report = DrainReport::default();

        for mut task in self.tasks {
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            match tokio::time::timeout(remaining, &mut task.handle).await {
                Ok(Ok(())) => {
                    tracing::info!(worker = %task.name, "worker drained cleanly");
                    report.completed.push(task.name);
                }
                Ok(Err(join_err)) => {
                    if join_err.is_panic() {
                        tracing::error!(worker = %task.name, error = %join_err, "worker panicked during drain");
                        report.panicked.push(task.name);
                    } else {
                        tracing::warn!(worker = %task.name, "worker cancelled during drain");
                        report.completed.push(task.name);
                    }
                }
                Err(_) => {
                    tracing::error!(
                        worker = %task.name,
                        timeout_ms = self.drain_timeout.as_millis() as u64,
                        "worker exceeded drain timeout; aborting"
                    );
                    task.handle.abort();
                    let _ = task.handle.await;
                    report.timed_out.push(task.name);
                }
            }
        }

        #[cfg(feature = "metrics")]
        {
            metrics::counter!("arkhe_supervisor_drains_total", "clean" => if report.is_clean() { "true" } else { "false" })
                .increment(1);
        }

        report
    }

    /// Wait for [`shutdown_signal`] (or an earlier [`Self::trigger_shutdown`]) and then drain all workers.
    pub async fn wait_for_shutdown_and_drain(self) -> DrainReport {
        self.wait_for_signal_and_drain(shutdown_signal()).await
    }

    /// Wait for a custom `signal` future (or an earlier [`Self::trigger_shutdown`]) and then drain all workers.
    pub async fn wait_for_signal_and_drain<S>(self, signal: S) -> DrainReport
    where
        S: Future<Output = ()>,
    {
        let token = self.shutdown_token();
        tokio::select! {
            _ = signal => {
                self.trigger_shutdown();
            }
            _ = token.cancelled() => {}
        }
        self.drain().await
    }
}

/// Emit a low-cardinality retry event (and Prometheus counter when `metrics` feature is enabled).
pub fn record_worker_retry(worker: &'static str, phase: &'static str) {
    #[cfg(feature = "metrics")]
    {
        metrics::counter!(
            "arkhe_supervisor_worker_retries_total",
            "worker" => worker,
            "phase" => phase
        )
        .increment(1);
    }
    #[cfg(not(feature = "metrics"))]
    {
        let _ = (worker, phase);
    }
}

/// Emit a low-cardinality lag gauge when `metrics` feature is enabled.
pub fn record_worker_lag(worker: &'static str, kind: &'static str, value: u64) {
    #[cfg(feature = "metrics")]
    {
        metrics::gauge!(
            "arkhe_supervisor_worker_lag",
            "worker" => worker,
            "kind" => kind
        )
        .set(value as f64);
    }
    #[cfg(not(feature = "metrics"))]
    {
        let _ = (worker, kind, value);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicBool, AtomicUsize};
    use std::sync::Arc;

    #[test]
    fn backoff_policy_is_exponential_capped_and_jittered() {
        let policy = BackoffPolicy::new(Duration::from_millis(100), Duration::from_secs(1))
            .with_multiplier(2.0)
            .with_jitter_ratio(0.25);

        // Midpoint unit=0.5 gives exact unjittered exponential values capped at 1s.
        assert_eq!(
            policy.delay_for_attempt_with_unit(0, 0.5),
            Duration::from_millis(100)
        );
        assert_eq!(
            policy.delay_for_attempt_with_unit(1, 0.5),
            Duration::from_millis(200)
        );
        assert_eq!(
            policy.delay_for_attempt_with_unit(2, 0.5),
            Duration::from_millis(400)
        );
        assert_eq!(
            policy.delay_for_attempt_with_unit(3, 0.5),
            Duration::from_millis(800)
        );
        assert_eq!(
            policy.delay_for_attempt_with_unit(4, 0.5),
            Duration::from_secs(1)
        );
        assert_eq!(
            policy.delay_for_attempt_with_unit(50, 0.5),
            Duration::from_secs(1)
        );

        // Jitter bounds at attempt 1 (raw=200ms, ±25% -> [150ms, 250ms]).
        assert_eq!(
            policy.delay_for_attempt_with_unit(1, 0.0),
            Duration::from_millis(150)
        );
        assert_eq!(
            policy.delay_for_attempt_with_unit(1, 1.0),
            Duration::from_millis(250)
        );

        // Upper jitter bound never exceeds max_delay.
        assert_eq!(
            policy.delay_for_attempt_with_unit(10, 1.0),
            Duration::from_secs(1)
        );
        assert_eq!(
            policy.delay_for_attempt_with_unit(10, 0.0),
            Duration::from_millis(750)
        );

        // Stateful progression and reset.
        let mut state = policy.state();
        assert_eq!(state.attempts(), 0);
        let d0 = state.next_delay();
        assert!(d0 >= Duration::from_millis(75) && d0 <= Duration::from_millis(125));
        assert_eq!(state.attempts(), 1);
        let d1 = state.next_delay();
        assert!(d1 >= Duration::from_millis(150) && d1 <= Duration::from_millis(250));
        assert_eq!(state.attempts(), 2);
        state.reset();
        assert_eq!(state.attempts(), 0);
    }

    #[tokio::test]
    async fn supervisor_propagates_cancellation_and_drains_cleanly() {
        let mut supervisor = WorkerSupervisor::new(Duration::from_secs(2));
        let drained = Arc::new(AtomicUsize::new(0));

        for idx in 0..3 {
            let drained = Arc::clone(&drained);
            supervisor.spawn(format!("worker-{idx}"), move |shutdown| async move {
                shutdown.cancelled().await;
                tokio::time::sleep(Duration::from_millis(20)).await;
                drained.fetch_add(1, Ordering::SeqCst);
            });
        }

        let trigger = supervisor.shutdown_token();
        assert!(!trigger.is_cancelled());

        let report = supervisor
            .wait_for_signal_and_drain(async {
                tokio::time::sleep(Duration::from_millis(20)).await;
            })
            .await;

        assert!(trigger.is_cancelled());
        assert!(report.is_clean());
        assert_eq!(report.completed.len(), 3);
        assert_eq!(drained.load(Ordering::SeqCst), 3);
    }

    #[tokio::test]
    async fn supervisor_enforces_bounded_drain_timeout_and_aborts_stragglers() {
        let mut supervisor = WorkerSupervisor::new(Duration::from_millis(80));
        let fast_done = Arc::new(AtomicBool::new(false));
        let fast_done_clone = Arc::clone(&fast_done);

        supervisor.spawn("fast_worker", move |shutdown| async move {
            shutdown.cancelled().await;
            fast_done_clone.store(true, Ordering::SeqCst);
        });
        supervisor.spawn("stuck_worker", |_shutdown| async move {
            tokio::time::sleep(Duration::from_secs(60)).await;
        });

        let start = tokio::time::Instant::now();
        let report = supervisor.drain().await;
        let elapsed = start.elapsed();

        assert!(fast_done.load(Ordering::SeqCst));
        assert_eq!(report.completed, vec!["fast_worker".to_string()]);
        assert_eq!(report.timed_out, vec!["stuck_worker".to_string()]);
        assert!(report.panicked.is_empty());
        assert!(!report.is_clean());
        assert!(
            elapsed < Duration::from_secs(1),
            "drain should complete near 80ms timeout, took {elapsed:?}"
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn shutdown_signal_handles_unix_sigterm_and_propagates_to_workers() {
        let mut supervisor = WorkerSupervisor::new(Duration::from_secs(2));
        let worker_saw_shutdown = Arc::new(AtomicBool::new(false));
        let flag = Arc::clone(&worker_saw_shutdown);

        supervisor.spawn("sigterm_worker", move |shutdown| async move {
            shutdown.cancelled().await;
            flag.store(true, Ordering::SeqCst);
        });

        let pid = std::process::id().to_string();
        let sender = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(40)).await;
            let status = std::process::Command::new("kill")
                .args(["-TERM", &pid])
                .status()
                .expect("send SIGTERM to self");
            assert!(status.success());
        });

        let report = tokio::time::timeout(
            Duration::from_secs(3),
            supervisor.wait_for_shutdown_and_drain(),
        )
        .await
        .expect("SIGTERM should trigger supervisor shutdown");
        sender.await.unwrap();

        assert!(worker_saw_shutdown.load(Ordering::SeqCst));
        assert!(report.is_clean());
        assert_eq!(report.completed, vec!["sigterm_worker".to_string()]);
    }

    #[cfg(feature = "http")]
    #[tokio::test]
    async fn serve_http_with_lifecycle_exposes_health_drains_inflight_and_runs_teardown() {
        use axum::routing::get;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let dep_ok = Arc::new(AtomicBool::new(true));
        let dep_flag = Arc::clone(&dep_ok);
        let health = arkhe_health::HealthRegistry::new("test-http-svc").with_check(
            arkhe_health::SyncHealthCheck::new("dep", move || dep_flag.load(Ordering::SeqCst)),
        );

        let inflight_started = Arc::new(tokio::sync::Notify::new());
        let inflight_release = Arc::new(tokio::sync::Notify::new());
        let started_clone = Arc::clone(&inflight_started);
        let release_clone = Arc::clone(&inflight_release);

        let app = axum::Router::new().route(
            "/work",
            get(move || {
                let started = Arc::clone(&started_clone);
                let release = Arc::clone(&release_clone);
                async move {
                    started.notify_one();
                    release.notified().await;
                    "done"
                }
            }),
        );

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (trigger, shutdown) = ShutdownToken::pair();
        let teardown_ran = Arc::new(AtomicBool::new(false));
        let teardown_flag = Arc::clone(&teardown_ran);

        let server = tokio::spawn(async move {
            serve_http_with_lifecycle(
                listener,
                app,
                health,
                shutdown,
                Duration::from_secs(2),
                move || async move {
                    teardown_flag.store(true, Ordering::SeqCst);
                },
            )
            .await
        });

        async fn raw_http_get(addr: std::net::SocketAddr, path: &str) -> String {
            let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
            let req =
                format!("GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
            stream.write_all(req.as_bytes()).await.unwrap();
            let mut buf = String::new();
            stream.read_to_string(&mut buf).await.unwrap();
            buf
        }

        // 1. /healthz and /readyz return 200 OK
        let resp_healthz = raw_http_get(addr, "/healthz").await;
        assert!(resp_healthz.starts_with("HTTP/1.1 200"));
        let resp_readyz = raw_http_get(addr, "/readyz").await;
        assert!(resp_readyz.starts_with("HTTP/1.1 200"));
        assert!(resp_readyz.contains("\"lifecycle\":\"ready\""));

        // 2. Failing dependency flips /readyz to 503 while /healthz stays 200
        dep_ok.store(false, Ordering::SeqCst);
        let resp_readyz_fail = raw_http_get(addr, "/readyz").await;
        assert!(resp_readyz_fail.starts_with("HTTP/1.1 503"));
        dep_ok.store(true, Ordering::SeqCst);

        // 3. Start an in-flight /work request and trigger shutdown
        let inflight_task = tokio::spawn(async move { raw_http_get(addr, "/work").await });
        inflight_started.notified().await;

        trigger.trigger();
        tokio::time::sleep(Duration::from_millis(25)).await;

        // Release in-flight request and verify zero aborted requests + teardown executed
        inflight_release.notify_one();
        let work_resp = inflight_task.await.unwrap();
        assert!(work_resp.starts_with("HTTP/1.1 200"));
        assert!(work_resp.ends_with("done"));

        let report = server.await.unwrap().unwrap();
        assert!(report.drained_cleanly);
        assert!(teardown_ran.load(Ordering::SeqCst));
    }

    #[cfg(feature = "http")]
    #[tokio::test]
    async fn lifecycle_draining_check_flips_readyz_to_503_on_shutdown() {
        let (trigger, shutdown) = ShutdownToken::pair();
        let mut health = arkhe_health::HealthRegistry::new("drain-check-svc");
        let draining = Arc::new(AtomicBool::new(false));
        let token_clone = shutdown.clone();
        health.register(arkhe_health::SyncHealthCheck::new("lifecycle", move || {
            !draining.load(Ordering::SeqCst) && !token_clone.is_cancelled()
        }));

        let ready_before = health.readiness().await;
        assert!(ready_before.ready);
        assert_eq!(
            ready_before.components.get("lifecycle"),
            Some(&arkhe_health::ComponentStatus::Ready)
        );

        trigger.trigger();

        let ready_after = health.readiness().await;
        assert!(!ready_after.ready);
        assert_eq!(
            ready_after.components.get("lifecycle"),
            Some(&arkhe_health::ComponentStatus::Unavailable)
        );
    }

    #[cfg(feature = "http")]
    #[tokio::test]
    async fn serve_http_with_lifecycle_aborts_stuck_requests_after_drain_timeout() {
        use axum::routing::get;
        use tokio::io::AsyncWriteExt;

        let started = Arc::new(tokio::sync::Notify::new());
        let started_clone = Arc::clone(&started);
        let app = axum::Router::new().route(
            "/stuck",
            get(move || {
                let started = Arc::clone(&started_clone);
                async move {
                    started.notify_one();
                    tokio::time::sleep(Duration::from_secs(60)).await;
                    "never"
                }
            }),
        );

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (trigger, shutdown) = ShutdownToken::pair();
        let teardown_ran = Arc::new(AtomicBool::new(false));
        let teardown_flag = Arc::clone(&teardown_ran);

        let server = tokio::spawn(async move {
            serve_http_with_lifecycle(
                listener,
                app,
                arkhe_health::HealthRegistry::new("stuck-http-svc"),
                shutdown,
                Duration::from_millis(80),
                move || async move {
                    teardown_flag.store(true, Ordering::SeqCst);
                },
            )
            .await
        });

        let mut stuck_stream = tokio::net::TcpStream::connect(addr).await.unwrap();
        stuck_stream
            .write_all(b"GET /stuck HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        started.notified().await;

        let t0 = tokio::time::Instant::now();
        trigger.trigger();
        let report = server.await.unwrap().unwrap();
        assert!(!report.drained_cleanly);
        assert!(teardown_ran.load(Ordering::SeqCst));
        assert!(
            t0.elapsed() < Duration::from_secs(1),
            "bounded HTTP drain should abort near 80ms"
        );
    }

    #[cfg(all(unix, feature = "unix-ipc"))]
    #[tokio::test]
    async fn serve_unix_ipc_with_lifecycle_drains_aborts_stragglers_runs_teardown_and_removes_socket(
    ) {
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

        let dir = tempfile::tempdir().unwrap();
        let socket_path = dir.path().join("lifecycle.sock");
        let listener = tokio::net::UnixListener::bind(&socket_path).unwrap();

        let (trigger, shutdown) = ShutdownToken::pair();
        let teardown_ran = Arc::new(AtomicBool::new(false));
        let teardown_flag = Arc::clone(&teardown_ran);
        let slow_started = Arc::new(tokio::sync::Notify::new());
        let slow_started_clone = Arc::clone(&slow_started);

        let server = tokio::spawn(async move {
            serve_unix_ipc_with_lifecycle(
                listener,
                arkhe_health::HealthRegistry::new("unix-test-svc"),
                shutdown,
                Duration::from_millis(120),
                move |mut stream, health| {
                    let slow_started = Arc::clone(&slow_started_clone);
                    async move {
                        let (r, mut w) = stream.split();
                        let mut reader = BufReader::new(r);
                        let mut line = String::new();
                        if reader.read_line(&mut line).await.unwrap_or(0) == 0 {
                            return;
                        }
                        match line.trim() {
                            "health" => {
                                let report = health.readiness().await;
                                let json = serde_json::to_string(&report).unwrap();
                                let _ = w.write_all(format!("{json}\n").as_bytes()).await;
                            }
                            "inflight" => {
                                slow_started.notify_one();
                                tokio::time::sleep(Duration::from_millis(40)).await;
                                let report = health.readiness().await;
                                let json = serde_json::to_string(&report).unwrap();
                                let _ = w.write_all(format!("{json}\n").as_bytes()).await;
                            }
                            "stuck" => {
                                slow_started.notify_one();
                                tokio::time::sleep(Duration::from_secs(60)).await;
                            }
                            _ => {}
                        }
                    }
                },
                move || async move {
                    teardown_flag.store(true, Ordering::SeqCst);
                },
            )
            .await
        });

        // 1. Health command returns ready
        let mut s1 = tokio::net::UnixStream::connect(&socket_path).await.unwrap();
        s1.write_all(b"health\n").await.unwrap();
        let mut line = String::new();
        BufReader::new(s1).read_line(&mut line).await.unwrap();
        let val: serde_json::Value = serde_json::from_str(line.trim()).unwrap();
        assert_eq!(val["ready"], true);
        assert_eq!(val["components"]["lifecycle"], "ready");

        // 2. Start one draining-friendly inflight task and one stuck task
        let mut s_inflight = tokio::net::UnixStream::connect(&socket_path).await.unwrap();
        s_inflight.write_all(b"inflight\n").await.unwrap();
        slow_started.notified().await;

        let mut s_stuck = tokio::net::UnixStream::connect(&socket_path).await.unwrap();
        s_stuck.write_all(b"stuck\n").await.unwrap();
        slow_started.notified().await;

        // Trigger shutdown: inflight completes and observes lifecycle=unavailable, stuck is aborted
        trigger.trigger();
        let mut inflight_resp = String::new();
        BufReader::new(s_inflight)
            .read_line(&mut inflight_resp)
            .await
            .unwrap();
        let draining_val: serde_json::Value = serde_json::from_str(inflight_resp.trim()).unwrap();
        assert_eq!(draining_val["ready"], false);
        assert_eq!(draining_val["components"]["lifecycle"], "unavailable");

        let report = server.await.unwrap().unwrap();
        assert!(!report.drained_cleanly);
        assert_eq!(report.aborted_tasks, 1);
        assert!(teardown_ran.load(Ordering::SeqCst));
        assert!(
            !socket_path.exists(),
            "SocketCleanupGuard must remove owned Unix socket file on exit"
        );
    }
}
