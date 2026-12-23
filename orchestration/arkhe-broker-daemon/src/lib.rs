//! Isolated broker daemon crate.
//!
//! Runs under a dedicated OS UID separate from `arkhe-runtime`, holds external
//! provider credentials and receipt signing keys, enforces `arkhe-gate` and
//! `arkhe-barrier`, persists fenced checkpoints in `arkhe-state`, reconciles
//! `UNCERTAIN` dispatches asynchronously, and enforces a global kill switch
//! over a restricted Unix socket authenticated by Linux `SO_PEERCRED`.

pub mod ap2_payment;
pub mod config;
pub mod daemon;
pub mod kill_switch;
pub mod kms;
pub mod providers;
pub mod queue;
pub mod reconciler;
pub mod temporal_guard;

use std::time::Duration;
use tokio::task::JoinHandle;

/// Default bounded drain timeout for background worker tasks on shutdown.
pub const DEFAULT_SHUTDOWN_DRAIN_TIMEOUT: Duration = Duration::from_secs(10);

/// Waits for `SIGINT` (`ctrl_c`) or Unix `SIGTERM`.
pub async fn shutdown_signal() {
    #[cfg(unix)]
    {
        let mut terminate =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
                .expect("SIGTERM handler");
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = terminate.recv() => {}
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}

/// Awaits both `reconcile_task` and `ks_task` within a bounded timeout, aborting
/// any unfinished task if the timeout expires. Returns `true` if both tasks
/// finished cleanly before `timeout`.
pub async fn drain_background_tasks(
    reconcile_task: JoinHandle<()>,
    ks_task: JoinHandle<()>,
    timeout: Duration,
) -> bool {
    let reconcile_abort = reconcile_task.abort_handle();
    let ks_abort = ks_task.abort_handle();
    match tokio::time::timeout(timeout, async move {
        let (reconcile_res, ks_res) = tokio::join!(reconcile_task, ks_task);
        if let Err(err) = reconcile_res {
            eprintln!("arkhe-broker-daemon reconciler task ended abnormally: {err}");
        }
        if let Err(err) = ks_res {
            eprintln!("arkhe-broker-daemon kill-switch task ended abnormally: {err}");
        }
    })
    .await
    {
        Ok(()) => true,
        Err(_) => {
            reconcile_abort.abort();
            ks_abort.abort();
            eprintln!(
                "arkhe-broker-daemon background drain timed out after {}ms; tasks aborted",
                timeout.as_millis()
            );
            false
        }
    }
}
