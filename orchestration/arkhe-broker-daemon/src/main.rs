//! `arkhe-broker-daemon` — isolated broker daemon binary.
//!
//! Runs under a dedicated non-root OS UID, connects to PostgreSQL with the
//! restricted `arkhe_broker_execute` role, serves the `SO_PEERCRED`-authenticated
//! Unix socket kill switch, recovers `arkhe-state` checkpoints on startup,
//! spawns the asynchronous reconciler worker, and processes fenced jobs.

use arkhe_barrier::{container::OsPreemptionDriver, MediatedGrant};
use arkhe_broker_daemon::{
    config::BrokerDaemonConfig,
    daemon::{BrokerDaemon, BrokerEffectExecutor, ProcessOutcome},
    kill_switch::{serve_unix_socket_with_shutdown, KillSwitchController},
    queue::{LeasedBrokerJob, PgBrokerDispatchStore},
    reconciler::{ProviderIdempotencyClient, ProviderQueryOutcome, ReconcilerWorker},
};
use arkhe_core::Digest32;
use arkhe_kernel::broker_sqlite::InitialKillSwitchMode;
use arkhe_supervisor::{BackoffPolicy, WorkerSupervisor};
use async_trait::async_trait;
use clap::Parser;
use ed25519_dalek::SigningKey;
use std::{
    path::PathBuf,
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

#[derive(Parser)]
#[command(
    about = "Isolated Arkhe broker daemon with OS barrier, capability gate, and async reconciliation"
)]
struct Args {
    /// Path to operator-owned BrokerDaemonConfig JSON file.
    #[arg(long)]
    config: PathBuf,
    /// Path to 32-byte hex Ed25519 broker receipt signing key (owner-only 0600).
    #[arg(long)]
    signing_key: PathBuf,
    /// Process at most one job and exit (useful for supervised oneshot execution).
    #[arg(long, default_value_t = false)]
    once: bool,
    /// Optional heartbeat timestamp file updated on each healthy dispatch iteration for arkhe-health-agent.
    #[arg(long)]
    heartbeat_file: Option<PathBuf>,
}

/// Fail-closed default provider client when no external provider adapter is
/// configured: escalates uncertain jobs to manual reconciliation rather than
/// guessing upstream state.
struct UnconfiguredProviderClient;

#[async_trait]
impl ProviderIdempotencyClient for UnconfiguredProviderClient {
    async fn query_idempotency(
        &self,
        _caller: &str,
        _operation_id: Digest32,
        _action: &str,
        _scope: &str,
    ) -> Result<ProviderQueryOutcome, String> {
        Ok(ProviderQueryOutcome::Unresolvable {
            reason: "no external provider idempotency adapter configured".into(),
        })
    }
}

/// Fail-closed default effect executor refusing execution until a concrete
/// provider adapter is bound.
struct FailClosedExecutor;

#[async_trait]
impl BrokerEffectExecutor for FailClosedExecutor {
    async fn execute(
        &self,
        job: &LeasedBrokerJob,
        _grants: &[MediatedGrant],
    ) -> Result<Vec<u8>, String> {
        Err(format!(
            "no provider executor bound for action={} scope={}",
            job.action, job.scope
        ))
    }
}

fn load_signing_key(path: &PathBuf) -> Result<SigningKey, String> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let meta = std::fs::metadata(path)
            .map_err(|e| format!("signing key {} inaccessible: {e}", path.display()))?;
        let mode = meta.permissions().mode() & 0o777;
        if mode & 0o077 != 0 {
            return Err(format!(
                "signing key {} permissions {:o} are too permissive (must be 0600)",
                path.display(),
                mode
            ));
        }
    }
    let raw =
        std::fs::read_to_string(path).map_err(|e| format!("failed to read signing key: {e}"))?;
    let bytes = hex::decode(raw.trim()).map_err(|e| format!("invalid hex signing key: {e}"))?;
    let arr: [u8; 32] = bytes
        .try_into()
        .map_err(|_| "signing key must be 32 bytes".to_owned())?;
    Ok(SigningKey::from_bytes(&arr))
}

fn unix_now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

fn touch_heartbeat(path: Option<&std::path::Path>) {
    let Some(path) = path else {
        return;
    };
    let payload = format!("{}\n", unix_now());
    let tmp = path.with_extension("heartbeat.tmp");
    if std::fs::write(&tmp, &payload).is_ok() && std::fs::rename(&tmp, path).is_ok() {
        return;
    }
    let _ = std::fs::write(path, payload);
}

#[tokio::main]
async fn main() {
    tracing_subscriber::fmt()
        .json()
        .flatten_event(true)
        .with_current_span(true)
        .with_span_list(false)
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "info,arkhe_broker_daemon=info".into()),
        )
        .init();

    if let Err(err) = run().await {
        tracing::error!(service = "arkhe-broker-daemon", error = %err, "arkhe-broker-daemon exited with error");
        std::process::exit(1);
    }
}

async fn run() -> Result<(), String> {
    let args = Args::parse();
    let raw_cfg = std::fs::read_to_string(&args.config)
        .map_err(|e| format!("failed to read config {}: {e}", args.config.display()))?;
    let config: BrokerDaemonConfig =
        serde_json::from_str(&raw_cfg).map_err(|e| format!("invalid daemon config: {e}"))?;

    // 1. Verify OS UID isolation and credential directory permissions.
    let uid = config.verify_process_isolation()?;
    let signing_key = load_signing_key(&args.signing_key)?;

    // 2. Connect to PostgreSQL under the restricted arkhe_broker_execute role.
    let db_url = std::env::var("ARKHE_BROKER_DATABASE_URL")
        .map_err(|_| "ARKHE_BROKER_DATABASE_URL is required".to_owned())?;
    let store = Arc::new(PgBrokerDispatchStore::connect(&db_url, &config.tenant_id).await?);

    // 3. Open persisted kill switch (fail-closed conservative Halted on brand-new DB)
    //    and start restricted SO_PEERCRED Unix socket listener.
    let kill_switch = Arc::new(KillSwitchController::open(
        &config.kill_switch_db_path,
        InitialKillSwitchMode::Halted,
    )?);
    let driver = Arc::new(OsPreemptionDriver);
    let drain_timeout = std::env::var("ARKHE_BROKER_SHUTDOWN_TIMEOUT_MS")
        .ok()
        .and_then(|v| v.trim().parse::<u64>().ok())
        .filter(|&ms| ms > 0)
        .map(Duration::from_millis)
        .or_else(|| {
            std::env::var("ARKHE_SHUTDOWN_TIMEOUT_SECS")
                .ok()
                .and_then(|v| v.trim().parse::<u64>().ok())
                .filter(|&secs| secs > 0)
                .map(Duration::from_secs)
        })
        .unwrap_or(arkhe_broker_daemon::DEFAULT_SHUTDOWN_DRAIN_TIMEOUT);
    let mut supervisor = WorkerSupervisor::new(drain_timeout);

    let ks_task = serve_unix_socket_with_shutdown(
        &config.kill_switch_socket,
        config.allowed_operator_uids.clone(),
        kill_switch.clone(),
        driver.clone(),
        supervisor.shutdown_token(),
    )
    .await?;
    supervisor.track("ks_task", ks_task);

    // 4. Recover in-flight checkpoints from arkhe-state and start async reconciler.
    let reconciler = Arc::new(ReconcilerWorker::new(
        store.clone(),
        Arc::new(UnconfiguredProviderClient),
        config.state_kind,
        config.state_path.clone(),
        config.max_reconcile_attempts,
    ));
    let recovered = match reconciler.recover_on_startup().await {
        Ok(recovered) => recovered,
        Err(err) => {
            let _ = supervisor.drain().await;
            return Err(err);
        }
    };
    tracing::info!(
        event = "broker_daemon_started",
        uid,
        recovered_uncertain = recovered.len(),
        "broker daemon started"
    );

    let reconcile_interval = Duration::from_millis(config.reconcile_interval_ms);
    reconciler
        .clone()
        .spawn_supervised(&mut supervisor, reconcile_interval);

    // 5. Run broker dispatch loop under WorkerSupervisor.
    let daemon = BrokerDaemon::new(
        config,
        store,
        kill_switch,
        Arc::new(FailClosedExecutor),
        driver,
        signing_key,
    );

    if args.once {
        let result = daemon.process_one(unix_now()).await;
        let report = supervisor.drain().await;
        if !report.is_clean() {
            tracing::warn!(
                panicked = ?report.panicked,
                timed_out = ?report.timed_out,
                "broker daemon oneshot drain completed with warnings"
            );
        }
        let outcome = result?;
        tracing::info!(
            event = "oneshot_complete",
            outcome = ?outcome,
            "broker oneshot job complete"
        );
        return Ok(());
    }

    let heartbeat_file = args.heartbeat_file.or_else(|| {
        std::env::var("ARKHE_BROKER_HEARTBEAT_FILE")
            .ok()
            .map(|v| v.trim().to_string())
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
    });

    touch_heartbeat(heartbeat_file.as_deref());

    let backoff = BackoffPolicy::new(Duration::from_millis(500), Duration::from_secs(30));
    supervisor.spawn("dispatch_loop", move |shutdown| async move {
        let mut backoff_state = backoff.state();
        while !shutdown.is_cancelled() {
            tokio::select! {
                _ = shutdown.cancelled() => {
                    break;
                }
                res = daemon.process_one(unix_now()) => {
                    match res {
                        Ok(ProcessOutcome::Idle) => {
                            backoff_state.reset();
                            touch_heartbeat(heartbeat_file.as_deref());
                            if backoff.sleep_or_shutdown(Duration::from_millis(250), &shutdown).await {
                                break;
                            }
                        }
                        Ok(outcome) => {
                            backoff_state.reset();
                            touch_heartbeat(heartbeat_file.as_deref());
                            tracing::info!(
                                event = "job_processed",
                                outcome = ?outcome,
                                "broker job processed"
                            );
                        }
                        Err(err) => {
                            let delay = backoff_state.next_delay();
                            tracing::warn!(
                                service = "arkhe-broker-daemon",
                                worker = "dispatch_loop",
                                attempt = backoff_state.attempts(),
                                backoff_ms = delay.as_millis() as u64,
                                error = %err,
                                "arkhe-broker-daemon dispatch error; backing off"
                            );
                            if backoff.sleep_or_shutdown(delay, &shutdown).await {
                                break;
                            }
                        }
                    }
                }
            }
        }
    });

    let report = supervisor.wait_for_shutdown_and_drain().await;
    if !report.is_clean() {
        tracing::warn!(
            completed = ?report.completed,
            panicked = ?report.panicked,
            timed_out = ?report.timed_out,
            "arkhe-broker-daemon drain finished with warnings"
        );
    }
    Ok(())
}
