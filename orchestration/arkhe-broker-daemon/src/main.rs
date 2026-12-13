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
    kill_switch::{send_unix_command, serve_unix_socket, KillSwitchCommand, KillSwitchController},
    queue::{LeasedBrokerJob, PgBrokerDispatchStore},
    reconciler::{ProviderIdempotencyClient, ProviderQueryOutcome, ReconcilerWorker},
};
use arkhe_core::Digest32;
use arkhe_kernel::broker_sqlite::InitialKillSwitchMode;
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
    config: Option<PathBuf>,
    /// Path to 32-byte hex Ed25519 broker receipt signing key (owner-only 0600).
    #[arg(long)]
    signing_key: Option<PathBuf>,
    /// Process at most one job and exit (useful for supervised oneshot execution).
    #[arg(long, default_value_t = false)]
    once: bool,
    /// Run a local Unix IPC health check and exit 0 (healthy) or non-zero (degraded/unreachable).
    #[arg(long, default_value_t = false)]
    check_health: bool,
    /// Explicit Unix domain socket path for `--check-health` (defaults to `kill_switch_socket` from `--config`).
    #[arg(long)]
    socket: Option<PathBuf>,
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
    let telemetry = arkhe_broker_daemon::telemetry::init()
        .await
        .unwrap_or_else(|e| {
            eprintln!("arkhe-broker-daemon telemetry init warning: {e}");
            None
        });
    let res = run().await;
    if let Some(guard) = telemetry {
        let _ = tokio::task::spawn_blocking(move || guard.shutdown()).await;
    }
    if let Err(err) = res {
        tracing::error!(service = "arkhe-broker-daemon", error = %err, "arkhe-broker-daemon exited with error");
        std::process::exit(1);
    }
}

async fn run() -> Result<(), String> {
    let args = Args::parse();
    if args.check_health {
        let socket_path = if let Some(sock) = args.socket {
            sock
        } else if let Some(cfg_path) = args.config {
            let raw_cfg = std::fs::read_to_string(&cfg_path)
                .map_err(|e| format!("failed to read config {}: {e}", cfg_path.display()))?;
            let config: BrokerDaemonConfig = serde_json::from_str(&raw_cfg)
                .map_err(|e| format!("invalid daemon config: {e}"))?;
            config.kill_switch_socket
        } else if let Ok(env_sock) = std::env::var("ARKHE_BROKER_SOCKET") {
            PathBuf::from(env_sock)
        } else {
            return Err(
                "--check-health requires --socket, --config, or ARKHE_BROKER_SOCKET".into(),
            );
        };
        let resp = tokio::time::timeout(
            Duration::from_secs(2),
            send_unix_command(&socket_path, &KillSwitchCommand::Health),
        )
        .await
        .map_err(|_| "broker daemon health check timed out".to_owned())??;
        if resp.ok {
            println!(
                "{}",
                serde_json::json!({
                    "ready": true,
                    "service": "arkhe-broker-daemon",
                    "kill_switch_engaged": resp.engaged,
                })
            );
            return Ok(());
        }
        return Err(resp
            .error
            .unwrap_or_else(|| "broker daemon reported unhealthy".into()));
    }

    let config_path = args
        .config
        .ok_or_else(|| "--config is required unless --check-health is set".to_owned())?;
    let signing_key_path = args
        .signing_key
        .ok_or_else(|| "--signing-key is required unless --check-health is set".to_owned())?;
    let raw_cfg = std::fs::read_to_string(&config_path)
        .map_err(|e| format!("failed to read config {}: {e}", config_path.display()))?;
    let config: BrokerDaemonConfig =
        serde_json::from_str(&raw_cfg).map_err(|e| format!("invalid daemon config: {e}"))?;

    // 1. Verify OS UID isolation and credential directory permissions.
    let uid = config.verify_process_isolation()?;
    let signing_key = load_signing_key(&signing_key_path)?;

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
    let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
    let ks_task = serve_unix_socket(
        &config.kill_switch_socket,
        config.allowed_operator_uids.clone(),
        kill_switch.clone(),
        driver.clone(),
        shutdown_rx.clone(),
    )
    .await?;

    // 4. Recover in-flight checkpoints from arkhe-state and start async reconciler.
    let reconciler = Arc::new(ReconcilerWorker::new(
        store.clone(),
        Arc::new(UnconfiguredProviderClient),
        config.state_kind,
        config.state_path.clone(),
        config.max_reconcile_attempts,
    ));
    let recovered = reconciler.recover_on_startup().await?;
    tracing::info!(
        event = "broker_daemon_started",
        uid,
        recovered_uncertain = recovered.len(),
        "broker daemon started"
    );

    let reconcile_task = reconciler.clone().spawn_loop(
        Duration::from_millis(config.reconcile_interval_ms),
        shutdown_rx,
    );

    // 5. Run broker dispatch loop under WorkerSupervisor.
    let daemon = BrokerDaemon::new(
        config,
        store,
        kill_switch,
        Arc::new(FailClosedExecutor),
        driver,
        signing_key,
    );

    let drain_timeout = std::env::var("ARKHE_BROKER_SHUTDOWN_TIMEOUT_MS")
        .ok()
        .and_then(|v| v.trim().parse::<u64>().ok())
        .filter(|&ms| ms > 0)
        .map(Duration::from_millis)
        .unwrap_or(arkhe_broker_daemon::DEFAULT_SHUTDOWN_DRAIN_TIMEOUT);

    if args.once {
        let result = daemon.process_one(unix_now()).await;
        if let Ok(ref outcome) = result {
            tracing::info!(
                event = "oneshot_complete",
                outcome = ?outcome,
                "broker oneshot job complete"
            );
        }
        let _ = shutdown_tx.send(true);
        arkhe_broker_daemon::drain_background_tasks(reconcile_task, ks_task, drain_timeout).await;
        return result.map(|_| ());
    }

    let heartbeat_file = args.heartbeat_file.or_else(|| {
        std::env::var("ARKHE_BROKER_HEARTBEAT_FILE")
            .ok()
            .map(|v| v.trim().to_string())
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
    });

    touch_heartbeat(heartbeat_file.as_deref());

    let shutdown = arkhe_broker_daemon::shutdown_signal();
    tokio::pin!(shutdown);

    loop {
        tokio::select! {
            _ = &mut shutdown => {
                let _ = shutdown_tx.send(true);
                break;
            }
            res = daemon.process_one(unix_now()) => {
                match res {
                    Ok(ProcessOutcome::Idle) => {
                        touch_heartbeat(heartbeat_file.as_deref());
                        tokio::time::sleep(Duration::from_millis(250)).await;
                    }
                    Ok(outcome) => {
                        touch_heartbeat(heartbeat_file.as_deref());
                        tracing::info!(
                            event = "job_processed",
                            outcome = ?outcome,
                            "broker job processed"
                        );
                    }
                    Err(err) => {
                        tracing::error!(
                            service = "arkhe-broker-daemon",
                            error = %err,
                            "arkhe-broker-daemon dispatch error"
                        );
                        tokio::time::sleep(Duration::from_secs(1)).await;
                    }
                }
            }
        }
    }

    arkhe_broker_daemon::drain_background_tasks(reconcile_task, ks_task, drain_timeout).await;
    Ok(())
}
