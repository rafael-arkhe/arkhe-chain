//! `arkhe-broker-daemon` — isolated broker daemon binary.
//!
//! Runs under a dedicated non-root OS UID, connects to PostgreSQL with the
//! restricted `arkhe_broker_execute` role, serves the `SO_PEERCRED`-authenticated
//! Unix socket kill switch, recovers `arkhe-state` checkpoints on startup,
//! spawns the asynchronous reconciler worker, and processes fenced jobs.

use arkhe_barrier::container::OsPreemptionDriver;
use arkhe_broker_daemon::{
    config::BrokerDaemonConfig,
    daemon::{BrokerDaemon, ProcessOutcome},
    kill_switch::{serve_unix_socket_with_shutdown, KillSwitchController},
    providers::HttpProviderAdapter,
    queue::PgBrokerDispatchStore,
    reconciler::ReconcilerWorker,
};
use arkhe_kernel::broker_sqlite::InitialKillSwitchMode;
use arkhe_supervisor::WorkerSupervisor;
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
    /// Path to sealed runtime-unified-contract.json verified against BarrierQualification on startup.
    #[arg(long)]
    runtime_contract: Option<PathBuf>,
    /// Process at most one job and exit (useful for supervised oneshot execution).
    #[arg(long, default_value_t = false)]
    once: bool,
    /// Optional heartbeat timestamp file updated on each healthy dispatch iteration for arkhe-health-agent.
    #[arg(long)]
    heartbeat_file: Option<PathBuf>,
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
    let raw_cfg = std::fs::read_to_string(&args.config)
        .map_err(|e| format!("failed to read config {}: {e}", args.config.display()))?;
    let config: BrokerDaemonConfig =
        serde_json::from_str(&raw_cfg).map_err(|e| format!("invalid daemon config: {e}"))?;

    // 1. Verify OS UID isolation, credential directory permissions, signing key,
    //    and sealed BarrierQualification against rootless Podman + Seccomp contract.
    let uid = config.verify_process_isolation()?;
    let signing_key = load_signing_key(&args.signing_key)?;
    let contract_path = args
        .runtime_contract
        .or_else(|| config.runtime_contract_path.clone())
        .unwrap_or_else(|| PathBuf::from("config/runtime-unified-contract.json"));
    let qualification_digest =
        config.verify_barrier_qualification_startup(&contract_path, unix_now())?;

    // 2. Bind concrete external provider adapters using credentials from 0700 credential_dir.
    let provider_adapter = Arc::new(HttpProviderAdapter::from_config(&config)?);

    // 3. Connect to PostgreSQL under the restricted arkhe_broker_execute role.
    let db_url = std::env::var("ARKHE_BROKER_DATABASE_URL")
        .map_err(|_| "ARKHE_BROKER_DATABASE_URL is required".to_owned())?;
    let store = Arc::new(PgBrokerDispatchStore::connect(&db_url, &config.tenant_id).await?);

    let drain_timeout = std::env::var("ARKHE_BROKER_SHUTDOWN_TIMEOUT_MS")
        .ok()
        .and_then(|v| v.trim().parse::<u64>().ok())
        .filter(|&ms| ms > 0)
        .map(Duration::from_millis)
        .unwrap_or(arkhe_broker_daemon::DEFAULT_SHUTDOWN_DRAIN_TIMEOUT);

    // 4. Open persisted kill switch (fail-closed conservative Halted on brand-new DB)
    //    and start restricted SO_PEERCRED Unix socket listener under WorkerSupervisor.
    let kill_switch = Arc::new(KillSwitchController::open(
        &config.kill_switch_db_path,
        InitialKillSwitchMode::Halted,
    )?);
    let driver = Arc::new(OsPreemptionDriver);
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

    // 5. Recover in-flight checkpoints from arkhe-state and start async reconciler.
    let reconciler = Arc::new(ReconcilerWorker::new(
        store.clone(),
        provider_adapter.clone(),
        config.state_kind,
        config.state_path.clone(),
        config.max_reconcile_attempts,
    ));
    let recovered = reconciler.recover_on_startup().await?;
    tracing::info!(
        event = "broker_daemon_started",
        uid,
        recovered_uncertain = recovered.len(),
        providers = provider_adapter.provider_count(),
        qualification_digest = %hex::encode(qualification_digest),
        "broker daemon started"
    );

    reconciler.clone().spawn_supervised(
        &mut supervisor,
        Duration::from_millis(config.reconcile_interval_ms),
    );

    // 6. Run broker dispatch loop under WorkerSupervisor.
    let daemon = Arc::new(BrokerDaemon::new(
        config,
        store,
        kill_switch,
        provider_adapter,
        driver,
        signing_key,
    ));

    if args.once {
        let outcome = daemon.process_one(unix_now()).await;
        if let Ok(ref out) = outcome {
            tracing::info!(
                event = "oneshot_complete",
                outcome = ?out,
                "broker oneshot job complete"
            );
        }
        supervisor.trigger_shutdown();
        let _ = supervisor.drain().await;
        return outcome.map(|_| ());
    }

    let heartbeat_file = args.heartbeat_file.or_else(|| {
        std::env::var("ARKHE_BROKER_HEARTBEAT_FILE")
            .ok()
            .map(|v| v.trim().to_string())
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
    });

    touch_heartbeat(heartbeat_file.as_deref());

    let daemon_loop = Arc::clone(&daemon);
    supervisor.spawn("dispatch_loop", move |shutdown| async move {
        loop {
            tokio::select! {
                _ = shutdown.cancelled() => {
                    break;
                }
                res = daemon_loop.process_one(unix_now()) => {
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
