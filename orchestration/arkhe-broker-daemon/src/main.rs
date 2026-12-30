//! `arkhe-broker-daemon` — isolated broker daemon binary.
//!
//! Runs under a dedicated non-root OS UID, connects to PostgreSQL with the
//! restricted `arkhe_broker_execute` role, enforces Linux Landlock LSM or
//! Firecracker microVM host isolation and sealed `BarrierQualification` digest
//! verification, signs operational receipts via a non-exportable KMS/HSM signer
//! handle, serves the `SO_PEERCRED`-authenticated Unix socket kill switch,
//! recovers `arkhe-state` checkpoints on startup, spawns the asynchronous
//! reconciler worker, and processes fenced jobs through configured external
//! provider adapters (failing closed on unmapped actions/scopes).

use arkhe_barrier::container::OsPreemptionDriver;
use arkhe_broker_daemon::{
    ap2_payment::{Ap2PaymentExecutor, UnifiedBrokerProvider},
    config::BrokerDaemonConfig,
    daemon::{BrokerDaemon, ProcessOutcome, WardenZombieSweepWorker},
    kill_switch::{send_unix_command, KillSwitchCommand, KillSwitchController},
    kms::{BrokerReceiptSigner, KmsSignerConfig},
    providers::ProviderAdapterRegistry,
    queue::PgBrokerDispatchStore,
    reconciler::ReconcilerWorker,
};
use arkhe_kernel::broker_sqlite::InitialKillSwitchMode;
use arkhe_supervisor::WorkerSupervisor;
use clap::Parser;
use opentelemetry::KeyValue;
use std::{
    path::PathBuf,
    sync::Arc,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

#[derive(Parser)]
#[command(
    about = "Isolated Arkhe broker daemon with OS barrier, capability gate, KMS custody, provider adapters, and async reconciliation"
)]
struct Args {
    /// Path to operator-owned BrokerDaemonConfig JSON file.
    #[arg(long)]
    config: Option<PathBuf>,
    /// External KMS/HSM signing endpoint URL (overrides config.kms_signer / ARKHE_BROKER_KMS_URL).
    #[arg(long)]
    kms_url: Option<String>,
    /// Non-exportable KMS/HSM key handle ID (overrides config.kms_signer / ARKHE_BROKER_KMS_KEY_ID).
    #[arg(long)]
    kms_key_id: Option<String>,
    /// Pinned 32-byte Ed25519 KMS public key hex (overrides config.kms_signer / ARKHE_BROKER_KMS_PUBLIC_KEY_HEX).
    #[arg(long)]
    kms_public_key_hex: Option<String>,
    /// Optional env var name holding the KMS bearer token (overrides config.kms_signer / ARKHE_BROKER_KMS_TOKEN_ENV).
    #[arg(long)]
    kms_token_env: Option<String>,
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
    /// Optional loopback address for Prometheus `/metrics` exposition (e.g. `127.0.0.1:9106`; env `ARKHE_BROKER_METRICS_BIND`).
    #[arg(long)]
    metrics_bind: Option<String>,
}

fn resolve_kms_signer(
    args: &Args,
    config: &BrokerDaemonConfig,
) -> Result<Arc<dyn BrokerReceiptSigner>, String> {
    let endpoint_url = args
        .kms_url
        .clone()
        .or_else(|| std::env::var("ARKHE_BROKER_KMS_URL").ok())
        .or_else(|| config.kms_signer.as_ref().map(|c| c.endpoint_url.clone()))
        .filter(|v| !v.trim().is_empty())
        .ok_or_else(|| {
            "FAIL_CLOSED: KMS/HSM signer endpoint is required (--kms-url, ARKHE_BROKER_KMS_URL, or config.kms_signer.endpoint_url)"
                .to_owned()
        })?;
    let key_id = args
        .kms_key_id
        .clone()
        .or_else(|| std::env::var("ARKHE_BROKER_KMS_KEY_ID").ok())
        .or_else(|| config.kms_signer.as_ref().map(|c| c.key_id.clone()))
        .filter(|v| !v.trim().is_empty())
        .ok_or_else(|| {
            "FAIL_CLOSED: KMS/HSM key_id is required (--kms-key-id, ARKHE_BROKER_KMS_KEY_ID, or config.kms_signer.key_id)"
                .to_owned()
        })?;
    let public_key_hex = args
        .kms_public_key_hex
        .clone()
        .or_else(|| std::env::var("ARKHE_BROKER_KMS_PUBLIC_KEY_HEX").ok())
        .or_else(|| config.kms_signer.as_ref().map(|c| c.public_key_hex.clone()))
        .filter(|v| !v.trim().is_empty())
        .ok_or_else(|| {
            "FAIL_CLOSED: KMS/HSM public_key_hex is required (--kms-public-key-hex, ARKHE_BROKER_KMS_PUBLIC_KEY_HEX, or config.kms_signer.public_key_hex)"
                .to_owned()
        })?;
    let bearer_token_env = args
        .kms_token_env
        .clone()
        .or_else(|| std::env::var("ARKHE_BROKER_KMS_TOKEN_ENV").ok())
        .or_else(|| {
            config
                .kms_signer
                .as_ref()
                .and_then(|c| c.bearer_token_env.clone())
        })
        .filter(|v| !v.trim().is_empty());

    let kms_cfg = KmsSignerConfig {
        endpoint_url,
        key_id,
        public_key_hex,
        bearer_token_env,
    };
    kms_cfg.build_signer()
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
    let telemetry =
        match arkhe_telemetry::init_daemon_runtime(arkhe_telemetry::RuntimeBootstrapConfig::new(
            "arkhe-broker-daemon",
            "info,arkhe_broker_daemon=info",
        ))
        .await
        {
            Ok(provider) => provider,
            Err(_err) => {
                std::process::exit(1);
            }
        };
    let result = run().await;
    if let Err(err) = &result {
        tracing::error!(
            service = "arkhe-broker-daemon",
            error = %err,
            "arkhe-broker-daemon exited with error"
        );
    }
    telemetry.shutdown().await;
    if result.is_err() {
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
        .as_ref()
        .ok_or_else(|| "--config is required unless --check-health is set".to_owned())?;
    let raw_cfg = std::fs::read_to_string(config_path)
        .map_err(|e| format!("failed to read config {}: {e}", config_path.display()))?;
    let mut config: BrokerDaemonConfig =
        serde_json::from_str(&raw_cfg).map_err(|e| format!("invalid daemon config: {e}"))?;
    if config.warden_socket.is_none() {
        config.warden_socket = std::env::var("ARKHE_WARDEN_SOCKET")
            .ok()
            .map(|v| v.trim().to_string())
            .filter(|v| !v.is_empty())
            .map(PathBuf::from);
    }

    let metrics_bind = arkhe_observability::resolve_loopback_metrics_bind(
        args.metrics_bind.as_deref(),
        Some("ARKHE_BROKER_METRICS_BIND"),
        None,
    );
    let metrics_handle = arkhe_observability::bootstrap_daemon_metrics_sync(
        "arkhe-broker-daemon",
        metrics_bind.as_deref(),
    )
    .map_err(|e| format!("failed to start loopback /metrics server: {e}"))?;
    if let Some(ref handle) = metrics_handle {
        tracing::info!(
            metrics_addr = %handle.local_addr(),
            "arkhe-broker-daemon loopback /metrics listener started"
        );
    }

    // 1. Verify OS UID isolation, credential directory permissions, sealed
    //    BarrierQualification digest, host kernel isolation, and KMS signer handle.
    let uid = config.verify_process_isolation()?;
    if config.sealed_qualification_digest_hex.is_none() {
        return Err(
            "FAIL_CLOSED: sealed_qualification_digest_hex is required in BrokerDaemonConfig"
                .to_owned(),
        );
    }
    config.verify_sealed_qualification()?;
    let isolation_attestation =
        config.enforce_host_isolation_for_mode(arkhe_barrier::SandboxRuntimeMode::Production)?;
    let warden_client = config.require_warden_client()?;
    let receipt_signer = resolve_kms_signer(&args, &config)?;

    // 2. Connect to PostgreSQL under the restricted arkhe_broker_execute role so the
    //    durable dispatch queue and AP2 risk ledger share the same store.
    let db_url = std::env::var("ARKHE_BROKER_DATABASE_URL")
        .map_err(|_| "ARKHE_BROKER_DATABASE_URL is required".to_owned())?;
    let store = Arc::new(PgBrokerDispatchStore::connect(&db_url, &config.tenant_id).await?);

    // 3. Build configurable external provider adapter registry (fail-closed on unmapped actions).
    let allow_loopback_http = matches!(
        std::env::var("ARKHE_BROKER_ALLOW_LOOPBACK_HTTP")
            .ok()
            .as_deref(),
        Some("1") | Some("true")
    );
    let provider_registry = Arc::new(ProviderAdapterRegistry::from_configs(
        &config.providers,
        config.credential_dir.as_deref(),
        allow_loopback_http,
    )?);
    let ap2_payments = match &config.payment_channels {
        Some(ch_cfg) => Some(Arc::new(
            Ap2PaymentExecutor::from_config(
                ch_cfg,
                config.credential_dir.as_deref(),
                receipt_signer.clone(),
                allow_loopback_http,
            )?
            .with_risk_ledger(store.clone()),
        )),
        None => None,
    };
    let ap2_channel_count = ap2_payments.as_ref().map_or(0, |p| p.channel_count());
    let unified_provider = Arc::new(UnifiedBrokerProvider::new(
        provider_registry.clone(),
        ap2_payments,
    ));

    // 4. Open persisted kill switch (fail-closed conservative Halted on brand-new DB)
    //    and start restricted SO_PEERCRED Unix socket listener.
    let kill_switch = Arc::new(KillSwitchController::open(
        &config.kill_switch_db_path,
        InitialKillSwitchMode::Halted,
    )?);
    let driver = Arc::new(OsPreemptionDriver);
    let dispatch_lease = arkhe_health::heartbeat::HeartbeatLease::new(Duration::from_secs(30));
    let ks_health = kill_switch.clone();
    let health_registry = Arc::new(
        arkhe_health::HealthRegistry::new("arkhe-broker-daemon")
            .with_check(arkhe_health::SyncHealthCheck::new(
                "kill_switch",
                move || ks_health.state().is_ok(),
            ))
            .with_check(arkhe_health::heartbeat::HeartbeatCheck::new(
                "dispatch_loop",
                Arc::clone(&dispatch_lease),
            )),
    );

    let drain_timeout = std::env::var("ARKHE_BROKER_SHUTDOWN_TIMEOUT_MS")
        .ok()
        .and_then(|v| v.trim().parse::<u64>().ok())
        .filter(|&ms| ms > 0)
        .map(Duration::from_millis)
        .unwrap_or(arkhe_broker_daemon::DEFAULT_SHUTDOWN_DRAIN_TIMEOUT);
    let mut supervisor = WorkerSupervisor::new(drain_timeout);
    let shutdown_token = supervisor.shutdown_token();
    let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);

    let ks_task = arkhe_broker_daemon::kill_switch::serve_unix_socket_with_health_and_shutdown(
        &config.kill_switch_socket,
        config.allowed_operator_uids.clone(),
        kill_switch.clone(),
        driver.clone(),
        health_registry,
        shutdown_token.clone(),
    )
    .await?;
    supervisor.track("ks_task", ks_task);

    // 5. Recover in-flight checkpoints from arkhe-state and start async reconciler
    //    bound to the UnifiedBrokerProvider (ProviderAdapterRegistry + Ap2PaymentExecutor).
    let reconciler = Arc::new(
        ReconcilerWorker::new(
            store.clone(),
            unified_provider.clone(),
            config.state_kind,
            config.state_path.clone(),
            config.max_reconcile_attempts,
        )
        .with_risk_ledger(store.clone())
        .with_concurrency(config.reconcile_concurrency)
        .with_batch_limit(config.reconcile_batch_limit),
    );
    let recovered = reconciler.recover_on_startup().await?;
    tracing::info!(
        event = "broker_daemon_started",
        uid,
        isolation_backend = %isolation_attestation.backend,
        isolation_enforced = isolation_attestation.enforced,
        isolation_network_restricted = isolation_attestation.network_restricted,
        isolation_landlock_abi = ?isolation_attestation.landlock_abi_version,
        kms_key_id = receipt_signer.key_id().unwrap_or("unknown"),
        provider_adapters = provider_registry.len(),
        ap2_payment_channels = ap2_channel_count,
        recovered_uncertain = recovered.len(),
        "broker daemon started"
    );

    let reconcile_task = reconciler.clone().spawn_loop(
        Duration::from_millis(config.reconcile_interval_ms),
        shutdown_rx.clone(),
    );
    supervisor.track("reconcile_task", reconcile_task);

    let zombie_sweep_worker = Arc::new(WardenZombieSweepWorker::new(
        warden_client,
        config.warden_zombie_sweep_interval(),
    ));
    let zombie_sweep_task = zombie_sweep_worker.spawn_loop(shutdown_rx);
    supervisor.track("warden_zombie_sweep_task", zombie_sweep_task);

    // 6. Run broker dispatch loop bound to UnifiedBrokerProvider & KMS signer.
    let daemon = BrokerDaemon::new_with_signer(
        config,
        store,
        kill_switch,
        unified_provider,
        driver,
        receipt_signer,
    );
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
        supervisor.trigger_shutdown();
        let _ = supervisor.drain().await;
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
    let shutdown = arkhe_telemetry::shutdown_signal();
    tokio::pin!(shutdown);

    loop {
        let dispatch_start = Instant::now();
        tokio::select! {
            _ = &mut shutdown => {
                let _ = shutdown_tx.send(true);
                supervisor.trigger_shutdown();
                break;
            }
            res = async {
                let start = Instant::now();
                let out = daemon.process_one(unix_now()).await;
                (out, start.elapsed())
            } => {
                let (res, elapsed) = res;
                match res {
                    Ok(ProcessOutcome::Idle) => {
                        dispatch_lease.beat();
                        touch_heartbeat(heartbeat_file.as_deref());
                        tokio::time::sleep(Duration::from_millis(250)).await;
                    }
                    Ok(outcome) => {
                        dispatch_lease.beat();
                        touch_heartbeat(heartbeat_file.as_deref());
                        let status = arkhe_telemetry::rpc_status(!matches!(
                            outcome,
                            ProcessOutcome::Uncertain { .. }
                        ));
                        arkhe_telemetry::record_rpc_duration("process_job", status, elapsed);
                        arkhe_observability::record_rpc_request(
                            "arkhe-broker-daemon",
                            "process_job",
                            status,
                            elapsed,
                        );
                        arkhe_telemetry::meter("arkhe-broker-daemon")
                            .u64_counter("broker.jobs.processed")
                            .with_description("Total broker jobs processed by status")
                            .build()
                            .add(1, &[KeyValue::new("rpc.status", status)]);
                        let _ = dispatch_start;
                        tracing::info!(
                            event = "job_processed",
                            outcome = ?outcome,
                            "broker job processed"
                        );
                    }
                    Err(err) => {
                        dispatch_lease.mark_unhealthy();
                        let status = arkhe_telemetry::rpc_status(false);
                        arkhe_telemetry::record_rpc_duration("process_job", status, elapsed);
                        arkhe_observability::record_rpc_request(
                            "arkhe-broker-daemon",
                            "process_job",
                            status,
                            elapsed,
                        );
                        arkhe_telemetry::meter("arkhe-broker-daemon")
                            .u64_counter("broker.jobs.processed")
                            .with_description("Total broker jobs processed by status")
                            .build()
                            .add(1, &[KeyValue::new("rpc.status", "error")]);
                        tracing::error!(
                            error = %err,
                            "arkhe-broker-daemon dispatch error"
                        );
                        tokio::time::sleep(Duration::from_secs(1)).await;
                    }
                }
            }
        }
    }

    let report = supervisor.drain().await;
    if !report.is_clean() {
        tracing::warn!(
            completed = ?report.completed,
            panicked = ?report.panicked,
            timed_out = ?report.timed_out,
            "arkhe-broker-daemon drain finished with warnings"
        );
    }
    if let Some(handle) = metrics_handle {
        handle.shutdown();
    }
    Ok(())
}
