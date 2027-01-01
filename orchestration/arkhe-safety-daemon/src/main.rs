use arkhe_safety_core::SafetyLimits;
use arkhe_safety_daemon::{
    active_stop::ActiveStopConfig,
    affinity::{available_cpus, pin_current_thread_to_cpu, read_system_isolcpus},
    audit::{verify_audit_journal, AuditJournalHandle, DEFAULT_AUDIT_QUEUE_CAPACITY},
    clamp::{canonical_33dof_initial_joints, canonical_33dof_limits_from_actuator_map},
    hardware::{CompositeHardwareEStopDriver, EtherCatHardwareEStopAdapter, HardwareEStopDriver},
    ipc::{
        default_safety_ipc_limits, load_capabilities_from_path, send_health_probe,
        serve_unix_socket_with_limits, CapabilitySpec, SafetyPlaneConfig, SafetyPlaneEngine,
    },
    sim_bridge::SimBridgeSession,
    watchdog::{SystemMonotonicClock, WatchdogThresholds},
};
use arkhe_safety_protocol::read_bounded_file_to_string;
use arkhe_safety_transport::{load_required_signing_key, parse_verifying_key_hex};
use clap::{Parser, Subcommand};
use ed25519_dalek::{SigningKey, VerifyingKey};
use std::{
    path::{Path, PathBuf},
    sync::Arc,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

#[derive(Debug, Subcommand)]
enum DaemonSubcommand {
    /// Executa ponte síncrona de simulação física 33-DOF (1 kHz) via NDJSON em stdin/stdout.
    SimBridge {
        /// Limite máximo de torque por junta em N·m (CG-2).
        #[arg(long, default_value_t = 60.0)]
        max_torque_nm: f64,
        /// Limite máximo de velocidade articular em rad/s (CG-2).
        #[arg(long, default_value_t = 6.0)]
        max_velocity_radps: f64,
        /// Posição angular mínima permitida em radianos (CG-2).
        #[arg(long, default_value_t = -2.5)]
        min_position_rad: f64,
        /// Posição angular máxima permitida em radianos (CG-2).
        #[arg(long, default_value_t = 2.5)]
        max_position_rad: f64,
    },
}

#[derive(Debug, Parser)]
#[command(
    name = "arkhe-safety-daemon",
    about = "Dedicated out-of-process Rust safety plane daemon with CPU core isolation, BLAKE3+Ed25519 audit journal, and EtherCAT preemption"
)]
struct Args {
    #[command(subcommand)]
    command: Option<DaemonSubcommand>,
    /// Restricted Unix domain socket path for safety plane IPC.
    #[arg(long, default_value = "/tmp/arkhe-safety-daemon.sock")]
    socket: PathBuf,

    /// Exclusive CPU core index to pin the safety plane daemon via sched_setaffinity.
    #[arg(long)]
    cpu_core: Option<usize>,

    /// Comma-separated list of OS UIDs belonging to Arkhe governance/agents (always denied disable_safety/reset).
    #[arg(long, value_delimiter = ',')]
    arkhe_uids: Vec<u32>,

    /// Comma-separated list of OS UIDs authorized as external safety operators for supervised reset.
    #[arg(long, value_delimiter = ',')]
    operator_uids: Vec<u32>,

    /// Watchdog supervision tick interval in milliseconds (default: 10 ms).
    #[arg(long, default_value_t = 10)]
    tick_ms: u64,

    /// Caminho para arquivo JSON de capacidades (`Vec<CapabilitySpec>` ou `{"capabilities": [...]}`).
    #[arg(long)]
    capabilities: Option<PathBuf>,

    /// Hex-encoded 32-byte Ed25519 verifying key for actuator command authorization tokens.
    #[arg(long)]
    verifying_key_hex: Option<String>,

    /// Path to a file containing the hex-encoded 32-byte Ed25519 verifying key.
    #[arg(long)]
    verifying_key_file: Option<PathBuf>,

    /// Path to the append-only BLAKE3 hash-chained, Ed25519-signed containment audit journal.
    #[arg(long)]
    audit_log: Option<PathBuf>,

    /// Hex-encoded 32-byte Ed25519 signing seed for audit records and safety receipts.
    #[arg(long)]
    audit_signing_key_hex: Option<String>,

    /// Offline forensic audit verifier mode: verify the given audit journal path and exit.
    #[arg(long)]
    verify_audit_log: Option<PathBuf>,

    /// Executa verificação local de saúde via IPC no socket Unix e encerra com código 0 (saudável) ou != 0.
    #[arg(long, default_value_t = false)]
    check_health: bool,

    /// Caminho opcional do arquivo de heartbeat atualizado pelo loop de supervisao para o arkhe-health-agent.
    #[arg(long)]
    heartbeat_file: Option<PathBuf>,

    /// Caminho do barramento em memória compartilhada para `SafetyEpochLease` assinada.
    #[arg(long)]
    lease_path: Option<PathBuf>,

    /// Identificador da chave pública Ed25519 confiável do distribuidor de concessões.
    #[arg(long)]
    lease_key_id: Option<String>,

    /// Chave pública Ed25519 (32 bytes hex) para verificar `SafetyEpochLease`.
    #[arg(long)]
    lease_verifying_key_hex: Option<String>,

    /// Caminho opcional do pino GPIO sysfs de E-stop de hardware.
    #[arg(long)]
    estop_gpio: Option<PathBuf>,

    /// Caminho opcional de arquivo de E-stop de hardware para integração local.
    #[arg(long)]
    estop_file: Option<PathBuf>,

    /// Endereço loopback opcional para expor `/metrics` Prometheus em thread OS não-pinada (env `ARKHE_SAFETY_METRICS_BIND`).
    #[arg(long)]
    metrics_bind: Option<String>,

    /// Limite máximo de clientes UDS simultâneos atendidos pelo servidor IPC (env `ARKHE_SAFETY_MAX_IPC_CLIENTS`).
    #[arg(long)]
    max_ipc_clients: Option<String>,
}

fn touch_heartbeat(path: &Path) {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let payload = format!("{now}\n");
    let tmp = path.with_extension("heartbeat.tmp");
    if std::fs::write(&tmp, &payload).is_ok() && std::fs::rename(&tmp, path).is_ok() {
        return;
    }
    let _ = std::fs::write(path, payload);
}

/// Limite máximo de bytes aceitos ao carregar arquivos de chave pública Ed25519 em hex.
const MAX_VERIFYING_KEY_FILE_BYTES: u64 = 4 * 1024;

fn load_command_verifying_key(
    hex_arg: Option<&String>,
    file_arg: Option<&PathBuf>,
    fallback_seed: &SigningKey,
) -> Result<VerifyingKey, String> {
    if let Some(hex_str) = hex_arg {
        return parse_verifying_key_hex(hex_str).map_err(|e| e.to_string());
    }
    if let Some(path) = file_arg {
        let raw = read_bounded_file_to_string(path, MAX_VERIFYING_KEY_FILE_BYTES)
            .map_err(|e| format!("failed to read verifying key file {}: {e}", path.display()))?;
        return parse_verifying_key_hex(&raw).map_err(|e| e.to_string());
    }
    if let Ok(env_hex) = std::env::var("ARKHE_SAFETY_VERIFYING_KEY_HEX") {
        if !env_hex.trim().is_empty() {
            return parse_verifying_key_hex(&env_hex).map_err(|e| e.to_string());
        }
    }
    if let Ok(env_file) = std::env::var("ARKHE_SAFETY_VERIFYING_KEY_FILE") {
        if !env_file.trim().is_empty() {
            let raw = read_bounded_file_to_string(
                Path::new(env_file.trim()),
                MAX_VERIFYING_KEY_FILE_BYTES,
            )
            .map_err(|e| format!("failed to read ARKHE_SAFETY_VERIFYING_KEY_FILE: {e}"))?;
            return parse_verifying_key_hex(&raw).map_err(|e| e.to_string());
        }
    }
    // Always load a real Ed25519 verifying key (never None) so unsigned or tampered actuator
    // commands are deterministically rejected fail-closed.
    Ok(fallback_seed.verifying_key())
}

fn load_audit_signing_key(hex_arg: Option<&String>) -> Result<SigningKey, String> {
    load_required_signing_key(
        hex_arg.map(String::as_str),
        None,
        "ARKHE_SAFETY_AUDIT_SIGNING_KEY_HEX",
        "ARKHE_SAFETY_AUDIT_SIGNING_KEY_FILE",
    )
    .map_err(|e| e.to_string())
}

fn load_capabilities(path: Option<&PathBuf>) -> Result<Vec<CapabilitySpec>, String> {
    let resolved = path.cloned().or_else(|| {
        std::env::var("ARKHE_SAFETY_CAPABILITIES_PATH")
            .ok()
            .map(|v| v.trim().to_string())
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
    });
    let Some(path) = resolved else {
        return Ok(Vec::new());
    };
    load_capabilities_from_path(&path)
}

fn parse_max_ipc_clients(raw: &str, source: &str) -> Result<usize, String> {
    let trimmed = raw.trim();
    let parsed = trimmed.parse::<usize>().map_err(|e| {
        format!("{source} inválido ({raw:?}): esperado inteiro positivo maior que zero ({e})")
    })?;
    if parsed == 0 {
        return Err(format!(
            "{source} inválido (0): max_concurrent_clients deve ser maior que zero"
        ));
    }
    Ok(parsed)
}

fn resolve_max_ipc_clients(cli_arg: Option<&str>, env_val: Option<&str>) -> Result<usize, String> {
    if let Some(raw) = cli_arg {
        return parse_max_ipc_clients(raw, "--max-ipc-clients");
    }
    if let Some(raw) = env_val.filter(|v| !v.trim().is_empty()) {
        return parse_max_ipc_clients(raw, "ARKHE_SAFETY_MAX_IPC_CLIENTS");
    }
    Ok(default_safety_ipc_limits().max_concurrent_clients)
}

fn main() -> Result<(), String> {
    let args = Args::parse();

    if let Some(DaemonSubcommand::SimBridge {
        max_torque_nm,
        max_velocity_radps,
        min_position_rad,
        max_position_rad,
    }) = args.command
    {
        let limits = SafetyLimits::new(
            max_torque_nm,
            max_velocity_radps,
            min_position_rad,
            max_position_rad,
        );
        let mut session = SimBridgeSession::with_uniform_limits(limits)?;
        let stdin = std::io::stdin();
        let stdout = std::io::stdout();
        let _ticks = session.run_stdio_loop(stdin.lock(), stdout.lock())?;
        return Ok(());
    }

    if let Some(audit_path) = args.verify_audit_log.as_ref() {
        let vk = if let Some(hex_str) = args.verifying_key_hex.as_ref() {
            parse_verifying_key_hex(hex_str).map_err(|e| e.to_string())?
        } else if let Some(file_path) = args.verifying_key_file.as_ref() {
            let raw = read_bounded_file_to_string(file_path, MAX_VERIFYING_KEY_FILE_BYTES)
                .map_err(|e| format!("failed to read verifying key file: {e}"))?;
            parse_verifying_key_hex(&raw).map_err(|e| e.to_string())?
        } else {
            return Err(
                "offline verification requires --verifying-key-hex or --verifying-key-file".into(),
            );
        };
        let report = verify_audit_journal(audit_path, &vk).map_err(|e| e.to_string())?;
        println!(
            "{}",
            serde_json::to_string(&report).map_err(|e| e.to_string())?
        );
        return Ok(());
    }

    if args.check_health {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|e| format!("failed to build health-check runtime: {e}"))?;
        return rt.block_on(async move {
            let report =
                tokio::time::timeout(Duration::from_secs(2), send_health_probe(&args.socket))
                    .await
                    .map_err(|_| "safety daemon health check timed out".to_owned())??;
            if report.ready {
                println!(
                    "{}",
                    serde_json::json!({
                        "ready": true,
                        "service": report.service,
                        "status": report.status,
                        "components": report.components,
                    })
                );
                Ok(())
            } else {
                Err("safety daemon reported degraded".into())
            }
        });
    }

    // Inicia o servidor /metrics loopback ANTES de pin_current_thread_to_cpu para que a
    // thread OS de scrapes herde a máscara não-pinada e nunca dispute o núcleo isolado nem
    // o runtime Tokio single-threaded de segurança (CG-1).
    let metrics_bind = arkhe_observability::resolve_loopback_metrics_bind(
        args.metrics_bind.as_deref(),
        Some("ARKHE_SAFETY_METRICS_BIND"),
        None,
    );
    let metrics_handle = arkhe_observability::bootstrap_daemon_metrics_sync(
        "arkhe-safety-daemon",
        metrics_bind.as_deref(),
    )
    .map_err(|e| format!("falha ao iniciar servidor /metrics loopback: {e}"))?;
    let metrics_addr = metrics_handle.as_ref().map(|h| h.local_addr().to_string());

    let isolcpus = read_system_isolcpus();
    let target_core = match args.cpu_core {
        Some(core) => core,
        None => isolcpus
            .first()
            .copied()
            .or_else(|| available_cpus().ok().and_then(|c| c.first().copied()))
            .unwrap_or(0),
    };
    let pinned_cpu = pin_current_thread_to_cpu(target_core)?;

    let capabilities = load_capabilities(args.capabilities.as_ref())?;
    let audit_signing_key = load_audit_signing_key(args.audit_signing_key_hex.as_ref())?;
    let command_verifying_key = load_command_verifying_key(
        args.verifying_key_hex.as_ref(),
        args.verifying_key_file.as_ref(),
        &audit_signing_key,
    )?;

    let audit_log_path = args
        .audit_log
        .clone()
        .or_else(|| {
            std::env::var("ARKHE_SAFETY_AUDIT_LOG")
                .ok()
                .map(|v| v.trim().to_string())
                .filter(|v| !v.is_empty())
                .map(PathBuf::from)
        })
        .ok_or_else(|| {
            "audit journal obrigatório ausente: informe --audit-log ou ARKHE_SAFETY_AUDIT_LOG"
                .to_string()
        })?;
    let (audit_journal, _audit_writer_thread) = AuditJournalHandle::spawn(
        audit_log_path.clone(),
        audit_signing_key.clone(),
        DEFAULT_AUDIT_QUEUE_CAPACITY,
    )?;

    // Single-threaded runtime pinned to the isolated CPU core so every safety tick
    // and IPC handler stays strictly on the dedicated safety core (CG-1).
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| format!("failed to build safety daemon runtime: {e}"))?;

    let run_result = rt.block_on(async move {
        let telemetry = arkhe_telemetry::init_daemon_runtime(
            arkhe_telemetry::RuntimeBootstrapConfig::new(
                "arkhe-safety-daemon",
                "info,arkhe_safety_daemon=info",
            ),
        )
        .await?;
        let clock = Arc::new(SystemMonotonicClock::new());
        let ethercat_driver: Arc<dyn HardwareEStopDriver> =
            Arc::new(EtherCatHardwareEStopAdapter::new());
        let hardware_driver: Arc<dyn HardwareEStopDriver> =
            if let Some(gpio_path) = args.estop_gpio.clone() {
                let sink = Arc::new(arkhe_gate::FileHardwareStopSink::gpio(gpio_path, true));
                Arc::new(CompositeHardwareEStopDriver::try_new(
                    ethercat_driver,
                    sink,
                )?)
            } else if let Some(estop_path) = args.estop_file.clone() {
                let sink = Arc::new(arkhe_gate::FileHardwareStopSink::new(estop_path));
                Arc::new(CompositeHardwareEStopDriver::try_new(
                    ethercat_driver,
                    sink,
                )?)
            } else {
                ethercat_driver
            };

        let mut engine_builder = SafetyPlaneEngine::new(
            SafetyPlaneConfig {
                arkhe_uids: args.arkhe_uids,
                operator_uids: args.operator_uids,
                limits: canonical_33dof_limits_from_actuator_map(),
                initial_joints: canonical_33dof_initial_joints(),
                verifying_key: Some(command_verifying_key),
                watchdog_thresholds: WatchdogThresholds::default(),
                active_stop_config: ActiveStopConfig::default(),
                pinned_cpu: Some(pinned_cpu),
                capabilities,
            },
            clock,
            audit_signing_key.clone(),
            audit_journal,
        )?
        .with_hardware_driver(hardware_driver);

        let lease_path = args.lease_path.clone().or_else(|| {
            std::env::var("ARKHE_SAFETY_LEASE_PATH")
                .ok()
                .filter(|s| !s.trim().is_empty())
                .map(PathBuf::from)
        });
        if let Some(lease_path) = lease_path {
            let bus = arkhe_kernel::safety_lease::SharedMemoryLeaseBus::new(lease_path);
            let lease_vk_hex = args
                .lease_verifying_key_hex
                .clone()
                .or_else(|| std::env::var("ARKHE_SAFETY_LEASE_VERIFYING_KEY_HEX").ok())
                .filter(|s| !s.trim().is_empty());
            let lease_vk = if let Some(vk_hex) = lease_vk_hex.as_deref() {
                parse_verifying_key_hex(vk_hex).map_err(|e| e.to_string())?
            } else {
                command_verifying_key
            };
            let lease_key_id = args
                .lease_key_id
                .clone()
                .or_else(|| std::env::var("ARKHE_LEASE_KEY_ID").ok())
                .filter(|s| !s.trim().is_empty())
                .unwrap_or_else(|| "lease-signer-v1".to_string());
            let verifier = Arc::new(
                arkhe_kernel::safety_lease::SafetyEpochLeaseVerifier::with_single_key(
                    lease_key_id,
                    lease_vk,
                )
                .with_bus(bus),
            );
            engine_builder = engine_builder.with_lease_verifier(verifier);
        }
        let engine = Arc::new(engine_builder);

        let env_max_ipc_clients = std::env::var("ARKHE_SAFETY_MAX_IPC_CLIENTS").ok();
        let max_ipc_clients = resolve_max_ipc_clients(
            args.max_ipc_clients.as_deref(),
            env_max_ipc_clients.as_deref(),
        )?;
        let mut ipc_limits = default_safety_ipc_limits();
        ipc_limits.max_concurrent_clients = max_ipc_clients;

        let _server =
            serve_unix_socket_with_limits(&args.socket, engine.clone(), ipc_limits).await?;

        let tick_engine = engine.clone();
        let tick_ms = args.tick_ms.max(1);
        let heartbeat_file = args.heartbeat_file.clone().or_else(|| {
            std::env::var("ARKHE_SAFETY_HEARTBEAT_FILE")
                .ok()
                .map(|v| v.trim().to_string())
                .filter(|v| !v.is_empty())
                .map(PathBuf::from)
        });
        tokio::spawn(async move {
            let mut interval = tokio::time::interval(Duration::from_millis(tick_ms));
            let mut last_hb: Option<Instant> = None;
            loop {
                interval.tick().await;
                let _ = tick_engine.tick_watchdog();
                if let Some(ref hb_path) = heartbeat_file {
                    if last_hb.is_none_or(|t| t.elapsed() >= Duration::from_secs(1)) {
                        touch_heartbeat(hb_path);
                        last_hb = Some(Instant::now());
                    }
                }
            }
        });

        // Emite linha JSON de prontidão em stdout (compatível com supervisores e testes de conformidade).
        println!(
            "{}",
            serde_json::json!({
                "status": "ready",
                "pinned_cpu": pinned_cpu as u64,
                "socket": args.socket.display().to_string(),
                "metrics_addr": metrics_addr,
                "command_verifying_key_hex": hex::encode(command_verifying_key.as_bytes()),
                "audit_verifying_key_hex": hex::encode(audit_signing_key.verifying_key().as_bytes()),
                "audit_log": audit_log_path.display().to_string(),
            })
        );

        arkhe_telemetry::shutdown_signal().await;
        telemetry.shutdown().await;
        Ok(())
    });

    if let Some(handle) = metrics_handle {
        handle.shutdown();
    }
    run_result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolve_max_ipc_clients_enforces_fail_closed_parsing() {
        assert_eq!(
            resolve_max_ipc_clients(None, None).unwrap(),
            default_safety_ipc_limits().max_concurrent_clients
        );
        assert_eq!(resolve_max_ipc_clients(Some("32"), None).unwrap(), 32);
        assert_eq!(resolve_max_ipc_clients(None, Some("16")).unwrap(), 16);
        assert_eq!(resolve_max_ipc_clients(Some("12"), Some("64")).unwrap(), 12);
        assert!(resolve_max_ipc_clients(Some("0"), None).is_err());
        assert!(resolve_max_ipc_clients(Some("invalido"), None).is_err());
        assert!(resolve_max_ipc_clients(None, Some("0")).is_err());
        assert!(resolve_max_ipc_clients(None, Some("-5")).is_err());
    }
}
