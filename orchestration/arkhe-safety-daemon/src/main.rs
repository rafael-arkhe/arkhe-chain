use arkhe_ethercat_bus::{EtherCatMaster, InMemoryRedundantRing};
use arkhe_safety_daemon::{
    active_stop::{ActiveStopConfig, JointMotionState},
    affinity::{available_cpus, pin_current_thread_to_cpu, read_system_isolcpus},
    clamp::JointLimits,
    ethercat_loop::{
        authorize_and_energize_in_memory_master, spawn_pinned_ethercat_thread, EtherCatSafetyLoop,
        EtherCatSafetyMetrics,
    },
    ipc::{
        send_ipc_command, serve_unix_socket, CapabilitySpec, SafetyIpcCommand, SafetyPlaneConfig,
        SafetyPlaneEngine,
    },
    watchdog::{SystemMonotonicClock, WatchdogThresholds},
};
use arkhe_safety_shm::{
    ShmHandshakeResponse, ShmRingConsumer, DEFAULT_RING_CAPACITY, ENVELOPE_SIZE, PROTOCOL_VERSION,
};
use clap::Parser;
use ed25519_dalek::VerifyingKey;
use std::{
    collections::HashMap,
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

#[derive(Debug, Parser)]
#[command(
    name = "arkhe-safety-daemon",
    about = "Dedicated out-of-process Rust safety plane daemon with CPU core isolation"
)]
struct Args {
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

    /// Executa verificação local de saúde via IPC no socket Unix e encerra com código 0 (saudável) ou != 0.
    #[arg(long, default_value_t = false)]
    check_health: bool,

    /// Caminho opcional do arquivo de heartbeat atualizado pelo loop de supervisao para o arkhe-health-agent.
    #[arg(long)]
    heartbeat_file: Option<PathBuf>,

    /// Caminho opcional do arquivo POSIX SHM (`0o600`) para o anel SPSC `ShmActuatorRing` + mestre EtherCAT 1 kHz.
    #[arg(long)]
    shm_path: Option<PathBuf>,

    /// Chave pública Ed25519 em hexadecimal (64 chars / 32 bytes) para autenticar envelopes SHM e comandos.
    #[arg(long)]
    verifying_key_hex: Option<String>,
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

#[derive(serde::Deserialize)]
#[serde(untagged)]
enum CapabilitiesFile {
    List(Vec<CapabilitySpec>),
    Wrapped { capabilities: Vec<CapabilitySpec> },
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
    let raw = std::fs::read_to_string(&path).map_err(|e| {
        format!(
            "falha ao ler arquivo de capacidades {}: {e}",
            path.display()
        )
    })?;
    let parsed: CapabilitiesFile = serde_json::from_str(&raw).map_err(|e| {
        format!(
            "falha ao interpretar JSON de capacidades {}: {e}",
            path.display()
        )
    })?;
    Ok(match parsed {
        CapabilitiesFile::List(caps) => caps,
        CapabilitiesFile::Wrapped { capabilities } => capabilities,
    })
}

fn default_joint_limits() -> HashMap<String, JointLimits> {
    let mut limits = HashMap::new();
    for joint in ["hip_left", "hip_right", "knee_left", "knee_right"] {
        limits.insert(
            joint.to_string(),
            JointLimits {
                joint_id: joint.to_string(),
                max_torque_nm: 60.0,
                max_velocity_rad_s: 8.0,
                min_position_rad: -2.0,
                max_position_rad: 2.0,
            },
        );
    }
    limits
}

fn default_joints() -> Vec<JointMotionState> {
    vec![
        JointMotionState {
            joint_id: "hip_left".into(),
            velocity_rad_s: 2.0,
            position_rad: 0.2,
            inertia_kg_m2: 0.8,
        },
        JointMotionState {
            joint_id: "knee_right".into(),
            velocity_rad_s: 3.0,
            position_rad: 0.3,
            inertia_kg_m2: 0.8,
        },
    ]
}

fn main() -> Result<(), String> {
    tracing_subscriber::fmt()
        .json()
        .flatten_event(true)
        .with_current_span(true)
        .with_span_list(false)
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "info,arkhe_safety_daemon=info".into()),
        )
        .init();

    let args = Args::parse();

    if args.check_health {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|e| format!("failed to build health-check runtime: {e}"))?;
        return rt.block_on(async move {
            let resp = tokio::time::timeout(
                Duration::from_secs(2),
                send_ipc_command(&args.socket, &SafetyIpcCommand::Health),
            )
            .await
            .map_err(|_| "safety daemon health check timed out".to_owned())??;
            if resp.ok {
                println!(
                    "{}",
                    serde_json::json!({
                        "ready": true,
                        "service": "arkhe-safety-daemon",
                        "safety_state": resp.safety_state,
                        "watchdog_level": resp.watchdog_level,
                    })
                );
                Ok(())
            } else {
                Err(resp
                    .error
                    .unwrap_or_else(|| "safety daemon reported degraded".into()))
            }
        });
    }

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

    // Single-threaded runtime pinned to the isolated CPU core so every safety tick
    // and IPC handler stays strictly on the dedicated safety core (CG-1).
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| format!("failed to build safety daemon runtime: {e}"))?;

    let verifying_key = match args.verifying_key_hex.as_deref() {
        Some(raw) => {
            let bytes =
                hex::decode(raw.trim()).map_err(|e| format!("verifying_key_hex inválido: {e}"))?;
            let arr: [u8; 32] = bytes
                .try_into()
                .map_err(|_| "verifying_key_hex deve conter exatamente 32 bytes".to_owned())?;
            let vk = VerifyingKey::from_bytes(&arr)
                .map_err(|e| format!("chave pública Ed25519 inválida: {e}"))?;
            Some(vk)
        }
        None => None,
    };

    let capabilities = load_capabilities(args.capabilities.as_ref())?;

    rt.block_on(async move {
        let clock = Arc::new(SystemMonotonicClock::new());
        let engine = Arc::new(SafetyPlaneEngine::new(
            SafetyPlaneConfig {
                arkhe_uids: args.arkhe_uids,
                operator_uids: args.operator_uids,
                limits: default_joint_limits(),
                initial_joints: default_joints(),
                verifying_key,
                watchdog_thresholds: WatchdogThresholds::default(),
                active_stop_config: ActiveStopConfig::default(),
                pinned_cpu: Some(pinned_cpu),
                capabilities,
            },
            clock.clone(),
        ));

        let ethercat_shutdown = Arc::new(AtomicBool::new(false));
        let ethercat_handle = if let Some(ref shm_path) = args.shm_path {
            let consumer = ShmRingConsumer::create(shm_path, DEFAULT_RING_CAPACITY)
                .map_err(|e| format!("falha ao criar ShmActuatorRing: {e}"))?;
            let mut master = EtherCatMaster::new(InMemoryRedundantRing::new());
            authorize_and_energize_in_memory_master(&mut master)?;
            let metrics = Arc::new(EtherCatSafetyMetrics::new(pinned_cpu));
            let vk_fp = verifying_key.map(|vk| hex::encode(blake3::hash(vk.as_bytes()).as_bytes()));
            engine.attach_shm_and_ethercat(
                ShmHandshakeResponse {
                    shm_path: shm_path.display().to_string(),
                    protocol_version: PROTOCOL_VERSION,
                    ring_capacity: DEFAULT_RING_CAPACITY,
                    envelope_size: ENVELOPE_SIZE as u32,
                    verifying_key_fingerprint: vk_fp,
                },
                Arc::clone(&metrics),
            );
            let loop_runner = EtherCatSafetyLoop::new(
                master,
                consumer,
                verifying_key,
                WatchdogThresholds::default(),
                clock,
                metrics,
            );
            let state_engine = Arc::clone(&engine);
            let provider = Arc::new(move || state_engine.state_and_watchdog());
            Some(spawn_pinned_ethercat_thread(
                pinned_cpu,
                loop_runner,
                provider,
                Arc::clone(&ethercat_shutdown),
            ))
        } else {
            None
        };

        let _server = serve_unix_socket(&args.socket, engine.clone()).await?;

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
        tracing::info!(
            status = "ready",
            pinned_cpu = pinned_cpu as u64,
            socket = %args.socket.display(),
            "arkhe-safety-daemon ready"
        );

        arkhe_telemetry::shutdown_signal().await;
        ethercat_shutdown.store(true, Ordering::Release);
        if let Some(handle) = ethercat_handle {
            let _ = handle.join();
        }
        Ok(())
    })
}
