use arkhe_safety_daemon::{
    active_stop::{ActiveStopConfig, JointMotionState},
    affinity::{available_cpus, pin_current_thread_to_cpu, read_system_isolcpus},
    clamp::JointLimits,
    ipc::{
        send_ipc_command, serve_unix_socket, CapabilitySpec, SafetyIpcCommand, SafetyPlaneConfig,
        SafetyPlaneEngine,
    },
    watchdog::{SystemMonotonicClock, WatchdogThresholds},
};
use clap::Parser;
use std::{collections::HashMap, path::PathBuf, sync::Arc, time::Duration};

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

    let capabilities = load_capabilities(args.capabilities.as_ref())?;

    rt.block_on(async move {
        let clock = Arc::new(SystemMonotonicClock::new());
        let engine = Arc::new(SafetyPlaneEngine::new(
            SafetyPlaneConfig {
                arkhe_uids: args.arkhe_uids,
                operator_uids: args.operator_uids,
                limits: default_joint_limits(),
                initial_joints: default_joints(),
                verifying_key: None,
                watchdog_thresholds: WatchdogThresholds::default(),
                active_stop_config: ActiveStopConfig::default(),
                pinned_cpu: Some(pinned_cpu),
                capabilities,
            },
            clock,
        ));

        let _server = serve_unix_socket(&args.socket, engine.clone()).await?;

        let tick_engine = engine.clone();
        let tick_ms = args.tick_ms.max(1);
        tokio::spawn(async move {
            let mut interval = tokio::time::interval(Duration::from_millis(tick_ms));
            loop {
                interval.tick().await;
                let _ = tick_engine.tick_watchdog();
            }
        });

        // Print readiness line on stdout for supervisors/tests.
        println!(
            "{}",
            serde_json::json!({
                "status": "ready",
                "pinned_cpu": pinned_cpu,
                "socket": args.socket.display().to_string(),
            })
        );

        let _ = tokio::signal::ctrl_c().await;
        Ok(())
    })
}
