use anyhow::{Context, Result};
use arkhe_health::{axum::spawn_loopback_admin_server, HealthRegistry, SyncHealthCheck};
use arkhe_kernel::safety_lease::{
    SharedMemoryLeaseBus, DEFAULT_MAX_CLOCK_SKEW_SECS, DEFAULT_SAFETY_LEASE_BUS_PATH,
};
use arkhe_lease_distributor::{
    run_distributor_loop, CosmWasmXClockObserver, EvmJsonRpcSafetyPlaneClient, LeaseDistributor,
    LeaseDistributorConfig, LeaseSignerEntry,
};
use clap::Parser;
use ed25519_dalek::SigningKey;
use std::{
    net::SocketAddr,
    path::PathBuf,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
    time::Duration,
};

#[derive(Debug, Parser)]
#[command(
    name = "arkhe-lease-distributor",
    about = "Publishes signed SafetyEpochLease records anchored to Juno xclock-heartbeat-supervisor and EVM SafetyPlane.sol"
)]
struct Args {
    /// Juno LCD URL for querying xclock-heartbeat-supervisor.
    #[arg(long)]
    juno_lcd_url: Option<String>,

    /// CosmWasm contract address of xclock-heartbeat-supervisor.
    #[arg(long)]
    xclock_contract: Option<String>,

    /// EVM JSON-RPC endpoint hosting SafetyPlane.sol.
    #[arg(long)]
    evm_rpc_url: Option<String>,

    /// Deployed SafetyPlane.sol contract address.
    #[arg(long)]
    safety_plane_contract: Option<String>,

    /// Authorized heartbeatRelayer EVM address.
    #[arg(long)]
    relayer_address: Option<String>,

    /// Fast-read shared-memory path for signed SafetyEpochLease records.
    #[arg(long)]
    lease_path: Option<PathBuf>,

    /// Rotatable Ed25519 signing key identifier.
    #[arg(long)]
    key_id: Option<String>,

    /// Hex-encoded 32-byte Ed25519 signing key seed.
    #[arg(long)]
    signing_key_hex: Option<String>,

    /// Lease TTL window in seconds.
    #[arg(long, default_value_t = 15)]
    ttl_secs: u64,

    /// Bounded clock-drift tolerance in seconds.
    #[arg(long, default_value_t = DEFAULT_MAX_CLOCK_SKEW_SECS)]
    max_clock_skew_secs: u64,

    /// Poll interval in milliseconds.
    #[arg(long, default_value_t = 2000)]
    poll_interval_ms: u64,

    /// Optional loopback HTTP admin bind address (`127.0.0.1:<port>` or `[::1]:<port>`) for `/healthz`, `/readyz`, and `/metrics` (or env `ARKHE_LEASE_DISTRIBUTOR_ADMIN_LISTEN`).
    #[arg(long)]
    admin_listen: Option<SocketAddr>,

    /// Optional heartbeat timestamp file updated on healthy cycles for arkhe-health-agent.
    #[arg(long)]
    heartbeat_file: Option<PathBuf>,

    /// Optional loopback address (e.g. `127.0.0.1:9101`) to expose synchronous `/metrics` without axum.
    #[arg(long)]
    metrics_addr: Option<String>,
}

fn require_arg_or_env(arg: Option<String>, env_var: &str) -> Result<String> {
    if let Some(val) = arg.filter(|s| !s.trim().is_empty()) {
        return Ok(val);
    }
    std::env::var(env_var)
        .ok()
        .filter(|s| !s.trim().is_empty())
        .with_context(|| format!("missing required argument or env var {env_var}"))
}

fn resolve_optional_socket_addr(
    arg: Option<SocketAddr>,
    env_var: &str,
) -> Result<Option<SocketAddr>> {
    if let Some(addr) = arg {
        return Ok(Some(addr));
    }
    if let Ok(raw) = std::env::var(env_var) {
        let trimmed = raw.trim();
        if !trimmed.is_empty() {
            let parsed = trimmed
                .parse::<SocketAddr>()
                .with_context(|| format!("invalid socket address in {env_var}"))?;
            return Ok(Some(parsed));
        }
    }
    Ok(None)
}

#[tokio::main]
async fn main() {
    let args = Args::parse();
    let telemetry = match arkhe_telemetry::init(
        "arkhe-lease-distributor",
        "info,arkhe_lease_distributor=info",
    )
    .await
    {
        Ok(guard) => guard,
        Err(err) => {
            eprintln!("arkhe-lease-distributor (telemetry init failed): {err}");
            std::process::exit(1);
        }
    };

    let result = run(args).await;
    if let Err(err) = &result {
        tracing::error!(
            service = "arkhe-lease-distributor",
            error = %err,
            "arkhe-lease-distributor exited with error"
        );
        eprintln!("arkhe-lease-distributor: {err}");
    }
    arkhe_telemetry::shutdown(telemetry).await;
    if result.is_err() {
        std::process::exit(1);
    }
}

async fn run(args: Args) -> Result<()> {
    let juno_lcd_url = require_arg_or_env(args.juno_lcd_url, "ARKHE_JUNO_LCD_URL")?;
    let xclock_contract = require_arg_or_env(args.xclock_contract, "ARKHE_XCLOCK_CONTRACT")?;
    let evm_rpc_url = require_arg_or_env(args.evm_rpc_url, "ARKHE_EVM_RPC_URL")?;
    let safety_plane_contract =
        require_arg_or_env(args.safety_plane_contract, "ARKHE_SAFETY_PLANE_CONTRACT")?;
    let relayer_address = require_arg_or_env(args.relayer_address, "ARKHE_HEARTBEAT_RELAYER_ADDR")?;
    let signing_key_hex = require_arg_or_env(args.signing_key_hex, "ARKHE_LEASE_SIGNING_KEY_HEX")?;
    let admin_listen =
        resolve_optional_socket_addr(args.admin_listen, "ARKHE_LEASE_DISTRIBUTOR_ADMIN_LISTEN")?;
    let key_id = args
        .key_id
        .or_else(|| std::env::var("ARKHE_LEASE_KEY_ID").ok())
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| "lease-signer-v1".to_string());
    let lease_path = args
        .lease_path
        .or_else(|| {
            std::env::var("ARKHE_SAFETY_LEASE_PATH")
                .ok()
                .filter(|s| !s.trim().is_empty())
                .map(PathBuf::from)
        })
        .unwrap_or_else(|| PathBuf::from(DEFAULT_SAFETY_LEASE_BUS_PATH));

    let seed_bytes = hex::decode(signing_key_hex.trim())
        .context("invalid --signing-key-hex (expected 32-byte hex)")?;
    let seed_arr: [u8; 32] = seed_bytes
        .try_into()
        .map_err(|_| anyhow::anyhow!("signing key seed must be exactly 32 bytes"))?;
    let signing_key = SigningKey::from_bytes(&seed_arr);

    let metrics_handle = if let Some(ref addr) = args.metrics_addr {
        Some(
            arkhe_observability::spawn_loopback_sync_metrics_server(
                addr,
                "arkhe-lease-distributor",
            )
            .with_context(|| format!("failed to bind loopback /metrics server on {addr}"))?,
        )
    } else {
        None
    };

    let xclock = Arc::new(CosmWasmXClockObserver::new(juno_lcd_url, xclock_contract));
    let evm = Arc::new(EvmJsonRpcSafetyPlaneClient::new(
        evm_rpc_url,
        safety_plane_contract,
        relayer_address,
    ));
    let bus = SharedMemoryLeaseBus::new(lease_path);
    let config = LeaseDistributorConfig {
        lease_ttl_secs: args.ttl_secs,
        max_clock_skew_secs: args.max_clock_skew_secs,
        max_xclock_stall_secs: args.ttl_secs,
        threshold: 1,
        signers: vec![LeaseSignerEntry {
            key_id,
            signing_key,
        }],
    };
    let distributor = LeaseDistributor::new(xclock, evm, bus, config)?;

    let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
    let ready = Arc::new(AtomicBool::new(true));
    let ready_flag = Arc::clone(&ready);
    let admin_server = if let Some(bind_addr) = admin_listen {
        let registry = Arc::new(HealthRegistry::new("arkhe-lease-distributor").with_check(
            SyncHealthCheck::new("lease_publisher", move || ready_flag.load(Ordering::SeqCst)),
        ));
        let (local_addr, handle) =
            spawn_loopback_admin_server(bind_addr, registry, shutdown_rx.clone())
                .await
                .context("failed to bind loopback admin HTTP server")?;
        tracing::info!(admin_listen = %local_addr, "loopback admin HTTP server listening");
        Some(handle)
    } else {
        None
    };

    let signal_tx = shutdown_tx.clone();
    let signal_task = tokio::spawn(async move {
        arkhe_telemetry::shutdown_signal().await;
        tracing::info!("arkhe-lease-distributor shutting down");
        let _ = signal_tx.send(true);
    });

    let poll_interval = Duration::from_millis(args.poll_interval_ms.max(100));
    let readiness_handle = arkhe_health::heartbeat::DaemonReadinessHandle::new_pending(
        poll_interval.saturating_mul(3),
        3,
    );
    run_distributor_loop(
        &distributor,
        poll_interval,
        args.heartbeat_file.as_deref(),
        readiness_handle,
        shutdown_rx,
    )
    .await;

    ready.store(false, Ordering::SeqCst);
    let _ = shutdown_tx.send(true);
    signal_task.abort();
    if let Some(handle) = admin_server {
        let _ = tokio::time::timeout(Duration::from_secs(5), handle).await;
    }
    if let Some(handle) = metrics_handle {
        handle.shutdown();
    }
    Ok(())
}
