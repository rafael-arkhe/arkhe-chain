use anyhow::{Context, Result};
use arkhe_kernel::safety_lease::{
    SharedMemoryLeaseBus, DEFAULT_MAX_CLOCK_SKEW_SECS, DEFAULT_SAFETY_LEASE_BUS_PATH,
};
use arkhe_lease_distributor::{
    CosmWasmXClockObserver, EvmJsonRpcSafetyPlaneClient, LeaseDistributor, LeaseDistributorConfig,
    LeaseSignerEntry, PublishOutcome,
};
use clap::Parser;
use ed25519_dalek::SigningKey;
use std::{path::PathBuf, sync::Arc, time::Duration};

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

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .init();

    let args = Args::parse();
    let juno_lcd_url = require_arg_or_env(args.juno_lcd_url, "ARKHE_JUNO_LCD_URL")?;
    let xclock_contract = require_arg_or_env(args.xclock_contract, "ARKHE_XCLOCK_CONTRACT")?;
    let evm_rpc_url = require_arg_or_env(args.evm_rpc_url, "ARKHE_EVM_RPC_URL")?;
    let safety_plane_contract =
        require_arg_or_env(args.safety_plane_contract, "ARKHE_SAFETY_PLANE_CONTRACT")?;
    let relayer_address =
        require_arg_or_env(args.relayer_address, "ARKHE_HEARTBEAT_RELAYER_ADDR")?;
    let signing_key_hex =
        require_arg_or_env(args.signing_key_hex, "ARKHE_LEASE_SIGNING_KEY_HEX")?;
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

    let mut interval = tokio::time::interval(Duration::from_millis(args.poll_interval_ms.max(100)));
    loop {
        tokio::select! {
            _ = interval.tick() => {
                match distributor.publish_once().await {
                    Ok(PublishOutcome::PublishedNominal { lease, relayed_on_chain }) => {
                        tracing::info!(
                            epoch_id = lease.epoch_id,
                            height = lease.juno_block_height,
                            relayed_on_chain,
                            "published nominal SafetyEpochLease"
                        );
                    }
                    Ok(PublishOutcome::PublishedRevocation { lease, reason }) => {
                        tracing::warn!(
                            epoch_id = lease.epoch_id,
                            reason = %reason,
                            "published global E-stop/veto SafetyEpochLease revocation"
                        );
                    }
                    Ok(PublishOutcome::RenewalHaltedStalled { last_height, stalled_for_secs }) => {
                        tracing::error!(
                            last_height,
                            stalled_for_secs,
                            "xclock-heartbeat-supervisor stalled; halting lease renewals for fail-closed expiry"
                        );
                    }
                    Err(err) => {
                        tracing::error!(error = %err, "lease distributor cycle failed; fail-closed TTL will expire");
                    }
                }
            }
            _ = tokio::signal::ctrl_c() => {
                tracing::info!("arkhe-lease-distributor shutting down");
                break;
            }
        }
    }
    Ok(())
}
