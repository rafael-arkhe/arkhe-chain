use arkhe_heartbeat_bridge::{
    CosmWasmRpcXClockSource, EvmRpcSafetyPlaneSink, HeartbeatBridge, RelayOutcome,
};
use arkhe_safety_protocol::DEFAULT_SAFETY_DAEMON_SOCKET;
use clap::Parser;
use ed25519_dalek::SigningKey;
use std::{path::PathBuf, sync::Arc, time::Duration};

#[derive(Debug, Parser)]
#[command(
    name = "arkhe-heartbeat-bridge",
    about = "Ponte isolada de heartbeat entre xclock-heartbeat-supervisor, SafetyPlane.sol e arkhe-safety-daemon"
)]
struct Args {
    /// Caminho do socket Unix do daemon canônico arkhe-safety-daemon.
    #[arg(long, default_value = DEFAULT_SAFETY_DAEMON_SOCKET)]
    daemon_socket: PathBuf,

    /// URL LCD/REST da chain Juno que hospeda xclock-heartbeat-supervisor.
    #[arg(long)]
    juno_lcd_url: String,

    /// Endereço do contrato CosmWasm xclock-heartbeat-supervisor.
    #[arg(long)]
    xclock_contract: String,

    /// URL JSON-RPC EVM onde SafetyPlane.sol está implantado.
    #[arg(long)]
    evm_rpc_url: String,

    /// Endereço do contrato Solidity SafetyPlane.sol.
    #[arg(long)]
    safety_plane_contract: String,

    /// Endereço EVM autorizado como heartbeatRelayer em SafetyPlane.sol.
    #[arg(long)]
    relayer_address: String,

    /// Identificador lógico do relayer nas atualizações assinadas.
    #[arg(long, default_value = "arkhe-heartbeat-bridge")]
    relayer_id: String,

    /// Chave privada Ed25519 (32 bytes hex) para assinar atualizações de TTL.
    #[arg(long)]
    signing_key_hex: Option<String>,

    /// TTL de heartbeat em milissegundos anunciado ao arkhe-safety-daemon.
    #[arg(long, default_value_t = 15_000)]
    ttl_ms: u64,

    /// Intervalo de sondagem em milissegundos.
    #[arg(long, default_value_t = 1_000)]
    poll_interval_ms: u64,
}

fn load_signing_key(hex_arg: Option<&String>) -> Result<SigningKey, String> {
    let raw = match hex_arg {
        Some(v) => v.clone(),
        None => std::env::var("ARKHE_HEARTBEAT_BRIDGE_SIGNING_KEY_HEX").map_err(|_| {
            "chave Ed25519 obrigatória (--signing-key-hex ou ARKHE_HEARTBEAT_BRIDGE_SIGNING_KEY_HEX)"
                .to_string()
        })?,
    };
    let bytes = hex::decode(raw.trim()).map_err(|e| format!("signing key hex inválido: {e}"))?;
    let arr: [u8; 32] = bytes
        .try_into()
        .map_err(|_| "signing key deve ter exatamente 32 bytes".to_string())?;
    Ok(SigningKey::from_bytes(&arr))
}

#[tokio::main]
async fn main() -> Result<(), String> {
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .init();

    let args = Args::parse();
    let signing_key = load_signing_key(args.signing_key_hex.as_ref())?;
    let xclock = Arc::new(CosmWasmRpcXClockSource::new(
        args.juno_lcd_url,
        args.xclock_contract,
    ));
    let contract = Arc::new(EvmRpcSafetyPlaneSink::new(
        args.evm_rpc_url,
        args.safety_plane_contract,
        args.relayer_address,
    ));
    let bridge = HeartbeatBridge::new(
        args.relayer_id,
        signing_key,
        args.daemon_socket,
        args.ttl_ms,
        xclock,
        contract,
    );

    let mut interval = tokio::time::interval(Duration::from_millis(args.poll_interval_ms.max(50)));
    loop {
        tokio::select! {
            _ = interval.tick() => {
                match bridge.relay_once().await {
                    Ok(RelayOutcome::Relayed { juno_height, contract_tx_hash, daemon_ttl_remaining_ms, .. }) => {
                        tracing::info!(
                            juno_height,
                            %contract_tx_hash,
                            ?daemon_ttl_remaining_ms,
                            "heartbeat on-chain confirmado e TTL atualizado no daemon"
                        );
                    }
                    Ok(RelayOutcome::NoNewTick { .. }) => {}
                    Err(err) => {
                        tracing::error!(error = %err, "falha no ciclo de relay de heartbeat (daemon entrará em fail-closed ao vencer o TTL)");
                    }
                }
            }
            _ = tokio::signal::ctrl_c() => {
                tracing::info!("encerrando arkhe-heartbeat-bridge");
                break;
            }
        }
    }
    Ok(())
}
