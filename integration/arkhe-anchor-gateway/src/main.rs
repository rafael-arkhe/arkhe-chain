//! Binário do serviço stateless `arkhe-anchor-gateway`.

use arkhe_anchor_gateway::{
    build_health_registry, build_tls_acceptor, resolve_tls_config_from_env, router_with_health,
    serve_tls, validate_health_bind, AnchorGateway, BitcoinRpcQuorum, EthereumRpcQuorum,
    GatewayAuth, HttpRfc3161TsaProvider, HttpWitnessSigner, RpcQuorumConfig, SolanaRpcQuorum,
    WitnessQuorumCollector, WitnessSigner,
};
use arkhe_verify_core::anchor_attestation::AnchorTrustPolicy;
use std::env;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use tokio::sync::watch;

fn split_csv(var: &str) -> Vec<String> {
    env::var(var)
        .unwrap_or_default()
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
        .collect()
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let bind: SocketAddr = env::var("ARKHE_ANCHOR_GATEWAY_BIND")
        .unwrap_or_else(|_| "127.0.0.1:8088".into())
        .parse()?;

    let bearer_tokens = split_csv("ARKHE_ANCHOR_GATEWAY_BEARER_TOKENS");
    let allowed_mtls_subjects = split_csv("ARKHE_ANCHOR_GATEWAY_MTLS_SUBJECTS");
    if bearer_tokens.is_empty() && allowed_mtls_subjects.is_empty() {
        return Err("FAIL_CLOSED: configure ARKHE_ANCHOR_GATEWAY_BEARER_TOKENS ou ARKHE_ANCHOR_GATEWAY_MTLS_SUBJECTS".into());
    }

    let tls_config = resolve_tls_config_from_env(&bearer_tokens, &allowed_mtls_subjects)
        .map_err(|e| e.to_string())?;
    let tls_acceptor = tls_config
        .as_ref()
        .map(build_tls_acceptor)
        .transpose()
        .map_err(|e| e.to_string())?;
    let health_bind = validate_health_bind(
        env::var(arkhe_anchor_gateway::tls::ENV_HEALTH_BIND)
            .ok()
            .as_deref(),
    )
    .map_err(|e| e.to_string())?;

    let witness_endpoints = split_csv("ARKHE_ANCHOR_WITNESS_ENDPOINTS");
    let witness_token = env::var("ARKHE_ANCHOR_WITNESS_TOKEN").unwrap_or_default();
    let witness_pubkeys: Vec<[u8; 32]> = split_csv("ARKHE_ANCHOR_WITNESS_PUBKEYS_HEX")
        .into_iter()
        .map(|h| {
            let bytes = hex::decode(h).expect("hex válido para ARKHE_ANCHOR_WITNESS_PUBKEYS_HEX");
            bytes
                .try_into()
                .expect("chave pública Ed25519 deve ter 32 bytes")
        })
        .collect();
    let witness_threshold: usize = env::var("ARKHE_ANCHOR_WITNESS_THRESHOLD")
        .unwrap_or_else(|_| "2".into())
        .parse()?;

    let pinned_tsa_roots_hex = split_csv("ARKHE_ANCHOR_TSA_ROOT_CERTS_DER_HEX");
    let pinned_tsa_roots: Vec<Vec<u8>> = pinned_tsa_roots_hex
        .iter()
        .map(|h| hex::decode(h).expect("hex DER válido para ARKHE_ANCHOR_TSA_ROOT_CERTS_DER_HEX"))
        .collect();

    let tsa_endpoint = env::var("ARKHE_ANCHOR_TSA_URL")
        .map_err(|_| "FAIL_CLOSED: configure ARKHE_ANCHOR_TSA_URL")?;
    let tsa_id = env::var("ARKHE_ANCHOR_TSA_ID").unwrap_or_else(|_| "arkhe-tsa".into());

    let signers: Vec<Arc<dyn WitnessSigner>> = witness_endpoints
        .into_iter()
        .map(|endpoint| {
            Arc::new(HttpWitnessSigner {
                endpoint,
                bearer_token: witness_token.clone(),
                timeout_ms: 5_000,
            }) as Arc<dyn WitnessSigner>
        })
        .collect();

    let btc_endpoints = split_csv("ARKHE_ANCHOR_BTC_RPCS");
    let eth_endpoints = split_csv("ARKHE_ANCHOR_ETH_RPCS");
    let sol_endpoints = split_csv("ARKHE_ANCHOR_SOL_RPCS");
    let rpc_quorum: usize = env::var("ARKHE_ANCHOR_RPC_QUORUM")
        .unwrap_or_else(|_| "2".into())
        .parse()?;

    let gateway = Arc::new(AnchorGateway {
        bitcoin_rpc: (!btc_endpoints.is_empty()).then_some(BitcoinRpcQuorum {
            config: RpcQuorumConfig {
                endpoints: btc_endpoints,
                min_agreement: rpc_quorum,
                timeout_ms: 10_000,
            },
        }),
        ethereum_rpc: (!eth_endpoints.is_empty()).then_some(EthereumRpcQuorum {
            config: RpcQuorumConfig {
                endpoints: eth_endpoints,
                min_agreement: rpc_quorum,
                timeout_ms: 10_000,
            },
        }),
        solana_rpc: (!sol_endpoints.is_empty()).then_some(SolanaRpcQuorum {
            config: RpcQuorumConfig {
                endpoints: sol_endpoints,
                min_agreement: rpc_quorum,
                timeout_ms: 10_000,
            },
        }),
        timestamp_provider: Arc::new(HttpRfc3161TsaProvider {
            tsa_id,
            endpoint: tsa_endpoint,
            pinned_root_certs_der: pinned_tsa_roots,
            timeout_ms: 10_000,
        }),
        witness_collector: WitnessQuorumCollector { signers },
        trust_policy: AnchorTrustPolicy {
            witness_public_keys: witness_pubkeys,
            witness_threshold,
            pinned_tsa_root_certs_der_hex: pinned_tsa_roots_hex,
            allow_rekor: false,
        },
    });

    let draining = Arc::new(AtomicBool::new(false));
    let health_registry = build_health_registry(Arc::clone(&gateway), Arc::clone(&draining));
    let app = router_with_health(
        gateway,
        GatewayAuth {
            bearer_tokens,
            allowed_mtls_subjects,
        },
        Arc::clone(&health_registry),
    );
    let listener = tokio::net::TcpListener::bind(bind).await?;

    let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
    let draining_signal = Arc::clone(&draining);
    tokio::spawn(async move {
        arkhe_telemetry::shutdown_signal().await;
        draining_signal.store(true, Ordering::SeqCst);
        tracing::info!("arkhe-anchor-gateway encerrando; drenando requisições HTTP ativas");
        let _ = shutdown_tx.send(true);
    });

    let health_task = if let Some(hbind) = health_bind {
        let health_listener = tokio::net::TcpListener::bind(hbind).await?;
        let health_app = arkhe_health::axum::router(health_registry);
        let mut health_shutdown_rx = shutdown_rx.clone();
        tracing::info!("arkhe-anchor-gateway sondas de saúde ouvindo em loopback {hbind}");
        Some(tokio::spawn(async move {
            let _ = axum::serve(health_listener, health_app)
                .with_graceful_shutdown(async move {
                    let _ = health_shutdown_rx.wait_for(|&v| v).await;
                })
                .await;
        }))
    } else {
        None
    };

    let main_shutdown = async move {
        let _ = shutdown_rx.wait_for(|&v| v).await;
    };

    if let Some(acceptor) = tls_acceptor {
        tracing::info!("arkhe-anchor-gateway ouvindo com TLS/mTLS nativo em {bind}");
        serve_tls(listener, acceptor, app, main_shutdown).await?;
    } else {
        tracing::info!("arkhe-anchor-gateway ouvindo em {bind} (modo Bearer HTTP)");
        axum::serve(listener, app)
            .with_graceful_shutdown(main_shutdown)
            .await?;
    }

    if let Some(task) = health_task {
        let _ = task.await;
    }

    Ok(())
}
