//! Binário do serviço stateless `arkhe-anchor-gateway`.

use arkhe_anchor_gateway::{
    build_health_registry, router_with_health, AnchorGateway, BitcoinRpcQuorum, EthereumRpcQuorum,
    GatewayAuth, HttpRfc3161TsaProvider, HttpWitnessSigner, RpcQuorumConfig, SolanaRpcQuorum,
    WitnessQuorumCollector, WitnessSigner,
};
use arkhe_verify_core::anchor_attestation::AnchorTrustPolicy;
use std::env;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

fn split_csv(var: &str) -> Vec<String> {
    env::var(var)
        .unwrap_or_default()
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
        .collect()
}

fn build_gateway_auth(
    bearer_tokens: Vec<String>,
    allowed_mtls_subjects: Vec<String>,
    trusted_proxy_ips_raw: Vec<String>,
    proxy_hmac_secret_raw: Option<String>,
) -> Result<GatewayAuth, String> {
    if bearer_tokens.is_empty() && allowed_mtls_subjects.is_empty() {
        return Err(
            "FAIL_CLOSED: configure ARKHE_ANCHOR_GATEWAY_BEARER_TOKENS ou ARKHE_ANCHOR_GATEWAY_MTLS_SUBJECTS"
                .into(),
        );
    }

    let trusted_proxy_ips: Vec<IpAddr> = trusted_proxy_ips_raw
        .into_iter()
        .map(|raw| {
            raw.parse::<IpAddr>().map_err(|err| {
                format!("FAIL_CLOSED: IP inválido em ARKHE_ANCHOR_TRUSTED_PROXY_IPS ({raw}): {err}")
            })
        })
        .collect::<Result<_, _>>()?;

    let proxy_hmac_secret = proxy_hmac_secret_raw
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
        .map(String::into_bytes);

    if !allowed_mtls_subjects.is_empty()
        && (trusted_proxy_ips.is_empty() || proxy_hmac_secret.is_none())
    {
        return Err(
            "FAIL_CLOSED: ARKHE_ANCHOR_GATEWAY_MTLS_SUBJECTS exige ARKHE_ANCHOR_TRUSTED_PROXY_IPS e ARKHE_ANCHOR_PROXY_HMAC_SECRET configurados"
                .into(),
        );
    }

    Ok(GatewayAuth {
        bearer_tokens,
        allowed_mtls_subjects,
        trusted_proxy_ips,
        proxy_hmac_secret,
    })
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let bind: SocketAddr = env::var("ARKHE_ANCHOR_GATEWAY_BIND")
        .unwrap_or_else(|_| "127.0.0.1:8088".into())
        .parse()?;

    let bearer_tokens = split_csv("ARKHE_ANCHOR_GATEWAY_BEARER_TOKENS");
    let allowed_mtls_subjects = split_csv("ARKHE_ANCHOR_GATEWAY_MTLS_SUBJECTS");
    let trusted_proxy_ips_raw = split_csv("ARKHE_ANCHOR_TRUSTED_PROXY_IPS");
    let proxy_hmac_secret_raw = env::var("ARKHE_ANCHOR_PROXY_HMAC_SECRET").ok();
    let gateway_auth = build_gateway_auth(
        bearer_tokens,
        allowed_mtls_subjects,
        trusted_proxy_ips_raw,
        proxy_hmac_secret_raw,
    )?;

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
    let app = router_with_health(gateway, gateway_auth, health_registry);
    let listener = tokio::net::TcpListener::bind(bind).await?;
    tracing::info!("arkhe-anchor-gateway ouvindo em {bind}");
    let draining_signal = Arc::clone(&draining);
    axum::serve(
        listener,
        app.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .with_graceful_shutdown(async move {
        arkhe_telemetry::shutdown_signal().await;
        draining_signal.store(true, Ordering::SeqCst);
        tracing::info!("arkhe-anchor-gateway encerrando; drenando requisições HTTP ativas");
    })
    .await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    #[test]
    fn startup_fails_closed_when_mtls_lacks_trusted_proxy_ips_or_hmac_secret() {
        let missing_both =
            build_gateway_auth(vec![], vec!["CN=arkhe-test-client".into()], vec![], None);
        assert!(missing_both.unwrap_err().contains("FAIL_CLOSED"));

        let missing_secret = build_gateway_auth(
            vec![],
            vec!["CN=arkhe-test-client".into()],
            vec!["127.0.0.1".into()],
            Some("   ".into()),
        );
        assert!(missing_secret.unwrap_err().contains("FAIL_CLOSED"));

        let missing_ips = build_gateway_auth(
            vec![],
            vec!["CN=arkhe-test-client".into()],
            vec![],
            Some("super-secret".into()),
        );
        assert!(missing_ips.unwrap_err().contains("FAIL_CLOSED"));

        let invalid_ip = build_gateway_auth(
            vec![],
            vec!["CN=arkhe-test-client".into()],
            vec!["not-an-ip".into()],
            Some("super-secret".into()),
        );
        assert!(invalid_ip.unwrap_err().contains("FAIL_CLOSED"));
    }

    #[test]
    fn startup_accepts_valid_mtls_proxy_config_or_bearer_only() {
        let mtls = build_gateway_auth(
            vec![],
            vec!["CN=arkhe-test-client".into()],
            vec!["127.0.0.1".into()],
            Some("super-secret".into()),
        )
        .expect("configuração mTLS com proxy confiável e HMAC deve ser aceita");
        assert_eq!(
            mtls.trusted_proxy_ips,
            vec![IpAddr::V4(Ipv4Addr::LOCALHOST)]
        );
        assert_eq!(mtls.proxy_hmac_secret, Some(b"super-secret".to_vec()));

        let bearer = build_gateway_auth(vec!["token-1".into()], vec![], vec![], None)
            .expect("configuração somente Bearer deve continuar válida");
        assert_eq!(bearer.bearer_tokens, vec!["token-1"]);
    }
}
