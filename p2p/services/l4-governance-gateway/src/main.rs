use arkhe_ann_spec::RsiVerificationPolicy;
use l4_governance_gateway::http::{default_max_concurrent_ingest, DEFAULT_INGEST_PERMIT_TIMEOUT};
use l4_governance_gateway::{
    build_router, HttpGatewayState, IsolatedGatewayKeystore, L4GatewayService,
};
use std::env;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

fn parse_max_concurrent_ingest() -> usize {
    let default_limit = default_max_concurrent_ingest();
    match env::var("ARKHE_GATEWAY_MAX_CONCURRENT_INGEST") {
        Ok(raw) if !raw.trim().is_empty() => match raw.trim().parse::<usize>() {
            Ok(limit) if limit > 0 => limit,
            _ => {
                tracing::warn!(
                    valor = %raw,
                    padrao = default_limit,
                    "ARKHE_GATEWAY_MAX_CONCURRENT_INGEST inválido; usando limite padrão"
                );
                default_limit
            }
        },
        _ => default_limit,
    }
}

fn parse_ingest_permit_timeout() -> Duration {
    match env::var("ARKHE_GATEWAY_INGEST_PERMIT_TIMEOUT_MS") {
        Ok(raw) if !raw.trim().is_empty() => match raw.trim().parse::<u64>() {
            Ok(ms) if ms > 0 => Duration::from_millis(ms),
            _ => {
                tracing::warn!(
                    valor = %raw,
                    padrao_ms = DEFAULT_INGEST_PERMIT_TIMEOUT.as_millis() as u64,
                    "ARKHE_GATEWAY_INGEST_PERMIT_TIMEOUT_MS inválido; usando tempo limite padrão"
                );
                DEFAULT_INGEST_PERMIT_TIMEOUT
            }
        },
        _ => DEFAULT_INGEST_PERMIT_TIMEOUT,
    }
}

#[tokio::main]
async fn main() {
    let telemetry =
        arkhe_telemetry::init("l4-governance-gateway", "info,l4_governance_gateway=info")
            .await
            .expect("falha ao inicializar telemetria do gateway L4");
    let gateway_id =
        env::var("ARKHE_GATEWAY_ID").unwrap_or_else(|_| "l4-governance-gateway-1".to_string());
    let listen_addr =
        env::var("ARKHE_GATEWAY_ADDR").unwrap_or_else(|_| "127.0.0.1:9104".to_string());
    let replay_store_path = env::var("ARKHE_GATEWAY_REPLAY_STORE")
        .unwrap_or_else(|_| "/var/lib/arkhe/l4_gateway_replay_store.json".to_string());
    let bearer_token = env::var("ARKHE_GATEWAY_BEARER_TOKEN").unwrap_or_default();
    let max_concurrent_ingest = parse_max_concurrent_ingest();
    let ingest_permit_timeout = parse_ingest_permit_timeout();
    let trusted_pubkeys: Vec<String> = env::var("ARKHE_TRUSTED_NOSTR_PUBKEYS")
        .unwrap_or_default()
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string)
        .collect();

    if bearer_token.is_empty() {
        tracing::warn!(
            "ARKHE_GATEWAY_BEARER_TOKEN vazio; requisições de ingestão falharão fechadas (401)"
        );
    }
    if trusted_pubkeys.is_empty() {
        tracing::warn!("ARKHE_TRUSTED_NOSTR_PUBKEYS vazio; eventos Nostr falharão fechados (403)");
    }

    let keystore = IsolatedGatewayKeystore::generate(&gateway_id);
    let policy = RsiVerificationPolicy::with_training_defaults(trusted_pubkeys);
    let service = Arc::new(
        L4GatewayService::new(keystore, policy, &replay_store_path)
            .expect("falha ao inicializar L4GatewayService"),
    );

    let router = arkhe_telemetry::http::trace_layer(build_router(
        HttpGatewayState::with_concurrency(service, bearer_token, max_concurrent_ingest)
            .with_ingest_permit_timeout(ingest_permit_timeout),
    ));

    let addr: SocketAddr = listen_addr
        .parse()
        .expect("ARKHE_GATEWAY_ADDR deve ser um endereço IP:porta válido");
    let listener = tokio::net::TcpListener::bind(addr)
        .await
        .expect("falha ao abrir socket TCP do gateway L4");
    tracing::info!(
        %gateway_id,
        %addr,
        max_concurrent_ingest,
        ingest_permit_timeout_ms = ingest_permit_timeout.as_millis() as u64,
        "L4 Governance Gateway escutando"
    );
    axum::serve(listener, router)
        .with_graceful_shutdown(arkhe_telemetry::shutdown_signal())
        .await
        .expect("erro fatal no servidor HTTP do gateway L4");
    telemetry.shutdown().await;
}
