use arkhe_ann_spec::RsiVerificationPolicy;
use l4_governance_gateway::{
    build_router, HttpGatewayState, IsolatedGatewayKeystore, L4GatewayService,
};
use std::env;
use std::net::SocketAddr;
use std::sync::Arc;

#[tokio::main]
async fn main() {
    tracing_subscriber::fmt()
        .json()
        .flatten_event(true)
        .with_current_span(true)
        .with_span_list(false)
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "info,l4_governance_gateway=info".into()),
        )
        .init();

    let gateway_id =
        env::var("ARKHE_GATEWAY_ID").unwrap_or_else(|_| "l4-governance-gateway-1".to_string());
    let listen_addr =
        env::var("ARKHE_GATEWAY_ADDR").unwrap_or_else(|_| "127.0.0.1:9104".to_string());
    let replay_store_path = env::var("ARKHE_GATEWAY_REPLAY_STORE")
        .unwrap_or_else(|_| "/var/lib/arkhe/l4_gateway_replay_store.json".to_string());
    let bearer_token = env::var("ARKHE_GATEWAY_BEARER_TOKEN").unwrap_or_default();
    let trusted_pubkeys: Vec<String> = env::var("ARKHE_TRUSTED_NOSTR_PUBKEYS")
        .unwrap_or_default()
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string)
        .collect();

    if bearer_token.is_empty() {
        tracing::warn!(
            service = "l4-governance-gateway",
            "ARKHE_GATEWAY_BEARER_TOKEN vazio; requisições de ingestão falharão fechadas (401)."
        );
    }
    if trusted_pubkeys.is_empty() {
        tracing::warn!(
            service = "l4-governance-gateway",
            "ARKHE_TRUSTED_NOSTR_PUBKEYS vazio; eventos Nostr falharão fechados (403)."
        );
    }

    let keystore = IsolatedGatewayKeystore::generate(&gateway_id);
    let policy = RsiVerificationPolicy::with_training_defaults(trusted_pubkeys);
    let service = Arc::new(
        L4GatewayService::new(keystore, policy, &replay_store_path)
            .expect("falha ao inicializar L4GatewayService"),
    );

    let telemetry = l4_governance_gateway::telemetry::init()
        .await
        .unwrap_or_else(|e| {
            eprintln!("l4-governance-gateway telemetry init warning: {e}");
            None
        });
    let router =
        l4_governance_gateway::telemetry::instrument_http(build_router(HttpGatewayState {
            service,
            bearer_token,
        }));

    let addr: SocketAddr = listen_addr
        .parse()
        .expect("ARKHE_GATEWAY_ADDR deve ser um endereço IP:porta válido");
    let listener = tokio::net::TcpListener::bind(addr)
        .await
        .expect("falha ao abrir socket TCP do gateway L4");
    tracing::info!(
        service = "l4-governance-gateway",
        gateway_id = %gateway_id,
        listen = %addr,
        "L4 Governance Gateway escutando"
    );
    axum::serve(listener, router)
        .await
        .expect("erro fatal no servidor HTTP do gateway L4");
    if let Some(guard) = telemetry {
        let _ = tokio::task::spawn_blocking(move || guard.shutdown()).await;
    }
}
