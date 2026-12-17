use arkhe_ann_spec::RsiVerificationPolicy;
use l4_governance_gateway::{
    build_router, HttpGatewayState, IsolatedGatewayKeystore, L4GatewayService,
};
use std::env;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;

fn require_env_path(var_name: &str) -> Result<PathBuf, String> {
    let raw = env::var(var_name).map_err(|_| {
        format!(
            "variável obrigatória {var_name} ausente (inicialização fail-closed; geração efêmera de chaves desabilitada)"
        )
    })?;
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(format!("variável obrigatória {var_name} está vazia"));
    }
    Ok(PathBuf::from(trimmed))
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
    let replay_store_path = match require_env_path("ARKHE_GATEWAY_REPLAY_STORE") {
        Ok(path) => path,
        Err(err) => {
            tracing::error!(service = "l4-governance-gateway", error = %err, "Caminho persistente de replay store ausente");
            eprintln!("Erro de inicialização do l4-governance-gateway: {err}");
            telemetry.shutdown().await;
            std::process::exit(1);
        }
    };
    let ed25519_key_path = match require_env_path("ARKHE_GATEWAY_ED25519_KEY_PATH") {
        Ok(path) => path,
        Err(err) => {
            tracing::error!(service = "l4-governance-gateway", error = %err, "Caminho de chave Ed25519 0600 ausente");
            eprintln!("Erro de inicialização do l4-governance-gateway: {err}");
            telemetry.shutdown().await;
            std::process::exit(1);
        }
    };
    let pqc_key_path = match require_env_path("ARKHE_GATEWAY_PQC_KEY_PATH") {
        Ok(path) => path,
        Err(err) => {
            tracing::error!(service = "l4-governance-gateway", error = %err, "Caminho de chave ML-DSA-65 0600 ausente");
            eprintln!("Erro de inicialização do l4-governance-gateway: {err}");
            telemetry.shutdown().await;
            std::process::exit(1);
        }
    };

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
            "ARKHE_GATEWAY_BEARER_TOKEN vazio; requisições de ingestão falharão fechadas (401)"
        );
    }
    if trusted_pubkeys.is_empty() {
        tracing::warn!("ARKHE_TRUSTED_NOSTR_PUBKEYS vazio; eventos Nostr falharão fechados (403)");
    }

    let keystore = match IsolatedGatewayKeystore::load_from_files(
        &gateway_id,
        &ed25519_key_path,
        &pqc_key_path,
    ) {
        Ok(ks) => ks,
        Err(err) => {
            tracing::error!(
                service = "l4-governance-gateway",
                error = %err,
                "Falha ao carregar chaves persistentes 0600 do gateway L4"
            );
            eprintln!("Erro de custódia de chaves do l4-governance-gateway: {err}");
            telemetry.shutdown().await;
            std::process::exit(1);
        }
    };
    let policy = RsiVerificationPolicy::with_training_defaults(trusted_pubkeys);
    let service = match L4GatewayService::new(keystore, policy, &replay_store_path) {
        Ok(svc) => Arc::new(svc),
        Err(err) => {
            tracing::error!(
                service = "l4-governance-gateway",
                replay_store = %replay_store_path.display(),
                error = %err,
                "Falha ao inicializar L4GatewayService"
            );
            eprintln!("Erro ao inicializar L4GatewayService: {err}");
            telemetry.shutdown().await;
            std::process::exit(1);
        }
    };

    let router = arkhe_telemetry::http::trace_layer(build_router(HttpGatewayState {
        service,
        bearer_token,
    }));

    let addr: SocketAddr = listen_addr
        .parse()
        .expect("ARKHE_GATEWAY_ADDR deve ser um endereço IP:porta válido");
    let listener = tokio::net::TcpListener::bind(addr)
        .await
        .expect("falha ao abrir socket TCP do gateway L4");
    tracing::info!(%gateway_id, %addr, "L4 Governance Gateway escutando");
    axum::serve(listener, router)
        .with_graceful_shutdown(arkhe_telemetry::shutdown_signal())
        .await
        .expect("erro fatal no servidor HTTP do gateway L4");
    telemetry.shutdown().await;
}
