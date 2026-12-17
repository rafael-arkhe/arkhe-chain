use arkhe_ann_spec::RsiVerificationPolicy;
use l4_governance_gateway::{
    build_router, HttpGatewayState, IsolatedGatewayKeystore, L4GatewayService,
};
use std::env;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;

#[tokio::main]
async fn main() {
    let telemetry =
        arkhe_telemetry::init("l4-governance-gateway", "info,l4_governance_gateway=info")
            .await
            .expect("falha ao inicializar telemetria do gateway L4");

    let mut args = env::args().skip(1);
    let mut ephemeral_dev = false;
    let mut ed25519_key_override: Option<PathBuf> = None;
    let mut mldsa65_key_override: Option<PathBuf> = None;

    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--ephemeral-dev" => ephemeral_dev = true,
            "--ed25519-key-file" => ed25519_key_override = args.next().map(PathBuf::from),
            "--mldsa65-key-file" => mldsa65_key_override = args.next().map(PathBuf::from),
            _ => {
                tracing::error!(
                    service = "l4-governance-gateway",
                    arg = %arg,
                    "Argumento desconhecido na inicialização do gateway L4"
                );
                telemetry.shutdown().await;
                std::process::exit(2);
            }
        }
    }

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
            "ARKHE_GATEWAY_BEARER_TOKEN vazio; requisições de ingestão falharão fechadas (401)"
        );
    }
    if trusted_pubkeys.is_empty() {
        tracing::warn!("ARKHE_TRUSTED_NOSTR_PUBKEYS vazio; eventos Nostr falharão fechados (403)");
    }

    let keystore = if ephemeral_dev {
        tracing::warn!(
            service = "l4-governance-gateway",
            %gateway_id,
            "Modo --ephemeral-dev ativo: gerando chaves efêmeras em memória (proibido em produção)"
        );
        IsolatedGatewayKeystore::generate(&gateway_id)
    } else {
        let ed_key_path = ed25519_key_override.or_else(|| {
            env::var("ARKHE_GATEWAY_ED25519_KEY_FILE")
                .ok()
                .filter(|s| !s.trim().is_empty())
                .map(PathBuf::from)
        });
        let pqc_key_path = mldsa65_key_override.or_else(|| {
            env::var("ARKHE_GATEWAY_MLDSA65_KEY_FILE")
                .ok()
                .filter(|s| !s.trim().is_empty())
                .map(PathBuf::from)
        });
        let (Some(ed_path), Some(pqc_path)) = (ed_key_path, pqc_key_path) else {
            tracing::error!(
                service = "l4-governance-gateway",
                "Custódia fail-closed: defina ARKHE_GATEWAY_ED25519_KEY_FILE e ARKHE_GATEWAY_MLDSA65_KEY_FILE (ou --ed25519-key-file e --mldsa65-key-file) com permissão 0600, ou passe --ephemeral-dev explicitamente"
            );
            telemetry.shutdown().await;
            std::process::exit(1);
        };
        match IsolatedGatewayKeystore::from_key_files(&gateway_id, &ed_path, &pqc_path) {
            Ok(ks) => ks,
            Err(err) => {
                tracing::error!(
                    service = "l4-governance-gateway",
                    error = %err,
                    "Falha ao carregar chaves custodiadas 0600 do gateway L4 (fail-closed)"
                );
                telemetry.shutdown().await;
                std::process::exit(1);
            }
        }
    };

    let policy = RsiVerificationPolicy::with_training_defaults(trusted_pubkeys);
    let service = match L4GatewayService::new(keystore, policy, &replay_store_path) {
        Ok(svc) => Arc::new(svc),
        Err(err) => {
            tracing::error!(
                service = "l4-governance-gateway",
                error = %err,
                "Falha ao inicializar L4GatewayService"
            );
            telemetry.shutdown().await;
            std::process::exit(1);
        }
    };

    let router = arkhe_telemetry::http::trace_layer(build_router(HttpGatewayState {
        service,
        bearer_token,
    }));

    let addr: SocketAddr = match listen_addr.parse() {
        Ok(addr) => addr,
        Err(err) => {
            tracing::error!(
                service = "l4-governance-gateway",
                listen_addr = %listen_addr,
                error = %err,
                "ARKHE_GATEWAY_ADDR deve ser um endereço IP:porta válido"
            );
            telemetry.shutdown().await;
            std::process::exit(1);
        }
    };
    let listener = match tokio::net::TcpListener::bind(addr).await {
        Ok(listener) => listener,
        Err(err) => {
            tracing::error!(
                service = "l4-governance-gateway",
                %addr,
                error = %err,
                "Falha ao abrir socket TCP do gateway L4"
            );
            telemetry.shutdown().await;
            std::process::exit(1);
        }
    };
    tracing::info!(%gateway_id, %addr, "L4 Governance Gateway escutando");
    if let Err(err) = axum::serve(listener, router)
        .with_graceful_shutdown(arkhe_telemetry::shutdown_signal())
        .await
    {
        tracing::error!(
            service = "l4-governance-gateway",
            error = %err,
            "Erro fatal no servidor HTTP do gateway L4"
        );
        telemetry.shutdown().await;
        std::process::exit(1);
    }
    telemetry.shutdown().await;
}
