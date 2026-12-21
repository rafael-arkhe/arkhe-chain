use arkhe_ann_spec::RsiVerificationPolicy;
use l4_governance_gateway::http::{default_max_concurrent_ingest, DEFAULT_INGEST_PERMIT_TIMEOUT};
use l4_governance_gateway::{
    build_router, HttpGatewayState, IsolatedGatewayKeystore, L4GatewayService,
    SlhDsaContingencyTrustPolicy,
};
use std::env;
use std::net::SocketAddr;
use std::path::PathBuf;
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
    let replay_store_path = match require_env_path("ARKHE_GATEWAY_REPLAY_STORE") {
        Ok(path) => path,
        Err(err) => {
            tracing::error!(service = "l4-governance-gateway", error = %err, "Caminho persistente de replay store ausente");
            eprintln!("Erro de inicialização do l4-governance-gateway: {err}");
            telemetry.shutdown().await;
            std::process::exit(1);
        }
    };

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
    let trusted_slh_dsa_pubkeys: Vec<String> = env::var("ARKHE_TRUSTED_SLH_DSA_PUBKEYS")
        .unwrap_or_default()
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string)
        .collect();
    let trusted_slh_dsa_quorum_roots: Vec<String> = env::var("ARKHE_TRUSTED_SLH_DSA_QUORUM_ROOTS")
        .unwrap_or_default()
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string)
        .collect();
    let slh_dsa_trust_policy = SlhDsaContingencyTrustPolicy::with_trusted_signers_and_roots(
        trusted_slh_dsa_pubkeys,
        trusted_slh_dsa_quorum_roots,
    );

    if bearer_token.is_empty() {
        tracing::warn!(
            "ARKHE_GATEWAY_BEARER_TOKEN vazio; requisições de ingestão falharão fechadas (401)"
        );
    }
    if trusted_pubkeys.is_empty() {
        tracing::warn!("ARKHE_TRUSTED_NOSTR_PUBKEYS vazio; eventos Nostr falharão fechados (403)");
    }
    if slh_dsa_trust_policy.is_empty() {
        tracing::warn!(
            "ARKHE_TRUSTED_SLH_DSA_PUBKEYS vazio; contingência SLH-DSA falhará fechada (403)"
        );
    }

    let keystore = if ephemeral_dev {
        tracing::warn!(
            service = "l4-governance-gateway",
            %gateway_id,
            "Modo --ephemeral-dev ativo: gerando chaves efêmeras em memória (proibido em produção)"
        );
        IsolatedGatewayKeystore::generate(&gateway_id)
    } else {
        let ed_key_path = ed25519_key_override
            .or_else(|| {
                env::var("ARKHE_GATEWAY_ED25519_KEY_PATH")
                    .ok()
                    .filter(|s| !s.trim().is_empty())
                    .map(PathBuf::from)
            })
            .or_else(|| {
                env::var("ARKHE_GATEWAY_ED25519_KEY_FILE")
                    .ok()
                    .filter(|s| !s.trim().is_empty())
                    .map(PathBuf::from)
            });
        let pqc_key_path = mldsa65_key_override
            .or_else(|| {
                env::var("ARKHE_GATEWAY_PQC_KEY_PATH")
                    .ok()
                    .filter(|s| !s.trim().is_empty())
                    .map(PathBuf::from)
            })
            .or_else(|| {
                env::var("ARKHE_GATEWAY_MLDSA65_KEY_FILE")
                    .ok()
                    .filter(|s| !s.trim().is_empty())
                    .map(PathBuf::from)
            });
        let (Some(ed_path), Some(pqc_path)) = (ed_key_path, pqc_key_path) else {
            let msg = "Custódia fail-closed: defina ARKHE_GATEWAY_ED25519_KEY_PATH/FILE e ARKHE_GATEWAY_PQC_KEY_PATH/MLDSA65_KEY_FILE (ou --ed25519-key-file e --mldsa65-key-file) com permissão 0600, ou passe --ephemeral-dev explicitamente";
            tracing::error!(service = "l4-governance-gateway", "{msg}");
            eprintln!("Erro de inicialização do l4-governance-gateway: {msg}");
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
                eprintln!("Erro de custódia de chaves do l4-governance-gateway: {err}");
                telemetry.shutdown().await;
                std::process::exit(1);
            }
        }
    };

    let policy = RsiVerificationPolicy::with_training_defaults(trusted_pubkeys);
    let service = match L4GatewayService::new(keystore, policy, &replay_store_path) {
        Ok(svc) => Arc::new(svc.with_slh_dsa_trust_policy(slh_dsa_trust_policy)),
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

    let router = arkhe_telemetry::http::trace_layer(build_router(
        HttpGatewayState::with_concurrency(service, bearer_token, max_concurrent_ingest)
            .with_ingest_permit_timeout(ingest_permit_timeout),
    ));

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
    tracing::info!(
        %gateway_id,
        %addr,
        max_concurrent_ingest,
        ingest_permit_timeout_ms = ingest_permit_timeout.as_millis() as u64,
        "L4 Governance Gateway escutando"
    );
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
