use arkhe_crypto::GatewayTrustPolicy;
use ed25519_dalek::{SigningKey, VerifyingKey};
use governance_sidecar::{
    verifying_key_from_hex, EvaluatorKeyRegistry, GovernanceConfig, GovernanceEngine, IpcRequest,
    IpcResponse, SidecarIpcClient, SidecarServer,
};
use rand::rngs::OsRng;
use serde::Deserialize;
use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::PathBuf;

#[derive(Deserialize)]
struct SidecarFileConfig {
    socket_path: Option<PathBuf>,
    ledger_path: Option<PathBuf>,
    replay_journal_path: Option<PathBuf>,
    sidecar_signing_key_hex: Option<String>,
    validators: HashMap<String, String>,
    #[serde(default)]
    byzantine_nodes: usize,
    human_operators: HashMap<String, String>,
    human_quorum_threshold: usize,
    #[serde(default = "default_lease_ttl")]
    lease_ttl_secs: u64,
    #[serde(default)]
    trusted_telemetry_pubkeys: Vec<String>,
    #[serde(default)]
    gateway_policy: GatewayTrustPolicy,
    #[serde(default)]
    trusted_evaluator_pubkeys: Vec<String>,
    #[serde(default)]
    revoked_evaluator_pubkeys: Vec<String>,
}

fn default_lease_ttl() -> u64 {
    60
}

fn parse_signing_key(hex_str: &str) -> Result<SigningKey, String> {
    let raw = hex::decode(hex_str).map_err(|e| format!("hex inválido para chave privada: {e}"))?;
    if raw.len() != 32 {
        return Err(format!(
            "comprimento de chave privada inválido: esperado 32 bytes, obtido {}",
            raw.len()
        ));
    }
    let mut bytes = [0u8; 32];
    bytes.copy_from_slice(&raw);
    Ok(SigningKey::from_bytes(&bytes))
}

fn parse_key_map(map: &HashMap<String, String>) -> Result<HashMap<String, VerifyingKey>, String> {
    let mut out = HashMap::with_capacity(map.len());
    for (id, hex_pk) in map {
        let vk = verifying_key_from_hex(hex_pk)
            .map_err(|e| format!("chave pública inválida para '{id}': {e}"))?;
        out.insert(id.clone(), vk);
    }
    Ok(out)
}

fn build_default_config(
    ledger_path: Option<PathBuf>,
    replay_journal_path: Option<PathBuf>,
) -> GovernanceConfig {
    let mut rng = OsRng;
    let sidecar_signing_key = SigningKey::generate(&mut rng);
    let default_validator = SigningKey::generate(&mut rng);
    let default_operator = SigningKey::generate(&mut rng);

    let mut validators = HashMap::new();
    let default_validator_pk = default_validator.verifying_key();
    validators.insert("validator_0".to_string(), default_validator_pk);
    let mut human_operators = HashMap::new();
    human_operators.insert("operator_0".to_string(), default_operator.verifying_key());

    GovernanceConfig {
        sidecar_signing_key,
        validators,
        byzantine_nodes: 0,
        human_operators,
        human_quorum_threshold: 1,
        lease_ttl_secs: 60,
        ledger_path,
        replay_journal_path,
        trusted_telemetry_pubkeys: vec![default_validator_pk.to_bytes()],
        policy_manifest: None,
    }
}

#[tokio::main]
async fn main() {
    let telemetry = arkhe_telemetry::init("governance-sidecar", "info,governance_sidecar=info")
        .await
        .expect("falha ao inicializar telemetria do governance-sidecar");

    let mut args = std::env::args().skip(1);
    let mut config_path: Option<PathBuf> = None;
    let mut socket_override: Option<PathBuf> = None;
    let mut ledger_override: Option<PathBuf> = None;
    let mut replay_journal_override: Option<PathBuf> = None;
    let mut check_health = false;

    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--config" => {
                config_path = args.next().map(PathBuf::from);
            }
            "--socket" => {
                socket_override = args.next().map(PathBuf::from);
            }
            "--ledger" => {
                ledger_override = args.next().map(PathBuf::from);
            }
            "--replay-journal" => {
                replay_journal_override = args.next().map(PathBuf::from);
            }
            "--check-health" => {
                check_health = true;
            }
            _ => {
                tracing::error!(service = "governance-sidecar", arg = %arg, "Argumento desconhecido");
                telemetry.shutdown().await;
                std::process::exit(2);
            }
        }
    }

    if check_health {
        let socket_path = if let Some(sock) = socket_override {
            sock
        } else if let Some(cfg_path) = config_path {
            let raw = std::fs::read_to_string(&cfg_path).unwrap_or_else(|e| {
                eprintln!("Falha ao ler configuração '{}': {e}", cfg_path.display());
                std::process::exit(1);
            });
            let file_cfg: SidecarFileConfig = serde_json::from_str(&raw).unwrap_or_else(|e| {
                eprintln!("Configuração JSON inválida: {e}");
                std::process::exit(1);
            });
            file_cfg
                .socket_path
                .unwrap_or_else(|| PathBuf::from("/tmp/arkhe-governance-sidecar.sock"))
        } else {
            PathBuf::from("/tmp/arkhe-governance-sidecar.sock")
        };

        let client = SidecarIpcClient::new(&socket_path);
        match tokio::time::timeout(
            std::time::Duration::from_secs(2),
            client.send(&IpcRequest::Health),
        )
        .await
        {
            Ok(Ok(IpcResponse::Health {
                validator_count,
                ledger_len,
                ..
            })) => {
                println!(
                    "{}",
                    serde_json::json!({
                        "ready": true,
                        "service": "governance-sidecar",
                        "validator_count": validator_count,
                        "ledger_len": ledger_len,
                    })
                );
                return;
            }
            Ok(Ok(IpcResponse::Error { message })) => {
                eprintln!(
                    "{}",
                    serde_json::json!({
                        "ready": false,
                        "service": "governance-sidecar",
                        "error": message,
                    })
                );
                std::process::exit(1);
            }
            Ok(Ok(_)) => {
                eprintln!(
                    "{}",
                    serde_json::json!({
                        "ready": false,
                        "service": "governance-sidecar",
                        "error": "unexpected_ipc_response",
                    })
                );
                std::process::exit(1);
            }
            Ok(Err(err)) => {
                eprintln!(
                    "{}",
                    serde_json::json!({
                        "ready": false,
                        "service": "governance-sidecar",
                        "error": err.to_string(),
                    })
                );
                std::process::exit(1);
            }
            Err(_) => {
                eprintln!(
                    "{}",
                    serde_json::json!({
                        "ready": false,
                        "service": "governance-sidecar",
                        "error": "health_check_timeout",
                    })
                );
                std::process::exit(1);
            }
        }
    }

    let (socket_path, gov_config, evaluator_registry) = if let Some(cfg_path) = config_path {
        let raw = match std::fs::read_to_string(&cfg_path) {
            Ok(raw) => raw,
            Err(e) => {
                tracing::error!(
                    service = "governance-sidecar",
                    path = %cfg_path.display(),
                    error = %e,
                    "Falha ao ler configuração"
                );
                telemetry.shutdown().await;
                std::process::exit(1);
            }
        };
        let file_cfg: SidecarFileConfig = match serde_json::from_str(&raw) {
            Ok(cfg) => cfg,
            Err(e) => {
                tracing::error!(error = %e, "Configuração JSON inválida");
                telemetry.shutdown().await;
                std::process::exit(1);
            }
        };
        let signing_key = match file_cfg.sidecar_signing_key_hex {
            Some(hex_sk) => match parse_signing_key(&hex_sk) {
                Ok(key) => key,
                Err(e) => {
                    tracing::error!(error = %e, "Falha ao carregar chave privada do sidecar");
                    telemetry.shutdown().await;
                    std::process::exit(1);
                }
            },
            None => SigningKey::generate(&mut OsRng),
        };
        let validators = match parse_key_map(&file_cfg.validators) {
            Ok(map) => map,
            Err(e) => {
                tracing::error!(service = "governance-sidecar", error = %e, "Falha ao carregar chaves dos validadores");
                telemetry.shutdown().await;
                std::process::exit(1);
            }
        };
        let human_operators = match parse_key_map(&file_cfg.human_operators) {
            Ok(map) => map,
            Err(e) => {
                tracing::error!(service = "governance-sidecar", error = %e, "Falha ao carregar chaves dos operadores humanos");
                telemetry.shutdown().await;
                std::process::exit(1);
            }
        };
        let trusted_telemetry_pubkeys: Vec<[u8; 32]> = match file_cfg
            .trusted_telemetry_pubkeys
            .iter()
            .map(|hex_pk| {
                let raw = hex::decode(hex_pk.trim())
                    .map_err(|e| format!("chave pública de telemetria inválida (hex): {e}"))?;
                let bytes: [u8; 32] = raw.try_into().map_err(|v: Vec<u8>| {
                    format!(
                        "chave pública de telemetria inválida: esperado 32 bytes, obtido {}",
                        v.len()
                    )
                })?;
                Ok::<[u8; 32], String>(bytes)
            })
            .collect::<Result<Vec<_>, _>>()
        {
            Ok(keys) => keys,
            Err(e) => {
                tracing::error!(service = "governance-sidecar", error = %e, "Falha ao carregar chaves de telemetria");
                telemetry.shutdown().await;
                std::process::exit(1);
            }
        };
        let parse_eval_keys = |items: &[String]| -> Result<Vec<[u8; 32]>, String> {
            items
                .iter()
                .map(|hex_pk| {
                    verifying_key_from_hex(hex_pk)
                        .map(|vk| vk.to_bytes())
                        .map_err(|e| format!("chave pública de avaliador inválida: {e}"))
                })
                .collect()
        };
        let trusted_eval = match parse_eval_keys(&file_cfg.trusted_evaluator_pubkeys) {
            Ok(keys) => keys,
            Err(e) => {
                tracing::error!(service = "governance-sidecar", error = %e, "Falha ao carregar chaves confiáveis do avaliador");
                arkhe_telemetry::shutdown(telemetry).await;
                std::process::exit(1);
            }
        };
        let revoked_eval = match parse_eval_keys(&file_cfg.revoked_evaluator_pubkeys) {
            Ok(keys) => keys,
            Err(e) => {
                tracing::error!(service = "governance-sidecar", error = %e, "Falha ao carregar chaves revogadas do avaliador");
                arkhe_telemetry::shutdown(telemetry).await;
                std::process::exit(1);
            }
        };
        let evaluator_registry = EvaluatorKeyRegistry::new(trusted_eval, revoked_eval);
        let socket = socket_override
            .or(file_cfg.socket_path)
            .unwrap_or_else(|| PathBuf::from("/tmp/arkhe-governance-sidecar.sock"));
        let ledger = ledger_override.or(file_cfg.ledger_path);
        let replay_journal = replay_journal_override.or(file_cfg.replay_journal_path);
        (
            socket,
            GovernanceConfig {
                sidecar_signing_key: signing_key,
                validators,
                byzantine_nodes: file_cfg.byzantine_nodes,
                human_operators,
                human_quorum_threshold: file_cfg.human_quorum_threshold,
                lease_ttl_secs: file_cfg.lease_ttl_secs,
                ledger_path: ledger,
                replay_journal_path: replay_journal,
                trusted_telemetry_pubkeys,
                policy_manifest: file_cfg.policy_manifest,
            },
            evaluator_registry,
        )
    } else {
        let socket =
            socket_override.unwrap_or_else(|| PathBuf::from("/tmp/arkhe-governance-sidecar.sock"));
        let cfg = build_default_config(ledger_override, replay_journal_override);
        (socket, cfg, EvaluatorKeyRegistry::default())
    };

    let engine = match GovernanceEngine::new(gov_config) {
        Ok(engine) => engine.with_evaluator_keys(evaluator_registry),
        Err(e) => {
            tracing::error!(service = "governance-sidecar", error = %e, "Falha ao inicializar GovernanceEngine");
            telemetry.shutdown().await;
            std::process::exit(1);
        }
    };
    let _sp1_prover_worker =
        match governance_sidecar::BftQuorumProofDispatcher::try_spawn_from_env(1, [0u8; 20]) {
            Ok(Some((dispatcher, handle))) => {
                tracing::info!(
                    service = "governance-sidecar",
                    program_vkey = %hex::encode(dispatcher.program_vkey()),
                    "Worker SP1 Groth16 de quórum BFT iniciado em segundo plano"
                );
                Some((dispatcher, handle))
            }
            Ok(None) => None,
            Err(err) => {
                tracing::error!(
                    service = "governance-sidecar",
                    error = %err,
                    "Falha ao inicializar worker SP1 Groth16 no governance-sidecar"
                );
                arkhe_telemetry::shutdown(telemetry).await;
                std::process::exit(1);
            }
        };
    let pubkey_hex = engine.sidecar_pubkey_hex();
    let _ = arkhe_observability::prometheus_handle();
    metrics::describe_counter!(
        "arkhe_governance_sidecar_requests_total",
        "Total de requisições IPC processadas pelo governance-sidecar."
    );
    let metrics_addr: SocketAddr = std::env::var("GOVERNANCE_SIDECAR_METRICS_ADDR")
        .unwrap_or_else(|_| "127.0.0.1:9107".into())
        .parse()
        .expect("GOVERNANCE_SIDECAR_METRICS_ADDR must be a valid SocketAddr");
    let _metrics_task =
        match arkhe_observability::spawn_metrics_http_server(metrics_addr, "governance-sidecar")
            .await
        {
            Ok((addr, handle)) => {
                tracing::info!(
                    service = "governance-sidecar",
                    metrics_addr = %addr,
                    "Endpoint /metrics do governance-sidecar ativo"
                );
                Some(handle)
            }
            Err(err) => {
                tracing::error!(
                    service = "governance-sidecar",
                    error = %err,
                    "Erro ao iniciar endpoint /metrics do governance-sidecar"
                );
                None
            }
        };
    let server = match SidecarServer::bind(&socket_path, engine) {
        Ok(server) => server,
        Err(e) => {
            tracing::error!(
                service = "governance-sidecar",
                socket_path = %socket_path.display(),
                error = %e,
                "Falha ao abrir socket IPC"
            );
            telemetry.shutdown().await;
            std::process::exit(1);
        }
    };

    // Emite banner JSON de prontidão em stdout para orquestradores e testes de integração.
    tracing::info!(
        status = "ready",
        socket_path = %socket_path.to_string_lossy(),
        sidecar_pubkey_hex = %pubkey_hex,
        "governance-sidecar pronto"
    );

    let exit_code = match server.serve().await {
        Ok(()) => 0,
        Err(err) => {
            tracing::error!(service = "governance-sidecar", error = %err, "Erro no loop IPC do sidecar");
            1
        }
    };
    telemetry.shutdown().await;
    if exit_code != 0 {
        std::process::exit(exit_code);
    }
}
