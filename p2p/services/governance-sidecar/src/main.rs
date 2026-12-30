use arkhe_crypto::GatewayTrustPolicy;
use ed25519_dalek::{SigningKey, VerifyingKey};
#[cfg(unix)]
use governance_sidecar::WardenIpcJobGate;
use governance_sidecar::{
    build_sidecar_job_engine, verifying_key_from_hex, AllowlistAddressChecker,
    AuthorityPolicyManifest, BoxedWardenGate, Ed25519JobProtocolCrypto, EvaluatorKeyRegistry,
    GovernanceConfig, GovernanceEngine, IpcRequest, IpcResponse, SidecarIpcClient, SidecarServer,
};
use rand::rngs::OsRng;
use serde::Deserialize;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::Duration;
use unicode_normalization::{is_nfc, UnicodeNormalization};

const DEFAULT_METRICS_ADDR: &str = "127.0.0.1:9105";
const DEFAULT_WARDEN_SOCKET_PATH: &str = "/run/arkhe/warden.sock";
const DEFAULT_EPHEMERAL_WARDEN_SOCKET_PATH: &str = "/tmp/arkhe-warden.sock";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SidecarFileConfig {
    socket_path: Option<PathBuf>,
    metrics_addr: Option<SocketAddr>,
    ledger_path: Option<PathBuf>,
    replay_journal_path: Option<PathBuf>,
    sidecar_signing_key_file: Option<PathBuf>,
    sidecar_signing_key_path: Option<PathBuf>,
    #[serde(default)]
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
    policy_manifest: Option<AuthorityPolicyManifest>,
    #[serde(default)]
    trusted_evaluator_pubkeys: Vec<String>,
    #[serde(default)]
    revoked_evaluator_pubkeys: Vec<String>,
    #[serde(default)]
    allowed_weights_dir: Option<PathBuf>,
    #[serde(default)]
    warden_socket_path: Option<PathBuf>,
    #[serde(default)]
    warden_ipc_timeout_ms: Option<u64>,
    #[serde(default)]
    job_protocol_allowed_providers: HashMap<String, Vec<String>>,
    #[serde(default)]
    job_protocol_provider_pubkeys: HashMap<String, String>,
    #[serde(default)]
    job_protocol_issuer_id: Option<String>,
}

struct JobProtocolRuntimeConfig {
    warden_socket_path: PathBuf,
    warden_ipc_timeout: Duration,
    allowed_providers: HashMap<String, Vec<String>>,
    provider_keys: BTreeMap<String, VerifyingKey>,
    issuer_id: Option<String>,
}

fn default_lease_ttl() -> u64 {
    60
}

/// Valida que todas as chaves de um mapa de identidades estejam na forma canônica
/// Unicode NFC e não colidam após normalização NFC (política fail-closed AACA F0.1).
///
/// Complexidade: tempo linear `O(L_k)` no comprimento total das chaves e espaço `O(K)`
/// para o conjunto de chaves normalizadas.
fn validate_nfc_key_map<V>(map: &HashMap<String, V>, field_name: &str) -> Result<(), String> {
    let mut seen_nfc = HashSet::with_capacity(map.len());
    for key in map.keys() {
        let normalized: String = key.nfc().collect();
        if !seen_nfc.insert(normalized) {
            return Err(format!(
                "FAIL_CLOSED: colisão Unicode NFC detectada em '{field_name}' para a chave '{key}'"
            ));
        }
    }
    for key in map.keys() {
        if !is_nfc(key) {
            return Err(format!(
                "FAIL_CLOSED: chave fora da forma canônica Unicode NFC em '{field_name}': '{key}'"
            ));
        }
    }
    Ok(())
}

/// Desserializa e valida a configuração JSON do `governance-sidecar` sob contrato
/// estrito **AACA F0.1** (*fail-closed*):
/// - rejeita campos desconhecidos (`#[serde(deny_unknown_fields)]`),
/// - rejeita chaves JSON duplicadas na raiz e em objetos aninhados
///   (`arkhe_core::from_strict_json_slice`),
/// - rejeita colisões Unicode NFC e chaves fora da forma canônica NFC em
///   `validators` e `human_operators`.
fn parse_sidecar_file_config(raw: &[u8]) -> Result<SidecarFileConfig, String> {
    let cfg: SidecarFileConfig = arkhe_core::from_strict_json_slice(raw)
        .map_err(|e| format!("FAIL_CLOSED: configuração JSON inválida: {e}"))?;
    validate_nfc_key_map(&cfg.validators, "validators")?;
    validate_nfc_key_map(&cfg.human_operators, "human_operators")?;
    validate_nfc_key_map(
        &cfg.job_protocol_allowed_providers,
        "job_protocol_allowed_providers",
    )?;
    validate_nfc_key_map(
        &cfg.job_protocol_provider_pubkeys,
        "job_protocol_provider_pubkeys",
    )?;
    Ok(cfg)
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

fn build_ephemeral_dev_config(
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
        gateway_policy: GatewayTrustPolicy::default(),
        allowed_weights_dir: None,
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
    let mut signing_key_path_override: Option<PathBuf> = None;
    let mut warden_socket_override: Option<PathBuf> = None;
    let mut metrics_addr_override: Option<SocketAddr> = None;
    let mut ephemeral_dev = false;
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
            "--signing-key-path" | "--signing-key-file" => {
                signing_key_path_override = args.next().map(PathBuf::from);
            }
            "--warden-socket" => {
                warden_socket_override = args.next().map(PathBuf::from);
            }
            "--ephemeral-dev" => {
                ephemeral_dev = true;
            }
            "--metrics-addr" => {
                let Some(raw) = args.next() else {
                    tracing::error!(
                        service = "governance-sidecar",
                        "Flag --metrics-addr exige um SocketAddr"
                    );
                    eprintln!("Flag --metrics-addr exige um SocketAddr");
                    telemetry.shutdown().await;
                    std::process::exit(2);
                };
                match raw.parse::<SocketAddr>() {
                    Ok(addr) => metrics_addr_override = Some(addr),
                    Err(err) => {
                        tracing::error!(
                            service = "governance-sidecar",
                            value = %raw,
                            error = %err,
                            "Valor inválido para --metrics-addr"
                        );
                        eprintln!("Valor inválido para --metrics-addr '{raw}': {err}");
                        telemetry.shutdown().await;
                        std::process::exit(2);
                    }
                }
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
            let file_cfg = parse_sidecar_file_config(raw.as_bytes()).unwrap_or_else(|e| {
                eprintln!("{e}");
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
                ready,
                ..
            })) => {
                if ready {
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
                eprintln!(
                    "{}",
                    serde_json::json!({
                        "ready": false,
                        "service": "governance-sidecar",
                        "validator_count": validator_count,
                        "ledger_len": ledger_len,
                        "error": "audit_ledger_unavailable",
                    })
                );
                std::process::exit(1);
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

    let env_metrics_addr: Option<SocketAddr> =
        match std::env::var("GOVERNANCE_SIDECAR_METRICS_ADDR")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .or_else(|| {
                std::env::var("ARKHE_SIDECAR_METRICS_ADDR")
                    .ok()
                    .filter(|s| !s.trim().is_empty())
            }) {
            Some(raw) => match raw.trim().parse::<SocketAddr>() {
                Ok(addr) => Some(addr),
                Err(err) => {
                    tracing::error!(
                        service = "governance-sidecar",
                        value = %raw,
                        error = %err,
                        "Endereço de métricas em variável de ambiente inválido"
                    );
                    eprintln!("Endereço de métricas inválido '{raw}': {err}");
                    telemetry.shutdown().await;
                    std::process::exit(1);
                }
            },
            None => None,
        };

    let env_warden_socket: Option<PathBuf> = std::env::var("GOVERNANCE_SIDECAR_WARDEN_SOCKET")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .or_else(|| {
            std::env::var("ARKHE_WARDEN_SOCKET_PATH")
                .ok()
                .filter(|s| !s.trim().is_empty())
        })
        .map(PathBuf::from);

    let (socket_path, metrics_addr, gov_config, evaluator_registry, job_protocol_cfg) =
        if let Some(cfg_path) = config_path {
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
            let file_cfg = match parse_sidecar_file_config(raw.as_bytes()) {
                Ok(cfg) => cfg,
                Err(e) => {
                    tracing::error!(service = "governance-sidecar", error = %e, "Configuração JSON inválida");
                    telemetry.shutdown().await;
                    std::process::exit(1);
                }
            };

            if file_cfg.sidecar_signing_key_hex.is_some() {
                let msg = "Inicialização bloqueada (fail-closed): sidecar_signing_key_hex em texto puro no JSON não é permitido; informe sidecar_signing_key_path (ou sidecar_signing_key_file) apontando para arquivo 0600.";
                tracing::error!(service = "governance-sidecar", "{msg}");
                eprintln!("{msg}");
                telemetry.shutdown().await;
                std::process::exit(1);
            }

            let signing_key_path = signing_key_path_override
                .or_else(|| {
                    std::env::var("GOVERNANCE_SIDECAR_SIGNING_KEY_PATH")
                        .ok()
                        .filter(|s| !s.trim().is_empty())
                        .map(PathBuf::from)
                })
                .or_else(|| {
                    std::env::var("ARKHE_SIDECAR_SIGNING_KEY_FILE")
                        .ok()
                        .filter(|s| !s.trim().is_empty())
                        .map(PathBuf::from)
                })
                .or(file_cfg.sidecar_signing_key_path)
                .or(file_cfg.sidecar_signing_key_file);

            let signing_key = if let Some(ref key_path) = signing_key_path {
                match arkhe_crypto::key_custody::load_ed25519_signing_key_file(
                    key_path,
                    "governance-sidecar-ed25519",
                ) {
                    Ok(key) => key,
                    Err(e) => {
                        tracing::error!(
                            service = "governance-sidecar",
                            path = %key_path.display(),
                            error = %e,
                            "Falha ao carregar chave privada 0600 do sidecar"
                        );
                        eprintln!("Erro de custódia de chaves do governance-sidecar: {e}");
                        telemetry.shutdown().await;
                        std::process::exit(1);
                    }
                }
            } else if ephemeral_dev {
                tracing::warn!(
                    service = "governance-sidecar",
                    "Modo --ephemeral-dev ativo: gerando chave de assinatura efêmera em memória"
                );
                SigningKey::generate(&mut OsRng)
            } else {
                let msg = "Inicialização bloqueada (fail-closed): sidecar_signing_key_path (--signing-key-path/--signing-key-file) é obrigatório; geração efêmera de chaves exige --ephemeral-dev.";
                tracing::error!(service = "governance-sidecar", "{msg}");
                eprintln!("{msg}");
                telemetry.shutdown().await;
                std::process::exit(1);
            };

            let ledger_path = ledger_override.or(file_cfg.ledger_path);
            let replay_journal_path = replay_journal_override.or(file_cfg.replay_journal_path);
            if !ephemeral_dev && (ledger_path.is_none() || replay_journal_path.is_none()) {
                let msg = "Inicialização bloqueada (fail-closed): ledger_path (--ledger) e replay_journal_path (--replay-journal) são obrigatórios fora do modo --ephemeral-dev.";
                tracing::error!(service = "governance-sidecar", "{msg}");
                eprintln!("{msg}");
                telemetry.shutdown().await;
                std::process::exit(1);
            }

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
            let socket_path = socket_override
                .or(file_cfg.socket_path)
                .unwrap_or_else(|| PathBuf::from("/tmp/arkhe-governance-sidecar.sock"));
            let metrics_addr = metrics_addr_override
                .or(env_metrics_addr)
                .or(file_cfg.metrics_addr)
                .unwrap_or_else(|| DEFAULT_METRICS_ADDR.parse().expect("default metrics addr"));

            let job_protocol_provider_keys = match parse_key_map(
                &file_cfg.job_protocol_provider_pubkeys,
            ) {
                Ok(map) => map.into_iter().collect::<BTreeMap<String, VerifyingKey>>(),
                Err(e) => {
                    tracing::error!(
                        service = "governance-sidecar",
                        error = %e,
                        "Falha ao carregar chaves públicas de provedores do ARKHE-JOB-PROTOCOL-v0.1"
                    );
                    telemetry.shutdown().await;
                    std::process::exit(1);
                }
            };
            let warden_socket_path = warden_socket_override
                .or(env_warden_socket)
                .or(file_cfg.warden_socket_path)
                .unwrap_or_else(|| {
                    if ephemeral_dev {
                        PathBuf::from(DEFAULT_EPHEMERAL_WARDEN_SOCKET_PATH)
                    } else {
                        PathBuf::from(DEFAULT_WARDEN_SOCKET_PATH)
                    }
                });
            let warden_ipc_timeout = file_cfg
                .warden_ipc_timeout_ms
                .map(Duration::from_millis)
                .unwrap_or_else(|| Duration::from_secs(0));
            let job_protocol_cfg = JobProtocolRuntimeConfig {
                warden_socket_path,
                warden_ipc_timeout,
                allowed_providers: file_cfg.job_protocol_allowed_providers,
                provider_keys: job_protocol_provider_keys,
                issuer_id: file_cfg.job_protocol_issuer_id,
            };

            (
                socket_path,
                metrics_addr,
                GovernanceConfig {
                    sidecar_signing_key: signing_key,
                    validators,
                    byzantine_nodes: file_cfg.byzantine_nodes,
                    human_operators,
                    human_quorum_threshold: file_cfg.human_quorum_threshold,
                    lease_ttl_secs: file_cfg.lease_ttl_secs,
                    ledger_path,
                    replay_journal_path,
                    trusted_telemetry_pubkeys,
                    policy_manifest: file_cfg.policy_manifest,
                    gateway_policy: file_cfg.gateway_policy,
                    allowed_weights_dir: file_cfg.allowed_weights_dir,
                },
                evaluator_registry,
                job_protocol_cfg,
            )
        } else if ephemeral_dev {
            tracing::warn!(
            service = "governance-sidecar",
            "Modo --ephemeral-dev ativo: inicializando configuração efêmera em memória (proibido em produção)"
        );
            let socket_path = socket_override
                .unwrap_or_else(|| PathBuf::from("/tmp/arkhe-governance-sidecar.sock"));
            let metrics_addr = metrics_addr_override
                .or(env_metrics_addr)
                .unwrap_or_else(|| DEFAULT_METRICS_ADDR.parse().expect("default metrics addr"));
            let cfg = build_ephemeral_dev_config(ledger_override, replay_journal_override);
            let warden_socket_path = warden_socket_override
                .or(env_warden_socket)
                .unwrap_or_else(|| PathBuf::from(DEFAULT_EPHEMERAL_WARDEN_SOCKET_PATH));
            let job_protocol_cfg = JobProtocolRuntimeConfig {
                warden_socket_path,
                warden_ipc_timeout: Duration::from_secs(0),
                allowed_providers: HashMap::new(),
                provider_keys: BTreeMap::new(),
                issuer_id: None,
            };
            (
                socket_path,
                metrics_addr,
                cfg,
                EvaluatorKeyRegistry::default(),
                job_protocol_cfg,
            )
        } else {
            let msg = "Inicialização bloqueada (fail-closed): --config <caminho> com chave 0600, --ledger e --replay-journal são obrigatórios (ou passe --ephemeral-dev explicitamente).";
            tracing::error!(service = "governance-sidecar", "{msg}");
            eprintln!("{msg}");
            telemetry.shutdown().await;
            std::process::exit(1);
        };

    if !metrics_addr.ip().is_loopback() {
        let msg = format!(
            "Inicialização bloqueada (fail-closed): listener de métricas '{metrics_addr}' deve escutar apenas em endereço loopback."
        );
        tracing::error!(service = "governance-sidecar", "{msg}");
        eprintln!("{msg}");
        telemetry.shutdown().await;
        std::process::exit(1);
    }

    let job_protocol_signing_key = gov_config.sidecar_signing_key.clone();
    let engine = match GovernanceEngine::new(gov_config) {
        Ok(engine) => engine.with_evaluator_keys(evaluator_registry),
        Err(e) => {
            tracing::error!(service = "governance-sidecar", error = %e, "Falha ao inicializar GovernanceEngine");
            telemetry.shutdown().await;
            std::process::exit(1);
        }
    };
    #[cfg(feature = "risc0-prover")]
    let engine = match governance_sidecar::zk_prover::BftQuorumProofDispatcher::try_from_env() {
        Ok(Some(dispatcher)) => {
            tracing::info!(
                service = "governance-sidecar",
                image_id = %hex::encode(dispatcher.image_id()),
                evm_chain_id = dispatcher.evm_chain_id(),
                governance_contract = %format!("0x{}", hex::encode(dispatcher.governance_contract())),
                queue_capacity = dispatcher.queue_capacity(),
                "Despachante RISC Zero 3.1.0 Groth16 de quórum BFT conectado ao GovernanceEngine"
            );
            engine.with_bft_proof_dispatcher(Some(std::sync::Arc::new(dispatcher)))
        }
        Ok(None) => engine,
        Err(err) => {
            tracing::error!(
                service = "governance-sidecar",
                error = %err,
                "Falha ao inicializar despachante RISC Zero Groth16 no governance-sidecar"
            );
            telemetry.shutdown().await;
            std::process::exit(1);
        }
    };

    let (bound_metrics_addr, metrics_task) =
        match arkhe_observability::spawn_metrics_http_server(metrics_addr, "governance-sidecar")
            .await
        {
            Ok(pair) => pair,
            Err(err) => {
                tracing::error!(
                    service = "governance-sidecar",
                    metrics_addr = %metrics_addr,
                    error = %err,
                    "Falha ao iniciar servidor HTTP de métricas Prometheus"
                );
                telemetry.shutdown().await;
                std::process::exit(1);
            }
        };

    let pubkey_hex = engine.sidecar_pubkey_hex();
    let server = match SidecarServer::bind(&socket_path, engine) {
        Ok(server) => server,
        Err(e) => {
            metrics_task.abort();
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

    #[cfg(unix)]
    let server = {
        let mut address_checker = AllowlistAddressChecker::new();
        for (provider_did, addrs) in &job_protocol_cfg.allowed_providers {
            for addr in addrs {
                address_checker.allow_provider(provider_did.clone(), addr.clone());
            }
        }
        let issuer_id = job_protocol_cfg
            .issuer_id
            .unwrap_or_else(|| format!("governance-sidecar:{pubkey_hex}"));
        let crypto = Ed25519JobProtocolCrypto::new(
            issuer_id,
            job_protocol_signing_key,
            job_protocol_cfg.provider_keys,
        );
        let warden_gate = BoxedWardenGate::new(WardenIpcJobGate::new(
            &job_protocol_cfg.warden_socket_path,
            job_protocol_cfg.warden_ipc_timeout,
        ));
        let job_engine = build_sidecar_job_engine(address_checker, warden_gate, crypto);
        server.with_job_protocol_engine(job_engine)
    };

    // Emite banner JSON de prontidão em stdout para orquestradores e testes de integração.
    tracing::info!(
        status = "ready",
        socket_path = %socket_path.to_string_lossy(),
        metrics_addr = %bound_metrics_addr,
        sidecar_pubkey_hex = %pubkey_hex,
        "governance-sidecar pronto"
    );

    let exit_code = match server
        .serve_with_shutdown(arkhe_telemetry::shutdown_signal())
        .await
    {
        Ok(()) => {
            tracing::info!(
                service = "governance-sidecar",
                "Sinal de encerramento recebido; finalizando governance-sidecar com segurança"
            );
            0
        }
        Err(err) => {
            tracing::error!(service = "governance-sidecar", error = %err, "Erro no loop IPC do sidecar");
            1
        }
    };
    metrics_task.abort();
    telemetry.shutdown().await;
    if exit_code != 0 {
        std::process::exit(exit_code);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sidecar_file_config_rejects_unknown_fields_and_duplicate_keys() {
        let valid_pk_a = "11".repeat(32);
        let valid_pk_b = "22".repeat(32);

        // Controle positivo: configuração canônica NFC sem campos desconhecidos ou chaves duplicadas.
        let valid_json = format!(
            r#"{{
                "validators": {{ "validador_\u00e9": "{valid_pk_a}" }},
                "byzantine_nodes": 0,
                "human_operators": {{ "operador_0": "{valid_pk_b}" }},
                "human_quorum_threshold": 1
            }}"#
        );
        let parsed = parse_sidecar_file_config(valid_json.as_bytes())
            .expect("configuração canônica válida deve ser aceita");
        assert_eq!(parsed.byzantine_nodes, 0);
        assert_eq!(parsed.human_quorum_threshold, 1);
        assert_eq!(parsed.validators.len(), 1);
        assert_eq!(parsed.human_operators.len(), 1);

        // (a) Campo desconhecido (ex.: erro de digitação `byzantine_node`) deve falhar fechado.
        let unknown_field_json = format!(
            r#"{{
                "validators": {{ "validator_0": "{valid_pk_a}" }},
                "byzantine_node": 1,
                "human_operators": {{ "operator_0": "{valid_pk_b}" }},
                "human_quorum_threshold": 1
            }}"#
        );
        let err_unknown = parse_sidecar_file_config(unknown_field_json.as_bytes())
            .err()
            .expect("campo desconhecido 'byzantine_node' deve ser rejeitado (deny_unknown_fields)");
        assert!(
            err_unknown.contains("byzantine_node") || err_unknown.contains("unknown field"),
            "erro inesperado para campo desconhecido: {err_unknown}"
        );

        // (b1) Chave duplicada em `validators` deve ser rejeitada (from_strict_json_slice).
        let dup_validator_json = format!(
            r#"{{
                "validators": {{
                    "validator_0": "{valid_pk_a}",
                    "validator_0": "{valid_pk_b}"
                }},
                "human_operators": {{ "operator_0": "{valid_pk_b}" }},
                "human_quorum_threshold": 1
            }}"#
        );
        let err_dup_val = parse_sidecar_file_config(dup_validator_json.as_bytes())
            .err()
            .expect("chave duplicada em 'validators' deve ser rejeitada");
        assert!(
            err_dup_val.contains("validator_0") || err_dup_val.contains("duplicada"),
            "erro inesperado para chave duplicada em validators: {err_dup_val}"
        );

        // (b2) Chave duplicada no objeto raiz (`human_quorum_threshold`) deve ser rejeitada.
        let dup_root_json = format!(
            r#"{{
                "validators": {{ "validator_0": "{valid_pk_a}" }},
                "human_operators": {{ "operator_0": "{valid_pk_b}" }},
                "human_quorum_threshold": 3,
                "human_quorum_threshold": 1
            }}"#
        );
        let err_dup_root = parse_sidecar_file_config(dup_root_json.as_bytes())
            .err()
            .expect("chave duplicada 'human_quorum_threshold' na raiz deve ser rejeitada");
        assert!(
            err_dup_root.contains("human_quorum_threshold") || err_dup_root.contains("duplicada"),
            "erro inesperado para chave duplicada na raiz: {err_dup_root}"
        );

        // (c1) Colisão Unicode NFC/NFD em ID de validador ('é' U+00E9 vs 'e' + U+0301) deve ser rejeitada.
        let nfc_collision_json = format!(
            r#"{{
                "validators": {{
                    "validador_\u00e9": "{valid_pk_a}",
                    "validador_e\u0301": "{valid_pk_b}"
                }},
                "human_operators": {{ "operator_0": "{valid_pk_b}" }},
                "human_quorum_threshold": 1
            }}"#
        );
        let err_nfc_collision = parse_sidecar_file_config(nfc_collision_json.as_bytes())
            .err()
            .expect("colisão Unicode NFC/NFD em ID de validador deve ser rejeitada fail-closed");
        assert!(
            err_nfc_collision.contains("NFC"),
            "erro deve indicar violação Unicode NFC: {err_nfc_collision}"
        );

        // (c2) ID de validador não-NFC isolado ('e' + U+0301) também deve ser rejeitado fail-closed.
        let non_nfc_single_json = format!(
            r#"{{
                "validators": {{
                    "validador_e\u0301": "{valid_pk_a}"
                }},
                "human_operators": {{ "operator_0": "{valid_pk_b}" }},
                "human_quorum_threshold": 1
            }}"#
        );
        let err_non_nfc = parse_sidecar_file_config(non_nfc_single_json.as_bytes())
            .err()
            .expect("ID de validador fora da forma canônica NFC deve ser rejeitado fail-closed");
        assert!(
            err_non_nfc.contains("NFC"),
            "erro deve indicar violação Unicode NFC: {err_non_nfc}"
        );

        // (c3) Colisão Unicode NFC/NFD em `human_operators` também deve ser rejeitada.
        let op_nfc_collision_json = format!(
            r#"{{
                "validators": {{ "validator_0": "{valid_pk_a}" }},
                "human_operators": {{
                    "operador_\u00e9": "{valid_pk_a}",
                    "operador_e\u0301": "{valid_pk_b}"
                }},
                "human_quorum_threshold": 1
            }}"#
        );
        let err_op_nfc = parse_sidecar_file_config(op_nfc_collision_json.as_bytes())
            .err()
            .expect("colisão Unicode NFC/NFD em human_operators deve ser rejeitada fail-closed");
        assert!(
            err_op_nfc.contains("NFC"),
            "erro deve indicar violação Unicode NFC em human_operators: {err_op_nfc}"
        );
    }

    #[test]
    fn sidecar_file_config_parses_job_protocol_fields() {
        let valid_pk_a = "11".repeat(32);
        let valid_pk_b = "22".repeat(32);
        let job_proto_json = format!(
            r#"{{
                "validators": {{ "validator_0": "{valid_pk_a}" }},
                "human_operators": {{ "operator_0": "{valid_pk_b}" }},
                "human_quorum_threshold": 1,
                "warden_socket_path": "/tmp/warden-test.sock",
                "warden_ipc_timeout_ms": 1500,
                "job_protocol_issuer_id": "sidecar-issuer-test",
                "job_protocol_allowed_providers": {{
                    "did:arkhe:provider-01": ["/ip4/10.20.0.10/tcp/4001"]
                }},
                "job_protocol_provider_pubkeys": {{
                    "did:arkhe:provider-01": "{valid_pk_a}"
                }}
            }}"#
        );
        let parsed_job = parse_sidecar_file_config(job_proto_json.as_bytes())
            .expect("configuração com campos do ARKHE-JOB-PROTOCOL-v0.1 deve ser aceita");
        assert_eq!(
            parsed_job.warden_socket_path.as_deref(),
            Some(std::path::Path::new("/tmp/warden-test.sock"))
        );
        assert_eq!(parsed_job.warden_ipc_timeout_ms, Some(1500));
        assert_eq!(
            parsed_job.job_protocol_issuer_id.as_deref(),
            Some("sidecar-issuer-test")
        );
        assert_eq!(parsed_job.job_protocol_allowed_providers.len(), 1);
        assert_eq!(parsed_job.job_protocol_provider_pubkeys.len(), 1);
    }
}
