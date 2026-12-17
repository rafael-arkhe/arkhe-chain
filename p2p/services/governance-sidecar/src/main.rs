use arkhe_crypto::GatewayTrustPolicy;
use ed25519_dalek::{SigningKey, VerifyingKey};
use governance_sidecar::{
    verifying_key_from_hex, AuthorityPolicyManifest, EvaluatorKeyRegistry, GovernanceConfig,
    GovernanceEngine, IpcRequest, IpcResponse, SidecarIpcClient, SidecarServer,
};
use rand::rngs::OsRng;
use serde::Deserialize;
use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};

#[derive(Deserialize)]
struct SidecarFileConfig {
    socket_path: Option<PathBuf>,
    ledger_path: Option<PathBuf>,
    replay_journal_path: Option<PathBuf>,
    metrics_addr: Option<String>,
    sidecar_signing_key_file: Option<PathBuf>,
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
}

fn default_lease_ttl() -> u64 {
    60
}

fn verify_strict_0600_file(path: &Path) -> Result<(), String> {
    let meta = std::fs::metadata(path)
        .map_err(|e| format!("arquivo de chave '{}' inacessível: {e}", path.display()))?;
    if !meta.is_file() {
        return Err(format!(
            "arquivo de chave '{}' não é um arquivo regular",
            path.display()
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = meta.permissions().mode() & 0o777;
        if mode & 0o077 != 0 {
            return Err(format!(
                "permissões do arquivo de chave '{}' ({mode:o}) são excessivamente permissivas (exigido 0600)",
                path.display()
            ));
        }
    }
    Ok(())
}

fn parse_signing_key(hex_str: &str) -> Result<SigningKey, String> {
    let raw =
        hex::decode(hex_str.trim()).map_err(|e| format!("hex inválido para chave privada: {e}"))?;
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

fn load_signing_key_file(path: &Path) -> Result<SigningKey, String> {
    verify_strict_0600_file(path)?;
    let raw = std::fs::read_to_string(path)
        .map_err(|e| format!("falha ao ler arquivo de chave '{}': {e}", path.display()))?;
    parse_signing_key(&raw)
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
    let mut signing_key_file_override: Option<PathBuf> = None;
    let mut metrics_addr_override: Option<String> = None;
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
            "--signing-key-file" => {
                signing_key_file_override = args.next().map(PathBuf::from);
            }
            "--metrics-addr" => {
                metrics_addr_override = args.next();
            }
            "--ephemeral-dev" => {
                ephemeral_dev = true;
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

    let env_signing_key_file = std::env::var("ARKHE_SIDECAR_SIGNING_KEY_FILE")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .map(PathBuf::from);
    let env_metrics_addr = std::env::var("ARKHE_SIDECAR_METRICS_ADDR")
        .ok()
        .filter(|s| !s.trim().is_empty());

    let (socket_path, metrics_addr_raw, gov_config, evaluator_registry) = if let Some(cfg_path) =
        config_path
    {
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

        let key_file_path = signing_key_file_override
            .or(env_signing_key_file)
            .or(file_cfg.sidecar_signing_key_file);

        let signing_key = if let Some(ref key_path) = key_file_path {
            match load_signing_key_file(key_path) {
                Ok(key) => key,
                Err(e) => {
                    tracing::error!(
                        service = "governance-sidecar",
                        error = %e,
                        "Falha ao carregar arquivo de chave 0600 do sidecar (fail-closed)"
                    );
                    telemetry.shutdown().await;
                    std::process::exit(1);
                }
            }
        } else if let Some(hex_sk) = file_cfg.sidecar_signing_key_hex {
            if let Err(e) = verify_strict_0600_file(&cfg_path) {
                tracing::error!(
                    service = "governance-sidecar",
                    error = %e,
                    "Arquivo de configuração contendo chave privada precisa ter permissão 0600"
                );
                telemetry.shutdown().await;
                std::process::exit(1);
            }
            match parse_signing_key(&hex_sk) {
                Ok(key) => key,
                Err(e) => {
                    tracing::error!(error = %e, "Falha ao carregar chave privada do sidecar");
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
            tracing::error!(
                service = "governance-sidecar",
                "Custódia fail-closed: configure sidecar_signing_key_file (0600), --signing-key-file ou ARKHE_SIDECAR_SIGNING_KEY_FILE"
            );
            telemetry.shutdown().await;
            std::process::exit(1);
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
        if !ephemeral_dev && (ledger.is_none() || replay_journal.is_none()) {
            tracing::error!(
                service = "governance-sidecar",
                "Custódia fail-closed: caminhos explícitos --ledger e --replay-journal são obrigatórios fora do modo --ephemeral-dev"
            );
            telemetry.shutdown().await;
            std::process::exit(1);
        }
        let metrics_raw = metrics_addr_override
            .or(env_metrics_addr)
            .or(file_cfg.metrics_addr)
            .unwrap_or_else(|| "127.0.0.1:9102".to_string());
        (
            socket,
            metrics_raw,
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
                gateway_policy: file_cfg.gateway_policy,
            },
            evaluator_registry,
        )
    } else if ephemeral_dev {
        tracing::warn!(
            service = "governance-sidecar",
            "Modo --ephemeral-dev ativo: inicializando configuração efêmera em memória (proibido em produção)"
        );
        let socket =
            socket_override.unwrap_or_else(|| PathBuf::from("/tmp/arkhe-governance-sidecar.sock"));
        let metrics_raw = metrics_addr_override
            .or(env_metrics_addr)
            .unwrap_or_else(|| "127.0.0.1:9102".to_string());
        let cfg = build_ephemeral_dev_config(ledger_override, replay_journal_override);
        (socket, metrics_raw, cfg, EvaluatorKeyRegistry::default())
    } else {
        tracing::error!(
            service = "governance-sidecar",
            "Custódia fail-closed: --config com chave 0600, --ledger e --replay-journal são obrigatórios (ou passe --ephemeral-dev explicitamente)"
        );
        telemetry.shutdown().await;
        std::process::exit(1);
    };

    let metrics_addr: SocketAddr = match metrics_addr_raw.parse() {
        Ok(addr) => addr,
        Err(err) => {
            tracing::error!(
                service = "governance-sidecar",
                metrics_addr = %metrics_addr_raw,
                error = %err,
                "Endereço de métricas inválido"
            );
            telemetry.shutdown().await;
            std::process::exit(1);
        }
    };
    if !metrics_addr.ip().is_loopback() {
        tracing::error!(
            service = "governance-sidecar",
            %metrics_addr,
            "Listener de métricas do governance-sidecar deve escutar apenas em endereço loopback"
        );
        telemetry.shutdown().await;
        std::process::exit(1);
    }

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

    let (bound_metrics_addr, metrics_task) =
        match arkhe_observability::spawn_metrics_http_server(metrics_addr, "governance-sidecar")
            .await
        {
            Ok(pair) => pair,
            Err(err) => {
                tracing::error!(
                    service = "governance-sidecar",
                    %metrics_addr,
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

    // Emite banner JSON de prontidão em stdout para orquestradores e testes de integração.
    tracing::info!(
        status = "ready",
        socket_path = %socket_path.to_string_lossy(),
        metrics_addr = %bound_metrics_addr,
        sidecar_pubkey_hex = %pubkey_hex,
        "governance-sidecar pronto"
    );

    let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel();
    tokio::spawn(async move {
        arkhe_telemetry::shutdown_signal().await;
        let _ = shutdown_tx.send(());
    });

    let exit_code = match server.serve(shutdown_rx).await {
        Ok(()) => {
            tracing::info!(
                service = "governance-sidecar",
                "governance-sidecar encerrado de forma limpa"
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
