use arkhe_afir::ReplayPolicy;
use arkhe_core::Digest32;
use arkhe_crypto::MlDsa65PublicKey;
use arkhe_inference_router::SemanticInferenceRouter;
use arkhe_p2p_guard::{PeerAdmissionPolicy, StakeAdmissionConfig};
use omninode_service::admission::{
    load_admission_snapshot_from_path, ReputationStakeAdmissionPolicy,
};
use omninode_service::health::{spawn_loopback_health_server_for_monitor, OmniNodeHealthMonitor};
use omninode_service::kya_handshake::{
    is_production_env, KyaHandshakePolicy, KyaStatusAdmissionVerifier, PeerAdmissionVerifier,
    ENV_ARKHE_ENV, ENV_OMNINODE_ENV, ENV_REQUIRE_KYA_HANDSHAKE,
};
use omninode_service::libp2p_transport::load_or_create_persistent_keypair;
use omninode_service::p4_distributed::KuboLotusP4Backend;
use omninode_service::privacy_overlay::{
    ensure_domain_b_runtime, spawn_overlay_watchdog, OverlayError, OverlayProbe, PrivacyMode,
    PrivacyOverlayPolicy, SidecarOverlayProbe, DEFAULT_OVERLAY_WATCHDOG_SECS,
};
use omninode_service::router_config::OmniNodeRouterConfig;
use omninode_service::server::{
    parse_trusted_afir_keys_hex, restore_router_from_storage, OmniNodeServer,
};
use omninode_service::storage::{
    ChunkStorage, IpfsPinningConfig, P4DistributedConfig, P4StorageMode,
};
use omninode_service::Multiaddr;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

const DEFAULT_ADMISSION_RELOAD_SECS: u64 = 30;

struct CliFlags {
    allow_volatile: bool,
    p4_storage_mode: P4StorageMode,
    allow_insecure_no_kya_handshake: bool,
    require_kya_handshake: bool,
}

fn parse_cli_flags() -> Result<CliFlags, String> {
    let mut allow_volatile = false;
    let mut p4_storage_mode = P4StorageMode::StrictAead;
    let mut allow_insecure_no_kya_handshake = false;
    let mut require_kya_handshake = false;
    for arg in std::env::args().skip(1) {
        match arg.as_str() {
            "--allow-volatile-state" => allow_volatile = true,
            "--allow-unencrypted-chunks" => {
                p4_storage_mode = P4StorageMode::LegacyUnencryptedOptOut;
            }
            "--allow-insecure-no-kya-handshake" => {
                allow_insecure_no_kya_handshake = true;
            }
            "--require-kya-handshake" => require_kya_handshake = true,
            other => return Err(format!("argumento desconhecido: {other}")),
        }
    }
    Ok(CliFlags {
        allow_volatile,
        p4_storage_mode,
        allow_insecure_no_kya_handshake,
        require_kya_handshake,
    })
}

fn parse_optional_env_bool(var_name: &str) -> Result<Option<bool>, String> {
    match std::env::var(var_name) {
        Ok(raw) => match raw.trim().to_ascii_lowercase().as_str() {
            "" => Ok(None),
            "true" | "1" => Ok(Some(true)),
            "false" | "0" => Ok(Some(false)),
            other => Err(format!(
                "{var_name} inválido ('{other}'): use true/false ou 1/0"
            )),
        },
        Err(std::env::VarError::NotPresent) => Ok(None),
        Err(std::env::VarError::NotUnicode(_)) => {
            Err(format!("{var_name} contém bytes UTF-8 inválidos"))
        }
    }
}

fn detect_strict_kya_profile() -> Result<Option<String>, String> {
    for var_name in [ENV_OMNINODE_ENV, ENV_ARKHE_ENV] {
        match std::env::var(var_name) {
            Ok(raw) => match raw.trim().to_ascii_lowercase().as_str() {
                "staging" => return Ok(Some(format!("{var_name}=staging"))),
                "production" | "prod" => return Ok(Some(format!("{var_name}=production"))),
                _ => {}
            },
            Err(std::env::VarError::NotPresent) => {}
            Err(std::env::VarError::NotUnicode(_)) => {
                return Err(format!("{var_name} contém bytes UTF-8 inválidos"));
            }
        }
    }
    Ok(None)
}

fn parse_optional_env_path(var_name: &str) -> Option<PathBuf> {
    std::env::var(var_name)
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .map(PathBuf::from)
}

fn parse_expected_reputation_root() -> Result<Option<Digest32>, String> {
    let raw = match std::env::var("OMNINODE_EXPECTED_REPUTATION_ROOT") {
        Ok(val) => val,
        Err(_) => return Ok(None),
    };
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    Digest32::from_hex(trimmed)
        .map(Some)
        .map_err(|err| format!("OMNINODE_EXPECTED_REPUTATION_ROOT inválido: {err}"))
}

fn parse_admission_reload_secs() -> Result<u64, String> {
    let raw = match std::env::var("OMNINODE_ADMISSION_RELOAD_SECS") {
        Ok(val) => val,
        Err(_) => return Ok(DEFAULT_ADMISSION_RELOAD_SECS),
    };
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(DEFAULT_ADMISSION_RELOAD_SECS);
    }
    let secs: u64 = trimmed
        .parse()
        .map_err(|err| format!("OMNINODE_ADMISSION_RELOAD_SECS inválido ('{trimmed}'): {err}"))?;
    if secs == 0 {
        return Err("OMNINODE_ADMISSION_RELOAD_SECS deve ser maior ou igual a 1".to_string());
    }
    Ok(secs)
}

fn parse_overlay_watchdog_secs() -> Result<u64, String> {
    let raw = match std::env::var("OMNINODE_OVERLAY_WATCHDOG_SECS") {
        Ok(val) => val,
        Err(_) => return Ok(DEFAULT_OVERLAY_WATCHDOG_SECS),
    };
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(DEFAULT_OVERLAY_WATCHDOG_SECS);
    }
    let secs: u64 = trimmed
        .parse()
        .map_err(|err| format!("OMNINODE_OVERLAY_WATCHDOG_SECS inválido ('{trimmed}'): {err}"))?;
    if secs == 0 {
        return Err("OMNINODE_OVERLAY_WATCHDOG_SECS deve ser maior ou igual a 1".to_string());
    }
    Ok(secs)
}

fn parse_require_admission_snapshot() -> Result<bool, String> {
    let raw = match std::env::var("OMNINODE_REQUIRE_ADMISSION_SNAPSHOT") {
        Ok(val) => val,
        Err(_) => return Ok(false),
    };
    match raw.trim().to_ascii_lowercase().as_str() {
        "" | "false" | "0" => Ok(false),
        "true" | "1" => Ok(true),
        other => Err(format!(
            "OMNINODE_REQUIRE_ADMISSION_SNAPSHOT inválido ('{other}'): use true/false ou 1/0"
        )),
    }
}

fn parse_trusted_afir_keys_from_env() -> Result<Vec<MlDsa65PublicKey>, String> {
    match std::env::var("OMNINODE_TRUSTED_AFIR_KEYS_HEX") {
        Ok(val) => parse_trusted_afir_keys_hex(&val),
        Err(std::env::VarError::NotPresent) => Ok(Vec::new()),
        Err(std::env::VarError::NotUnicode(_)) => {
            Err("OMNINODE_TRUSTED_AFIR_KEYS_HEX contém bytes UTF-8 inválidos".to_string())
        }
    }
}

fn parse_privacy_mode_from_env() -> Result<PrivacyMode, String> {
    match std::env::var("OMNINODE_PRIVACY_MODE") {
        Ok(val) => val.parse::<PrivacyMode>().map_err(|err| err.to_string()),
        Err(std::env::VarError::NotPresent) => Ok(PrivacyMode::Standard),
        Err(std::env::VarError::NotUnicode(_)) => {
            Err("OMNINODE_PRIVACY_MODE contém bytes UTF-8 inválidos".to_string())
        }
    }
}

#[tokio::main]
async fn main() {
    let telemetry = arkhe_telemetry::init("omninode", "info,omninode_service=info")
        .await
        .expect("falha ao inicializar telemetria do OmniNode");

    if let Err(err) = ensure_domain_b_runtime() {
        tracing::error!(
            service = "omninode",
            error = %err,
            "Execução bloqueada em runtime stateless proibido (Domínio B fail-closed)"
        );
        eprintln!("Inicialização bloqueada (fail-closed): {err}");
        telemetry.shutdown().await;
        std::process::exit(1);
    }

    let privacy_mode = match parse_privacy_mode_from_env() {
        Ok(mode) => mode,
        Err(err) => {
            tracing::error!(
                service = "omninode",
                error = %err,
                "Configuração OMNINODE_PRIVACY_MODE inválida (fail-closed)"
            );
            eprintln!("Erro de configuração no OmniNode: {err}");
            telemetry.shutdown().await;
            std::process::exit(1);
        }
    };

    let cli_flags = match parse_cli_flags() {
        Ok(flags) => flags,
        Err(err) => {
            tracing::error!(service = "omninode", error = %err, "Argumento CLI inválido");
            eprintln!("Erro de CLI no OmniNode: {err}");
            telemetry.shutdown().await;
            std::process::exit(2);
        }
    };

    let is_production = match is_production_env() {
        Ok(val) => val,
        Err(err) => {
            tracing::error!(
                service = "omninode",
                error = %err,
                "Configuração OMNINODE_ENV inválida (fail-closed)"
            );
            eprintln!("FAIL_CLOSED: configuração OMNINODE_ENV inválida: {err}");
            telemetry.shutdown().await;
            std::process::exit(1);
        }
    };

    let strict_kya_profile = match detect_strict_kya_profile() {
        Ok(profile) => profile,
        Err(err) => {
            tracing::error!(
                service = "omninode",
                error = %err,
                "Configuração de ambiente de perfil KYA inválida (fail-closed)"
            );
            eprintln!("FAIL_CLOSED: configuração de ambiente inválida: {err}");
            telemetry.shutdown().await;
            std::process::exit(1);
        }
    };

    let env_require_kya = match parse_optional_env_bool(ENV_REQUIRE_KYA_HANDSHAKE) {
        Ok(val) => val,
        Err(err) => {
            tracing::error!(
                service = "omninode",
                error = %err,
                "Configuração OMNINODE_REQUIRE_KYA_HANDSHAKE inválida (fail-closed)"
            );
            eprintln!("FAIL_CLOSED: {err}");
            telemetry.shutdown().await;
            std::process::exit(1);
        }
    };

    if cli_flags.allow_insecure_no_kya_handshake && is_production {
        let msg = "FAIL_CLOSED: a flag --allow-insecure-no-kya-handshake é proibida quando OMNINODE_ENV=production.";
        tracing::error!(service = "omninode", "{msg}");
        eprintln!("{msg}");
        telemetry.shutdown().await;
        std::process::exit(1);
    }

    if cli_flags.allow_insecure_no_kya_handshake
        && (cli_flags.require_kya_handshake
            || env_require_kya == Some(true)
            || strict_kya_profile.is_some())
    {
        let msg = "FAIL_CLOSED: a flag --allow-insecure-no-kya-handshake é proibida em perfil estrito (staging/production) ou quando --require-kya-handshake / OMNINODE_REQUIRE_KYA_HANDSHAKE=true está ativo.";
        tracing::error!(service = "omninode", "{msg}");
        eprintln!("{msg}");
        telemetry.shutdown().await;
        std::process::exit(1);
    }

    if !cli_flags.allow_insecure_no_kya_handshake && env_require_kya == Some(false) {
        let msg = "FAIL_CLOSED: OMNINODE_REQUIRE_KYA_HANDSHAKE=false é proibido no modo padrão fail-closed (use --allow-insecure-no-kya-handshake apenas fora de staging/production).";
        tracing::error!(service = "omninode", "{msg}");
        eprintln!("{msg}");
        telemetry.shutdown().await;
        std::process::exit(1);
    }
    if !cli_flags.p4_storage_mode.is_strict_aead() {
        tracing::warn!(
            service = "omninode",
            p4_strict_aead = false,
            "Modo P4 estrito desabilitado explicitamente via --allow-unencrypted-chunks (janela de migração legada auditável; sinalizado em /healthz)"
        );
    }

    let storage_path: Option<PathBuf> = std::env::var("OMNINODE_STORAGE_PATH")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .map(PathBuf::from);

    let storage = if let Some(ref path) = storage_path {
        match ChunkStorage::open_with_mode(path, cli_flags.p4_storage_mode) {
            Ok(storage) => storage,
            Err(err) => {
                tracing::error!(
                    service = "omninode",
                    storage_path = %path.display(),
                    error = %err,
                    "Falha ao abrir armazenamento SQLite WAL cifrado P4 de chunks do OmniNode"
                );
                eprintln!(
                    "Falha ao abrir armazenamento SQLite WAL cifrado P4 de chunks do OmniNode '{}': {err}",
                    path.display()
                );
                telemetry.shutdown().await;
                std::process::exit(1);
            }
        }
    } else if cli_flags.allow_volatile {
        tracing::warn!(
            service = "omninode",
            p4_strict_aead = cli_flags.p4_storage_mode.is_strict_aead(),
            "Iniciando serviço Arkhe OmniNode em modo volátil explícito (--allow-volatile-state); defina OMNINODE_STORAGE_PATH para persistência durável SQLite WAL"
        );
        match ChunkStorage::in_memory_with_mode(cli_flags.p4_storage_mode) {
            Ok(storage) => storage,
            Err(err) => {
                tracing::error!(
                    service = "omninode",
                    error = %err,
                    "Falha ao inicializar armazenamento SQLite em memória do OmniNode"
                );
                eprintln!(
                    "Falha ao inicializar armazenamento SQLite em memória do OmniNode: {err}"
                );
                telemetry.shutdown().await;
                std::process::exit(1);
            }
        }
    } else {
        let msg = "Inicialização bloqueada (fail-closed): defina OMNINODE_STORAGE_PATH para persistência durável SQLite WAL ou passe --allow-volatile-state explicitamente para autorizar execução volátil.";
        tracing::error!(service = "omninode", "{msg}");
        eprintln!("{msg}");
        telemetry.shutdown().await;
        std::process::exit(1);
    };

    let storage = match IpfsPinningConfig::from_env() {
        Ok(Some(ipfs_config)) => {
            let api_url = ipfs_config.api_url.clone();
            let max_bytes = ipfs_config.max_bytes;
            let allow_cleartext_loopback = ipfs_config.allow_cleartext_loopback;
            match storage.with_ipfs_pinning(&ipfs_config) {
                Ok(wired) => {
                    tracing::info!(
                        service = "omninode",
                        ipfs_api_url = %api_url,
                        ipfs_max_bytes = max_bytes,
                        ipfs_allow_cleartext_loopback = allow_cleartext_loopback,
                        filecoin_deal_verdict = "HOLD",
                        "Cliente KuboIpfsClient acoplado ao ChunkStorage (consultas Filecoin em DealVerdict::Hold até fase 2)"
                    );
                    wired
                }
                Err(err) => {
                    tracing::error!(
                        service = "omninode",
                        ipfs_api_url = %api_url,
                        error = %err,
                        "Falha fail-closed ao acoplar KuboIpfsClient ao ChunkStorage"
                    );
                    eprintln!(
                        "Inicialização bloqueada (fail-closed): configuração IPFS Kubo rejeitada: {err}"
                    );
                    telemetry.shutdown().await;
                    std::process::exit(1);
                }
            }
        }
        Ok(None) => storage,
        Err(err) => {
            tracing::error!(
                service = "omninode",
                error = %err,
                "Configuração de ambiente IPFS Kubo inválida na inicialização (fail-closed)"
            );
            eprintln!("Erro de configuração IPFS Kubo no OmniNode (fail-closed): {err}");
            telemetry.shutdown().await;
            std::process::exit(1);
        }
    };
    let ipfs_pinning_enabled = storage.has_ipfs_pinning();

    let port: u16 = std::env::var("OMNINODE_PORT")
        .unwrap_or_else(|_| "9001".into())
        .parse()
        .expect("OMNINODE_PORT deve ser um número de porta u16 válido");

    let bind_addr: Option<SocketAddr> = std::env::var("OMNINODE_BIND_ADDR")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .map(|v| {
            v.parse()
                .expect("OMNINODE_BIND_ADDR deve ser um SocketAddr válido")
        });

    let health_addr: SocketAddr = std::env::var("OMNINODE_HEALTH_ADDR")
        .unwrap_or_else(|_| "127.0.0.1:9002".into())
        .parse()
        .expect("OMNINODE_HEALTH_ADDR deve ser um SocketAddr de loopback válido");

    let listen_addr: Multiaddr = if let Ok(raw) = std::env::var("OMNINODE_LISTEN_ADDR") {
        raw.parse()
            .expect("OMNINODE_LISTEN_ADDR deve ser um Multiaddr libp2p válido")
    } else if let Some(addr) = bind_addr {
        let multiaddr_str = match addr.ip() {
            std::net::IpAddr::V4(ip) => format!("/ip4/{ip}/tcp/{}", addr.port()),
            std::net::IpAddr::V6(ip) => format!("/ip6/{ip}/tcp/{}", addr.port()),
        };
        multiaddr_str
            .parse()
            .expect("OMNINODE_BIND_ADDR convertido deve ser um Multiaddr libp2p válido")
    } else {
        format!("/ip4/127.0.0.1/tcp/{port}")
            .parse()
            .expect("endereço padrão deve ser um Multiaddr libp2p válido")
    };

    let identity_path = PathBuf::from(
        std::env::var("OMNINODE_IDENTITY_KEY_PATH")
            .unwrap_or_else(|_| "./omninode-identity.key".into()),
    );
    let identity = match load_or_create_persistent_keypair(&identity_path) {
        Ok(kp) => kp,
        Err(err) => {
            tracing::error!(
                service = "omninode",
                path = %identity_path.display(),
                error = %err,
                "Falha ao carregar ou persistir identidade libp2p do OmniNode"
            );
            telemetry.shutdown().await;
            std::process::exit(1);
        }
    };

    let expected_reputation_root = match parse_expected_reputation_root() {
        Ok(root) => root,
        Err(err) => {
            tracing::error!(service = "omninode", error = %err, "Configuração de raiz de reputação inválida");
            eprintln!("Erro de configuração no OmniNode: {err}");
            telemetry.shutdown().await;
            std::process::exit(1);
        }
    };

    let admission_reload_secs = match parse_admission_reload_secs() {
        Ok(secs) => secs,
        Err(err) => {
            tracing::error!(service = "omninode", error = %err, "Intervalo de recarga de snapshot inválido");
            eprintln!("Erro de configuração no OmniNode: {err}");
            telemetry.shutdown().await;
            std::process::exit(1);
        }
    };

    let overlay_watchdog_secs = match parse_overlay_watchdog_secs() {
        Ok(secs) => secs,
        Err(err) => {
            tracing::error!(service = "omninode", error = %err, "Intervalo do watchdog de overlay inválido");
            eprintln!("Erro de configuração no OmniNode: {err}");
            telemetry.shutdown().await;
            std::process::exit(1);
        }
    };

    let require_admission_snapshot = match parse_require_admission_snapshot() {
        Ok(flag) => flag,
        Err(err) => {
            tracing::error!(service = "omninode", error = %err, "Flag OMNINODE_REQUIRE_ADMISSION_SNAPSHOT inválida");
            eprintln!("Erro de configuração no OmniNode: {err}");
            telemetry.shutdown().await;
            std::process::exit(1);
        }
    };

    let env_trusted_afir_keys = match parse_trusted_afir_keys_from_env() {
        Ok(keys) => keys,
        Err(err) => {
            tracing::error!(
                service = "omninode",
                error = %err,
                "Configuração OMNINODE_TRUSTED_AFIR_KEYS_HEX inválida (fail-closed)"
            );
            eprintln!("Erro de configuração no OmniNode: {err}");
            telemetry.shutdown().await;
            std::process::exit(1);
        }
    };

    let admission_snapshot_path = parse_optional_env_path("OMNINODE_ADMISSION_SNAPSHOT_PATH");
    let admission_policy = if let Some(ref snapshot_path) = admission_snapshot_path {
        match load_admission_snapshot_from_path(snapshot_path, expected_reputation_root) {
            Ok((config, snapshot)) => {
                let root_hex = snapshot
                    .reputation_snapshot
                    .reputation_state_root()
                    .to_hex();
                let captured_at = snapshot.captured_at_unix_secs;
                tracing::info!(
                    service = "omninode",
                    snapshot_path = %snapshot_path.display(),
                    reputation_state_root = %root_hex,
                    captured_at_unix_secs = captured_at,
                    reload_secs = admission_reload_secs,
                    require_admission_snapshot,
                    "Snapshot anti-Sybil de admissão carregado e validado com sucesso"
                );
                Arc::new(ReputationStakeAdmissionPolicy::with_snapshot(
                    config, snapshot,
                ))
            }
            Err(err) => {
                tracing::error!(
                    service = "omninode",
                    snapshot_path = %snapshot_path.display(),
                    error = %err,
                    "Falha ao carregar snapshot anti-Sybil na inicialização (fail-closed)"
                );
                eprintln!(
                    "Inicialização bloqueada (fail-closed): falha ao carregar snapshot anti-Sybil '{}': {err}",
                    snapshot_path.display()
                );
                telemetry.shutdown().await;
                std::process::exit(1);
            }
        }
    } else {
        tracing::warn!(
            service = "omninode",
            require_admission_snapshot,
            "OMNINODE_ADMISSION_SNAPSHOT_PATH não definido; política anti-Sybil iniciada em modo fail-closed (CompiledSnapshotState::Missing — todos os pares serão recusados)"
        );
        Arc::new(ReputationStakeAdmissionPolicy::empty(
            StakeAdmissionConfig::default(),
        ))
    };

    let router_config_path = parse_optional_env_path("OMNINODE_ROUTER_CONFIG_PATH");
    let (router, trusted_afir_keys_count) = if let Some(ref config_path) = router_config_path {
        match OmniNodeRouterConfig::from_file(config_path) {
            Ok(config) => {
                let replay_policy = config.replay_policy().clone();
                let (router, total_keys) = if env_trusted_afir_keys.is_empty() {
                    let count = config.trusted_afir_keys().len();
                    (config.into_router(), count)
                } else {
                    let mut combined_keys = config.trusted_afir_keys().to_vec();
                    for key in env_trusted_afir_keys {
                        if !combined_keys.contains(&key) {
                            combined_keys.push(key);
                        }
                    }
                    let count = combined_keys.len();
                    let router = SemanticInferenceRouter::new()
                        .with_trusted_afir_keys(combined_keys)
                        .with_replay_policy(replay_policy.clone());
                    (router, count)
                };
                tracing::info!(
                    service = "omninode",
                    router_config_path = %config_path.display(),
                    trusted_afir_keys_count = total_keys,
                    max_nonces_per_session = replay_policy.max_nonces_per_session,
                    max_sessions = replay_policy.max_sessions,
                    max_past_skew_secs = replay_policy.max_past_skew_secs,
                    max_future_skew_secs = replay_policy.max_future_skew_secs,
                    "Configuração do roteador de inferência carregada e validada com sucesso"
                );
                (router, total_keys)
            }
            Err(err) => {
                tracing::error!(
                    service = "omninode",
                    router_config_path = %config_path.display(),
                    error = %err,
                    "Falha ao carregar configuração do roteador na inicialização (fail-closed)"
                );
                eprintln!(
                    "Inicialização bloqueada (fail-closed): falha ao carregar configuração do roteador '{}': {err}",
                    config_path.display()
                );
                telemetry.shutdown().await;
                std::process::exit(1);
            }
        }
    } else {
        let count = env_trusted_afir_keys.len();
        if count == 0 {
            tracing::warn!(
                service = "omninode",
                "OMNINODE_ROUTER_CONFIG_PATH e OMNINODE_TRUSTED_AFIR_KEYS_HEX não definidos; roteador iniciado em modo fail-closed sem chaves AFiR confiáveis e com ReplayPolicy::default()"
            );
        } else {
            tracing::info!(
                service = "omninode",
                trusted_afir_keys_count = count,
                "Chaves AFiR confiáveis carregadas via OMNINODE_TRUSTED_AFIR_KEYS_HEX com ReplayPolicy::default()"
            );
        }
        let router = SemanticInferenceRouter::new()
            .with_trusted_afir_keys(env_trusted_afir_keys)
            .with_replay_policy(ReplayPolicy::default());
        (router, count)
    };

    let router = match restore_router_from_storage(router, &storage) {
        Ok(restored) => {
            let (restored_root, restored_len) = restored.chain_snapshot();
            if restored_len > 0 {
                tracing::info!(
                    service = "omninode",
                    storage_path = ?storage_path,
                    restored_chain_len = restored_len,
                    restored_inference_root = %restored_root.to_hex(),
                    "Estado persistido de InferenceChain e AfirReplayGuard restaurado do SQLite WAL"
                );
            }
            restored
        }
        Err(err) => {
            tracing::error!(
                service = "omninode",
                storage_path = ?storage_path,
                error = %err,
                "Falha ao restaurar estado persistido do roteador no startup (fail-closed)"
            );
            eprintln!(
                "Inicialização bloqueada (fail-closed): falha ao restaurar estado do roteador do SQLite WAL: {err}"
            );
            telemetry.shutdown().await;
            std::process::exit(1);
        }
    };

    let webtransport_addr: Option<SocketAddr> = std::env::var("OMNINODE_WEBTRANSPORT_ADDR")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .map(|v| {
            v.parse()
                .expect("OMNINODE_WEBTRANSPORT_ADDR deve ser um SocketAddr UDP válido")
        });

    let p4_distributed_config = match P4DistributedConfig::from_env() {
        Ok(cfg) => cfg,
        Err(err) => {
            tracing::error!(
                service = "omninode",
                error = %err,
                "Configuração P4 distribuída (Kubo/Lotus) inválida na inicialização (fail-closed)"
            );
            eprintln!("Erro de configuração P4 distribuída no OmniNode (fail-closed): {err}");
            telemetry.shutdown().await;
            std::process::exit(1);
        }
    };
    let distributed_p4_backend = match KuboLotusP4Backend::from_config(&p4_distributed_config) {
        Ok(backend) => backend,
        Err(err) => {
            tracing::error!(
                service = "omninode",
                error = %err,
                "Falha fail-closed ao inicializar backend P4 distribuído (Kubo/Lotus)"
            );
            eprintln!(
                "Inicialização bloqueada (fail-closed): falha ao inicializar backend P4 distribuído (Kubo/Lotus): {err}"
            );
            telemetry.shutdown().await;
            std::process::exit(1);
        }
    };

    let admission_policy_trait: Arc<dyn PeerAdmissionPolicy> = admission_policy.clone();
    let server = if cli_flags.allow_insecure_no_kya_handshake {
        tracing::warn!(
            service = "omninode",
            kya_handshake_required = false,
            "Verificação de handshake P0 KYA/BSL desabilitada explicitamente via --allow-insecure-no-kya-handshake (opt-out de desenvolvimento auditável; sinalizado em /healthz)"
        );
        OmniNodeServer::with_router(
            storage,
            listen_addr.clone(),
            identity,
            router,
            admission_policy_trait,
        )
        .with_insecure_no_kya_handshake()
    } else {
        let kya_policy = match KyaHandshakePolicy::from_env() {
            Ok(policy) => policy,
            Err(err) => {
                let msg = format!(
                    "FAIL_CLOSED: política de handshake P0 KYA/BSL obrigatória ausente ou inválida: {err}. Defina OMNINODE_KYA_TRUSTED_PRINCIPALS ou use --allow-insecure-no-kya-handshake apenas fora de produção."
                );
                tracing::error!(service = "omninode", error = %err, "{msg}");
                eprintln!("{msg}");
                telemetry.shutdown().await;
                std::process::exit(1);
            }
        };
        tracing::info!(
            service = "omninode",
            kya_handshake_required = true,
            trusted_principals_count = kya_policy.trusted_principals.len(),
            trusted_status_issuers_count = kya_policy.trusted_status_issuers.len(),
            expected_audience = %kya_policy.expected_audience,
            required_action = %kya_policy.required_action,
            minimum_status_sequence = kya_policy.minimum_status_sequence,
            max_status_age_seconds = kya_policy.max_status_age_seconds,
            max_handshake_age_seconds = kya_policy.max_handshake_age_seconds,
            require_suspension_check = kya_policy.require_suspension_check,
            "Verificador fail-closed KyaStatusAdmissionVerifier acoplado por padrão ao OmniNodeServer"
        );
        let verifier: Arc<dyn PeerAdmissionVerifier> =
            Arc::new(KyaStatusAdmissionVerifier::new(kya_policy));
        OmniNodeServer::with_kya_handshake_verifier(
            storage,
            listen_addr.clone(),
            identity,
            router,
            admission_policy_trait,
            verifier,
        )
    }
    .with_webtransport_addr(webtransport_addr);
    let server = if let Some(backend) = distributed_p4_backend {
        tracing::info!(
            service = "omninode",
            p4_ipfs_kubo_configured = true,
            p4_filecoin_lotus_configured = p4_distributed_config.is_lotus_enabled(),
            "Backend P4 distribuído (IPFS Kubo + verificador Filecoin Lotus) acoplado ao OmniNodeServer"
        );
        server.with_distributed_p4_backend(Arc::new(backend))
    } else {
        server
    };
    let server = if let Some(sidecar_socket) =
        parse_optional_env_path("OMNINODE_GOVERNANCE_SIDECAR_SOCKET")
    {
        tracing::info!(
            service = "omninode",
            governance_sidecar_socket = %sidecar_socket.display(),
            "Cliente IPC do governance-sidecar conectado ao OmniNodeServer para protocolo de jobs"
        );
        server.with_governance_sidecar_socket(sidecar_socket)
    } else {
        server
    };
    #[cfg(feature = "risc0-prover")]
    let server = match omninode_service::zk_prover::InferenceProofDispatcher::try_from_env() {
        Ok(Some(dispatcher)) => {
            tracing::info!(
                service = "omninode",
                image_id = %hex::encode(dispatcher.image_id()),
                chain_id = dispatcher.chain_id(),
                verifying_contract = %format!("0x{}", hex::encode(dispatcher.verifying_contract())),
                queue_capacity = dispatcher.queue_capacity(),
                "Despachante RISC Zero 3.1.0 Groth16 de inferência conectado ao OmniNodeServer"
            );
            server.with_inference_proof_dispatcher(Some(Arc::new(dispatcher)))
        }
        Ok(None) => server,
        Err(err) => {
            tracing::error!(
                service = "omninode",
                error = %err,
                "Falha fail-closed ao inicializar despachante RISC Zero Groth16 no omninode"
            );
            eprintln!("Erro de configuração RISC Zero no OmniNode: {err}");
            telemetry.shutdown().await;
            std::process::exit(1);
        }
    };
    let privacy_policy = match PrivacyOverlayPolicy::from_env() {
        Ok(policy) => policy,
        Err(err) => {
            tracing::error!(
                service = "omninode",
                error = %err,
                "Configuração de overlay de privacidade inválida na inicialização (fail-closed)"
            );
            eprintln!("Erro de configuração de privacidade no OmniNode (fail-closed): {err}");
            telemetry.shutdown().await;
            std::process::exit(1);
        }
    };
    let overlay_probe: Arc<dyn OverlayProbe> = Arc::new(SidecarOverlayProbe::default());
    if privacy_policy.mode != PrivacyMode::Standard {
        match overlay_probe.probe(&privacy_policy).await {
            Ok(overlay_health) => {
                tracing::info!(
                    service = "omninode",
                    privacy_mode = %privacy_policy.mode,
                    tor_reachable = ?overlay_health.tor_reachable,
                    wireguard_up = ?overlay_health.wireguard_up,
                    clearnet_blocked = overlay_health.clearnet_blocked,
                    "Sonda fail-closed de overlay de privacidade aprovada na inicialização (Domínio B)"
                );
            }
            Err(err) => {
                tracing::error!(
                    service = "omninode",
                    privacy_mode = %privacy_policy.mode,
                    error = %err,
                    "Inicialização bloqueada (fail-closed): túnel de privacidade Tor/WireGuard indisponível"
                );
                eprintln!(
                    "Inicialização bloqueada (fail-closed): overlay de privacidade '{}' indisponível: {err}",
                    privacy_policy.mode
                );
                telemetry.shutdown().await;
                std::process::exit(1);
            }
        }
    }

    let server = server.with_privacy_overlay(privacy_policy.clone(), overlay_probe.clone());

    let health = OmniNodeHealthMonitor::with_admission_and_privacy_overlay(
        &server,
        Arc::clone(&admission_policy),
        require_admission_snapshot,
        privacy_policy.clone(),
        Arc::clone(&overlay_probe),
    );

    let reloader_task = admission_snapshot_path.as_ref().map(|snapshot_path| {
        let (cancel_tx, mut cancel_rx) = tokio::sync::oneshot::channel::<()>();
        let policy = Arc::clone(&admission_policy);
        let path = snapshot_path.clone();
        let handle = tokio::spawn(async move {
            let mut ticker = tokio::time::interval(Duration::from_secs(admission_reload_secs));
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            // Consome o tick imediato inicial; o snapshot já foi carregado no startup.
            ticker.tick().await;
            loop {
                tokio::select! {
                    _ = &mut cancel_rx => {
                        tracing::info!(
                            service = "omninode",
                            snapshot_path = %path.display(),
                            "Reloader periódico de snapshot anti-Sybil encerrado com segurança"
                        );
                        break;
                    }
                    _ = ticker.tick() => {
                        let path_for_io = path.clone();
                        let load_res = tokio::task::spawn_blocking(move || {
                            load_admission_snapshot_from_path(&path_for_io, expected_reputation_root)
                        })
                        .await;
                        match load_res {
                            Ok(Ok((cfg, snap))) => {
                                let root_hex = snap.reputation_snapshot.reputation_state_root().to_hex();
                                let captured_at = snap.captured_at_unix_secs;
                                match policy.update_snapshot_with_config(cfg, Some(snap)) {
                                    Ok(()) => {
                                        tracing::info!(
                                            service = "omninode",
                                            snapshot_path = %path.display(),
                                            reputation_state_root = %root_hex,
                                            captured_at_unix_secs = captured_at,
                                            "Snapshot anti-Sybil de admissão recarregado em runtime"
                                        );
                                    }
                                    Err(err) => {
                                        tracing::error!(
                                            service = "omninode",
                                            snapshot_path = %path.display(),
                                            error = %err,
                                            "Falha ao compilar snapshot anti-Sybil recarregado; política degradada para InvalidStateRoot"
                                        );
                                    }
                                }
                            }
                            Ok(Err(err)) => {
                                policy.mark_invalid_state_root();
                                tracing::error!(
                                    service = "omninode",
                                    snapshot_path = %path.display(),
                                    error = %err,
                                    "Falha ao recarregar snapshot anti-Sybil; política degradada para InvalidStateRoot (fail-closed)"
                                );
                            }
                            Err(join_err) => {
                                policy.mark_invalid_state_root();
                                tracing::error!(
                                    service = "omninode",
                                    snapshot_path = %path.display(),
                                    error = %join_err,
                                    "Erro interno na tarefa de recarga de snapshot anti-Sybil; política degradada para InvalidStateRoot"
                                );
                            }
                        }
                    }
                }
            }
        });
        (cancel_tx, handle)
    });

    let (overlay_shutdown_rx, overlay_watchdog_task) = match spawn_overlay_watchdog(
        privacy_policy.clone(),
        Arc::clone(&overlay_probe),
        Duration::from_secs(overlay_watchdog_secs),
    ) {
        Some(watchdog) => {
            tracing::info!(
                service = "omninode",
                privacy_mode = %privacy_policy.mode,
                watchdog_secs = overlay_watchdog_secs,
                "Watchdog periódico fail-closed de overlay de privacidade iniciado"
            );
            (
                Some(watchdog.shutdown_rx),
                Some((watchdog.cancel_tx, watchdog.handle)),
            )
        }
        None => (None, None),
    };

    let health_task = match spawn_loopback_health_server_for_monitor(health_addr, &health).await {
        Ok((addr, handle)) => {
            tracing::info!(
                service = "omninode",
                health_addr = %addr,
                "Sondas HTTP e métricas do OmniNode escutando em /healthz, /readyz e /metrics"
            );
            handle
        }
        Err(err) => {
            if let Some((cancel_tx, handle)) = overlay_watchdog_task {
                let _ = cancel_tx.send(());
                let _ = tokio::time::timeout(Duration::from_secs(2), handle).await;
            }
            if let Some((cancel_tx, handle)) = reloader_task {
                let _ = cancel_tx.send(());
                let _ = tokio::time::timeout(Duration::from_secs(2), handle).await;
            }
            tracing::error!(
                service = "omninode",
                health_addr = %health_addr,
                error = %err,
                "Erro ao iniciar servidor de saúde e métricas do OmniNode"
            );
            telemetry.shutdown().await;
            std::process::exit(1);
        }
    };

    let browser_ws_addr: Option<SocketAddr> = std::env::var("OMNINODE_BROWSER_WS_ADDR")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .map(|v| {
            v.parse()
                .expect("OMNINODE_BROWSER_WS_ADDR deve ser um SocketAddr válido")
        });

    let browser_ws_task = if let Some(ws_addr) = browser_ws_addr {
        match server.spawn_browser_handshake_ws_server(ws_addr).await {
            Ok((bound_ws_addr, shutdown_tx, handle)) => {
                tracing::info!(
                    service = "omninode",
                    browser_ws_addr = %bound_ws_addr,
                    peer_id = %server.peer_id(),
                    path = omninode_service::server::BROWSER_HANDSHAKE_PATH,
                    "Servidor WebSocket de handshake Ed25519 do Browser Node ativo"
                );
                println!(
                    "OMNINODE_BROWSER_WS_READY={} PEER_ID={}",
                    bound_ws_addr,
                    server.peer_id()
                );
                Some((shutdown_tx, handle))
            }
            Err(err) => {
                if let Some((cancel_tx, handle)) = overlay_watchdog_task {
                    let _ = cancel_tx.send(());
                    let _ = tokio::time::timeout(Duration::from_secs(2), handle).await;
                }
                if let Some((cancel_tx, handle)) = reloader_task {
                    let _ = cancel_tx.send(());
                    let _ = tokio::time::timeout(Duration::from_secs(2), handle).await;
                }
                health_task.abort();
                tracing::error!(
                    service = "omninode",
                    browser_ws_addr = %ws_addr,
                    error = %err,
                    "Erro ao iniciar servidor WebSocket de handshake do Browser Node"
                );
                telemetry.shutdown().await;
                std::process::exit(1);
            }
        }
    } else {
        None
    };

    tracing::info!(
        service = "omninode",
        peer_id = %server.peer_id(),
        listen_addr = %listen_addr,
        privacy_mode = %privacy_mode,
        p4_strict_aead = cli_flags.p4_storage_mode.is_strict_aead(),
        ipfs_pinning_enabled,
        p4_ipfs_kubo_configured = server.has_distributed_p4_backend(),
        p4_filecoin_lotus_configured = server.is_filecoin_lotus_configured(),
        kya_handshake_required = server.require_kya_handshake(),
        storage_path = ?storage_path,
        trusted_afir_keys = trusted_afir_keys_count,
        "Servidor OmniNode libp2p inicializado com identidade persistente"
    );

    let overlay_failure: Arc<std::sync::Mutex<Option<OverlayError>>> =
        Arc::new(std::sync::Mutex::new(None));
    let overlay_failure_for_signal = Arc::clone(&overlay_failure);
    let health_for_signal = health.clone();
    let shutdown_fut = async move {
        tokio::select! {
            _ = arkhe_telemetry::shutdown_signal() => {}
            overlay_res = async {
                match overlay_shutdown_rx {
                    Some(rx) => rx.await,
                    None => std::future::pending().await,
                }
            } => {
                health_for_signal.mark_unhealthy();
                let err = match overlay_res {
                    Ok(err) => err,
                    Err(_) => OverlayError::InvalidPolicy(
                        "watchdog periódico de overlay encerrado inesperadamente (fail-closed)"
                            .to_string(),
                    ),
                };
                tracing::error!(
                    service = "omninode",
                    error = %err,
                    "Watchdog de overlay acionou encerramento fail-closed do OmniNode após queda do sidecar"
                );
                if let Ok(mut guard) = overlay_failure_for_signal.lock() {
                    *guard = Some(err);
                }
            }
        }
    };

    let run_result = server.run_with_shutdown(&health, shutdown_fut).await;
    let watchdog_failed = overlay_failure
        .lock()
        .ok()
        .and_then(|mut guard| guard.take());
    let exit_code = match (run_result, watchdog_failed) {
        (Err(err), _) => {
            health.mark_unhealthy();
            tracing::error!(service = "omninode", error = %err, "Erro ao executar servidor OmniNode");
            1
        }
        (Ok(()), Some(err)) => {
            health.mark_unhealthy();
            eprintln!(
                "Encerramento fail-closed do OmniNode: overlay de privacidade indisponível após o boot: {err}"
            );
            1
        }
        (Ok(()), None) => {
            tracing::info!(
                service = "omninode",
                "Sinal de encerramento recebido; finalizando OmniNode com segurança"
            );
            0
        }
    };
    if let Some((ws_shutdown_tx, ws_handle)) = browser_ws_task {
        let _ = ws_shutdown_tx.send(());
        let _ = tokio::time::timeout(Duration::from_secs(2), ws_handle).await;
    }
    if let Some((cancel_tx, handle)) = overlay_watchdog_task {
        let _ = cancel_tx.send(());
        let _ = tokio::time::timeout(Duration::from_secs(2), handle).await;
    }
    if let Some((cancel_tx, handle)) = reloader_task {
        let _ = cancel_tx.send(());
        let _ = tokio::time::timeout(Duration::from_secs(2), handle).await;
    }
    health_task.abort();
    telemetry.shutdown().await;
    if exit_code != 0 {
        std::process::exit(exit_code);
    }
}
