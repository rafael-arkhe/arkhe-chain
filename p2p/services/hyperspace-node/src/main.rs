use arkhe_p2p_guard::AfirReplayPolicy;
use ed25519_dalek::SigningKey;
use hyperspace_node_service::bootstrap::{
    CommitteeManifest, HyperspaceBootstrapConfig, BOOTSTRAP_CONFIG_PATH_ENV, COMMITTEE_PATH_ENV,
};
use hyperspace_node_service::consensus::{MysticetiConsensusEngine, SqliteConsensusStateStore};
use hyperspace_node_service::health::{spawn_loopback_health_server, HyperspaceHealthMonitor};
use hyperspace_node_service::keystore::{
    default_transport_key_path, default_validator_key_path, EnvTransportKeyProvider,
    EnvValidatorKeyProvider, FileTransportKeyProvider, FileValidatorKeyProvider,
    TransportKeyProvider, ValidatorKeyProvider, TRANSPORT_KEY_HEX_ENV, TRANSPORT_KEY_PATH_ENV,
    VALIDATOR_KEY_HEX_ENV, VALIDATOR_KEY_PATH_ENV,
};
use rand::rngs::OsRng;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;

fn parse_allow_volatile_flag() -> Result<bool, String> {
    let mut allow_volatile = false;
    for arg in std::env::args().skip(1) {
        match arg.as_str() {
            "--allow-volatile-state" => allow_volatile = true,
            other => return Err(format!("argumento desconhecido: {other}")),
        }
    }
    Ok(allow_volatile)
}

#[tokio::main]
async fn main() {
    let telemetry = arkhe_telemetry::init("hyperspace-node", "info,hyperspace_node_service=info")
        .await
        .expect("falha ao inicializar telemetria do Hyperspace Node");

    let allow_volatile = match parse_allow_volatile_flag() {
        Ok(flag) => flag,
        Err(err) => {
            tracing::error!(service = "hyperspace-node", error = %err, "Argumento CLI inválido");
            eprintln!("Erro de CLI no Hyperspace Node: {err}");
            telemetry.shutdown().await;
            std::process::exit(2);
        }
    };

    let node_id =
        std::env::var("HYPERSPACE_NODE_ID").unwrap_or_else(|_| "node_hyperspace_1".into());
    let bind_addr: SocketAddr = std::env::var("HYPERSPACE_BIND_ADDR")
        .unwrap_or_else(|_| "127.0.0.1:9100".into())
        .parse()
        .expect("HYPERSPACE_BIND_ADDR deve ser um SocketAddr válido");
    let health_addr: SocketAddr = std::env::var("HYPERSPACE_HEALTH_ADDR")
        .unwrap_or_else(|_| "127.0.0.1:9101".into())
        .parse()
        .expect("HYPERSPACE_HEALTH_ADDR deve ser um SocketAddr válido");
    let state_path: Option<PathBuf> = std::env::var("HYPERSPACE_STATE_PATH")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .map(PathBuf::from);
    let bootstrap_config_path: Option<PathBuf> = std::env::var(BOOTSTRAP_CONFIG_PATH_ENV)
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .map(PathBuf::from);
    let committee_path: Option<PathBuf> = std::env::var(COMMITTEE_PATH_ENV)
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .map(PathBuf::from);

    let committee_validators = if let Some(ref path) = committee_path {
        match CommitteeManifest::from_file(path) {
            Ok(manifest) => {
                let validators = manifest.into_validators();
                tracing::info!(
                    service = "hyperspace-node",
                    committee_path = %path.display(),
                    validators = validators.len(),
                    "Manifesto de comitê Mysticeti carregado com sucesso"
                );
                Some(validators)
            }
            Err(err) => {
                tracing::error!(
                    service = "hyperspace-node",
                    committee_path = %path.display(),
                    error = %err,
                    "Falha fail-closed ao carregar manifesto de comitê Mysticeti"
                );
                eprintln!(
                    "Falha ao carregar manifesto de comitê Mysticeti '{}': {err}",
                    path.display()
                );
                telemetry.shutdown().await;
                std::process::exit(1);
            }
        }
    } else {
        None
    };

    let bootstrap_config: Option<(PathBuf, HyperspaceBootstrapConfig)> =
        if let Some(config_path) = bootstrap_config_path {
            match HyperspaceBootstrapConfig::from_file(&config_path) {
                Ok(cfg) => Some((config_path, cfg)),
                Err(err) => {
                    tracing::error!(
                        service = "hyperspace-node",
                        bootstrap_config_path = %config_path.display(),
                        error = %err,
                        "Falha fail-closed ao carregar manifesto de bootstrap P2P"
                    );
                    eprintln!(
                        "Falha ao carregar manifesto de bootstrap P2P '{}': {err}",
                        config_path.display()
                    );
                    telemetry.shutdown().await;
                    std::process::exit(1);
                }
            }
        } else {
            None
        };
    let bootstrap_validators = bootstrap_config
        .as_ref()
        .filter(|(_, cfg)| !cfg.validators.is_empty())
        .map(|(_, cfg)| cfg.validators.clone());

    let explicit_validators = match (committee_validators, bootstrap_validators) {
        (Some(committee), Some(bootstrap)) => {
            if committee != bootstrap {
                tracing::error!(
                    service = "hyperspace-node",
                    committee_validators = committee.len(),
                    bootstrap_validators = bootstrap.len(),
                    "Conflito fail-closed: HYPERSPACE_COMMITTEE_PATH e validators de HYPERSPACE_BOOTSTRAP_CONFIG_PATH divergem"
                );
                eprintln!(
                    "Conflito fail-closed: HYPERSPACE_COMMITTEE_PATH e o campo validators de HYPERSPACE_BOOTSTRAP_CONFIG_PATH divergem"
                );
                telemetry.shutdown().await;
                std::process::exit(1);
            }
            Some(committee)
        }
        (Some(committee), None) => Some(committee),
        (None, Some(bootstrap)) => Some(bootstrap),
        (None, None) => None,
    };

    let mut engine = if let Some(ref path) = state_path {
        let key_provider: Arc<dyn ValidatorKeyProvider> = if std::env::var(VALIDATOR_KEY_HEX_ENV)
            .ok()
            .is_some_and(|v| !v.trim().is_empty())
        {
            Arc::new(EnvValidatorKeyProvider::new(VALIDATOR_KEY_HEX_ENV))
        } else if let Some(key_path) = std::env::var(VALIDATOR_KEY_PATH_ENV)
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
        {
            Arc::new(FileValidatorKeyProvider::new(key_path))
        } else {
            Arc::new(FileValidatorKeyProvider::new(default_validator_key_path(
                path,
            )))
        };
        let transport_key_provider: Arc<dyn TransportKeyProvider> =
            if std::env::var(TRANSPORT_KEY_HEX_ENV)
                .ok()
                .is_some_and(|v| !v.trim().is_empty())
            {
                Arc::new(EnvTransportKeyProvider::new(TRANSPORT_KEY_HEX_ENV))
            } else if let Some(key_path) = std::env::var(TRANSPORT_KEY_PATH_ENV)
                .ok()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
            {
                Arc::new(FileTransportKeyProvider::new(key_path))
            } else {
                Arc::new(FileTransportKeyProvider::new(default_transport_key_path(
                    path,
                )))
            };
        match MysticetiConsensusEngine::open_with_key_providers_and_validators(
            node_id.clone(),
            path,
            key_provider,
            transport_key_provider,
            explicit_validators,
        ) {
            Ok(engine) => engine,
            Err(err) => {
                tracing::error!(
                    service = "hyperspace-node",
                    state_path = %path.display(),
                    error = %err,
                    "Falha ao abrir armazenamento SQLite WAL do motor de consenso"
                );
                eprintln!(
                    "Falha ao abrir armazenamento SQLite WAL do Hyperspace Node '{}': {err}",
                    path.display()
                );
                telemetry.shutdown().await;
                std::process::exit(1);
            }
        }
    } else if allow_volatile {
        tracing::warn!(
            service = "hyperspace-node",
            "Iniciando serviço Arkhe Hyperspace Node em modo volátil explícito (--allow-volatile-state); defina HYPERSPACE_STATE_PATH para persistência durável SQLite WAL"
        );
        if let Some(validators) = explicit_validators {
            let store = match SqliteConsensusStateStore::in_memory() {
                Ok(store) => Arc::new(store),
                Err(err) => {
                    tracing::error!(
                        service = "hyperspace-node",
                        error = %err,
                        "Falha ao inicializar SQLite em memória do motor de consenso"
                    );
                    eprintln!("Falha ao inicializar SQLite em memória do Hyperspace Node: {err}");
                    telemetry.shutdown().await;
                    std::process::exit(1);
                }
            };
            match MysticetiConsensusEngine::with_state_store(
                node_id.clone(),
                SigningKey::generate(&mut OsRng),
                AfirReplayPolicy::default(),
                Some(validators),
                store,
            ) {
                Ok(engine) => engine,
                Err(err) => {
                    tracing::error!(
                        service = "hyperspace-node",
                        error = %err,
                        "Falha fail-closed ao inicializar motor de consenso volátil com comitê explícito"
                    );
                    eprintln!(
                        "Falha ao inicializar Hyperspace Node volátil com comitê explícito: {err}"
                    );
                    telemetry.shutdown().await;
                    std::process::exit(1);
                }
            }
        } else {
            MysticetiConsensusEngine::new(node_id.clone())
        }
    } else {
        let msg = "Inicialização bloqueada (fail-closed): defina HYPERSPACE_STATE_PATH para persistência durável SQLite WAL ou passe --allow-volatile-state explicitamente para autorizar execução volátil.";
        tracing::error!(service = "hyperspace-node", "{msg}");
        eprintln!("{msg}");
        telemetry.shutdown().await;
        std::process::exit(1);
    };

    if let Some((ref config_path, ref cfg)) = bootstrap_config {
        if let Err(err) = engine.apply_bootstrap_config(cfg) {
            tracing::error!(
                service = "hyperspace-node",
                bootstrap_config_path = %config_path.display(),
                error = %err,
                "Falha fail-closed ao aplicar manifesto de bootstrap P2P"
            );
            eprintln!(
                "Falha ao aplicar manifesto de bootstrap P2P '{}': {err}",
                config_path.display()
            );
            telemetry.shutdown().await;
            std::process::exit(1);
        }
        tracing::info!(
            service = "hyperspace-node",
            bootstrap_config_path = %config_path.display(),
            peers = cfg.peers.len(),
            allowed_clients = cfg.allowed_clients.len(),
            trusted_afir_keys = cfg.trusted_afir_keys.len(),
            trusted_mmr_pqc_keys = cfg.trusted_mmr_pqc_keys.len(),
            trusted_mmr_ed25519_keys = cfg.trusted_mmr_ed25519_keys.len(),
            gateway_policy_configured = cfg.gateway_policy.is_some(),
            validators = cfg.validators.len(),
            "Manifesto de bootstrap P2P aplicado com sucesso"
        );
    } else {
        tracing::warn!(
            service = "hyperspace-node",
            env_var = BOOTSTRAP_CONFIG_PATH_ENV,
            "HYPERSPACE_BOOTSTRAP_CONFIG_PATH não definido; mantendo SubmitterAcl::empty() (fail-closed)"
        );
    }

    #[cfg(feature = "risc0-prover")]
    let engine = match hyperspace_node_service::zk_prover::SettlementProofDispatcher::try_from_env()
    {
        Ok(Some(dispatcher)) => {
            tracing::info!(
                service = "hyperspace-node",
                image_id = %hex::encode(dispatcher.image_id()),
                queue_capacity = dispatcher.queue_capacity(),
                "Despachante RISC Zero 3.1.0 Groth16 de liquidação conectado ao MysticetiConsensusEngine"
            );
            engine.with_settlement_proof_dispatcher(Some(Arc::new(dispatcher)))
        }
        Ok(None) => engine,
        Err(err) => {
            tracing::error!(
                service = "hyperspace-node",
                error = %err,
                "Falha fail-closed ao inicializar despachante RISC Zero Groth16 no hyperspace-node"
            );
            eprintln!("Erro de configuração RISC Zero no Hyperspace Node: {err}");
            telemetry.shutdown().await;
            std::process::exit(1);
        }
    };

    let health = HyperspaceHealthMonitor::new(&engine);
    let health_task = match spawn_loopback_health_server(health_addr, health.registry()).await {
        Ok((addr, handle)) => {
            tracing::info!(
                service = "hyperspace-node",
                health_addr = %addr,
                "Sondas HTTP e métricas do Hyperspace Node escutando em /healthz, /readyz e /metrics"
            );
            handle
        }
        Err(err) => {
            tracing::error!(
                service = "hyperspace-node",
                health_addr = %health_addr,
                error = %err,
                "Erro ao iniciar servidor de saúde e métricas do Hyperspace Node"
            );
            telemetry.shutdown().await;
            std::process::exit(1);
        }
    };

    tracing::info!(
        service = "hyperspace-node",
        node_id = %node_id,
        %bind_addr,
        state_path = ?state_path,
        "Motor de consenso Mysticeti DAG inicializado"
    );
    let exit_code = if let Err(err) = engine
        .start_with_health_and_shutdown(bind_addr, &health, arkhe_telemetry::shutdown_signal())
        .await
    {
        health.mark_unhealthy();
        tracing::error!(service = "hyperspace-node", error = %err, "Erro no Hyperspace Node");
        1
    } else {
        tracing::info!(
            service = "hyperspace-node",
            "Sinal de encerramento recebido; finalizando Hyperspace Node com segurança"
        );
        0
    };
    health_task.abort();
    telemetry.shutdown().await;
    if exit_code != 0 {
        std::process::exit(exit_code);
    }
}
