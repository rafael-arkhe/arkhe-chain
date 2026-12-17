//! Módulo canônico de governança L4 hospedado em `arkhe-runtime`.
//!
//! Consolida as rotas HTTP do `l4-governance-gateway` (`/v1/trust-root`,
//! `/v2/rsi/ingest`, `/v3/rsi/ingest`) e os endpoints de avaliação do
//! `GovernanceEngine` (`governance-sidecar`) sob o servidor HTTP canônico
//! do `arkhe-runtime`, herdando:
//! - Custódia estrita de chaves `0600` (`key_custody.rs`) para Ed25519 e ML-DSA-65;
//! - Isolamento criptográfico entre chaves/tokens operacionais do runtime,
//!   trust roots do gateway L4 e chave de assinatura do `GovernanceEngine`;
//! - Diário transacional SQLite WAL compartilhado (`arkhe-governance-journal`);
//! - Observabilidade Prometheus (`/metrics`), sondas `/healthz`/`/readyz` e `SIGTERM`.

use crate::key_custody::{load_mldsa65_keypair_file, load_signing_key_file};
use arkhe_ann_spec::RsiVerificationPolicy;
use arkhe_crypto::GatewayTrustRoot;
use axum::extract::State;
use axum::http::{header, HeaderMap, StatusCode};
use axum::routing::{get, post};
use axum::{Json, Router};
use governance_sidecar::{
    dispatch_request, GovernanceConfig, GovernanceEngine, IpcRequest, IpcResponse,
};
use l4_governance_gateway::{
    ErrorResponse, GatewayError, IngestRsiRequest, IngestRsiResponse, IsolatedGatewayKeystore,
    L4GatewayService,
};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use subtle::ConstantTimeEq;
use thiserror::Error;
use tokio::sync::Mutex;

/// Erros de inicialização e operação da camada de governança L4 no `arkhe-runtime`.
#[derive(Debug, Error)]
pub enum L4GovernanceError {
    #[error("falha na custódia de chave {label}: {reason}")]
    KeyCustody { label: &'static str, reason: String },
    #[error("isolamento de trust root violado: {0}")]
    TrustRootIsolation(String),
    #[error("falha ao inicializar L4GatewayService: {0}")]
    GatewayInit(String),
    #[error("falha ao inicializar GovernanceEngine: {0}")]
    EngineInit(String),
    #[error("configuração L4 inválida: {0}")]
    InvalidConfig(String),
}

/// Configuração fail-closed para hospedar `L4GatewayService` e `GovernanceEngine` no `arkhe-runtime`.
///
/// Todas as chaves privadas são carregadas de arquivos locais `0600` via [`crate::key_custody`],
/// preservando isolamento criptográfico entre a identidade do gateway L4 e a chave do motor
/// de governança (e também em relação às chaves operacionais do runtime).
#[derive(Clone, Debug)]
pub struct L4GovernanceConfig {
    /// Identificador estável do gateway L4.
    pub gateway_id: String,
    /// Caminho do arquivo `0600` contendo a semente Ed25519 (64 hex chars) do gateway L4.
    pub gateway_ed25519_key_path: PathBuf,
    /// Caminho do arquivo `0600` contendo o par ML-DSA-65 em hex (`pk || sk`) do gateway L4.
    pub gateway_mldsa65_key_path: PathBuf,
    /// Token Bearer dedicado exclusivamente à ingestão RSI (`/v2/rsi/ingest`, `/v3/rsi/ingest`).
    pub gateway_bearer_token: String,
    /// Política de verificação de evidências RSI (chaves Nostr confiáveis etc.).
    pub rsi_policy: RsiVerificationPolicy,
    /// Caminho do diário SQLite WAL compartilhado (`arkhe-governance-journal`) / replay store.
    pub shared_journal_path: PathBuf,
    /// Caminho do arquivo `0600` contendo a semente Ed25519 do `GovernanceEngine` (distinta da chave do gateway).
    pub sidecar_signing_key_path: PathBuf,
    /// Token Bearer dedicado aos endpoints HTTP de avaliação do `GovernanceEngine`.
    pub governance_bearer_token: String,
    /// Validadores BFT confiáveis do `GovernanceEngine`.
    pub validators: HashMap<String, ed25519_dalek::VerifyingKey>,
    /// Operadores humanos confiáveis do `GovernanceEngine`.
    pub human_operators: HashMap<String, ed25519_dalek::VerifyingKey>,
    /// Número máximo de nós bizantinos tolerados (`f`).
    pub byzantine_nodes: usize,
    /// Limiar de quórum humano exigido para operações protegidas.
    pub human_quorum_threshold: usize,
    /// TTL (em segundos) dos leases de decisão emitidos pelo `GovernanceEngine`.
    pub lease_ttl_secs: u64,
    /// Caminho opcional do ledger de auditoria encadeado por hashes.
    pub ledger_path: Option<PathBuf>,
    /// Chaves públicas Ed25519 confiáveis para telemetria do `GovernanceEngine`.
    pub trusted_telemetry_pubkeys: Vec<[u8; 32]>,
    /// Socket Unix opcional para adaptador de compatibilidade IPC legado.
    pub legacy_ipc_socket_path: Option<PathBuf>,
}

/// Estado compartilhado das rotas de governança L4 montadas em `arkhe-runtime`.
pub struct L4GovernanceState {
    gateway_service: Arc<L4GatewayService<IsolatedGatewayKeystore>>,
    gateway_bearer_token: String,
    governance_engine: Arc<Mutex<GovernanceEngine>>,
    governance_bearer_token: String,
}

impl L4GovernanceState {
    /// Inicializa `L4GatewayService` e `GovernanceEngine` carregando todas as chaves
    /// via `key_custody.rs` (`0600` obrigatório) e validando o isolamento criptográfico.
    pub fn from_config(config: L4GovernanceConfig) -> Result<Self, L4GovernanceError> {
        if config.gateway_id.trim().is_empty() {
            return Err(L4GovernanceError::InvalidConfig(
                "gateway_id não pode ser vazio".into(),
            ));
        }

        let gateway_ed_key =
            load_signing_key_file(&config.gateway_ed25519_key_path, "l4-gateway-ed25519")
                .map_err(|reason| L4GovernanceError::KeyCustody {
                    label: "l4-gateway-ed25519",
                    reason,
                })?;

        let gateway_pqc_key =
            load_mldsa65_keypair_file(&config.gateway_mldsa65_key_path, "l4-gateway-mldsa65")
                .map_err(|reason| L4GovernanceError::KeyCustody {
                    label: "l4-gateway-mldsa65",
                    reason,
                })?;

        let sidecar_ed_key =
            load_signing_key_file(&config.sidecar_signing_key_path, "governance-engine-ed25519")
                .map_err(|reason| L4GovernanceError::KeyCustody {
                    label: "governance-engine-ed25519",
                    reason,
                })?;

        // Isolamento criptográfico: a chave do gateway L4 não pode reutilizar a chave do motor.
        if bool::from(gateway_ed_key.to_bytes().ct_eq(&sidecar_ed_key.to_bytes())) {
            return Err(L4GovernanceError::TrustRootIsolation(
                "a chave Ed25519 do gateway L4 deve ser distinta da chave do GovernanceEngine"
                    .into(),
            ));
        }

        if !config.gateway_bearer_token.is_empty()
            && !config.governance_bearer_token.is_empty()
            && config.gateway_bearer_token.len() == config.governance_bearer_token.len()
            && bool::from(
                config
                    .gateway_bearer_token
                    .as_bytes()
                    .ct_eq(config.governance_bearer_token.as_bytes()),
            )
        {
            return Err(L4GovernanceError::TrustRootIsolation(
                "o bearer token do gateway L4 deve ser distinto do token do GovernanceEngine"
                    .into(),
            ));
        }

        let keystore = IsolatedGatewayKeystore::from_isolated_keys(
            config.gateway_id.clone(),
            gateway_pqc_key,
            gateway_ed_key,
        );
        let trust_root = l4_governance_gateway::GatewayKeyProvider::trust_root(&keystore);

        let gateway_service = Arc::new(
            L4GatewayService::new(keystore, config.rsi_policy, &config.shared_journal_path)
                .map_err(|e| L4GovernanceError::GatewayInit(e.to_string()))?,
        );

        let gateway_policy = arkhe_crypto::GatewayTrustPolicy {
            trusted_gateways: vec![trust_root],
            required_quorum: 1,
        };

        let engine = GovernanceEngine::new(GovernanceConfig {
            sidecar_signing_key: sidecar_ed_key,
            validators: config.validators,
            byzantine_nodes: config.byzantine_nodes,
            human_operators: config.human_operators,
            human_quorum_threshold: config.human_quorum_threshold,
            lease_ttl_secs: config.lease_ttl_secs,
            ledger_path: config.ledger_path,
            replay_journal_path: Some(config.shared_journal_path),
            trusted_telemetry_pubkeys: config.trusted_telemetry_pubkeys,
            policy_manifest: None,
            gateway_policy,
        })
        .map_err(|e| L4GovernanceError::EngineInit(e.to_string()))?;

        Ok(Self {
            gateway_service,
            gateway_bearer_token: config.gateway_bearer_token,
            governance_engine: Arc::new(Mutex::new(engine)),
            governance_bearer_token: config.governance_bearer_token,
        })
    }

    /// Retorna o trust root híbrido (ML-DSA-65 + Ed25519) persistente do gateway L4.
    pub fn trust_root(&self) -> GatewayTrustRoot {
        self.gateway_service.trust_root()
    }

    /// Retorna referência ao [`L4GatewayService`] hospedado.
    pub fn gateway_service(&self) -> &Arc<L4GatewayService<IsolatedGatewayKeystore>> {
        &self.gateway_service
    }

    /// Retorna referência ao [`GovernanceEngine`] protegido por mutex assíncrono.
    pub fn governance_engine(&self) -> Arc<Mutex<GovernanceEngine>> {
        Arc::clone(&self.governance_engine)
    }

    /// Verifica prontidão combinada do keystore e do diário de repetição do gateway L4.
    pub fn is_ready(&self) -> bool {
        self.gateway_service.check_readiness().is_ok()
    }
}

fn verify_bearer_token(headers: &HeaderMap, expected_token: &str) -> bool {
    if expected_token.is_empty() {
        return false;
    }
    let Some(raw) = headers.get(header::AUTHORIZATION) else {
        return false;
    };
    let Ok(header_str) = raw.to_str() else {
        return false;
    };
    let Some(provided) = header_str.strip_prefix("Bearer ") else {
        return false;
    };
    provided.len() == expected_token.len()
        && bool::from(provided.as_bytes().ct_eq(expected_token.as_bytes()))
}

/// Monta o sub-roteador Axum com as rotas L4 Gateway e `GovernanceEngine`
/// (`/v1/trust-root`, `/v2/rsi/ingest`, `/v3/rsi/ingest`,
/// `/v1/governance/health` e `/v1/governance/evaluate`).
pub fn router(state: Arc<L4GovernanceState>) -> Router {
    Router::new()
        .route("/v1/trust-root", get(trust_root_handler))
        .route("/v2/rsi/ingest", post(ingest_handler))
        .route("/v3/rsi/ingest", post(ingest_handler))
        .route("/v1/governance/health", get(governance_health_handler))
        .route("/v1/governance/evaluate", post(governance_evaluate_handler))
        .with_state(state)
}

async fn trust_root_handler(State(state): State<Arc<L4GovernanceState>>) -> Json<GatewayTrustRoot> {
    Json(state.gateway_service.trust_root())
}

async fn ingest_handler(
    State(state): State<Arc<L4GovernanceState>>,
    headers: HeaderMap,
    Json(payload): Json<IngestRsiRequest>,
) -> Result<Json<IngestRsiResponse>, (StatusCode, Json<ErrorResponse>)> {
    if !verify_bearer_token(&headers, &state.gateway_bearer_token) {
        return Err((
            StatusCode::UNAUTHORIZED,
            Json(ErrorResponse {
                error: "token de autenticação do gateway L4 ausente ou inválido".to_string(),
            }),
        ));
    }

    match state.gateway_service.ingest_and_certify(payload) {
        Ok(resp) => Ok(Json(resp)),
        Err(err) => {
            let status = match &err {
                GatewayError::Evidence(arkhe_ann_spec::RsiEvidenceError::UnsignedOrUnboundTelemetry(
                    msg,
                )) if msg.contains("untrusted") || msg.contains("empty_trusted_pubkeys") => {
                    StatusCode::FORBIDDEN
                }
                GatewayError::Evidence(
                    arkhe_ann_spec::RsiEvidenceError::UnsignedOrUnboundTelemetry(_),
                ) => StatusCode::UNPROCESSABLE_ENTITY,
                GatewayError::Replay(_) => StatusCode::CONFLICT,
                GatewayError::InvalidRequest(_) => StatusCode::BAD_REQUEST,
                GatewayError::Evidence(_) => StatusCode::UNPROCESSABLE_ENTITY,
                GatewayError::Crypto(_) | GatewayError::LockPoisoned => {
                    StatusCode::INTERNAL_SERVER_ERROR
                }
            };
            Err((
                status,
                Json(ErrorResponse {
                    error: err.to_string(),
                }),
            ))
        }
    }
}

async fn governance_health_handler(
    State(state): State<Arc<L4GovernanceState>>,
) -> Json<IpcResponse> {
    Json(dispatch_request(&state.governance_engine, IpcRequest::Health).await)
}

async fn governance_evaluate_handler(
    State(state): State<Arc<L4GovernanceState>>,
    headers: HeaderMap,
    Json(request): Json<IpcRequest>,
) -> Result<Json<IpcResponse>, (StatusCode, Json<ErrorResponse>)> {
    if !verify_bearer_token(&headers, &state.governance_bearer_token) {
        return Err((
            StatusCode::UNAUTHORIZED,
            Json(ErrorResponse {
                error: "token de autenticação de governança ausente ou inválido".to_string(),
            }),
        ));
    }
    Ok(Json(
        dispatch_request(&state.governance_engine, request).await,
    ))
}

/// Constrói opcionalmente a camada de governança L4 a partir de variáveis de ambiente
/// (`ARKHE_L4_GATEWAY_ED25519_KEY_PATH`, `ARKHE_L4_GATEWAY_MLDSA65_KEY_PATH`,
/// `ARKHE_L4_SIDECAR_SIGNING_KEY_PATH`, `ARKHE_L4_JOURNAL_PATH`,
/// `ARKHE_L4_GATEWAY_BEARER_TOKEN`, `ARKHE_L4_GOVERNANCE_BEARER_TOKEN`).
///
/// Retorna `Ok(None)` quando nenhuma variável de chave L4 estiver definida.
/// Falha fechada (`Err`) quando parcialmente configurado ou quando qualquer arquivo de chave
/// não cumprir permissão estrita `0600` ou violar o isolamento em relação ao `runtime_api_token`.
pub fn build_router_from_env(
    runtime_api_token: &str,
) -> Result<Option<(Arc<L4GovernanceState>, Router)>, L4GovernanceError> {
    let gw_ed_path = std::env::var("ARKHE_L4_GATEWAY_ED25519_KEY_PATH").ok();
    let gw_pqc_path = std::env::var("ARKHE_L4_GATEWAY_MLDSA65_KEY_PATH").ok();
    let sidecar_key_path = std::env::var("ARKHE_L4_SIDECAR_SIGNING_KEY_PATH").ok();

    if gw_ed_path.is_none() && gw_pqc_path.is_none() && sidecar_key_path.is_none() {
        return Ok(None);
    }

    let gateway_ed25519_key_path = PathBuf::from(gw_ed_path.ok_or_else(|| {
        L4GovernanceError::InvalidConfig("ARKHE_L4_GATEWAY_ED25519_KEY_PATH obrigatório".into())
    })?);
    let gateway_mldsa65_key_path = PathBuf::from(gw_pqc_path.ok_or_else(|| {
        L4GovernanceError::InvalidConfig("ARKHE_L4_GATEWAY_MLDSA65_KEY_PATH obrigatório".into())
    })?);
    let sidecar_signing_key_path = PathBuf::from(sidecar_key_path.ok_or_else(|| {
        L4GovernanceError::InvalidConfig("ARKHE_L4_SIDECAR_SIGNING_KEY_PATH obrigatório".into())
    })?);

    let gateway_bearer_token =
        std::env::var("ARKHE_L4_GATEWAY_BEARER_TOKEN").unwrap_or_default();
    let governance_bearer_token =
        std::env::var("ARKHE_L4_GOVERNANCE_BEARER_TOKEN").unwrap_or_default();

    if !gateway_bearer_token.is_empty()
        && gateway_bearer_token.len() == runtime_api_token.len()
        && bool::from(
            gateway_bearer_token
                .as_bytes()
                .ct_eq(runtime_api_token.as_bytes()),
        )
    {
        return Err(L4GovernanceError::TrustRootIsolation(
            "ARKHE_L4_GATEWAY_BEARER_TOKEN deve ser distinto de ARKHE_API_TOKEN".into(),
        ));
    }

    let gateway_id = std::env::var("ARKHE_L4_GATEWAY_ID")
        .unwrap_or_else(|_| "arkhe-runtime-l4-gateway".to_string());
    let shared_journal_path = PathBuf::from(
        std::env::var("ARKHE_L4_JOURNAL_PATH")
            .unwrap_or_else(|_| "/var/lib/arkhe/l4_governance_journal.sqlite".to_string()),
    );
    let trusted_pubkeys: Vec<String> = std::env::var("ARKHE_TRUSTED_NOSTR_PUBKEYS")
        .unwrap_or_default()
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string)
        .collect();
    let ledger_path = std::env::var("ARKHE_L4_LEDGER_PATH")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .map(PathBuf::from);
    let legacy_ipc_socket_path = std::env::var("ARKHE_GOVERNANCE_IPC_SOCKET")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .map(PathBuf::from);

    let state = Arc::new(L4GovernanceState::from_config(L4GovernanceConfig {
        gateway_id,
        gateway_ed25519_key_path,
        gateway_mldsa65_key_path,
        gateway_bearer_token,
        rsi_policy: RsiVerificationPolicy::with_training_defaults(trusted_pubkeys),
        shared_journal_path,
        sidecar_signing_key_path,
        governance_bearer_token,
        validators: HashMap::new(),
        human_operators: HashMap::new(),
        byzantine_nodes: 0,
        human_quorum_threshold: 1,
        lease_ttl_secs: 60,
        ledger_path,
        trusted_telemetry_pubkeys: Vec::new(),
        legacy_ipc_socket_path,
    })?);

    let sub_router = router(Arc::clone(&state));
    Ok(Some((state, sub_router)))
}

/// Auxiliar para escrever um arquivo de chave hex com permissão `0600` (útil em provisionamento e testes).
pub fn write_0600_hex_key_file(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)?;
        }
    }
    std::fs::write(path, hex::encode(bytes))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
    }
    Ok(())
}
