//! Módulo relayer embutido no `arkhe-safety-gateway`.
//!
//! Delega a consulta a `xclock-heartbeat-supervisor`, o envio de
//! `recordHeartbeat(uint64,uint64,bytes32)` para `SafetyPlane.sol` e a
//! codificação ABI ao crate canônico `arkhe-lease-distributor`, usando a
//! derivação SHA-256 canônica [`derive_evm_proof_hash`] de
//! `arkhe-safety-lease-core` (via `arkhe_kernel::safety_lease`). Qualquer
//! expiração de TTL, veto on-chain ou falha de comunicação dispara
//! `trigger_e_stop` fail-closed em `arkhe-safety-daemon`.

use crate::daemon_client::SafetyDaemonClient;
pub use arkhe_federation_proto::MtlsServerResilienceConfig;
use arkhe_federation_proto::{
    apply_server_resilience, connect_mtls_channel, sign_quarantine_ack, sign_quarantine_order,
    validate_request_peer_identity, verify_coherence_report, verify_quarantine_ack,
    CoherenceReport, FederationQuarantineService, FederationQuarantineServiceClient,
    FederationQuarantineServiceServer, MtlsMaterials, NetworkQuarantineOrder, OodHoldState,
    QuarantineAck, DEFAULT_RPC_TIMEOUT, PROTOCOL_VERSION,
};
use arkhe_kernel::kill_switch_model::EStopState;
pub use arkhe_kernel::safety_lease::derive_evm_proof_hash;
pub use arkhe_lease_distributor::{
    encode_approve_recovery_action_calldata, encode_disarm_circuit_breaker_calldata,
    encode_place_proposal_hold_calldata, encode_record_heartbeat_calldata,
    encode_release_proposal_hold_calldata, solidity_selector, CosmWasmXClockObserver,
    DistributorError, EvmJsonRpcSafetyPlaneClient, EvmSafetyPlaneState,
    OnChainEnvelopeRecoveryProof, SafetyPlaneEvmClient, XClockHeartbeatState, XClockObserver,
    APPROVE_RECOVERY_ACTION_SIG, DISARM_CIRCUIT_BREAKER_SIG, PLACE_PROPOSAL_HOLD_SIG,
    RELEASE_PROPOSAL_HOLD_SIG,
};
use ed25519_dalek::{SigningKey, VerifyingKey};
use futures_util::stream::{self, StreamExt};
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// Limite padrão de concorrência por rodada de fan-out para hubs pares de quarentena.
pub const DEFAULT_MAX_CONCURRENT_PEERS: usize = 8;

const METRIC_RELAYER_ESTOP_IPC_ERRORS_TOTAL: &str =
    "arkhe_safety_gateway_relayer_estop_ipc_errors_total";
const METRIC_RELAYER_QUARANTINE_ERRORS_TOTAL: &str =
    "arkhe_safety_gateway_relayer_quarantine_errors_total";
const METRIC_RELAYER_TICKS_TOTAL: &str = "arkhe_safety_gateway_relayer_ticks_total";

/// Resultado de um ciclo do relayer de heartbeat.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RelayerTickOutcome {
    Synced {
        juno_height: u64,
        ttl_secs: u64,
    },
    HeartbeatAlreadyCurrent {
        juno_height: u64,
    },
    EStopTriggered {
        reason: String,
    },
    /// O daemon retornou `ok = false` (por exemplo, `FAIL_CLOSED_ACTIVE_STOP_STALE_SAMPLE`),
    /// porém confirmou `safety_state != EStopState::Nominal`. O relayer preserva postura
    /// fail-closed (`readiness = false` e incremento das métricas de erro IPC).
    EStopLatchedDegraded {
        reason: String,
        safety_state: EStopState,
        code: String,
    },
    EStopFailed {
        reason: String,
        ipc_error: String,
    },
}

impl RelayerTickOutcome {
    /// Rótulo estável de baixa cardinalidade para métricas Prometheus (`outcome`).
    #[must_use]
    pub fn metric_label(&self) -> &'static str {
        match self {
            Self::Synced { .. } => "synced",
            Self::HeartbeatAlreadyCurrent { .. } => "already_current",
            Self::EStopTriggered { .. } => "estop_triggered",
            Self::EStopLatchedDegraded { .. } => "estop_latched_degraded",
            Self::EStopFailed { .. } => "estop_failed",
        }
    }
}

/// Configuração do relayer embutido no `arkhe-safety-gateway`.
#[derive(Debug, Clone)]
pub struct RelayerConfig {
    pub heartbeat_ttl_secs: u64,
    pub poll_interval: Duration,
}

impl Default for RelayerConfig {
    fn default() -> Self {
        Self {
            heartbeat_ttl_secs: 30,
            poll_interval: Duration::from_secs(5),
        }
    }
}

/// Peer regional hub endpoint implementing `FederationQuarantineService` over mTLS.
#[derive(Debug, Clone)]
pub struct QuarantinePeerEndpoint {
    pub hub_id: String,
    pub region_id: String,
    pub url: String,
    pub server_domain: String,
    pub verifying_key: VerifyingKey,
}

/// Configuration for propagating signed `NetworkQuarantineOrder`s across peer hubs.
#[derive(Debug, Clone)]
pub struct QuarantineMeshConfig {
    pub issuer_hub_id: String,
    pub region_id: String,
    pub signing_key: SigningKey,
    pub trusted_coherence_signers: Vec<VerifyingKey>,
    pub mtls: MtlsMaterials,
    pub peers: Vec<QuarantinePeerEndpoint>,
    pub quarantine_ttl_secs: i64,
    pub rpc_timeout: Duration,
    /// Limite fixo de peers consultados concorrentemente em `broadcast_network_quarantine`.
    pub max_concurrent_peers: usize,
}

/// Configuração de retry limitado e circuit-breaker por peer da malha de quarentena.
///
/// Reutiliza o mesmo contrato conceitual de `orchestration/arkhe-runtime/src/federation_pool.rs`:
/// após `failure_threshold` falhas consecutivas o circuito abre por `circuit_open_duration`
/// e transita para half-open ao término do cooldown.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PeerResilienceConfig {
    /// Número máximo de retentativas em `is_transport_error` após a tentativa inicial.
    pub max_retries: usize,
    /// Backoff base para retentativas exponenciais curtas.
    pub retry_base_backoff: Duration,
    /// Número de falhas consecutivas necessário para abrir o circuit-breaker do peer.
    pub failure_threshold: u32,
    /// Duração de abertura do circuit-breaker antes de permitir tentativa half-open.
    pub circuit_open_duration: Duration,
}

impl Default for PeerResilienceConfig {
    fn default() -> Self {
        Self {
            max_retries: 2,
            retry_base_backoff: Duration::from_millis(20),
            failure_threshold: 3,
            circuit_open_duration: Duration::from_secs(15),
        }
    }
}

#[derive(Debug, Clone, Default)]
struct PeerCircuitState {
    consecutive_failures: u32,
    open_until: Option<Instant>,
}

/// Pool assíncrono de canais Tonic mTLS reutilizáveis por hub par da malha de quarentena.
#[derive(Debug)]
pub struct PeerChannelPool {
    channels: tokio::sync::RwLock<HashMap<String, tonic::transport::Channel>>,
    circuits: tokio::sync::RwLock<HashMap<String, PeerCircuitState>>,
    mtls: MtlsMaterials,
    rpc_timeout: Duration,
    resilience: PeerResilienceConfig,
}

impl PeerChannelPool {
    /// Cria um novo pool de canais mTLS com os materiais TLS e timeout de RPC informados.
    #[must_use]
    pub fn new(mtls: MtlsMaterials, rpc_timeout: Duration) -> Self {
        Self::with_resilience(mtls, rpc_timeout, PeerResilienceConfig::default())
    }

    /// Cria um novo pool de canais mTLS com configuração explícita de retry e circuit-breaker.
    #[must_use]
    pub fn with_resilience(
        mtls: MtlsMaterials,
        rpc_timeout: Duration,
        mut resilience: PeerResilienceConfig,
    ) -> Self {
        resilience.failure_threshold = resilience.failure_threshold.max(1);
        Self {
            channels: tokio::sync::RwLock::new(HashMap::new()),
            circuits: tokio::sync::RwLock::new(HashMap::new()),
            mtls,
            rpc_timeout,
            resilience,
        }
    }

    /// Retorna a configuração ativa de retry e circuit-breaker do pool.
    #[must_use]
    pub fn resilience_config(&self) -> PeerResilienceConfig {
        self.resilience
    }

    /// Informa se o circuit-breaker do peer está atualmente aberto.
    pub async fn is_circuit_open(&self, peer: &QuarantinePeerEndpoint) -> bool {
        let key = Self::peer_key(peer);
        let now = Instant::now();
        let guard = self.circuits.read().await;
        guard
            .get(&key)
            .and_then(|st| st.open_until)
            .is_some_and(|until| now < until)
    }

    /// Registra uma chamada bem-sucedida ao peer, zerando falhas consecutivas e fechando o circuito.
    pub async fn record_success(&self, peer: &QuarantinePeerEndpoint) {
        let key = Self::peer_key(peer);
        let mut guard = self.circuits.write().await;
        let entry = guard.entry(key).or_default();
        entry.consecutive_failures = 0;
        entry.open_until = None;
    }

    /// Registra uma falha no peer e abre o circuit-breaker ao atingir `failure_threshold`.
    pub async fn record_failure(&self, peer: &QuarantinePeerEndpoint) {
        let key = Self::peer_key(peer);
        let now = Instant::now();
        let mut guard = self.circuits.write().await;
        let entry = guard.entry(key).or_default();
        entry.consecutive_failures = entry.consecutive_failures.saturating_add(1);
        if entry.consecutive_failures >= self.resilience.failure_threshold {
            entry.open_until = Some(now + self.resilience.circuit_open_duration);
        }
    }

    /// Retorna o número de falhas consecutivas registradas para o peer informado.
    pub async fn consecutive_failures(&self, peer: &QuarantinePeerEndpoint) -> u32 {
        let key = Self::peer_key(peer);
        let guard = self.circuits.read().await;
        guard.get(&key).map_or(0, |st| st.consecutive_failures)
    }

    fn peer_key(peer: &QuarantinePeerEndpoint) -> String {
        format!("{}|{}|{}", peer.hub_id, peer.url, peer.server_domain)
    }

    /// Obtém um canal mTLS em cache para o hub par informado ou estabelece uma nova conexão.
    pub async fn get_or_connect(
        &self,
        peer: &QuarantinePeerEndpoint,
    ) -> Result<tonic::transport::Channel, String> {
        let key = Self::peer_key(peer);
        {
            let guard = self.channels.read().await;
            if let Some(channel) = guard.get(&key) {
                return Ok(channel.clone());
            }
        }
        let channel =
            connect_mtls_channel(&peer.url, &peer.server_domain, &self.mtls, self.rpc_timeout)
                .await
                .map_err(|err| format!("peer {} mTLS connect failed: {err}", peer.hub_id))?;
        let mut guard = self.channels.write().await;
        Ok(guard.entry(key).or_insert(channel).clone())
    }

    /// Invalida o canal em cache para o hub par informado após falha de transporte ou timeout.
    pub async fn invalidate(&self, peer: &QuarantinePeerEndpoint) {
        let key = Self::peer_key(peer);
        let mut guard = self.channels.write().await;
        guard.remove(&key);
    }
}

/// Argumentos de ambiente/CLI para construir [`QuarantineMeshConfig`] em modo fail-closed.
#[derive(Debug, Clone, Default)]
pub struct QuarantineMeshEnvArgs {
    pub issuer_hub_id: Option<String>,
    pub region_id: Option<String>,
    pub peers_raw: Option<String>,
    pub trusted_coherence_keys_hex: Option<String>,
    pub mtls_ca_cert_path: Option<std::path::PathBuf>,
    pub mtls_cert_path: Option<std::path::PathBuf>,
    pub mtls_key_path: Option<std::path::PathBuf>,
    pub quarantine_ttl_secs: Option<i64>,
    pub rpc_timeout_ms: Option<u64>,
    pub max_concurrent_peers: Option<usize>,
}

impl QuarantineMeshConfig {
    #[must_use]
    pub fn default_timeout() -> Duration {
        DEFAULT_RPC_TIMEOUT
    }

    #[must_use]
    pub fn default_max_concurrent_peers() -> usize {
        DEFAULT_MAX_CONCURRENT_PEERS
    }

    /// Valida a configuração da malha de quarentena em modo fail-closed.
    pub fn validate(&self) -> Result<(), String> {
        if self.issuer_hub_id.trim().is_empty() || self.region_id.trim().is_empty() {
            return Err(
                "FAIL_CLOSED: quarantine mesh issuer_hub_id and region_id must be non-empty".into(),
            );
        }
        if self.mtls.ca_cert_pem.is_empty()
            || self.mtls.cert_pem.is_empty()
            || self.mtls.key_pem.is_empty()
        {
            return Err("FAIL_CLOSED: quarantine mesh mTLS materials must be non-empty".into());
        }
        if self.peers.is_empty() {
            return Err("FAIL_CLOSED: quarantine mesh requires at least one peer endpoint".into());
        }
        if self.max_concurrent_peers == 0 {
            return Err(
                "FAIL_CLOSED: quarantine mesh max_concurrent_peers must be at least 1".into(),
            );
        }
        for peer in &self.peers {
            if !peer.url.starts_with("https://") || peer.server_domain.trim().is_empty() {
                return Err(format!(
                    "FAIL_CLOSED: quarantine peer '{}' must use https:// and non-empty server_domain",
                    peer.hub_id
                ));
            }
        }
        Ok(())
    }

    /// Constrói [`QuarantineMeshConfig`] a partir de argumentos CLI/env.
    /// Retorna `Ok(None)` quando nenhum peer de malha de quarentena foi configurado.
    pub fn from_args(
        args: &QuarantineMeshEnvArgs,
        signing_key: SigningKey,
    ) -> Result<Option<Self>, String> {
        let peers_raw = args
            .peers_raw
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let has_mtls_arg = args.mtls_ca_cert_path.is_some()
            || args.mtls_cert_path.is_some()
            || args.mtls_key_path.is_some();
        let Some(raw) = peers_raw else {
            if has_mtls_arg {
                return Err(
                    "FAIL_CLOSED: quarantine mTLS args set without ARKHE_QUARANTINE_MESH_PEERS"
                        .into(),
                );
            }
            return Ok(None);
        };

        let ca_path = args.mtls_ca_cert_path.as_ref().ok_or_else(|| {
            "FAIL_CLOSED: ARKHE_QUARANTINE_MTLS_CA_CERT is required when quarantine mesh is enabled"
                .to_string()
        })?;
        let cert_path = args.mtls_cert_path.as_ref().ok_or_else(|| {
            "FAIL_CLOSED: ARKHE_QUARANTINE_MTLS_CERT is required when quarantine mesh is enabled"
                .to_string()
        })?;
        let key_path = args.mtls_key_path.as_ref().ok_or_else(|| {
            "FAIL_CLOSED: ARKHE_QUARANTINE_MTLS_KEY is required when quarantine mesh is enabled"
                .to_string()
        })?;

        let mtls = MtlsMaterials {
            ca_cert_pem: std::fs::read(ca_path).map_err(|e| {
                format!(
                    "FAIL_CLOSED: failed to read quarantine CA cert '{}': {e}",
                    ca_path.display()
                )
            })?,
            cert_pem: std::fs::read(cert_path).map_err(|e| {
                format!(
                    "FAIL_CLOSED: failed to read quarantine cert '{}': {e}",
                    cert_path.display()
                )
            })?,
            key_pem: std::fs::read(key_path).map_err(|e| {
                format!(
                    "FAIL_CLOSED: failed to read quarantine key '{}': {e}",
                    key_path.display()
                )
            })?,
        };

        let mut peers = Vec::new();
        for entry in raw.split(',').map(str::trim).filter(|s| !s.is_empty()) {
            let parts: Vec<&str> = entry.split('|').collect();
            if parts.len() != 5 {
                return Err(
                    "FAIL_CLOSED: ARKHE_QUARANTINE_MESH_PEERS entries must be hub_id|region_id|url|server_domain|verifying_key_hex".into(),
                );
            }
            let key_bytes = hex::decode(parts[4].trim()).map_err(|e| {
                format!(
                    "FAIL_CLOSED: invalid peer verifying key hex for '{}': {e}",
                    parts[0]
                )
            })?;
            let arr: [u8; 32] = key_bytes.try_into().map_err(|_| {
                format!(
                    "FAIL_CLOSED: peer '{}' verifying key must be 32 bytes (64 hex chars)",
                    parts[0]
                )
            })?;
            let verifying_key = VerifyingKey::from_bytes(&arr).map_err(|e| {
                format!(
                    "FAIL_CLOSED: invalid Ed25519 verifying key for peer '{}': {e}",
                    parts[0]
                )
            })?;
            peers.push(QuarantinePeerEndpoint {
                hub_id: parts[0].trim().to_string(),
                region_id: parts[1].trim().to_string(),
                url: parts[2].trim().to_string(),
                server_domain: parts[3].trim().to_string(),
                verifying_key,
            });
        }

        let mut trusted_coherence_signers = Vec::new();
        if let Some(keys_raw) = args
            .trusted_coherence_keys_hex
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            for entry in keys_raw.split(',').map(str::trim).filter(|s| !s.is_empty()) {
                let bytes = hex::decode(entry).map_err(|e| {
                    format!("FAIL_CLOSED: invalid hex in ARKHE_QUARANTINE_TRUSTED_COHERENCE_KEYS_HEX: {e}")
                })?;
                let arr: [u8; 32] = bytes.try_into().map_err(|_| {
                    "FAIL_CLOSED: trusted coherence key must be 32 bytes (64 hex chars)".to_string()
                })?;
                let vk = VerifyingKey::from_bytes(&arr).map_err(|e| {
                    format!("FAIL_CLOSED: invalid Ed25519 trusted coherence key: {e}")
                })?;
                if !trusted_coherence_signers.contains(&vk) {
                    trusted_coherence_signers.push(vk);
                }
            }
        } else {
            trusted_coherence_signers.push(signing_key.verifying_key());
        }

        let cfg = Self {
            issuer_hub_id: args
                .issuer_hub_id
                .clone()
                .filter(|s| !s.trim().is_empty())
                .unwrap_or_else(|| "arkhe-safety-gateway-1".into()),
            region_id: args
                .region_id
                .clone()
                .filter(|s| !s.trim().is_empty())
                .unwrap_or_else(|| "region-default".into()),
            signing_key,
            trusted_coherence_signers,
            mtls,
            peers,
            quarantine_ttl_secs: args.quarantine_ttl_secs.unwrap_or(3600).max(1),
            rpc_timeout: args
                .rpc_timeout_ms
                .filter(|&ms| ms > 0)
                .map(Duration::from_millis)
                .unwrap_or_else(Self::default_timeout),
            max_concurrent_peers: args
                .max_concurrent_peers
                .filter(|&n| n > 0)
                .unwrap_or_else(Self::default_max_concurrent_peers),
        };
        cfg.validate()?;
        Ok(Some(cfg))
    }
}

/// Servidor gRPC mTLS `FederationQuarantineService` exposto pelo `arkhe-safety-gateway`
/// para encaminhar `CoherenceReport` via `HeartbeatRelayer::report_coherence`.
pub struct GatewayQuarantineRelayService {
    pub relayer: Arc<HeartbeatRelayer>,
    pub allowed_peers: Vec<String>,
    pub hub_id: String,
    pub region_id: String,
    pub signing_key: SigningKey,
}

impl GatewayQuarantineRelayService {
    /// Retorna os parâmetros canônicos de resiliência HTTP/2 aplicados em `spawn_mtls_server`.
    #[must_use]
    pub fn server_resilience_config() -> MtlsServerResilienceConfig {
        MtlsServerResilienceConfig::default()
    }

    /// Sobe o servidor gRPC mTLS de entrada de coerência do gateway com desligamento gracioso.
    pub async fn spawn_mtls_server(
        self,
        listen_addr: std::net::SocketAddr,
        mtls: &MtlsMaterials,
        rpc_timeout: Duration,
        mut shutdown_rx: tokio::sync::watch::Receiver<bool>,
    ) -> Result<(std::net::SocketAddr, tokio::task::JoinHandle<()>), String> {
        let tls = mtls.server_tls_config();
        let resilience = Self::server_resilience_config();
        let builder = tonic::transport::Server::builder()
            .tls_config(tls)
            .map_err(|e| format!("FAIL_CLOSED: invalid gateway quarantine mTLS config: {e}"))?;
        let builder = apply_server_resilience(builder, &resilience).map_err(|e| {
            format!("FAIL_CLOSED: invalid gateway quarantine resilience config: {e}")
        })?;
        let listener = tokio::net::TcpListener::bind(listen_addr)
            .await
            .map_err(|e| {
                format!("FAIL_CLOSED: failed to bind gateway quarantine {listen_addr}: {e}")
            })?;
        let local_addr = listener
            .local_addr()
            .map_err(|e| format!("FAIL_CLOSED: failed to inspect gateway quarantine addr: {e}"))?;
        let incoming = tokio_stream::wrappers::TcpListenerStream::new(listener);
        let handle = tokio::spawn(async move {
            let shutdown_fut = async move {
                while !*shutdown_rx.borrow() {
                    if shutdown_rx.changed().await.is_err() {
                        break;
                    }
                }
            };
            if let Err(err) = builder
                .timeout(rpc_timeout)
                .add_service(FederationQuarantineServiceServer::new(self))
                .serve_with_incoming_shutdown(incoming, shutdown_fut)
                .await
            {
                tracing::error!(
                    error = %err,
                    "gateway FederationQuarantineServiceServer terminated with error"
                );
            }
        });
        Ok((local_addr, handle))
    }
}

#[tonic::async_trait]
impl FederationQuarantineService for GatewayQuarantineRelayService {
    async fn report_coherence(
        &self,
        request: tonic::Request<CoherenceReport>,
    ) -> Result<tonic::Response<QuarantineAck>, tonic::Status> {
        validate_request_peer_identity(&request, &self.allowed_peers)?;
        let report = request.into_inner();
        let acks = self.relayer.report_coherence(report).await.map_err(|e| {
            if e.contains("untrusted") || e.contains("signature") {
                tonic::Status::permission_denied(e)
            } else {
                tonic::Status::unavailable(e)
            }
        })?;
        let now = current_unix_secs() as i64;
        let active = !acks.is_empty() && acks.iter().all(|a| a.quarantine_active);
        let order_id = acks.first().map(|a| a.order_id.clone()).unwrap_or_default();
        let mut ack = QuarantineAck {
            protocol_version: PROTOCOL_VERSION.into(),
            hub_id: self.hub_id.clone(),
            region_id: self.region_id.clone(),
            order_id,
            quarantine_active: active,
            acked_at_unix: now,
            signer_public_key: Vec::new(),
            signature: Vec::new(),
            ood_hold_state: if active {
                OodHoldState::Quarantined as i32
            } else {
                OodHoldState::Nominal as i32
            },
        };
        sign_quarantine_ack(&mut ack, &self.signing_key);
        Ok(tonic::Response::new(ack))
    }

    async fn propagate_quarantine(
        &self,
        request: tonic::Request<NetworkQuarantineOrder>,
    ) -> Result<tonic::Response<QuarantineAck>, tonic::Status> {
        validate_request_peer_identity(&request, &self.allowed_peers)?;
        let order = request.into_inner();
        let acks = self
            .relayer
            .broadcast_network_quarantine(
                &order.reason,
                order.coherence_score_e6,
                order.threshold_e6,
            )
            .await
            .map_err(tonic::Status::unavailable)?;
        let now = current_unix_secs() as i64;
        let mut ack = QuarantineAck {
            protocol_version: PROTOCOL_VERSION.into(),
            hub_id: self.hub_id.clone(),
            region_id: self.region_id.clone(),
            order_id: order.order_id,
            quarantine_active: !acks.is_empty(),
            acked_at_unix: now,
            signer_public_key: Vec::new(),
            signature: Vec::new(),
            ood_hold_state: if !acks.is_empty() {
                OodHoldState::Quarantined as i32
            } else {
                OodHoldState::OodHold as i32
            },
        };
        sign_quarantine_ack(&mut ack, &self.signing_key);
        Ok(tonic::Response::new(ack))
    }
}

/// Observador fail-closed usado quando o gateway opera a malha de quarentena sem polling on-chain.
pub struct UnconfiguredXClockObserver;

#[async_trait::async_trait]
impl XClockObserver for UnconfiguredXClockObserver {
    async fn fetch_heartbeat_state(&self) -> Result<XClockHeartbeatState, DistributorError> {
        Err(DistributorError::Config(
            "FAIL_CLOSED: xclock observer not configured on gateway".into(),
        ))
    }
}

/// Cliente fail-closed usado quando o gateway opera a malha de quarentena sem polling on-chain.
pub struct UnconfiguredSafetyPlaneClient;

#[async_trait::async_trait]
impl SafetyPlaneEvmClient for UnconfiguredSafetyPlaneClient {
    async fn fetch_safety_state(&self) -> Result<EvmSafetyPlaneState, DistributorError> {
        Err(DistributorError::Config(
            "FAIL_CLOSED: EVM SafetyPlane client not configured on gateway".into(),
        ))
    }

    async fn record_heartbeat(
        &self,
        _block_height: u64,
        _block_time: u64,
        _proof_hash: [u8; 32],
    ) -> Result<String, DistributorError> {
        Err(DistributorError::Config(
            "FAIL_CLOSED: EVM SafetyPlane client not configured on gateway".into(),
        ))
    }

    async fn place_proposal_hold(
        &self,
        _proposal_hash: [u8; 32],
        _reason_code: [u8; 32],
    ) -> Result<String, DistributorError> {
        Err(DistributorError::Config(
            "FAIL_CLOSED: EVM SafetyPlane client not configured on gateway".into(),
        ))
    }

    async fn approve_recovery_action(
        &self,
        _action_hash: [u8; 32],
    ) -> Result<String, DistributorError> {
        Err(DistributorError::Config(
            "FAIL_CLOSED: EVM SafetyPlane client not configured on gateway".into(),
        ))
    }

    async fn release_proposal_hold(
        &self,
        _proposal_hash: [u8; 32],
        _proof: &OnChainEnvelopeRecoveryProof,
    ) -> Result<String, DistributorError> {
        Err(DistributorError::Config(
            "FAIL_CLOSED: EVM SafetyPlane client not configured on gateway".into(),
        ))
    }

    async fn disarm_circuit_breaker(
        &self,
        _proof: &OnChainEnvelopeRecoveryProof,
    ) -> Result<String, DistributorError> {
        Err(DistributorError::Config(
            "FAIL_CLOSED: EVM SafetyPlane client not configured on gateway".into(),
        ))
    }
}

/// Relayer embutido que conecta `xclock-heartbeat-supervisor`, `SafetyPlane.sol`
/// (via traits canônicas de `arkhe-lease-distributor`), `arkhe-safety-daemon` e os
/// pares `FederationQuarantineService`.
pub struct HeartbeatRelayer {
    supervisor: Arc<dyn XClockObserver>,
    onchain: Arc<dyn SafetyPlaneEvmClient>,
    daemon: SafetyDaemonClient,
    config: RelayerConfig,
    quarantine_mesh: Option<QuarantineMeshConfig>,
    peer_channels: Option<Arc<PeerChannelPool>>,
    last_relayed_height: AtomicU64,
    quarantine_seq: AtomicU64,
    readiness: Arc<AtomicBool>,
    estop_ipc_errors: AtomicU64,
}

impl HeartbeatRelayer {
    pub fn new(
        supervisor: Arc<dyn XClockObserver>,
        onchain: Arc<dyn SafetyPlaneEvmClient>,
        daemon: SafetyDaemonClient,
        config: RelayerConfig,
    ) -> Self {
        Self {
            supervisor,
            onchain,
            daemon,
            config,
            quarantine_mesh: None,
            peer_channels: None,
            last_relayed_height: AtomicU64::new(0),
            quarantine_seq: AtomicU64::new(0),
            readiness: Arc::new(AtomicBool::new(true)),
            estop_ipc_errors: AtomicU64::new(0),
        }
    }

    /// Conecta o relayer à malha `FederationQuarantineService` para propagação coletiva em rede.
    #[must_use]
    pub fn with_quarantine_mesh(mut self, mesh: QuarantineMeshConfig) -> Self {
        let pool = Arc::new(PeerChannelPool::new(mesh.mtls.clone(), mesh.rpc_timeout));
        self.quarantine_mesh = Some(mesh);
        self.peer_channels = Some(pool);
        self
    }

    /// Conecta a flag compartilhada de readiness do gateway para degradação fail-closed.
    #[must_use]
    pub fn with_readiness_flag(mut self, readiness: Arc<AtomicBool>) -> Self {
        self.readiness = readiness;
        self
    }

    /// Retorna referência à flag de readiness monitorada pelo relayer.
    #[must_use]
    pub fn readiness_flag(&self) -> Arc<AtomicBool> {
        Arc::clone(&self.readiness)
    }

    /// Indica se o relayer considera o gateway pronto (`true`) ou degradado (`false`).
    #[must_use]
    pub fn is_ready(&self) -> bool {
        self.readiness.load(Ordering::SeqCst)
    }

    /// Total acumulado de falhas de IPC ao despachar `trigger_e_stop` ao daemon.
    #[must_use]
    pub fn estop_ipc_error_count(&self) -> u64 {
        self.estop_ipc_errors.load(Ordering::SeqCst)
    }

    /// Despacha `SafetyPlane.placeProposalHold(proposalHash, reasonCode)` via `SafetyPlaneEvmClient`.
    pub async fn place_proposal_hold(
        &self,
        proposal_hash: [u8; 32],
        reason_code: [u8; 32],
    ) -> Result<String, DistributorError> {
        self.onchain
            .place_proposal_hold(proposal_hash, reason_code)
            .await
    }

    /// Despacha `SafetyPlane.approveRecoveryAction(actionHash)` via `SafetyPlaneEvmClient`.
    pub async fn approve_recovery_action(
        &self,
        action_hash: [u8; 32],
    ) -> Result<String, DistributorError> {
        self.onchain.approve_recovery_action(action_hash).await
    }

    /// Despacha `SafetyPlane.releaseProposalHold(proposalHash, proof)` via `SafetyPlaneEvmClient`.
    pub async fn release_proposal_hold(
        &self,
        proposal_hash: [u8; 32],
        proof: &OnChainEnvelopeRecoveryProof,
    ) -> Result<String, DistributorError> {
        self.onchain
            .release_proposal_hold(proposal_hash, proof)
            .await
    }

    /// Despacha `SafetyPlane.disarmCircuitBreaker(proof)` via `SafetyPlaneEvmClient`.
    pub async fn disarm_circuit_breaker(
        &self,
        proof: &OnChainEnvelopeRecoveryProof,
    ) -> Result<String, DistributorError> {
        self.onchain.disarm_circuit_breaker(proof).await
    }

    fn record_tick_outcome(outcome: &RelayerTickOutcome) {
        let _ = arkhe_observability::prometheus_handle();
        match outcome {
            RelayerTickOutcome::Synced {
                juno_height,
                ttl_secs,
            } => {
                metrics::counter!(
                    METRIC_RELAYER_TICKS_TOTAL,
                    "outcome" => "synced",
                )
                .increment(1);
                tracing::info!(
                    juno_height,
                    ttl_secs,
                    "ciclo do relayer sincronizou heartbeat on-chain com arkhe-safety-daemon"
                );
            }
            RelayerTickOutcome::HeartbeatAlreadyCurrent { juno_height } => {
                metrics::counter!(
                    METRIC_RELAYER_TICKS_TOTAL,
                    "outcome" => "heartbeat_already_current",
                )
                .increment(1);
                tracing::debug!(
                    juno_height,
                    "ciclo do relayer manteve heartbeat atual no arkhe-safety-daemon"
                );
            }
            RelayerTickOutcome::EStopTriggered { reason } => {
                metrics::counter!(
                    METRIC_RELAYER_TICKS_TOTAL,
                    "outcome" => "e_stop_triggered",
                )
                .increment(1);
                tracing::warn!(
                    reason = %reason,
                    "ciclo do relayer acionou E-stop fail-closed"
                );
            }
            RelayerTickOutcome::EStopLatchedDegraded {
                reason,
                safety_state,
                code,
            } => {
                metrics::counter!(
                    METRIC_RELAYER_TICKS_TOTAL,
                    "outcome" => "e_stop_latched_degraded",
                )
                .increment(1);
                tracing::error!(
                    reason = %reason,
                    safety_state = ?safety_state,
                    daemon_code = %code,
                    "FAIL_CLOSED: ciclo do relayer travou E-stop em estado degradado no daemon"
                );
            }
            RelayerTickOutcome::EStopFailed { reason, ipc_error } => {
                metrics::counter!(
                    METRIC_RELAYER_TICKS_TOTAL,
                    "outcome" => "e_stop_failed",
                )
                .increment(1);
                tracing::error!(
                    reason = %reason,
                    ipc_error = %ipc_error,
                    "FAIL_CLOSED: ciclo do relayer falhou ao entregar E-stop via IPC"
                );
            }
        }
    }

    /// Avalia um [`CoherenceReport`] assinado e propaga [`NetworkQuarantineOrder`] para todos
    /// os hubs pares caso a coerência caia abaixo do limiar ou `circuit_breaker_tripped` esteja ativo.
    pub async fn report_coherence(
        &self,
        report: CoherenceReport,
    ) -> Result<Vec<QuarantineAck>, String> {
        let Some(mesh) = &self.quarantine_mesh else {
            return Err("FAIL_CLOSED: quarantine mesh not configured on HeartbeatRelayer".into());
        };
        let verified = mesh
            .trusted_coherence_signers
            .iter()
            .any(|vk| verify_coherence_report(&report, vk).is_ok());
        if !verified {
            return Err("FAIL_CLOSED: untrusted or invalid CoherenceReport signature".into());
        }

        if report.coherence_score_e6 < report.threshold_e6 || report.circuit_breaker_tripped {
            let reason = format!(
                "coherence_drop:score={}<threshold={}:cb={}:{}",
                report.coherence_score_e6,
                report.threshold_e6,
                report.circuit_breaker_tripped,
                report.reason
            );
            match self.dispatch_e_stop_fail_closed(reason.clone()).await {
                RelayerTickOutcome::EStopTriggered { .. } => {}
                RelayerTickOutcome::EStopLatchedDegraded {
                    safety_state, code, ..
                } => {
                    tracing::error!(
                        reason = %reason,
                        safety_state = ?safety_state,
                        daemon_code = %code,
                        "prosseguindo com broadcast de quarentena federada após E-stop degradado no daemon"
                    );
                }
                RelayerTickOutcome::EStopFailed { ipc_error, .. } => {
                    tracing::error!(
                        reason = %reason,
                        ipc_error = %ipc_error,
                        "prosseguindo com broadcast de quarentena federada após falha de IPC local em trigger_e_stop"
                    );
                }
                RelayerTickOutcome::Synced { .. }
                | RelayerTickOutcome::HeartbeatAlreadyCurrent { .. } => {}
            }
            return self
                .broadcast_network_quarantine(
                    &reason,
                    report.coherence_score_e6,
                    report.threshold_e6,
                )
                .await;
        }
        Ok(Vec::new())
    }

    /// Constrói e propaga uma [`NetworkQuarantineOrder`] assinada para todos os hubs pares.
    pub async fn broadcast_network_quarantine(
        &self,
        reason: &str,
        coherence_score_e6: u64,
        threshold_e6: u64,
    ) -> Result<Vec<QuarantineAck>, String> {
        let Some(mesh) = &self.quarantine_mesh else {
            return Ok(Vec::new());
        };
        let now = current_unix_secs() as i64;
        let seq = self.quarantine_seq.fetch_add(1, Ordering::AcqRel) + 1;
        let mut order = NetworkQuarantineOrder {
            protocol_version: PROTOCOL_VERSION.into(),
            order_id: format!("quarantine-{}-{seq}", mesh.issuer_hub_id),
            issuer_hub_id: mesh.issuer_hub_id.clone(),
            region_id: mesh.region_id.clone(),
            reason: reason.to_string(),
            coherence_score_e6,
            threshold_e6,
            issued_at_unix: now,
            expires_at_unix: now.saturating_add(mesh.quarantine_ttl_secs.max(1)),
            attestations: Vec::new(),
            canonical_digest: Vec::new(),
            signer_public_key: Vec::new(),
            signature: Vec::new(),
            ood_hold_state: OodHoldState::Quarantined as i32,
        };
        sign_quarantine_order(&mut order, &mesh.signing_key);

        let pool = self
            .peer_channels
            .clone()
            .unwrap_or_else(|| Arc::new(PeerChannelPool::new(mesh.mtls.clone(), mesh.rpc_timeout)));
        let max_concurrent = mesh.max_concurrent_peers.max(1);
        let rpc_timeout = mesh.rpc_timeout;
        let order = Arc::new(order);
        let outcomes: Vec<Result<QuarantineAck, String>> = stream::iter(mesh.peers.iter().cloned())
            .map(|peer| {
                let pool = Arc::clone(&pool);
                let order = Arc::clone(&order);
                async move {
                    Self::propagate_quarantine_to_peer(pool, peer, (*order).clone(), rpc_timeout)
                        .await
                }
            })
            .buffer_unordered(max_concurrent)
            .collect()
            .await;

        let mut acks = Vec::with_capacity(mesh.peers.len());
        let mut errors = Vec::new();
        for outcome in outcomes {
            match outcome {
                Ok(ack) => acks.push(ack),
                Err(err) => errors.push(err),
            }
        }
        if !errors.is_empty() && acks.is_empty() {
            let joined = errors.join("; ");
            metrics::counter!(
                METRIC_RELAYER_QUARANTINE_ERRORS_TOTAL,
                "kind" => "propagation_failed",
            )
            .increment(1);
            tracing::error!(
                reason = %reason,
                failed_peers = errors.len(),
                errors = %joined,
                "falha ao propagar NetworkQuarantineOrder para todos os hubs pares"
            );
            return Err(format!(
                "FAIL_CLOSED: failed to propagate quarantine to peers: {joined}"
            ));
        }
        if !errors.is_empty() {
            metrics::counter!(
                METRIC_RELAYER_QUARANTINE_ERRORS_TOTAL,
                "kind" => "partial_peer_failure",
            )
            .increment(errors.len() as u64);
            tracing::warn!(
                reason = %reason,
                acks = acks.len(),
                failed_peers = errors.len(),
                errors = %errors.join("; "),
                "propagação parcial de NetworkQuarantineOrder: alguns hubs pares falharam"
            );
        }
        Ok(acks)
    }

    fn is_transport_error(status: &tonic::Status) -> bool {
        matches!(
            status.code(),
            tonic::Code::Unavailable
                | tonic::Code::DeadlineExceeded
                | tonic::Code::Unknown
                | tonic::Code::Cancelled
                | tonic::Code::Internal
                | tonic::Code::Aborted
        )
    }

    async fn propagate_quarantine_to_peer(
        pool: Arc<PeerChannelPool>,
        peer: QuarantinePeerEndpoint,
        order: NetworkQuarantineOrder,
        rpc_timeout: Duration,
    ) -> Result<QuarantineAck, String> {
        if pool.is_circuit_open(&peer).await {
            return Err(format!(
                "FAIL_CLOSED: peer {} circuit breaker open",
                peer.hub_id
            ));
        }

        let resilience = pool.resilience_config();
        let deadline = Instant::now() + rpc_timeout;
        let rpc_result = tokio::time::timeout(rpc_timeout, async {
            let mut last_err = String::new();
            for attempt in 0..=resilience.max_retries {
                let remaining = deadline.saturating_duration_since(Instant::now());
                if remaining.is_zero() {
                    break;
                }
                let ch = match pool.get_or_connect(&peer).await {
                    Ok(ch) => ch,
                    Err(err) => {
                        last_err = err;
                        if attempt < resilience.max_retries {
                            let backoff = resilience.retry_base_backoff.saturating_mul(
                                1u32.checked_shl(attempt as u32).unwrap_or(u32::MAX),
                            );
                            let remaining_after =
                                deadline.saturating_duration_since(Instant::now());
                            if remaining_after.is_zero() {
                                break;
                            }
                            tokio::time::sleep(backoff.min(remaining_after)).await;
                            continue;
                        }
                        return Err(last_err);
                    }
                };
                let mut client = FederationQuarantineServiceClient::new(ch);
                let mut req = tonic::Request::new(order.clone());
                req.set_timeout(remaining);
                match client.propagate_quarantine(req).await {
                    Ok(resp) => return Ok(resp.into_inner()),
                    Err(status) => {
                        let transient = Self::is_transport_error(&status);
                        if transient {
                            pool.invalidate(&peer).await;
                        }
                        last_err =
                            format!("peer {} propagate_quarantine failed: {status}", peer.hub_id);
                        if transient && attempt < resilience.max_retries {
                            let backoff = resilience.retry_base_backoff.saturating_mul(
                                1u32.checked_shl(attempt as u32).unwrap_or(u32::MAX),
                            );
                            let remaining_after =
                                deadline.saturating_duration_since(Instant::now());
                            if remaining_after.is_zero() {
                                break;
                            }
                            tokio::time::sleep(backoff.min(remaining_after)).await;
                            continue;
                        }
                        return Err(last_err);
                    }
                }
            }
            Err(if last_err.is_empty() {
                format!(
                    "peer {} propagate_quarantine timed out after {:?}",
                    peer.hub_id, rpc_timeout
                )
            } else {
                last_err
            })
        })
        .await;

        let ack = match rpc_result {
            Ok(Ok(ack)) => ack,
            Ok(Err(err)) => {
                pool.record_failure(&peer).await;
                return Err(err);
            }
            Err(_) => {
                pool.invalidate(&peer).await;
                pool.record_failure(&peer).await;
                return Err(format!(
                    "peer {} propagate_quarantine timed out after {:?}",
                    peer.hub_id, rpc_timeout
                ));
            }
        };

        if let Err(err) = verify_quarantine_ack(&ack, &peer.verifying_key) {
            pool.record_failure(&peer).await;
            return Err(format!("peer {} invalid QuarantineAck: {err}", peer.hub_id));
        }
        pool.record_success(&peer).await;
        Ok(ack)
    }

    /// Registra falha de IPC ao despachar `trigger_e_stop`, incrementa os contadores
    /// Prometheus e degrada a flag de readiness do gateway (fail-closed).
    fn record_estop_ipc_failure(&self, kind: &'static str, reason: &str, ipc_error: &str) {
        let _ = arkhe_observability::prometheus_handle();
        self.estop_ipc_errors.fetch_add(1, Ordering::SeqCst);
        self.readiness.store(false, Ordering::SeqCst);
        metrics::counter!("arkhe_safety_relayer_estop_ipc_errors_total").increment(1);
        metrics::counter!(
            METRIC_RELAYER_ESTOP_IPC_ERRORS_TOTAL,
            "kind" => kind,
        )
        .increment(1);
        tracing::error!(
            kind = %kind,
            reason = %reason,
            ipc_error = %ipc_error,
            daemon_socket = %self.daemon.socket_path().display(),
            "FAIL_CLOSED: falha de IPC ao acionar trigger_e_stop no arkhe-safety-daemon; readiness do gateway degradada"
        );
    }

    /// Despacha `trigger_e_stop` ao `arkhe-safety-daemon` em modo fail-closed.
    ///
    /// - Quando `resp.ok == true`, retorna [`RelayerTickOutcome::EStopTriggered`].
    /// - Quando `resp.ok == false` mas `resp.safety_state != EStopState::Nominal` (por exemplo,
    ///   `FAIL_CLOSED_ACTIVE_STOP_STALE_SAMPLE` com latch local confirmado), emite
    ///   `tracing::error!`, incrementa `arkhe_safety_relayer_estop_ipc_errors_total` e
    ///   `arkhe_safety_gateway_relayer_estop_ipc_errors_total{kind="daemon_rejected"}`,
    ///   degrada `readiness` para `false` e retorna [`RelayerTickOutcome::EStopLatchedDegraded`].
    /// - Quando `resp.ok == false` com `resp.safety_state == EStopState::Nominal` ou em falha
    ///   de transporte/timeout IPC (estado do daemon desconhecido), degrada `readiness` para
    ///   `false`, incrementa os contadores de erro IPC e retorna [`RelayerTickOutcome::EStopFailed`].
    async fn dispatch_e_stop_fail_closed(&self, reason: String) -> RelayerTickOutcome {
        match self.daemon.trigger_e_stop(&reason).await {
            Ok(resp) if resp.ok => {
                tracing::warn!(
                    reason = %reason,
                    daemon_code = %resp.code,
                    "relayer acionou E-stop fail-closed no arkhe-safety-daemon"
                );
                RelayerTickOutcome::EStopTriggered { reason }
            }
            Ok(resp) if resp.safety_state != EStopState::Nominal => {
                let code = resp.code;
                let safety_state = resp.safety_state;
                let ipc_error = resp
                    .error
                    .unwrap_or_else(|| format!("daemon_estop_latched_degraded:{code}"));
                self.record_estop_ipc_failure("daemon_rejected", &reason, &ipc_error);
                RelayerTickOutcome::EStopLatchedDegraded {
                    reason,
                    safety_state,
                    code,
                }
            }
            Ok(resp) => {
                let ipc_error = resp
                    .error
                    .unwrap_or_else(|| format!("daemon_rejected_estop:{}", resp.code));
                self.record_estop_ipc_failure("daemon_rejected", &reason, &ipc_error);
                RelayerTickOutcome::EStopFailed { reason, ipc_error }
            }
            Err(err) => {
                let ipc_error = err.to_string();
                self.record_estop_ipc_failure("transport_error", &reason, &ipc_error);
                RelayerTickOutcome::EStopFailed { reason, ipc_error }
            }
        }
    }

    /// Propaga `NetworkQuarantineOrder` para peers L10 registrando falhas sem descarte silencioso.
    async fn dispatch_network_quarantine_logged(
        &self,
        reason: &str,
        coherence_score_e6: u64,
        threshold_e6: u64,
    ) {
        match self
            .broadcast_network_quarantine(reason, coherence_score_e6, threshold_e6)
            .await
        {
            Ok(acks) => {
                if !acks.is_empty() {
                    tracing::warn!(
                        reason = %reason,
                        ack_count = acks.len(),
                        "quarentena federada propagada para peers L10"
                    );
                }
            }
            Err(err) => {
                self.readiness.store(false, Ordering::SeqCst);
                tracing::error!(
                    reason = %reason,
                    error = %err,
                    "FAIL_CLOSED: falha ao propagar NetworkQuarantineOrder para peers L10; readiness do gateway degradada"
                );
            }
        }
    }

    /// Executa um ciclo síncrono de leitura, publicação on-chain e sincronização de TTL.
    ///
    /// Fail-closed: qualquer veto on-chain (`circuitBreakerTripped` ou `SAFETY_VETO`),
    /// expiração de TTL (`!isHeartbeatFresh` ou relógio além do TTL) ou falha de
    /// comunicação aciona `trigger_e_stop` em `arkhe-safety-daemon`.
    pub async fn sync_once(&self) -> RelayerTickOutcome {
        self.sync_once_at(current_unix_secs()).await
    }

    pub async fn sync_once_at(&self, now_unix_secs: u64) -> RelayerTickOutcome {
        let outcome = self.sync_once_at_inner(now_unix_secs).await;
        let _ = arkhe_observability::prometheus_handle();
        metrics::counter!(
            "arkhe_safety_relayer_ticks_total",
            "outcome" => outcome.metric_label()
        )
        .increment(1);
        outcome
    }

    async fn sync_once_at_inner(&self, now_unix_secs: u64) -> RelayerTickOutcome {
        // 1. Verificar estado atual on-chain (vetos / disjuntor têm precedência imediata).
        let onchain_before = match self.onchain.fetch_safety_state().await {
            Ok(status) => status,
            Err(err) => {
                let reason = format!("onchain_safety_plane_unreachable:{err}");
                return self.dispatch_e_stop_fail_closed(reason).await;
            }
        };

        if onchain_before.circuit_breaker_tripped || onchain_before.safety_veto_active {
            let reason = if onchain_before.safety_veto_active {
                "onchain_safety_veto_active".to_string()
            } else {
                "onchain_circuit_breaker_tripped".to_string()
            };
            let outcome = self.dispatch_e_stop_fail_closed(reason.clone()).await;
            self.dispatch_network_quarantine_logged(&reason, 0, 1_000_000)
                .await;
            return outcome;
        }

        // 2. Consultar estado de heartbeat no supervisor CosmWasm x/clock v2.
        let hb = match self.supervisor.fetch_heartbeat_state().await {
            Ok(state) => state,
            Err(err) => {
                let reason = format!("xclock_supervisor_unreachable:{err}");
                return self.dispatch_e_stop_fail_closed(reason).await;
            }
        };

        let ttl_secs = if onchain_before.heartbeat_ttl_seconds > 0 {
            onchain_before
                .heartbeat_ttl_seconds
                .min(self.config.heartbeat_ttl_secs.max(1))
        } else {
            self.config.heartbeat_ttl_secs
        };

        if hb.last_block_height == 0 || hb.last_block_time == 0 || ttl_secs == 0 {
            let reason = "xclock_heartbeat_uninitialized_or_zero_ttl".to_string();
            return self.dispatch_e_stop_fail_closed(reason).await;
        }

        if hb.last_hash.trim().is_empty() {
            let reason = "xclock_invalid_proof_hash:last_hash_empty".to_string();
            return self.dispatch_e_stop_fail_closed(reason).await;
        }

        // 3. Verificar expiração de TTL do heartbeat vindo do supervisor Juno.
        let age_secs = now_unix_secs.saturating_sub(hb.last_block_time);
        if age_secs > ttl_secs {
            let reason = format!(
                "xclock_heartbeat_ttl_expired:age={}s>ttl={}s",
                age_secs, ttl_secs
            );
            return self.dispatch_e_stop_fail_closed(reason).await;
        }

        // Derivação SHA-256 canônica compartilhada com `arkhe-lease-distributor`.
        let proof_hash =
            derive_evm_proof_hash(hb.last_block_height, hb.last_block_time, &hb.last_hash);

        let prev_height = self.last_relayed_height.load(Ordering::Acquire);
        if hb.last_block_height > prev_height {
            // 4. Publicar recordHeartbeat em SafetyPlane.sol via cliente canônico.
            if let Err(err) = self
                .onchain
                .record_heartbeat(hb.last_block_height, hb.last_block_time, proof_hash)
                .await
            {
                let reason = format!("safety_plane_record_heartbeat_failed:{err}");
                return self.dispatch_e_stop_fail_closed(reason).await;
            }
            self.last_relayed_height
                .store(hb.last_block_height, Ordering::Release);
        }

        // 5. Revalidar on-chain que isHeartbeatFresh permanece verdadeiro e sem disjuntor/veto.
        let onchain_after = match self.onchain.fetch_safety_state().await {
            Ok(status) => status,
            Err(err) => {
                let reason = format!("onchain_post_heartbeat_check_failed:{err}");
                return self.dispatch_e_stop_fail_closed(reason).await;
            }
        };

        if onchain_after.circuit_breaker_tripped
            || onchain_after.safety_veto_active
            || !onchain_after.is_heartbeat_fresh
        {
            let reason = format!(
                "onchain_safety_plane_not_fresh:circuit_breaker={},safety_veto={},heartbeat_fresh={}",
                onchain_after.circuit_breaker_tripped,
                onchain_after.safety_veto_active,
                onchain_after.is_heartbeat_fresh
            );
            let outcome = self.dispatch_e_stop_fail_closed(reason.clone()).await;
            if onchain_after.circuit_breaker_tripped {
                self.dispatch_network_quarantine_logged(&reason, 0, 1_000_000)
                    .await;
            }
            return outcome;
        }

        // 6. Sincronizar TTL restante com arkhe-safety-daemon.
        let remaining_ttl = ttl_secs.saturating_sub(age_secs).max(1);
        let proof_hash_hex = hex::encode(proof_hash);
        match self
            .daemon
            .sync_external_heartbeat(
                hb.last_block_height,
                hb.last_block_time,
                remaining_ttl,
                &proof_hash_hex,
            )
            .await
        {
            Ok(resp) if resp.ok => {
                if hb.last_block_height > prev_height {
                    RelayerTickOutcome::Synced {
                        juno_height: hb.last_block_height,
                        ttl_secs: remaining_ttl,
                    }
                } else {
                    RelayerTickOutcome::HeartbeatAlreadyCurrent {
                        juno_height: hb.last_block_height,
                    }
                }
            }
            Ok(resp) => {
                let reason = format!("daemon_heartbeat_sync_rejected:{}", resp.code);
                self.dispatch_e_stop_fail_closed(reason).await
            }
            Err(err) => {
                let reason = format!("daemon_heartbeat_sync_failed:{err}");
                self.dispatch_e_stop_fail_closed(reason).await
            }
        }
    }

    /// Inicia o loop assíncrono periódico do relayer até o cancelamento da task.
    pub fn spawn_loop(self: Arc<Self>) -> tokio::task::JoinHandle<()> {
        let interval = self.config.poll_interval;
        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(interval);
            loop {
                ticker.tick().await;
                let outcome = self.sync_once().await;
                Self::record_tick_outcome(&outcome);
            }
        })
    }
}

fn current_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    struct StubXClockObserver(XClockHeartbeatState);

    #[async_trait::async_trait]
    impl XClockObserver for StubXClockObserver {
        async fn fetch_heartbeat_state(&self) -> Result<XClockHeartbeatState, DistributorError> {
            Ok(self.0.clone())
        }
    }

    struct StubSafetyPlaneClient(EvmSafetyPlaneState);

    #[async_trait::async_trait]
    impl SafetyPlaneEvmClient for StubSafetyPlaneClient {
        async fn fetch_safety_state(&self) -> Result<EvmSafetyPlaneState, DistributorError> {
            Ok(self.0.clone())
        }

        async fn record_heartbeat(
            &self,
            _block_height: u64,
            _block_time: u64,
            _proof_hash: [u8; 32],
        ) -> Result<String, DistributorError> {
            Ok("0xstub".into())
        }

        async fn place_proposal_hold(
            &self,
            _proposal_hash: [u8; 32],
            _reason_code: [u8; 32],
        ) -> Result<String, DistributorError> {
            Ok("0xstub-hold".into())
        }

        async fn approve_recovery_action(
            &self,
            _action_hash: [u8; 32],
        ) -> Result<String, DistributorError> {
            Ok("0xstub-approve".into())
        }

        async fn release_proposal_hold(
            &self,
            _proposal_hash: [u8; 32],
            _proof: &OnChainEnvelopeRecoveryProof,
        ) -> Result<String, DistributorError> {
            Ok("0xstub-release".into())
        }

        async fn disarm_circuit_breaker(
            &self,
            _proof: &OnChainEnvelopeRecoveryProof,
        ) -> Result<String, DistributorError> {
            Ok("0xstub-disarm".into())
        }
    }

    fn parse_prometheus_counter(metrics_text: &str, metric_prefix: &str) -> u64 {
        metrics_text
            .lines()
            .filter(|line| !line.starts_with('#') && line.starts_with(metric_prefix))
            .filter_map(|line| line.split_whitespace().last())
            .filter_map(|val| val.parse::<u64>().ok())
            .sum()
    }

    fn parse_labeled_prometheus_counter(
        rendered: &str,
        metric_name: &str,
        label_key: &str,
        label_val: &str,
    ) -> u64 {
        let prefix = format!("{metric_name}{{{label_key}=\"{label_val}\"}} ");
        rendered
            .lines()
            .find_map(|line| {
                line.strip_prefix(&prefix)
                    .and_then(|val| val.trim().parse::<u64>().ok())
            })
            .unwrap_or(0)
    }

    #[tokio::test]
    async fn relayer_records_estop_ipc_failure_metric_and_marks_unhealthy_when_daemon_unreachable()
    {
        let _ = arkhe_observability::prometheus_handle();
        let before_metrics = arkhe_observability::render_metrics();
        let ipc_errors_before = parse_prometheus_counter(
            &before_metrics,
            "arkhe_safety_relayer_estop_ipc_errors_total",
        );
        let estop_failed_ticks_before = parse_prometheus_counter(
            &before_metrics,
            "arkhe_safety_relayer_ticks_total{outcome=\"estop_failed\"}",
        );

        let unreachable_socket = std::env::temp_dir().join(format!(
            "arkhe-unreachable-daemon-{}-{}.sock",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let daemon = SafetyDaemonClient::new(&unreachable_socket, Duration::from_millis(100));
        let ready = Arc::new(AtomicBool::new(true));

        let relayer = HeartbeatRelayer::new(
            Arc::new(StubXClockObserver(XClockHeartbeatState {
                last_block_height: 42,
                last_block_time: 1_700_000_000,
                last_hash: "block-hash-42".into(),
                tick_count: 42,
                unjail_count: 0,
                last_unjail_height: 0,
                last_unjail_time: 0,
            })),
            Arc::new(StubSafetyPlaneClient(EvmSafetyPlaneState {
                circuit_breaker_tripped: false,
                safety_veto_active: false,
                heartbeat_enforced: true,
                heartbeat_ttl_seconds: 30,
                last_heartbeat_block_height: 41,
                is_heartbeat_fresh: true,
            })),
            daemon,
            RelayerConfig {
                heartbeat_ttl_secs: 30,
                poll_interval: Duration::from_secs(5),
            },
        )
        .with_readiness_flag(Arc::clone(&ready));

        assert!(relayer.is_ready());
        assert_eq!(relayer.estop_ipc_error_count(), 0);

        // TTL expirado (45s > 30s) força trigger_e_stop contra o socket inalcançável.
        let outcome = relayer.sync_once_at(1_700_000_045).await;

        match outcome {
            RelayerTickOutcome::EStopFailed { reason, ipc_error } => {
                assert!(
                    reason.contains("xclock_heartbeat_ttl_expired"),
                    "motivo inesperado: {reason}"
                );
                assert!(
                    !ipc_error.is_empty(),
                    "ipc_error deve descrever a falha de transporte"
                );
            }
            other => panic!("esperava RelayerTickOutcome::EStopFailed, obteve {other:?}"),
        }

        assert_eq!(relayer.estop_ipc_error_count(), 1);
        assert!(
            !relayer.is_ready(),
            "relayer deve degradar readiness após falha de IPC"
        );
        assert!(
            !ready.load(Ordering::SeqCst),
            "flag compartilhada de readiness do gateway deve ficar false"
        );

        let after_metrics = arkhe_observability::render_metrics();
        let ipc_errors_after = parse_prometheus_counter(
            &after_metrics,
            "arkhe_safety_relayer_estop_ipc_errors_total",
        );
        let estop_failed_ticks_after = parse_prometheus_counter(
            &after_metrics,
            "arkhe_safety_relayer_ticks_total{outcome=\"estop_failed\"}",
        );

        assert!(
            ipc_errors_after > ipc_errors_before,
            "arkhe_safety_relayer_estop_ipc_errors_total deve incrementar (antes={ipc_errors_before}, depois={ipc_errors_after})"
        );
        assert!(
            estop_failed_ticks_after > estop_failed_ticks_before,
            "arkhe_safety_relayer_ticks_total{{outcome=\"estop_failed\"}} deve incrementar (antes={estop_failed_ticks_before}, depois={estop_failed_ticks_after})"
        );
    }

    #[tokio::test]
    async fn relayer_increments_estop_ipc_error_counter_on_daemon_failure() {
        let _ = arkhe_observability::prometheus_handle();

        let before = parse_labeled_prometheus_counter(
            &arkhe_observability::render_metrics(),
            METRIC_RELAYER_ESTOP_IPC_ERRORS_TOTAL,
            "kind",
            "transport_error",
        );

        let missing_socket = std::env::temp_dir().join(format!(
            "arkhe-relayer-nonexistent-daemon-{}.sock",
            std::process::id()
        ));
        let relayer = HeartbeatRelayer::new(
            Arc::new(UnconfiguredXClockObserver),
            Arc::new(UnconfiguredSafetyPlaneClient),
            SafetyDaemonClient::new(missing_socket, Duration::from_millis(100)),
            RelayerConfig::default(),
        );

        let outcome = relayer.sync_once_at(1_700_000_000).await;
        assert!(
            matches!(outcome, RelayerTickOutcome::EStopFailed { .. }),
            "expected EStopFailed when on-chain client and daemon are unreachable, got {outcome:?}"
        );
        assert!(!relayer.is_ready());

        let after = parse_labeled_prometheus_counter(
            &arkhe_observability::render_metrics(),
            METRIC_RELAYER_ESTOP_IPC_ERRORS_TOTAL,
            "kind",
            "transport_error",
        );
        assert!(
            after > before,
            "expected {METRIC_RELAYER_ESTOP_IPC_ERRORS_TOTAL}{{kind=\"transport_error\"}} to increment when daemon.trigger_e_stop fails (before={before}, after={after})"
        );
    }

    #[test]
    fn record_tick_outcome_increments_relayer_tick_counters() {
        let _ = arkhe_observability::prometheus_handle();

        let rendered_before = arkhe_observability::render_metrics();
        let synced_before = parse_labeled_prometheus_counter(
            &rendered_before,
            METRIC_RELAYER_TICKS_TOTAL,
            "outcome",
            "synced",
        );
        let current_before = parse_labeled_prometheus_counter(
            &rendered_before,
            METRIC_RELAYER_TICKS_TOTAL,
            "outcome",
            "heartbeat_already_current",
        );
        let estop_before = parse_labeled_prometheus_counter(
            &rendered_before,
            METRIC_RELAYER_TICKS_TOTAL,
            "outcome",
            "e_stop_triggered",
        );
        let estop_degraded_before = parse_labeled_prometheus_counter(
            &rendered_before,
            METRIC_RELAYER_TICKS_TOTAL,
            "outcome",
            "e_stop_latched_degraded",
        );
        let estop_failed_before = parse_labeled_prometheus_counter(
            &rendered_before,
            METRIC_RELAYER_TICKS_TOTAL,
            "outcome",
            "e_stop_failed",
        );

        HeartbeatRelayer::record_tick_outcome(&RelayerTickOutcome::Synced {
            juno_height: 42,
            ttl_secs: 30,
        });
        HeartbeatRelayer::record_tick_outcome(&RelayerTickOutcome::HeartbeatAlreadyCurrent {
            juno_height: 42,
        });
        HeartbeatRelayer::record_tick_outcome(&RelayerTickOutcome::EStopTriggered {
            reason: "test_estop".into(),
        });
        HeartbeatRelayer::record_tick_outcome(&RelayerTickOutcome::EStopLatchedDegraded {
            reason: "test_estop".into(),
            safety_state: EStopState::ActiveStop,
            code: "FAIL_CLOSED_ACTIVE_STOP_STALE_SAMPLE".into(),
        });
        HeartbeatRelayer::record_tick_outcome(&RelayerTickOutcome::EStopFailed {
            reason: "test_estop".into(),
            ipc_error: "socket_unreachable".into(),
        });

        let rendered_after = arkhe_observability::render_metrics();
        assert_eq!(
            parse_labeled_prometheus_counter(
                &rendered_after,
                METRIC_RELAYER_TICKS_TOTAL,
                "outcome",
                "synced",
            ),
            synced_before + 1
        );
        assert_eq!(
            parse_labeled_prometheus_counter(
                &rendered_after,
                METRIC_RELAYER_TICKS_TOTAL,
                "outcome",
                "heartbeat_already_current",
            ),
            current_before + 1
        );
        assert_eq!(
            parse_labeled_prometheus_counter(
                &rendered_after,
                METRIC_RELAYER_TICKS_TOTAL,
                "outcome",
                "e_stop_triggered",
            ),
            estop_before + 1
        );
        assert_eq!(
            parse_labeled_prometheus_counter(
                &rendered_after,
                METRIC_RELAYER_TICKS_TOTAL,
                "outcome",
                "e_stop_latched_degraded",
            ),
            estop_degraded_before + 1
        );
        assert_eq!(
            parse_labeled_prometheus_counter(
                &rendered_after,
                METRIC_RELAYER_TICKS_TOTAL,
                "outcome",
                "e_stop_failed",
            ),
            estop_failed_before + 1
        );
    }

    #[tokio::test]
    async fn quarantine_peer_circuit_breaker_and_retry_on_transient_error() {
        use rcgen::{
            BasicConstraints, CertificateParams, DistinguishedName, DnType, IsCa, Issuer, KeyPair,
            SanType,
        };
        use std::sync::atomic::AtomicUsize;
        use tokio::net::TcpListener;
        use tokio_stream::wrappers::TcpListenerStream;
        use tonic::{transport::Server, Request, Response, Status};

        // 1. Contrato canônico de resiliência HTTP/2 do servidor gRPC mTLS do gateway.
        let server_cfg = GatewayQuarantineRelayService::server_resilience_config();
        assert_eq!(
            server_cfg.concurrency_limit_per_connection,
            arkhe_federation_proto::DEFAULT_GRPC_CONCURRENCY_LIMIT_PER_CONNECTION
        );
        assert_eq!(
            server_cfg.http2_keepalive_interval,
            arkhe_federation_proto::DEFAULT_HTTP2_KEEP_ALIVE_INTERVAL
        );
        assert_eq!(
            server_cfg.http2_keepalive_timeout,
            arkhe_federation_proto::DEFAULT_HTTP2_KEEP_ALIVE_TIMEOUT
        );

        // 2. Servidor peer mTLS efêmero com injeção controlada de falhas transitórias.
        struct FlakyPeerServer {
            peer_key: SigningKey,
            remaining_failures: Arc<AtomicUsize>,
            calls: Arc<AtomicUsize>,
        }

        #[tonic::async_trait]
        impl FederationQuarantineService for FlakyPeerServer {
            async fn report_coherence(
                &self,
                _request: Request<CoherenceReport>,
            ) -> Result<Response<QuarantineAck>, Status> {
                Err(Status::unimplemented("peer test stub"))
            }

            async fn propagate_quarantine(
                &self,
                request: Request<NetworkQuarantineOrder>,
            ) -> Result<Response<QuarantineAck>, Status> {
                self.calls.fetch_add(1, Ordering::SeqCst);
                loop {
                    let current = self.remaining_failures.load(Ordering::SeqCst);
                    if current == 0 {
                        break;
                    }
                    if self
                        .remaining_failures
                        .compare_exchange(current, current - 1, Ordering::SeqCst, Ordering::SeqCst)
                        .is_ok()
                    {
                        return Err(Status::unavailable("transient peer overload"));
                    }
                }
                let order = request.into_inner();
                let mut ack = QuarantineAck {
                    protocol_version: PROTOCOL_VERSION.into(),
                    hub_id: "peer-flaky".into(),
                    region_id: "us-east-1".into(),
                    order_id: order.order_id,
                    quarantine_active: true,
                    acked_at_unix: current_unix_secs() as i64,
                    signer_public_key: Vec::new(),
                    signature: Vec::new(),
                    ood_hold_state: OodHoldState::Quarantined as i32,
                };
                sign_quarantine_ack(&mut ack, &self.peer_key);
                Ok(Response::new(ack))
            }
        }

        let mut ca_params = CertificateParams::default();
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let mut ca_dn = DistinguishedName::new();
        ca_dn.push(DnType::CommonName, "arkhe-relayer-resilience-ca");
        ca_params.distinguished_name = ca_dn;
        let ca_key = KeyPair::generate().unwrap();
        let ca_cert = ca_params.self_signed(&ca_key).unwrap();
        let ca_pem = ca_cert.pem().into_bytes();
        let issuer = Issuer::new(ca_params, ca_key);

        let issue_mtls = |dns: &str| -> MtlsMaterials {
            let mut p = CertificateParams::default();
            let mut dn = DistinguishedName::new();
            dn.push(DnType::CommonName, dns);
            p.distinguished_name = dn;
            p.subject_alt_names = vec![
                SanType::DnsName(dns.try_into().unwrap()),
                SanType::DnsName("localhost".try_into().unwrap()),
            ];
            let k = KeyPair::generate().unwrap();
            let c = p.signed_by(&k, &issuer).unwrap();
            MtlsMaterials {
                ca_cert_pem: ca_pem.clone(),
                cert_pem: c.pem().into_bytes(),
                key_pem: k.serialize_pem().into_bytes(),
            }
        };

        let peer_tls = issue_mtls("peer-flaky.arkhe.local");
        let gateway_tls = issue_mtls("gateway-resilience.arkhe.local");
        let peer_key = SigningKey::from_bytes(&[0x41u8; 32]);
        let gateway_key = SigningKey::from_bytes(&[0x42u8; 32]);

        let remaining_failures = Arc::new(AtomicUsize::new(2));
        let calls = Arc::new(AtomicUsize::new(0));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let peer_addr = listener.local_addr().unwrap();
        let svc = FlakyPeerServer {
            peer_key: peer_key.clone(),
            remaining_failures: Arc::clone(&remaining_failures),
            calls: Arc::clone(&calls),
        };
        let server_handle = tokio::spawn(async move {
            let _ = Server::builder()
                .tls_config(peer_tls.server_tls_config())
                .unwrap()
                .add_service(FederationQuarantineServiceServer::new(svc))
                .serve_with_incoming(TcpListenerStream::new(listener))
                .await;
        });

        let peer = QuarantinePeerEndpoint {
            hub_id: "peer-flaky".into(),
            region_id: "us-east-1".into(),
            url: format!("https://{peer_addr}"),
            server_domain: "peer-flaky.arkhe.local".into(),
            verifying_key: peer_key.verifying_key(),
        };

        let make_order = |seq: u64| -> NetworkQuarantineOrder {
            let now = current_unix_secs() as i64;
            let mut order = NetworkQuarantineOrder {
                protocol_version: PROTOCOL_VERSION.into(),
                order_id: format!("quarantine-resilience-{seq}"),
                issuer_hub_id: "gateway-resilience".into(),
                region_id: "us-east-1".into(),
                reason: "resilience-test".into(),
                coherence_score_e6: 100_000,
                threshold_e6: 750_000,
                issued_at_unix: now,
                expires_at_unix: now + 600,
                attestations: Vec::new(),
                canonical_digest: Vec::new(),
                signer_public_key: Vec::new(),
                signature: Vec::new(),
                ood_hold_state: OodHoldState::Quarantined as i32,
            };
            sign_quarantine_order(&mut order, &gateway_key);
            order
        };

        let pool = Arc::new(PeerChannelPool::with_resilience(
            gateway_tls,
            Duration::from_secs(2),
            PeerResilienceConfig {
                max_retries: 2,
                retry_base_backoff: Duration::from_millis(10),
                failure_threshold: 2,
                circuit_open_duration: Duration::from_millis(120),
            },
        ));

        // 2a. Falha transitória (2x Unavailable -> sucesso na 3a tentativa): deve recuperar via retry.
        let ack = HeartbeatRelayer::propagate_quarantine_to_peer(
            Arc::clone(&pool),
            peer.clone(),
            make_order(1),
            Duration::from_secs(2),
        )
        .await
        .expect("retry limitado deve recuperar de 2 erros transitórios Unavailable");
        assert!(ack.quarantine_active);
        assert_eq!(calls.load(Ordering::SeqCst), 3);
        assert!(!pool.is_circuit_open(&peer).await);
        assert_eq!(pool.consecutive_failures(&peer).await, 0);

        // 2b. Falhas consecutivas até failure_threshold (2): circuito deve abrir e bloquear novas RPCs.
        remaining_failures.store(100, Ordering::SeqCst);
        for seq in 2..=3 {
            let err = HeartbeatRelayer::propagate_quarantine_to_peer(
                Arc::clone(&pool),
                peer.clone(),
                make_order(seq),
                Duration::from_secs(2),
            )
            .await
            .expect_err("peer indisponível deve falhar após esgotar retentativas");
            assert!(err.contains("peer-flaky"), "erro inesperado: {err}");
        }
        assert!(
            pool.is_circuit_open(&peer).await,
            "circuit-breaker deve abrir após failure_threshold falhas consecutivas"
        );
        let calls_when_opened = calls.load(Ordering::SeqCst);

        // Enquanto o circuito está aberto, falha imediatamente sem acionar o servidor remoto.
        let fast_fail = HeartbeatRelayer::propagate_quarantine_to_peer(
            Arc::clone(&pool),
            peer.clone(),
            make_order(4),
            Duration::from_secs(2),
        )
        .await
        .expect_err("circuit-breaker aberto deve falhar rapidamente (fail-closed)");
        assert!(
            fast_fail.contains("circuit breaker open"),
            "erro deveria indicar circuit breaker aberto, obteve: {fast_fail}"
        );
        assert_eq!(
            calls.load(Ordering::SeqCst),
            calls_when_opened,
            "chamada com circuito aberto não pode enviar RPC ao peer"
        );

        // 2c. Após janela de cooldown (half-open), peer saudável volta a ser aceito e fecha o circuito.
        remaining_failures.store(0, Ordering::SeqCst);
        tokio::time::sleep(Duration::from_millis(150)).await;
        assert!(
            !pool.is_circuit_open(&peer).await,
            "circuit-breaker deve sair do estado aberto após o cooldown (half-open)"
        );
        let recovered_ack = HeartbeatRelayer::propagate_quarantine_to_peer(
            Arc::clone(&pool),
            peer.clone(),
            make_order(5),
            Duration::from_secs(2),
        )
        .await
        .expect("tentativa half-open após cooldown deve suceder e fechar o circuito");
        assert!(recovered_ack.quarantine_active);
        assert!(!pool.is_circuit_open(&peer).await);
        assert_eq!(pool.consecutive_failures(&peer).await, 0);

        server_handle.abort();
    }
}
