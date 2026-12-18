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
use arkhe_federation_proto::{
    connect_mtls_channel, sign_quarantine_ack, sign_quarantine_order,
    validate_request_peer_identity, verify_coherence_report, verify_quarantine_ack,
    CoherenceReport, FederationQuarantineService, FederationQuarantineServiceClient,
    FederationQuarantineServiceServer, MtlsMaterials, NetworkQuarantineOrder, QuarantineAck,
    DEFAULT_RPC_TIMEOUT, PROTOCOL_VERSION,
};
pub use arkhe_kernel::safety_lease::derive_evm_proof_hash;
pub use arkhe_lease_distributor::{
    encode_record_heartbeat_calldata, solidity_selector, CosmWasmXClockObserver, DistributorError,
    EvmJsonRpcSafetyPlaneClient, EvmSafetyPlaneState, SafetyPlaneEvmClient, XClockHeartbeatState,
    XClockObserver,
};
use ed25519_dalek::{SigningKey, VerifyingKey};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const METRIC_RELAYER_ESTOP_IPC_ERRORS_TOTAL: &str =
    "arkhe_safety_gateway_relayer_estop_ipc_errors_total";
const METRIC_RELAYER_QUARANTINE_ERRORS_TOTAL: &str =
    "arkhe_safety_gateway_relayer_quarantine_errors_total";
const METRIC_RELAYER_TICKS_TOTAL: &str = "arkhe_safety_gateway_relayer_ticks_total";

/// Resultado de um ciclo do relayer de heartbeat.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RelayerTickOutcome {
    Synced { juno_height: u64, ttl_secs: u64 },
    HeartbeatAlreadyCurrent { juno_height: u64 },
    EStopTriggered { reason: String },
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
}

impl QuarantineMeshConfig {
    #[must_use]
    pub fn default_timeout() -> Duration {
        DEFAULT_RPC_TIMEOUT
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
    /// Sobe o servidor gRPC mTLS de entrada de coerência do gateway com desligamento gracioso.
    pub async fn spawn_mtls_server(
        self,
        listen_addr: std::net::SocketAddr,
        mtls: &MtlsMaterials,
        rpc_timeout: Duration,
        mut shutdown_rx: tokio::sync::watch::Receiver<bool>,
    ) -> Result<(std::net::SocketAddr, tokio::task::JoinHandle<()>), String> {
        let tls = mtls.server_tls_config();
        let builder = tonic::transport::Server::builder()
            .tls_config(tls)
            .map_err(|e| format!("FAIL_CLOSED: invalid gateway quarantine mTLS config: {e}"))?;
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
    last_relayed_height: AtomicU64,
    quarantine_seq: AtomicU64,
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
            last_relayed_height: AtomicU64::new(0),
            quarantine_seq: AtomicU64::new(0),
        }
    }

    /// Conecta o relayer à malha `FederationQuarantineService` para propagação coletiva em rede.
    #[must_use]
    pub fn with_quarantine_mesh(mut self, mesh: QuarantineMeshConfig) -> Self {
        self.quarantine_mesh = Some(mesh);
        self
    }

    async fn trigger_e_stop_logged(&self, reason: &str) {
        match self.daemon.trigger_e_stop(reason).await {
            Ok(resp) if resp.ok => {
                tracing::warn!(
                    reason = %reason,
                    code = %resp.code,
                    "E-stop acionado no arkhe-safety-daemon pelo relayer"
                );
            }
            Ok(resp) => {
                metrics::counter!(
                    METRIC_RELAYER_ESTOP_IPC_ERRORS_TOTAL,
                    "kind" => "daemon_rejected",
                )
                .increment(1);
                tracing::error!(
                    reason = %reason,
                    code = %resp.code,
                    error = ?resp.error,
                    "arkhe-safety-daemon rejeitou trigger_e_stop do relayer"
                );
            }
            Err(err) => {
                metrics::counter!(
                    METRIC_RELAYER_ESTOP_IPC_ERRORS_TOTAL,
                    "kind" => "transport_error",
                )
                .increment(1);
                tracing::error!(
                    reason = %reason,
                    error = %err,
                    "falha de IPC ao acionar trigger_e_stop no arkhe-safety-daemon"
                );
            }
        }
    }

    async fn broadcast_network_quarantine_logged(
        &self,
        reason: &str,
        coherence_score_e6: u64,
        threshold_e6: u64,
    ) {
        if let Err(err) = self
            .broadcast_network_quarantine(reason, coherence_score_e6, threshold_e6)
            .await
        {
            tracing::warn!(
                reason = %reason,
                error = %err,
                "propagação de quarentena em rede falhou durante acionamento fail-closed do relayer"
            );
        }
    }

    fn record_tick_outcome(outcome: &RelayerTickOutcome) {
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
            self.trigger_e_stop_logged(&reason).await;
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
        };
        sign_quarantine_order(&mut order, &mesh.signing_key);

        let mut acks = Vec::with_capacity(mesh.peers.len());
        let mut errors = Vec::new();
        for peer in &mesh.peers {
            match connect_mtls_channel(&peer.url, &peer.server_domain, &mesh.mtls, mesh.rpc_timeout)
                .await
            {
                Ok(ch) => {
                    let mut client = FederationQuarantineServiceClient::new(ch);
                    let mut req = tonic::Request::new(order.clone());
                    req.set_timeout(mesh.rpc_timeout);
                    match client.propagate_quarantine(req).await {
                        Ok(resp) => {
                            let ack = resp.into_inner();
                            match verify_quarantine_ack(&ack, &peer.verifying_key) {
                                Ok(_) => acks.push(ack),
                                Err(err) => errors.push(format!(
                                    "peer {} invalid QuarantineAck: {err}",
                                    peer.hub_id
                                )),
                            }
                        }
                        Err(status) => errors.push(format!(
                            "peer {} propagate_quarantine failed: {status}",
                            peer.hub_id
                        )),
                    }
                }
                Err(err) => errors.push(format!("peer {} mTLS connect failed: {err}", peer.hub_id)),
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

    /// Executa um ciclo síncrono de leitura, publicação on-chain e sincronização de TTL.
    ///
    /// Fail-closed: qualquer veto on-chain (`circuitBreakerTripped` ou `SAFETY_VETO`),
    /// expiração de TTL (`!isHeartbeatFresh` ou relógio além do TTL) ou falha de
    /// comunicação aciona `trigger_e_stop` em `arkhe-safety-daemon`.
    pub async fn sync_once(&self) -> RelayerTickOutcome {
        self.sync_once_at(current_unix_secs()).await
    }

    pub async fn sync_once_at(&self, now_unix_secs: u64) -> RelayerTickOutcome {
        // 1. Verificar estado atual on-chain (vetos / disjuntor têm precedência imediata).
        let onchain_before = match self.onchain.fetch_safety_state().await {
            Ok(status) => status,
            Err(err) => {
                let reason = format!("onchain_safety_plane_unreachable:{err}");
                self.trigger_e_stop_logged(&reason).await;
                return RelayerTickOutcome::EStopTriggered { reason };
            }
        };

        if onchain_before.circuit_breaker_tripped || onchain_before.safety_veto_active {
            let reason = if onchain_before.safety_veto_active {
                "onchain_safety_veto_active".to_string()
            } else {
                "onchain_circuit_breaker_tripped".to_string()
            };
            self.trigger_e_stop_logged(&reason).await;
            self.broadcast_network_quarantine_logged(&reason, 0, 1_000_000)
                .await;
            return RelayerTickOutcome::EStopTriggered { reason };
        }

        // 2. Consultar estado de heartbeat no supervisor CosmWasm x/clock v2.
        let hb = match self.supervisor.fetch_heartbeat_state().await {
            Ok(state) => state,
            Err(err) => {
                let reason = format!("xclock_supervisor_unreachable:{err}");
                self.trigger_e_stop_logged(&reason).await;
                return RelayerTickOutcome::EStopTriggered { reason };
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
            self.trigger_e_stop_logged(&reason).await;
            return RelayerTickOutcome::EStopTriggered { reason };
        }

        if hb.last_hash.trim().is_empty() {
            let reason = "xclock_invalid_proof_hash:last_hash_empty".to_string();
            self.trigger_e_stop_logged(&reason).await;
            return RelayerTickOutcome::EStopTriggered { reason };
        }

        // 3. Verificar expiração de TTL do heartbeat vindo do supervisor Juno.
        let age_secs = now_unix_secs.saturating_sub(hb.last_block_time);
        if age_secs > ttl_secs {
            let reason = format!(
                "xclock_heartbeat_ttl_expired:age={}s>ttl={}s",
                age_secs, ttl_secs
            );
            self.trigger_e_stop_logged(&reason).await;
            return RelayerTickOutcome::EStopTriggered { reason };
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
                self.trigger_e_stop_logged(&reason).await;
                return RelayerTickOutcome::EStopTriggered { reason };
            }
            self.last_relayed_height
                .store(hb.last_block_height, Ordering::Release);
        }

        // 5. Revalidar on-chain que isHeartbeatFresh permanece verdadeiro e sem disjuntor/veto.
        let onchain_after = match self.onchain.fetch_safety_state().await {
            Ok(status) => status,
            Err(err) => {
                let reason = format!("onchain_post_heartbeat_check_failed:{err}");
                self.trigger_e_stop_logged(&reason).await;
                return RelayerTickOutcome::EStopTriggered { reason };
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
            self.trigger_e_stop_logged(&reason).await;
            if onchain_after.circuit_breaker_tripped {
                self.broadcast_network_quarantine_logged(&reason, 0, 1_000_000)
                    .await;
            }
            return RelayerTickOutcome::EStopTriggered { reason };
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
                self.trigger_e_stop_logged(&reason).await;
                RelayerTickOutcome::EStopTriggered { reason }
            }
            Err(err) => {
                let reason = format!("daemon_heartbeat_sync_failed:{err}");
                self.trigger_e_stop_logged(&reason).await;
                RelayerTickOutcome::EStopTriggered { reason }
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

    fn parse_prometheus_counter(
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
    async fn relayer_increments_estop_ipc_error_counter_on_daemon_failure() {
        let _ = arkhe_observability::prometheus_handle();

        let before = parse_prometheus_counter(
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
            matches!(outcome, RelayerTickOutcome::EStopTriggered { .. }),
            "expected EStopTriggered when on-chain client is unreachable, got {outcome:?}"
        );

        let after = parse_prometheus_counter(
            &arkhe_observability::render_metrics(),
            METRIC_RELAYER_ESTOP_IPC_ERRORS_TOTAL,
            "kind",
            "transport_error",
        );
        assert_eq!(
            after,
            before + 1,
            "expected {METRIC_RELAYER_ESTOP_IPC_ERRORS_TOTAL}{{kind=\"transport_error\"}} to increment by 1 when daemon.trigger_e_stop fails"
        );
    }

    #[test]
    fn record_tick_outcome_increments_relayer_tick_counters() {
        let _ = arkhe_observability::prometheus_handle();

        let rendered_before = arkhe_observability::render_metrics();
        let synced_before = parse_prometheus_counter(
            &rendered_before,
            METRIC_RELAYER_TICKS_TOTAL,
            "outcome",
            "synced",
        );
        let current_before = parse_prometheus_counter(
            &rendered_before,
            METRIC_RELAYER_TICKS_TOTAL,
            "outcome",
            "heartbeat_already_current",
        );
        let estop_before = parse_prometheus_counter(
            &rendered_before,
            METRIC_RELAYER_TICKS_TOTAL,
            "outcome",
            "e_stop_triggered",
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

        let rendered_after = arkhe_observability::render_metrics();
        assert_eq!(
            parse_prometheus_counter(
                &rendered_after,
                METRIC_RELAYER_TICKS_TOTAL,
                "outcome",
                "synced",
            ),
            synced_before + 1
        );
        assert_eq!(
            parse_prometheus_counter(
                &rendered_after,
                METRIC_RELAYER_TICKS_TOTAL,
                "outcome",
                "heartbeat_already_current",
            ),
            current_before + 1
        );
        assert_eq!(
            parse_prometheus_counter(
                &rendered_after,
                METRIC_RELAYER_TICKS_TOTAL,
                "outcome",
                "e_stop_triggered",
            ),
            estop_before + 1
        );
    }
}
