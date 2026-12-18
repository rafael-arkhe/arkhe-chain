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
    verify_quarantine_order_any_trusted, CoherenceReport, FederationQuarantineService,
    FederationQuarantineServiceClient, MtlsMaterials, NetworkQuarantineOrder, QuarantineAck,
    DEFAULT_RPC_TIMEOUT, PROTOCOL_VERSION,
};
pub use arkhe_kernel::safety_lease::derive_evm_proof_hash;
pub use arkhe_lease_distributor::{
    encode_record_heartbeat_calldata, solidity_selector, CosmWasmXClockObserver, DistributorError,
    EvmJsonRpcSafetyPlaneClient, EvmSafetyPlaneState, SafetyPlaneEvmClient, XClockHeartbeatState,
    XClockObserver,
};
use async_trait::async_trait;
use ed25519_dalek::{SigningKey, VerifyingKey};
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tonic::{Request, Response, Status};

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

impl QuarantinePeerEndpoint {
    /// Faz parsing de lista separada por vírgulas no formato
    /// `hub_id|region_id|url|server_domain|pubkey_hex` em modo fail-closed.
    pub fn parse_list(raw: &str) -> Result<Vec<Self>, String> {
        let mut peers = Vec::new();
        for entry in raw.split(',').map(str::trim).filter(|s| !s.is_empty()) {
            let parts: Vec<&str> = entry.split('|').map(str::trim).collect();
            if parts.len() != 5 {
                return Err(
                    "FAIL_CLOSED: cada entrada de ARKHE_QUARANTINE_PEERS deve seguir hub_id|region_id|url|server_domain|pubkey_hex"
                        .into(),
                );
            }
            if parts[0].is_empty() || parts[1].is_empty() || parts[3].is_empty() {
                return Err(
                    "FAIL_CLOSED: hub_id, region_id e server_domain são obrigatórios em ARKHE_QUARANTINE_PEERS"
                        .into(),
                );
            }
            if !parts[2].starts_with("https://") {
                return Err(format!(
                    "FAIL_CLOSED: endpoint de quarentena do hub '{}' deve usar https:// (mTLS)",
                    parts[0]
                ));
            }
            let key_bytes = hex::decode(parts[4]).map_err(|e| {
                format!(
                    "FAIL_CLOSED: chave pública hex inválida para peer '{}': {e}",
                    parts[0]
                )
            })?;
            let arr: [u8; 32] = key_bytes.try_into().map_err(|_| {
                format!(
                    "FAIL_CLOSED: chave pública do peer '{}' deve ter 32 bytes (64 hex)",
                    parts[0]
                )
            })?;
            let verifying_key = VerifyingKey::from_bytes(&arr).map_err(|e| {
                format!(
                    "FAIL_CLOSED: chave pública Ed25519 inválida para peer '{}': {e}",
                    parts[0]
                )
            })?;
            peers.push(Self {
                hub_id: parts[0].to_string(),
                region_id: parts[1].to_string(),
                url: parts[2].to_string(),
                server_domain: parts[3].to_string(),
                verifying_key,
            });
        }
        if peers.is_empty() {
            return Err("FAIL_CLOSED: ARKHE_QUARANTINE_PEERS não pode estar vazio".into());
        }
        Ok(peers)
    }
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

impl QuarantineMeshConfig {
    #[must_use]
    pub fn default_timeout() -> Duration {
        DEFAULT_RPC_TIMEOUT
    }

    /// Carrega materiais mTLS do disco em modo fail-closed.
    pub fn load_mtls(
        ca_cert_path: &Path,
        cert_path: &Path,
        key_path: &Path,
    ) -> Result<MtlsMaterials, String> {
        Ok(MtlsMaterials {
            ca_cert_pem: std::fs::read(ca_cert_path).map_err(|e| {
                format!(
                    "FAIL_CLOSED: falha ao ler CA mTLS {}: {e}",
                    ca_cert_path.display()
                )
            })?,
            cert_pem: std::fs::read(cert_path).map_err(|e| {
                format!(
                    "FAIL_CLOSED: falha ao ler certificado mTLS {}: {e}",
                    cert_path.display()
                )
            })?,
            key_pem: std::fs::read(key_path).map_err(|e| {
                format!(
                    "FAIL_CLOSED: falha ao ler chave mTLS {}: {e}",
                    key_path.display()
                )
            })?,
        })
    }
}

/// Observador fail-closed usado quando apenas a malha de quarentena (sem RPC Juno) está ativa.
pub struct UnconfiguredXClockObserver;

#[async_trait]
impl XClockObserver for UnconfiguredXClockObserver {
    async fn fetch_heartbeat_state(&self) -> Result<XClockHeartbeatState, DistributorError> {
        Err(DistributorError::Config(
            "xclock-heartbeat-supervisor não configurado no arkhe-safety-gateway".into(),
        ))
    }
}

/// Cliente fail-closed usado quando apenas a malha de quarentena (sem RPC EVM) está ativa.
pub struct UnconfiguredSafetyPlaneClient;

#[async_trait]
impl SafetyPlaneEvmClient for UnconfiguredSafetyPlaneClient {
    async fn fetch_safety_state(&self) -> Result<EvmSafetyPlaneState, DistributorError> {
        Err(DistributorError::Config(
            "SafetyPlane.sol EVM RPC não configurado no arkhe-safety-gateway".into(),
        ))
    }

    async fn record_heartbeat(
        &self,
        _juno_height: u64,
        _juno_timestamp: u64,
        _proof_hash: [u8; 32],
    ) -> Result<String, DistributorError> {
        Err(DistributorError::Config(
            "SafetyPlane.sol EVM RPC não configurado no arkhe-safety-gateway".into(),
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
            let _ = self.daemon.trigger_e_stop(&reason).await;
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
            return Err(format!(
                "FAIL_CLOSED: failed to propagate quarantine to peers: {}",
                errors.join("; ")
            ));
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
                let _ = self.daemon.trigger_e_stop(&reason).await;
                return RelayerTickOutcome::EStopTriggered { reason };
            }
        };

        if onchain_before.circuit_breaker_tripped || onchain_before.safety_veto_active {
            let reason = if onchain_before.safety_veto_active {
                "onchain_safety_veto_active".to_string()
            } else {
                "onchain_circuit_breaker_tripped".to_string()
            };
            let _ = self.daemon.trigger_e_stop(&reason).await;
            let _ = self
                .broadcast_network_quarantine(&reason, 0, 1_000_000)
                .await;
            return RelayerTickOutcome::EStopTriggered { reason };
        }

        // 2. Consultar estado de heartbeat no supervisor CosmWasm x/clock v2.
        let hb = match self.supervisor.fetch_heartbeat_state().await {
            Ok(state) => state,
            Err(err) => {
                let reason = format!("xclock_supervisor_unreachable:{err}");
                let _ = self.daemon.trigger_e_stop(&reason).await;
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
            let _ = self.daemon.trigger_e_stop(&reason).await;
            return RelayerTickOutcome::EStopTriggered { reason };
        }

        if hb.last_hash.trim().is_empty() {
            let reason = "xclock_invalid_proof_hash:last_hash_empty".to_string();
            let _ = self.daemon.trigger_e_stop(&reason).await;
            return RelayerTickOutcome::EStopTriggered { reason };
        }

        // 3. Verificar expiração de TTL do heartbeat vindo do supervisor Juno.
        let age_secs = now_unix_secs.saturating_sub(hb.last_block_time);
        if age_secs > ttl_secs {
            let reason = format!(
                "xclock_heartbeat_ttl_expired:age={}s>ttl={}s",
                age_secs, ttl_secs
            );
            let _ = self.daemon.trigger_e_stop(&reason).await;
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
                let _ = self.daemon.trigger_e_stop(&reason).await;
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
                let _ = self.daemon.trigger_e_stop(&reason).await;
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
            let _ = self.daemon.trigger_e_stop(&reason).await;
            if onchain_after.circuit_breaker_tripped {
                let _ = self
                    .broadcast_network_quarantine(&reason, 0, 1_000_000)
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
                let _ = self.daemon.trigger_e_stop(&reason).await;
                RelayerTickOutcome::EStopTriggered { reason }
            }
            Err(err) => {
                let reason = format!("daemon_heartbeat_sync_failed:{err}");
                let _ = self.daemon.trigger_e_stop(&reason).await;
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
                let _ = self.sync_once().await;
            }
        })
    }

    /// Constrói um servidor gRPC [`FederationQuarantineService`] apoiado por este relayer.
    #[must_use]
    pub fn quarantine_service(
        self: &Arc<Self>,
        allowed_peers: Vec<String>,
    ) -> RelayerQuarantineService {
        RelayerQuarantineService {
            relayer: Arc::clone(self),
            allowed_peers,
        }
    }
}

/// Servidor gRPC [`FederationQuarantineService`] exposto pelo `arkhe-safety-gateway`.
pub struct RelayerQuarantineService {
    relayer: Arc<HeartbeatRelayer>,
    allowed_peers: Vec<String>,
}

#[tonic::async_trait]
impl FederationQuarantineService for RelayerQuarantineService {
    async fn report_coherence(
        &self,
        request: Request<CoherenceReport>,
    ) -> Result<Response<QuarantineAck>, Status> {
        validate_request_peer_identity(&request, &self.allowed_peers)?;
        let report = request.into_inner();
        let acks = self
            .relayer
            .report_coherence(report)
            .await
            .map_err(Status::permission_denied)?;
        let mesh = self.relayer.quarantine_mesh.as_ref().ok_or_else(|| {
            Status::failed_precondition(
                "FAIL_CLOSED: quarantine mesh not configured on HeartbeatRelayer",
            )
        })?;
        let now = current_unix_secs() as i64;
        let order_id = acks.first().map(|a| a.order_id.clone()).unwrap_or_default();
        let quarantine_active = acks.iter().any(|a| a.quarantine_active);
        let mut ack = QuarantineAck {
            protocol_version: PROTOCOL_VERSION.into(),
            hub_id: mesh.issuer_hub_id.clone(),
            region_id: mesh.region_id.clone(),
            order_id,
            quarantine_active,
            acked_at_unix: now,
            signer_public_key: Vec::new(),
            signature: Vec::new(),
        };
        sign_quarantine_ack(&mut ack, &mesh.signing_key);
        Ok(Response::new(ack))
    }

    async fn propagate_quarantine(
        &self,
        request: Request<NetworkQuarantineOrder>,
    ) -> Result<Response<QuarantineAck>, Status> {
        validate_request_peer_identity(&request, &self.allowed_peers)?;
        let order = request.into_inner();
        let mesh = self.relayer.quarantine_mesh.as_ref().ok_or_else(|| {
            Status::failed_precondition(
                "FAIL_CLOSED: quarantine mesh not configured on HeartbeatRelayer",
            )
        })?;
        let mut trusted = mesh.trusted_coherence_signers.clone();
        for peer in &mesh.peers {
            if !trusted.contains(&peer.verifying_key) {
                trusted.push(peer.verifying_key);
            }
        }
        verify_quarantine_order_any_trusted(&order, &trusted)
            .map_err(|e| Status::permission_denied(format!("FAIL_CLOSED: {e}")))?;
        let now = current_unix_secs() as i64;
        let active = order.expires_at_unix > now;
        if active {
            let _ = self.relayer.daemon.trigger_e_stop(&order.reason).await;
        }
        let mut ack = QuarantineAck {
            protocol_version: PROTOCOL_VERSION.into(),
            hub_id: mesh.issuer_hub_id.clone(),
            region_id: mesh.region_id.clone(),
            order_id: order.order_id,
            quarantine_active: active,
            acked_at_unix: now,
            signer_public_key: Vec::new(),
            signature: Vec::new(),
        };
        sign_quarantine_ack(&mut ack, &mesh.signing_key);
        Ok(Response::new(ack))
    }
}

fn current_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}
