//! Módulo relayer embutido no `arkhe-safety-gateway`.
//!
//! Lê o estado de heartbeat de `xclock-heartbeat-supervisor` (CosmWasm),
//! publica `recordHeartbeat(uint64 junoHeight, uint64 junoTimestamp, bytes32 proofHash)`
//! em `SafetyPlane.sol`, monitora `isHeartbeatFresh` / `circuitBreakerTripped` e
//! sincroniza o TTL com `arkhe-safety-daemon`. Qualquer expiração de TTL, veto
//! on-chain ou falha de comunicação dispara `trigger_e_stop` fail-closed.

use crate::daemon_client::SafetyDaemonClient;
use arkhe_federation_proto::{
    connect_mtls_channel, sign_quarantine_order, verify_coherence_report, verify_quarantine_ack,
    CoherenceReport, FederationQuarantineServiceClient, MtlsMaterials, NetworkQuarantineOrder,
    QuarantineAck, DEFAULT_RPC_TIMEOUT, PROTOCOL_VERSION,
};
use async_trait::async_trait;
use base64::{engine::general_purpose::STANDARD as BASE64_STANDARD, Engine as _};
use ed25519_dalek::{SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// Resposta de consulta `{"heartbeat_state":{}}` do contrato `xclock-heartbeat-supervisor`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HeartbeatStateResponse {
    pub tick_count: u64,
    pub last_block_height: u64,
    pub last_block_time: u64,
    pub last_hash: String,
    #[serde(default)]
    pub unjail_count: u64,
    #[serde(default)]
    pub last_unjail_height: u64,
    #[serde(default)]
    pub last_unjail_time: u64,
}

/// Snapshot somente-leitura do estado on-chain em `SafetyPlane.sol`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OnChainSafetyStatus {
    pub heartbeat_fresh: bool,
    pub circuit_breaker_tripped: bool,
    pub last_heartbeat_block_height: u64,
    pub last_heartbeat_timestamp: u64,
    pub heartbeat_ttl_seconds: u64,
}

/// Resultado de um ciclo do relayer de heartbeat.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RelayerTickOutcome {
    Synced { juno_height: u64, ttl_secs: u64 },
    HeartbeatAlreadyCurrent { juno_height: u64 },
    EStopTriggered { reason: String },
}

/// Cliente para consultar o supervisor CosmWasm `xclock-heartbeat-supervisor`.
#[async_trait]
pub trait XClockSupervisorClient: Send + Sync {
    async fn query_heartbeat_state(&self) -> Result<HeartbeatStateResponse, String>;
}

/// Cliente para interagir com `SafetyPlane.sol` (`recordHeartbeat`, `isHeartbeatFresh`, `circuitBreakerTripped`).
#[async_trait]
pub trait SafetyPlaneOnChainClient: Send + Sync {
    async fn record_heartbeat(
        &self,
        juno_height: u64,
        juno_timestamp: u64,
        proof_hash: [u8; 32],
    ) -> Result<String, String>;

    async fn query_onchain_status(&self) -> Result<OnChainSafetyStatus, String>;
}

/// Implementação HTTP/LCD para consultar `xclock-heartbeat-supervisor` em um nó Juno.
#[derive(Debug, Clone)]
pub struct HttpXClockSupervisorClient {
    lcd_base_url: String,
    contract_address: String,
    http: reqwest::Client,
}

impl HttpXClockSupervisorClient {
    pub fn new(
        lcd_base_url: impl Into<String>,
        contract_address: impl Into<String>,
        timeout: Duration,
    ) -> Result<Self, String> {
        let http = reqwest::Client::builder()
            .timeout(timeout)
            .build()
            .map_err(|e| format!("falha ao inicializar cliente HTTP Juno LCD: {e}"))?;
        Ok(Self {
            lcd_base_url: lcd_base_url.into().trim_end_matches('/').to_string(),
            contract_address: contract_address.into(),
            http,
        })
    }
}

#[derive(Deserialize)]
struct SmartQueryEnvelope {
    data: HeartbeatStateResponse,
}

#[async_trait]
impl XClockSupervisorClient for HttpXClockSupervisorClient {
    async fn query_heartbeat_state(&self) -> Result<HeartbeatStateResponse, String> {
        let query_b64 = BASE64_STANDARD.encode(r#"{"heartbeat_state":{}}"#);
        let url = format!(
            "{}/cosmwasm/wasm/v1/contract/{}/smart/{}",
            self.lcd_base_url, self.contract_address, query_b64
        );
        let resp = self
            .http
            .get(&url)
            .send()
            .await
            .map_err(|e| format!("falha ao consultar xclock-heartbeat-supervisor: {e}"))?;
        if !resp.status().is_success() {
            return Err(format!(
                "xclock-heartbeat-supervisor retornou HTTP {}",
                resp.status()
            ));
        }
        let envelope: SmartQueryEnvelope = resp
            .json()
            .await
            .map_err(|e| format!("JSON inválido de xclock-heartbeat-supervisor: {e}"))?;
        Ok(envelope.data)
    }
}

/// Converte `last_hash` (hex de 32 bytes ou texto arbitrário) em `bytes32` determinístico.
pub fn derive_proof_hash(last_hash: &str) -> Result<[u8; 32], String> {
    let trimmed = last_hash.trim();
    if trimmed.is_empty() {
        return Err("last_hash vazio no xclock-heartbeat-supervisor".into());
    }
    let cleaned = trimmed.strip_prefix("0x").unwrap_or(trimmed);
    if cleaned.len() == 64 {
        if let Ok(bytes) = hex::decode(cleaned) {
            if let Ok(arr) = <[u8; 32]>::try_from(bytes.as_slice()) {
                if arr != [0u8; 32] {
                    return Ok(arr);
                }
            }
        }
    }
    Ok(*blake3::hash(trimmed.as_bytes()).as_bytes())
}

/// Codifica o calldata ABI de `recordHeartbeat(uint64,uint64,bytes32)` para `SafetyPlane.sol`.
pub fn encode_record_heartbeat_calldata(
    selector: [u8; 4],
    juno_height: u64,
    juno_timestamp: u64,
    proof_hash: [u8; 32],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(4 + 32 * 3);
    out.extend_from_slice(&selector);
    let mut word1 = [0u8; 32];
    word1[24..].copy_from_slice(&juno_height.to_be_bytes());
    out.extend_from_slice(&word1);
    let mut word2 = [0u8; 32];
    word2[24..].copy_from_slice(&juno_timestamp.to_be_bytes());
    out.extend_from_slice(&word2);
    out.extend_from_slice(&proof_hash);
    out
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

impl QuarantineMeshConfig {
    #[must_use]
    pub fn default_timeout() -> Duration {
        DEFAULT_RPC_TIMEOUT
    }
}

/// Relayer embutido que conecta `xclock-heartbeat-supervisor`, `SafetyPlane.sol`,
/// `arkhe-safety-daemon` e os pares `FederationQuarantineService`.
pub struct HeartbeatRelayer {
    supervisor: Arc<dyn XClockSupervisorClient>,
    onchain: Arc<dyn SafetyPlaneOnChainClient>,
    daemon: SafetyDaemonClient,
    config: RelayerConfig,
    quarantine_mesh: Option<QuarantineMeshConfig>,
    last_relayed_height: AtomicU64,
    quarantine_seq: AtomicU64,
}

impl HeartbeatRelayer {
    pub fn new(
        supervisor: Arc<dyn XClockSupervisorClient>,
        onchain: Arc<dyn SafetyPlaneOnChainClient>,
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
            match connect_mtls_channel(
                &peer.url,
                &peer.server_domain,
                &mesh.mtls,
                mesh.rpc_timeout,
            )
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
    /// Fail-closed: qualquer veto on-chain (`circuitBreakerTripped`), expiração de TTL
    /// (`!isHeartbeatFresh` ou relógio além do TTL) ou falha de comunicação aciona
    /// `trigger_e_stop` em `arkhe-safety-daemon`.
    pub async fn sync_once(&self) -> RelayerTickOutcome {
        self.sync_once_at(current_unix_secs()).await
    }

    pub async fn sync_once_at(&self, now_unix_secs: u64) -> RelayerTickOutcome {
        // 1. Verificar estado atual on-chain (vetos / disjuntor têm precedência imediata).
        let onchain_before = match self.onchain.query_onchain_status().await {
            Ok(status) => status,
            Err(err) => {
                let reason = format!("onchain_safety_plane_unreachable:{err}");
                let _ = self.daemon.trigger_e_stop(&reason).await;
                return RelayerTickOutcome::EStopTriggered { reason };
            }
        };

        if onchain_before.circuit_breaker_tripped {
            let reason = "onchain_circuit_breaker_tripped".to_string();
            let _ = self.daemon.trigger_e_stop(&reason).await;
            let _ = self.broadcast_network_quarantine(&reason, 0, 1_000_000).await;
            return RelayerTickOutcome::EStopTriggered { reason };
        }

        // 2. Consultar estado de heartbeat no supervisor CosmWasm x/clock v2.
        let hb = match self.supervisor.query_heartbeat_state().await {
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

        let proof_hash = match derive_proof_hash(&hb.last_hash) {
            Ok(h) => h,
            Err(err) => {
                let reason = format!("xclock_invalid_proof_hash:{err}");
                let _ = self.daemon.trigger_e_stop(&reason).await;
                return RelayerTickOutcome::EStopTriggered { reason };
            }
        };

        let prev_height = self.last_relayed_height.load(Ordering::Acquire);
        if hb.last_block_height > prev_height {
            // 4. Publicar recordHeartbeat em SafetyPlane.sol.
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

        // 5. Revalidar on-chain que isHeartbeatFresh permanece verdadeiro e sem disjuntor.
        let onchain_after = match self.onchain.query_onchain_status().await {
            Ok(status) => status,
            Err(err) => {
                let reason = format!("onchain_post_heartbeat_check_failed:{err}");
                let _ = self.daemon.trigger_e_stop(&reason).await;
                return RelayerTickOutcome::EStopTriggered { reason };
            }
        };

        if onchain_after.circuit_breaker_tripped || !onchain_after.heartbeat_fresh {
            let reason = format!(
                "onchain_safety_plane_not_fresh:circuit_breaker={},heartbeat_fresh={}",
                onchain_after.circuit_breaker_tripped, onchain_after.heartbeat_fresh
            );
            let _ = self.daemon.trigger_e_stop(&reason).await;
            if onchain_after.circuit_breaker_tripped {
                let _ = self.broadcast_network_quarantine(&reason, 0, 1_000_000).await;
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
}

fn current_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}
