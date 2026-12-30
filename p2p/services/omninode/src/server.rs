use std::net::SocketAddr;
use std::path::Path;
use std::sync::{Arc, RwLock};
use std::time::Instant;

use arkhe_afir::verifier::AfirReplaySnapshot;
use arkhe_core::{
    from_canonical_cbor, CallToken, Digest32, HaltState, JobReceipt, JobRecord, JobState,
    StopConfirmation,
};
use arkhe_crypto::{MlDsa65PublicKey, MLDSA65_PUBLIC_KEY_LEN};
pub use arkhe_inference_router::MAX_PERSISTED_CHAIN_STEPS;
use arkhe_inference_router::{
    verify_prepared_async, AttestationProof, RoutedInferenceEnvelope, RouterPersistedState,
    RoutingError, SemanticInferenceRouter,
};
use arkhe_p2p::p4_storage::EncryptedStorageEnvelope;
use arkhe_p2p_guard::{
    BroadcastRevocationBroadcaster, DenyAllQuarantineStore, GuardAdmissionPolicy, P2pGuardPolicy,
    PeerAdmissionPolicy, PeerQuarantineManager, QuarantineDecision, QuarantineError,
    QuarantinePolicy, RevocationBroadcaster, RevocationSignal, ViolationKind,
};
use arkhe_spice::{InferenceChain, InferenceStepNode};
use chrono::{Duration as ChronoDuration, SecondsFormat, Utc};
use ed25519_dalek::{Signature as Ed25519Signature, VerifyingKey as Ed25519VerifyingKey};
use futures::{SinkExt, StreamExt};
use governance_sidecar::{IpcRequest, IpcResponse, JobStopConfirmationInput, SidecarIpcClient};
use libp2p_core::multiaddr::Protocol;
use libp2p_core::Multiaddr;
use libp2p_identity::{Keypair, PeerId};
use opentelemetry::KeyValue;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use tokio::net::TcpListener;
use tokio::sync::{oneshot, Mutex as AsyncMutex, Semaphore};
use tokio_tungstenite::tungstenite::{
    handshake::server::{ErrorResponse, Request as WsRequest, Response as WsResponse},
    http::StatusCode,
    protocol::WebSocketConfig,
    Error as WsError, Message as WsMessage,
};

use crate::health::OmniNodeHealthMonitor;
use crate::kya_handshake::{
    PeerAdmissionVerifier, PeerHandshakeCredentials, PeerHandshakeError, VerifiedPeerAdmission,
};
use crate::libp2p_transport::{
    serve_libp2p_until_with_health, serve_libp2p_with_health_and_shutdown,
};
use crate::storage::{ChunkStorage, PersistedReplayNonce, PersistedStepRecord};
use crate::transport_route::{
    ActiveRouteTracker, RouteTelemetrySnapshot, TransportAntiDowngradePolicy,
};

pub use crate::libp2p_transport::{send_request, send_request_with_overlay, OMNINODE_RPC_PROTOCOL};

/// Limite máximo de bytes por frame CBOR de requisição recebida via `libp2p`.
pub const MAX_REQUEST_BYTES: usize = 4 * 1024 * 1024;

/// Versão canônica do protocolo de handshake autenticado do Browser Node (`@arkhe/p2p-browser-sdk`).
pub const BROWSER_HANDSHAKE_PROTOCOL_VERSION: &str = "arkhe-p2p-browser/1";

/// Rota WebSocket canônica exposta pelo `omninode` para o handshake autenticado do Browser Node.
pub const BROWSER_HANDSHAKE_PATH: &str = "/p2p/browser-handshake";

const BROWSER_CHALLENGE_DOMAIN_SEPARATOR: &str = "arkhe-p2p-browser-challenge-v1";
const BROWSER_HANDSHAKE_DOMAIN_SEPARATOR: &str = "arkhe-p2p-browser-handshake-v1";
const BROWSER_RECEIPT_DOMAIN_SEPARATOR: &str = "arkhe-p2p-browser-receipt-v1";

/// Mensagem inicial enviada pelo Browser Node no handshake autenticado (`/p2p/browser-handshake`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RelayHelloMessage {
    pub protocol_version: String,
    pub client_role: String,
    pub did: String,
    pub public_key_hex: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub relay_url: Option<String>,
}

/// Desafio assinado em Ed25519 emitido pelo `omninode` com seu `PeerId` real.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RelayHandshakeChallenge {
    #[serde(rename = "type")]
    pub kind: String,
    pub relay_id: String,
    pub relay_peer_id: String,
    pub relay_public_key_hex: String,
    pub nonce: String,
    pub issued_at: String,
    pub expires_at: String,
    pub challenge_signature_hex: String,
}

/// Resposta de autenticação assinada pela chave Ed25519 não-extraível do Browser Node.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RelayAuthenticateMessage {
    pub did: String,
    pub nonce: String,
    pub signature_hex: String,
}

/// Recibo de autenticação assinado em Ed25519 pelo `omninode` contendo apenas peers verificados.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RelayHandshakeReceipt {
    #[serde(rename = "type")]
    pub kind: String,
    pub relay_id: String,
    pub relay_peer_id: String,
    pub relay_public_key_hex: String,
    pub session_id: String,
    pub nonce: String,
    pub client_did: String,
    pub active_transport: String,
    pub verified_peer_ids: Vec<String>,
    pub verified_peer_count: usize,
    pub server_time: String,
    pub receipt_signature_hex: String,
}

/// Erro estruturado fail-closed retornado pelo `omninode` durante o handshake WebSocket.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RelayHandshakeErrorMessage {
    #[serde(rename = "type")]
    pub kind: String,
    pub code: String,
    pub message: String,
}

/// Frame assinado em Ed25519 enviado pelo Browser Node após a autenticação da sessão.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RelaySignedFrameMessage {
    pub frame_type: String,
    pub did: String,
    pub session_id: String,
    pub sent_at: String,
    pub payload_base64: String,
    pub signature_hex: String,
}

/// Envelope de mensagens enviadas pelo Browser Node ao `omninode`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "kebab-case")]
pub enum BrowserHandshakeInbound {
    Hello(RelayHelloMessage),
    Authenticate(RelayAuthenticateMessage),
    #[serde(rename = "signed-frame")]
    SignedFrame(RelaySignedFrameMessage),
}

/// Constrói o transcript canônico assinado pela chave Ed25519 do relay em [`RelayHandshakeChallenge`].
#[must_use]
pub fn build_browser_challenge_transcript(
    relay_peer_id: &str,
    relay_public_key_hex: &str,
    client_did: &str,
    nonce: &str,
    issued_at: &str,
    expires_at: &str,
) -> Vec<u8> {
    format!(
        "{BROWSER_CHALLENGE_DOMAIN_SEPARATOR}\nrelayPeerId={relay_peer_id}\nrelayPublicKeyHex={relay_public_key_hex}\nclientDid={client_did}\nnonce={nonce}\nissuedAt={issued_at}\nexpiresAt={expires_at}"
    )
    .into_bytes()
}

/// Constrói o transcript canônico assinado pela chave Ed25519 do Browser Node em [`RelayAuthenticateMessage`].
#[must_use]
pub fn build_browser_handshake_transcript(
    relay_url: &str,
    relay_id: &str,
    did: &str,
    nonce: &str,
    issued_at: &str,
    expires_at: &str,
) -> Vec<u8> {
    format!(
        "{BROWSER_HANDSHAKE_DOMAIN_SEPARATOR}\nrelayUrl={relay_url}\nrelayId={relay_id}\ndid={did}\nnonce={nonce}\nissuedAt={issued_at}\nexpiresAt={expires_at}"
    )
    .into_bytes()
}

/// Constrói o transcript canônico assinado pela chave Ed25519 do relay em [`RelayHandshakeReceipt`].
#[allow(clippy::too_many_arguments)]
#[must_use]
pub fn build_browser_receipt_transcript(
    relay_peer_id: &str,
    session_id: &str,
    client_did: &str,
    nonce: &str,
    active_transport: &str,
    verified_peer_ids: &[String],
    verified_peer_count: usize,
    server_time: &str,
) -> Vec<u8> {
    let peers_csv = verified_peer_ids.join(",");
    format!(
        "{BROWSER_RECEIPT_DOMAIN_SEPARATOR}\nrelayPeerId={relay_peer_id}\nsessionId={session_id}\nclientDid={client_did}\nnonce={nonce}\nactiveTransport={active_transport}\nverifiedPeerIds={peers_csv}\nverifiedPeerCount={verified_peer_count}\nserverTime={server_time}"
    )
    .into_bytes()
}

/// Capacidade padrão do canal limitado `mpsc` do ator de commit.
const DEFAULT_COMMIT_CHANNEL_CAPACITY: usize = 256;

/// Faz o parsing fail-closed de uma lista separada por vírgulas de chaves públicas
/// ML-DSA-65 (FIPS 204, 1952 bytes / 3904 caracteres hex por chave).
///
/// Retorna `Ok(Vec::new())` quando `raw` está vazia ou contém apenas espaços em branco.
/// Qualquer entrada vazia entre vírgulas, hexadecimal inválido ou comprimento diferente
/// de [`MLDSA65_PUBLIC_KEY_LEN`] retorna erro fatal.
pub fn parse_trusted_afir_keys_hex(raw: &str) -> Result<Vec<MlDsa65PublicKey>, String> {
    if raw.trim().is_empty() {
        return Ok(Vec::new());
    }

    let mut keys = Vec::new();
    for (idx, part) in raw.split(',').enumerate() {
        let entry = part.trim();
        if entry.is_empty() {
            return Err(format!(
                "OMNINODE_TRUSTED_AFIR_KEYS_HEX contém entrada vazia na posição {idx}"
            ));
        }
        let bytes = hex::decode(entry).map_err(|err| {
            format!("OMNINODE_TRUSTED_AFIR_KEYS_HEX contém hex inválido na posição {idx}: {err}")
        })?;
        if bytes.len() != MLDSA65_PUBLIC_KEY_LEN {
            return Err(format!(
                "OMNINODE_TRUSTED_AFIR_KEYS_HEX chave na posição {idx} tem {} bytes; esperado exatamente {MLDSA65_PUBLIC_KEY_LEN} bytes (ML-DSA-65)",
                bytes.len()
            ));
        }
        keys.push(MlDsa65PublicKey { key_bytes: bytes });
    }
    Ok(keys)
}

/// Restaura atomicamente `InferenceChain` e `AfirReplaySnapshot` persistidos em `storage`
/// para dentro de `router` em modo fail-closed (`verify_steps_integrity()` + `rebuild_frontier()`).
///
/// Caso exista estado legado na tabela `omninode_router_state`, valida sua integridade em modo
/// fail-closed e realiza migração única atômica para `omninode_chain_steps` /
/// `omninode_replay_nonces`, removendo a linha legada após confirmação.
/// Se nenhum estado tiver sido gravado ainda no banco SQLite WAL, retorna `router` intacto.
pub fn restore_router_from_storage(
    router: SemanticInferenceRouter,
    storage: &ChunkStorage,
) -> Result<SemanticInferenceRouter, String> {
    if let Some((chain_cbor, replay_cbor)) = storage
        .load_legacy_router_state()
        .map_err(|err| format!("falha ao carregar estado legado persistido do roteador: {err}"))?
    {
        let chain: InferenceChain = from_canonical_cbor(&chain_cbor).map_err(|err| {
            format!("falha ao decodificar InferenceChain legada em CBOR canônico: {err}")
        })?;
        let replay_snapshot: AfirReplaySnapshot =
            from_canonical_cbor(&replay_cbor).map_err(|err| {
                format!("falha ao decodificar AfirReplaySnapshot legado em CBOR canônico: {err}")
            })?;

        chain.verify_steps_integrity().map_err(|err| {
            format!("falha fail-closed na integridade do estado legado persistido: {err}")
        })?;

        let migrated_steps: Vec<PersistedStepRecord> = chain
            .steps()
            .iter()
            .map(PersistedStepRecord::from_step_node)
            .collect();
        let mut session_ids: Vec<&String> = replay_snapshot.sessions.keys().collect();
        session_ids.sort();
        let mut migrated_nonces = Vec::new();
        for session_id in session_ids {
            if let Some(nonces) = replay_snapshot.sessions.get(session_id) {
                for nonce in nonces {
                    migrated_nonces.push(PersistedReplayNonce {
                        session_id: session_id.clone(),
                        nonce: *nonce,
                    });
                }
            }
        }

        storage
            .migrate_legacy_router_state(&migrated_steps, &migrated_nonces)
            .map_err(|err| {
                format!(
                    "falha ao migrar estado legado do roteador para tabelas incrementais: {err}"
                )
            })?;

        return router
            .restore_persisted_state(RouterPersistedState {
                chain,
                replay_snapshot,
            })
            .map_err(|err| {
                format!("falha fail-closed na integridade do estado persistido: {err}")
            });
    }

    let Some(incremental) = storage.load_incremental_router_state().map_err(|err| {
        format!("falha ao carregar estado incremental persistido do roteador: {err}")
    })?
    else {
        return Ok(router);
    };

    let steps = incremental
        .steps
        .into_iter()
        .map(|record| {
            InferenceStepNode::from_parts(
                record.step_index,
                Digest32(record.input_digest),
                Digest32(record.output_digest),
                Digest32(record.step_hash),
            )
        })
        .collect();
    let chain = InferenceChain::from_steps_unverified(steps);

    let mut sessions: HashMap<String, Vec<[u8; 16]>> = HashMap::new();
    for entry in incremental.replay_nonces {
        sessions
            .entry(entry.session_id)
            .or_default()
            .push(entry.nonce);
    }
    let replay_snapshot = AfirReplaySnapshot { sessions };

    router
        .restore_persisted_state(RouterPersistedState {
            chain,
            replay_snapshot,
        })
        .map_err(|err| format!("falha fail-closed na integridade do estado persistido: {err}"))
}

fn default_max_concurrent_verifications() -> usize {
    std::thread::available_parallelism()
        .map(|n| n.get().saturating_mul(2))
        .unwrap_or(8)
        .clamp(4, 64)
}

/// Configuração de concorrência e limites de canal do `OmniNodeServer`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OmniNodeConfig {
    /// Número máximo de verificações TEE/ZKML/AFiR simultâneas permitidas pelo semáforo.
    pub max_concurrent_verifications: usize,
    /// Capacidade máxima do canal limitado `mpsc` enviado ao ator de commit.
    pub commit_channel_capacity: usize,
}

impl Default for OmniNodeConfig {
    fn default() -> Self {
        Self {
            max_concurrent_verifications: default_max_concurrent_verifications(),
            commit_channel_capacity: DEFAULT_COMMIT_CHANNEL_CAPACITY,
        }
    }
}

impl OmniNodeConfig {
    fn normalized(self) -> Self {
        Self {
            max_concurrent_verifications: self.max_concurrent_verifications.max(1),
            commit_channel_capacity: self.commit_channel_capacity.max(1),
        }
    }
}

/// Requisições suportadas pelo servidor TCP assíncrono do `omninode`.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
#[allow(clippy::large_enum_variant)]
pub enum OmniNodeRequest {
    /// Consulta a próxima raiz candidata `inference_root` sem mutar a `InferenceChain`.
    PreviewNextRoot {
        input_digest: Digest32,
        output_digest: Digest32,
    },
    /// Submete uma inferência autenticada para roteamento via `SemanticInferenceRouter::route_inference_async`.
    RouteInference {
        session_id: String,
        input_digest: Digest32,
        output_digest: Digest32,
        proof: AttestationProof,
    },
    /// Consulta o estado atual da `InferenceChain`.
    ChainStatus,
    /// Executa o handshake P0 de admissão autenticando DID/assinatura, Mandate monotônico e BSL v1.0.
    PeerHandshake {
        credentials: Box<PeerHandshakeCredentials>,
    },
    /// Despacha um job P2P exigindo `call_token` válido emitido e verificado pelo `governance-sidecar` (`I-09`, `I-12`).
    DispatchJob {
        job_id: String,
        #[serde(default)]
        call_token: Option<CallToken>,
        #[serde(default)]
        now_unix: Option<u64>,
    },
    /// Verifica recibo e liquida um job P2P via `governance-sidecar` (`I-10`, `I-15`).
    SettleJob {
        job_id: String,
        receipt: JobReceipt,
        #[serde(default)]
        now_unix: Option<u64>,
    },
    /// Solicita parada de um job (`HALT_REQUESTED`), revogando o `call_token` no WAL do sidecar (`I-15`).
    RequestJobHalt {
        job_id: String,
        reason: String,
        #[serde(default)]
        now_unix: Option<u64>,
    },
    /// Registra `HALT_ACK` do worker sem transicionar para `STOPPED` (`ACK != STOPPED`, `I-15`).
    AckJobHalt {
        job_id: String,
        worker_did: String,
        #[serde(default)]
        acked_at: Option<u64>,
    },
    /// Confirma parada terminal verificada (`STOPPED`) mediante prova do worker ou expiração de lease + isolamento (`I-15`).
    ConfirmJobStopped {
        job_id: String,
        confirmation: StopConfirmation,
        #[serde(default)]
        now_unix: Option<u64>,
    },
    /// Valida e persiste um chunk cifrado P4 (`EncryptedStorageEnvelope` + `ciphertext`) no armazenamento local (`I-07` / `I-08`).
    PutEncryptedChunk {
        cid: String,
        envelope: EncryptedStorageEnvelope,
        ciphertext: Vec<u8>,
    },
    /// Recupera e valida *fail-closed* um chunk cifrado P4 persistido pelo seu `cid` (`I-07` / `I-08`).
    GetEncryptedChunk { cid: String },
}

/// Respostas retornadas pelo servidor TCP assíncrono do `omninode`.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case", deny_unknown_fields)]
#[allow(clippy::large_enum_variant)]
pub enum OmniNodeResponse {
    NextRoot {
        inference_root: Digest32,
        chain_len: usize,
    },
    Routed {
        envelope: RoutedInferenceEnvelope,
    },
    ChainStatus {
        inference_root: Digest32,
        chain_len: usize,
    },
    HandshakeAdmitted {
        admission: VerifiedPeerAdmission,
    },
    JobDispatched {
        record: JobRecord,
    },
    JobSettled {
        record: JobRecord,
    },
    JobHaltRequested {
        record: JobRecord,
    },
    JobHaltAcked {
        record: JobRecord,
    },
    JobStopped {
        record: JobRecord,
    },
    EncryptedChunkStored {
        cid: String,
        ciphertext_blake3: String,
    },
    EncryptedChunk {
        cid: String,
        envelope: EncryptedStorageEnvelope,
        ciphertext: Vec<u8>,
    },
    Error {
        message: String,
    },
}

#[derive(Clone)]
pub struct OmniNodeServer {
    pub node_id: String,
    pub storage: ChunkStorage,
    pub port: u16,
    listen_addr: Multiaddr,
    webtransport_addr: Option<SocketAddr>,
    transport_policy: TransportAntiDowngradePolicy,
    route_tracker: Arc<ActiveRouteTracker>,
    identity: Keypair,
    inner_admission_policy: Arc<dyn PeerAdmissionPolicy>,
    admission_policy: Arc<dyn PeerAdmissionPolicy>,
    quarantine_manager: Arc<PeerQuarantineManager>,
    revocation_broadcaster: Arc<BroadcastRevocationBroadcaster>,
    handshake_verifier: Option<Arc<dyn PeerAdmissionVerifier>>,
    verified_peers: Arc<RwLock<HashMap<PeerId, VerifiedPeerAdmission>>>,
    guard_policy: P2pGuardPolicy,
    router: Arc<RwLock<SemanticInferenceRouter>>,
    commit_mutex: Arc<AsyncMutex<()>>,
    config: OmniNodeConfig,
    verification_semaphore: Arc<Semaphore>,
    sidecar_ipc_client: Option<SidecarIpcClient>,
    #[cfg(feature = "risc0-prover")]
    inference_proof_dispatcher: Option<Arc<crate::zk_prover::InferenceProofDispatcher>>,
}

impl OmniNodeServer {
    /// Inicializa o `OmniNodeServer` com identidade `libp2p` persistente, política de admissão
    /// fail-closed e roteador semântico vazio (fail-closed).
    pub fn new(
        storage: ChunkStorage,
        listen_addr: Multiaddr,
        identity: Keypair,
        admission_policy: Arc<dyn PeerAdmissionPolicy>,
    ) -> Self {
        Self::with_router(
            storage,
            listen_addr,
            identity,
            SemanticInferenceRouter::new(),
            admission_policy,
        )
    }

    /// Inicializa o servidor com roteador semântico, identidade `libp2p` persistente e política
    /// fail-closed de admissão.
    pub fn with_router(
        storage: ChunkStorage,
        listen_addr: Multiaddr,
        identity: Keypair,
        router: SemanticInferenceRouter,
        admission_policy: Arc<dyn PeerAdmissionPolicy>,
    ) -> Self {
        Self::with_libp2p(
            storage,
            listen_addr,
            identity,
            router,
            OmniNodeConfig::default(),
            admission_policy,
            P2pGuardPolicy::default(),
        )
    }

    /// Inicializa o `OmniNodeServer` com identidade `libp2p` persistente, política de admissão
    /// fail-closed e política de proteção P2P (`connection_limits`, rate limiting e worker pool).
    pub fn with_libp2p(
        storage: ChunkStorage,
        listen_addr: Multiaddr,
        identity: Keypair,
        router: SemanticInferenceRouter,
        config: OmniNodeConfig,
        admission_policy: Arc<dyn PeerAdmissionPolicy>,
        guard_policy: P2pGuardPolicy,
    ) -> Self {
        let config = config.normalized();
        let verification_semaphore = Arc::new(Semaphore::new(config.max_concurrent_verifications));
        let peer_id = identity.public().to_peer_id();
        let port = listen_addr
            .iter()
            .find_map(|proto| match proto {
                Protocol::Tcp(p) => Some(p),
                _ => None,
            })
            .unwrap_or(0);

        let revocation_broadcaster = Arc::new(BroadcastRevocationBroadcaster::default());
        let broadcaster_trait: Arc<dyn RevocationBroadcaster> =
            Arc::clone(&revocation_broadcaster) as Arc<dyn RevocationBroadcaster>;
        let quarantine_manager = Arc::new(
            PeerQuarantineManager::new(
                guard_policy.quarantine,
                storage.quarantine_store(),
                Arc::clone(&broadcaster_trait),
            )
            .unwrap_or_else(|err| {
                tracing::error!(
                    service = "omninode",
                    error = %err,
                    "Política de quarentena inválida; ativando modo fail-closed (DenyAllQuarantineStore)"
                );
                PeerQuarantineManager::new(
                    QuarantinePolicy::default(),
                    Arc::new(DenyAllQuarantineStore),
                    broadcaster_trait,
                )
                .expect("QuarantinePolicy::default() é sempre válida")
            }),
        );
        let guarded_admission: Arc<dyn PeerAdmissionPolicy> = Arc::new(GuardAdmissionPolicy::new(
            Arc::clone(&admission_policy),
            Arc::clone(&quarantine_manager),
        ));

        Self {
            node_id: format!("omninode-{peer_id}"),
            storage,
            port,
            listen_addr,
            webtransport_addr: None,
            transport_policy: TransportAntiDowngradePolicy::strict(),
            route_tracker: Arc::new(ActiveRouteTracker::new()),
            identity,
            inner_admission_policy: admission_policy,
            admission_policy: guarded_admission,
            quarantine_manager,
            revocation_broadcaster,
            handshake_verifier: None,
            verified_peers: Arc::new(RwLock::new(HashMap::new())),
            guard_policy,
            router: Arc::new(RwLock::new(router)),
            commit_mutex: Arc::new(AsyncMutex::new(())),
            config,
            verification_semaphore,
            sidecar_ipc_client: None,
            #[cfg(feature = "risc0-prover")]
            inference_proof_dispatcher: None,
        }
    }

    /// Configura o caminho do socket Unix do `governance-sidecar` para impor o protocolo
    /// `ARKHE-JOB-PROTOCOL-v0.1` no despacho e liquidação de jobs.
    pub fn with_governance_sidecar_socket<P: AsRef<Path>>(mut self, socket_path: P) -> Self {
        self.sidecar_ipc_client = Some(SidecarIpcClient::new(socket_path));
        self
    }

    /// Injeta um [`SidecarIpcClient`] explícito no `OmniNodeServer`.
    pub fn with_governance_sidecar_client(mut self, client: SidecarIpcClient) -> Self {
        self.sidecar_ipc_client = Some(client);
        self
    }

    /// Retorna o cliente IPC do `governance-sidecar`, se configurado.
    pub fn governance_sidecar_client(&self) -> Option<&SidecarIpcClient> {
        self.sidecar_ipc_client.as_ref()
    }

    /// Injeta opcionalmente o despachante assíncrono RISC Zero 3.1.0 de provas de inferência.
    #[cfg(feature = "risc0-prover")]
    pub fn with_inference_proof_dispatcher(
        mut self,
        dispatcher: Option<Arc<crate::zk_prover::InferenceProofDispatcher>>,
    ) -> Self {
        self.inference_proof_dispatcher = dispatcher;
        self
    }

    /// Retorna o despachante assíncrono RISC Zero 3.1.0 de provas de inferência, se configurado.
    #[cfg(feature = "risc0-prover")]
    pub fn inference_proof_dispatcher(
        &self,
    ) -> Option<&Arc<crate::zk_prover::InferenceProofDispatcher>> {
        self.inference_proof_dispatcher.as_ref()
    }

    /// Retorna o `PeerId` persistente deste `OmniNodeServer`.
    pub fn peer_id(&self) -> PeerId {
        self.identity.public().to_peer_id()
    }

    /// Retorna o `Keypair` persistente configurado neste servidor.
    pub fn identity(&self) -> &Keypair {
        &self.identity
    }

    /// Retorna o `Multiaddr` de escuta `libp2p` configurado.
    pub fn listen_addr(&self) -> &Multiaddr {
        &self.listen_addr
    }

    /// Configura opcionalmente o endereço UDP de escuta `WebTransport` (HTTP/3 + QUIC + certhash Ed25519).
    pub fn with_webtransport_addr(mut self, addr: Option<SocketAddr>) -> Self {
        self.webtransport_addr = addr;
        self
    }

    /// Configura a política anti-downgrade fail-closed de transporte do `OmniNodeServer`.
    pub fn with_transport_policy(mut self, policy: TransportAntiDowngradePolicy) -> Self {
        self.transport_policy = policy;
        self
    }

    /// Retorna o endereço UDP configurado para o listener `WebTransport`, se habilitado.
    pub fn webtransport_addr(&self) -> Option<SocketAddr> {
        self.webtransport_addr
    }

    /// Retorna a política anti-downgrade fail-closed vigente neste servidor.
    pub fn transport_policy(&self) -> &TransportAntiDowngradePolicy {
        &self.transport_policy
    }

    /// Retorna o rastreador concorrente de telemetria honesta de rotas ativas.
    pub fn route_tracker(&self) -> Arc<ActiveRouteTracker> {
        Arc::clone(&self.route_tracker)
    }

    /// Retorna o snapshot determinístico de telemetria honesta de rota ativa (consumo P6).
    pub fn route_telemetry_snapshot(&self) -> RouteTelemetrySnapshot {
        self.route_tracker.snapshot()
    }

    /// Retorna apenas os `PeerId`s verificados e conectados no `libp2p_transport`
    /// (filtrados por admissão KYA quando configurada), em ordem determinística.
    pub fn verified_libp2p_peer_ids(&self) -> Vec<String> {
        let snapshot = self.route_tracker.snapshot();
        let mut peers: Vec<String> = snapshot
            .active_peer_routes
            .keys()
            .filter_map(|peer_str| {
                let peer_id = peer_str.parse::<PeerId>().ok()?;
                if self.check_peer_handshake_admission(&peer_id).is_ok() {
                    Some(peer_str.clone())
                } else {
                    None
                }
            })
            .collect();
        peers.sort();
        peers.dedup();
        peers
    }

    /// Inicia o servidor WebSocket do handshake autenticado do Browser Node na rota
    /// `/p2p/browser-handshake` (assinatura Ed25519 mútua com o `Keypair` real do nó).
    pub async fn spawn_browser_handshake_ws_server(
        &self,
        bind_addr: SocketAddr,
    ) -> std::io::Result<(SocketAddr, oneshot::Sender<()>, tokio::task::JoinHandle<()>)> {
        // Garante fail-closed no startup que a identidade do nó é Ed25519.
        let _ = self.identity.clone().try_into_ed25519().map_err(|err| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!("identidade do omninode deve ser Ed25519 para handshake browser: {err}"),
            )
        })?;

        let listener = TcpListener::bind(bind_addr).await?;
        let local_addr = listener.local_addr()?;
        let (shutdown_tx, mut shutdown_rx) = oneshot::channel::<()>();
        let server = self.clone();
        let max_connections = (self.guard_policy.max_established_incoming as usize)
            .clamp(1, MAX_BROWSER_WS_CONNECTIONS);
        let connection_semaphore = Arc::new(Semaphore::new(max_connections));

        let handle = tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = &mut shutdown_rx => {
                        break;
                    }
                    accepted = listener.accept() => {
                        let Ok((stream, _peer_addr)) = accepted else {
                            break;
                        };
                        let Ok(permit) = Arc::clone(&connection_semaphore).try_acquire_owned() else {
                            tracing::warn!(
                                service = "omninode",
                                max_connections,
                                "Limite de conexões WebSocket concorrentes do handshake browser atingido; fechando conexão (fail-closed)"
                            );
                            drop(stream);
                            continue;
                        };
                        let srv = server.clone();
                        tokio::spawn(async move {
                            let _permit = permit;
                            handle_browser_handshake_connection(srv, stream).await;
                        });
                    }
                }
            }
        });

        Ok((local_addr, shutdown_tx, handle))
    }

    /// Retorna a política fail-closed de admissão de pares (composta com quarentena persistente).
    pub fn admission_policy(&self) -> Arc<dyn PeerAdmissionPolicy> {
        Arc::clone(&self.admission_policy)
    }

    /// Substitui o gerenciador de quarentena persistente (ex.: relógio determinístico ou
    /// emissor de revogação customizado em testes) e recompõe o [`GuardAdmissionPolicy`].
    pub fn with_quarantine_manager(mut self, manager: Arc<PeerQuarantineManager>) -> Self {
        self.admission_policy = Arc::new(GuardAdmissionPolicy::new(
            Arc::clone(&self.inner_admission_policy),
            Arc::clone(&manager),
        ));
        self.quarantine_manager = manager;
        self
    }

    /// Retorna o gerenciador de quarentena persistente acoplado ao `OmniNodeServer`.
    pub fn quarantine_manager(&self) -> Arc<PeerQuarantineManager> {
        Arc::clone(&self.quarantine_manager)
    }

    /// Inscreve um consumidor de status/governança para receber [`RevocationSignal`]
    /// emitido sempre que um peer entra em quarentena persistente (`P2P-AC26`).
    pub fn subscribe_revocation_signals(
        &self,
    ) -> tokio::sync::broadcast::Receiver<RevocationSignal> {
        self.revocation_broadcaster.subscribe()
    }

    /// Registra uma violação P2P para `peer_id` no [`PeerQuarantineManager`] persistente.
    pub fn record_peer_violation(
        &self,
        peer_id: &PeerId,
        kind: ViolationKind,
    ) -> Result<QuarantineDecision, QuarantineError> {
        self.quarantine_manager
            .record_violation(&peer_id.to_string(), kind)
    }

    /// Revoga imediatamente a admissão de handshake KYA em memória para `peer_id`.
    pub fn revoke_peer_handshake(&self, peer_id: &PeerId) {
        if let Ok(mut guard) = self.verified_peers.write() {
            guard.remove(peer_id);
        }
    }

    /// Acopla um verificador P0 fail-closed de handshake KYA/BSL ao `OmniNodeServer`.
    ///
    /// Quando configurado, nenhum peer pode executar chamadas RPC (`PreviewNextRoot`,
    /// `RouteInference`, `ChainStatus`) ou leituras de chunks antes de concluir
    /// `OmniNodeRequest::PeerHandshake` com credenciais válidas e dentro da janela temporal.
    pub fn with_handshake_verifier(mut self, verifier: Arc<dyn PeerAdmissionVerifier>) -> Self {
        self.handshake_verifier = Some(verifier);
        self
    }

    /// Indica se o verificador P0 de handshake KYA/BSL está acoplado a este servidor.
    pub fn has_handshake_verifier(&self) -> bool {
        self.handshake_verifier.is_some()
    }

    /// Executa a verificação P0 fail-closed de handshake KYA/BSL para `peer_id`.
    ///
    /// Em caso de sucesso, registra a admissão com janela limitada por `expires_at_unix_secs`.
    /// Em caso de falha, remove qualquer admissão anterior de `peer_id` (fail-closed).
    pub fn verify_peer_handshake(
        &self,
        peer_id: &PeerId,
        credentials: &PeerHandshakeCredentials,
    ) -> Result<VerifiedPeerAdmission, PeerHandshakeError> {
        let Some(verifier) = &self.handshake_verifier else {
            return Err(PeerHandshakeError::VerifierNotConfigured);
        };
        match verifier.verify_peer_handshake(peer_id, credentials) {
            Ok(admission) => {
                if let Ok(mut guard) = self.verified_peers.write() {
                    guard.insert(*peer_id, admission.clone());
                }
                Ok(admission)
            }
            Err(err) => {
                if let Ok(mut guard) = self.verified_peers.write() {
                    guard.remove(peer_id);
                }
                Err(err)
            }
        }
    }

    /// Verifica se `peer_id` possui handshake P0 KYA/BSL ativo e não expirado.
    pub fn check_peer_handshake_admission(
        &self,
        peer_id: &PeerId,
    ) -> Result<(), PeerHandshakeError> {
        let Some(verifier) = &self.handshake_verifier else {
            return Ok(());
        };
        let now = verifier.current_unix_secs();
        let expired_at = {
            let Ok(guard) = self.verified_peers.read() else {
                return Err(PeerHandshakeError::HandshakeRequired {
                    peer_id: peer_id.to_string(),
                });
            };
            match guard.get(peer_id) {
                None => {
                    return Err(PeerHandshakeError::HandshakeRequired {
                        peer_id: peer_id.to_string(),
                    });
                }
                Some(admission) if now >= admission.expires_at_unix_secs => {
                    Some(admission.expires_at_unix_secs)
                }
                Some(_) => None,
            }
        };
        if let Some(expired_at) = expired_at {
            if let Ok(mut guard) = self.verified_peers.write() {
                guard.remove(peer_id);
            }
            return Err(PeerHandshakeError::AdmissionExpired {
                peer_id: peer_id.to_string(),
                expired_at,
                now,
            });
        }
        Ok(())
    }

    /// Retorna a política P2P (`connection_limits`, rate limiting e worker pool).
    pub fn guard_policy(&self) -> &P2pGuardPolicy {
        &self.guard_policy
    }

    /// Retorna a configuração efetiva de concorrência do servidor.
    pub fn config(&self) -> OmniNodeConfig {
        self.config
    }

    /// Retorna o número atual de permissões disponíveis no semáforo de verificação.
    pub fn available_verification_permits(&self) -> usize {
        self.verification_semaphore.available_permits()
    }

    pub async fn router_snapshot(&self) -> (Digest32, usize) {
        let router = self.router.read().unwrap_or_else(|e| e.into_inner());
        (router.current_inference_root(), router.chain_len())
    }

    fn record_omninode_metrics(op: &'static str, ok: bool, elapsed: std::time::Duration) {
        let status = arkhe_telemetry::rpc_status(ok);
        arkhe_telemetry::record_rpc_duration(op, status, elapsed);
        arkhe_telemetry::meter("omninode")
            .u64_counter("omninode.requests")
            .with_description("Total OmniNode TCP RPC requests handled")
            .build()
            .add(
                1,
                &[
                    KeyValue::new("rpc.method", op),
                    KeyValue::new("rpc.status", status),
                ],
            );
    }

    /// Verifica se o roteador de inferência semântica responde sem bloqueio indefinido.
    pub async fn is_router_healthy(&self) -> bool {
        match self.router.read() {
            Ok(router) => {
                let _ = router.current_inference_root();
                let _ = router.chain_len();
                true
            }
            Err(_) => false,
        }
    }

    pub async fn handle_request(&self, request: OmniNodeRequest) -> OmniNodeResponse {
        let start = Instant::now();
        let op = match &request {
            OmniNodeRequest::PreviewNextRoot { .. } => "preview_next_root",
            OmniNodeRequest::RouteInference { .. } => "route_inference",
            OmniNodeRequest::ChainStatus => "chain_status",
            OmniNodeRequest::PeerHandshake { .. } => "peer_handshake",
            OmniNodeRequest::DispatchJob { .. } => "dispatch_job",
            OmniNodeRequest::SettleJob { .. } => "settle_job",
            OmniNodeRequest::RequestJobHalt { .. } => "request_job_halt",
            OmniNodeRequest::AckJobHalt { .. } => "ack_job_halt",
            OmniNodeRequest::ConfirmJobStopped { .. } => "confirm_job_stopped",
            OmniNodeRequest::PutEncryptedChunk { .. } => "put_encrypted_chunk",
            OmniNodeRequest::GetEncryptedChunk { .. } => "get_encrypted_chunk",
        };
        let response = self.handle_request_inner(request).await;
        Self::record_omninode_metrics(
            op,
            !matches!(response, OmniNodeResponse::Error { .. }),
            start.elapsed(),
        );
        response
    }

    async fn handle_request_inner(&self, request: OmniNodeRequest) -> OmniNodeResponse {
        match request {
            OmniNodeRequest::PreviewNextRoot {
                input_digest,
                output_digest,
            } => {
                let (inference_root, chain_len) = {
                    let router = self.router.read().unwrap_or_else(|e| e.into_inner());
                    (
                        router.preview_next_root(input_digest, output_digest),
                        router.chain_len(),
                    )
                };
                OmniNodeResponse::NextRoot {
                    inference_root,
                    chain_len,
                }
            }
            OmniNodeRequest::RouteInference {
                session_id,
                input_digest,
                output_digest,
                proof,
            } => {
                let prepared = {
                    let router = self.router.read().unwrap_or_else(|e| e.into_inner());
                    let max_steps = router.max_chain_steps();
                    if router.chain_len() >= max_steps {
                        return OmniNodeResponse::Error {
                            message: RoutingError::ChainCapacityExceeded { max_steps }.to_string(),
                        };
                    }
                    router.prepare_verification(input_digest, output_digest)
                };
                let expected_chain_len = prepared.expected_chain_len();

                let _permit = match self.verification_semaphore.acquire().await {
                    Ok(permit) => permit,
                    Err(_) => {
                        return OmniNodeResponse::Error {
                            message: "Semáforo de verificação encerrado".to_string(),
                        };
                    }
                };
                let verified = match verify_prepared_async(
                    prepared,
                    &session_id,
                    input_digest,
                    output_digest,
                    proof,
                )
                .await
                {
                    Ok(verified) => verified,
                    Err(err) => {
                        return OmniNodeResponse::Error {
                            message: err.to_string(),
                        };
                    }
                };

                let _commit_guard = self.commit_mutex.lock().await;
                let (envelope, commit_delta) = {
                    let router = self.router.write().unwrap_or_else(|e| e.into_inner());
                    match router.commit_verified_delta(
                        expected_chain_len,
                        input_digest,
                        output_digest,
                        verified,
                    ) {
                        Ok(pair) => pair,
                        Err(err) => {
                            return OmniNodeResponse::Error {
                                message: err.to_string(),
                            };
                        }
                    }
                };

                let step_record = PersistedStepRecord::from_step_node(commit_delta.step());
                let replay_nonce =
                    commit_delta
                        .replay_nonce()
                        .map(|(session_id, nonce)| PersistedReplayNonce {
                            session_id: session_id.to_string(),
                            nonce,
                        });

                if let Err(err) = self
                    .storage
                    .append_router_step_async(step_record, replay_nonce)
                    .await
                {
                    let router = self.router.write().unwrap_or_else(|e| e.into_inner());
                    if let Err(rollback_err) = router.rollback_commit_delta(commit_delta) {
                        tracing::error!(
                            service = "omninode",
                            persist_error = %err,
                            rollback_error = %rollback_err,
                            "Falha crítica ao reverter delta em memória após erro de persistência SQLite WAL"
                        );
                        return OmniNodeResponse::Error {
                            message: format!(
                                "falha fail-closed ao persistir estado do roteador no SQLite WAL ({err}) e falha ao reverter delta em memória ({rollback_err})"
                            ),
                        };
                    }
                    return OmniNodeResponse::Error {
                        message: format!(
                            "falha fail-closed ao persistir estado do roteador no SQLite WAL: {err}"
                        ),
                    };
                }

                #[cfg(feature = "risc0-prover")]
                if let (
                    Some(dispatcher),
                    arkhe_inference_router::VerifiedProofArtifact::Afir(receipt),
                ) = (&self.inference_proof_dispatcher, &envelope.proof)
                {
                    if let Err(err) = dispatcher
                        .try_enqueue_routed_inference(&envelope, &receipt.model_weights_cid)
                    {
                        tracing::warn!(
                            service = "omninode",
                            session_id = %envelope.session_id,
                            inference_root = %envelope.inference_root.to_hex(),
                            error = %err,
                            "Falha ao enfileirar prova RISC Zero de inferência AFiR v2"
                        );
                    }
                }

                OmniNodeResponse::Routed { envelope }
            }
            OmniNodeRequest::ChainStatus => {
                let (inference_root, chain_len) = {
                    let router = self.router.read().unwrap_or_else(|e| e.into_inner());
                    (router.current_inference_root(), router.chain_len())
                };
                OmniNodeResponse::ChainStatus {
                    inference_root,
                    chain_len,
                }
            }
            OmniNodeRequest::PeerHandshake { .. } => OmniNodeResponse::Error {
                message:
                    "PeerHandshake exige autenticação de PeerId no transporte libp2p (fail-closed)"
                        .to_string(),
            },
            OmniNodeRequest::DispatchJob {
                job_id,
                call_token,
                now_unix,
            } => {
                let Some(call_token) = call_token else {
                    return OmniNodeResponse::Error {
                        message: format!(
                            "FAIL_CLOSED: despacho do job '{job_id}' bloqueado sem call_token válido emitido pelo governance-sidecar (I-09)"
                        ),
                    };
                };
                let Some(client) = &self.sidecar_ipc_client else {
                    return OmniNodeResponse::Error {
                        message:
                            "FAIL_CLOSED: cliente IPC do governance-sidecar não configurado para despacho de jobs"
                                .to_string(),
                    };
                };
                match client
                    .send(&IpcRequest::DispatchJob {
                        job_id,
                        call_token: Some(call_token),
                        now_unix,
                    })
                    .await
                {
                    Ok(IpcResponse::JobState { record }) => {
                        let record = *record;
                        if record.state != JobState::Dispatch || record.halt_state.is_halted() {
                            return OmniNodeResponse::Error {
                                message: format!(
                                    "FAIL_CLOSED: estado de despacho inválido retornado pelo governance-sidecar ({:?})",
                                    record.state
                                ),
                            };
                        }
                        OmniNodeResponse::JobDispatched { record }
                    }
                    Ok(IpcResponse::Error { message }) => OmniNodeResponse::Error { message },
                    Ok(other) => OmniNodeResponse::Error {
                        message: format!(
                            "FAIL_CLOSED: resposta IPC inesperada do governance-sidecar em DispatchJob: {other:?}"
                        ),
                    },
                    Err(err) => OmniNodeResponse::Error {
                        message: format!(
                            "FAIL_CLOSED: falha de comunicação IPC com governance-sidecar em DispatchJob: {err}"
                        ),
                    },
                }
            }
            OmniNodeRequest::SettleJob {
                job_id,
                receipt,
                now_unix,
            } => {
                let Some(client) = &self.sidecar_ipc_client else {
                    return OmniNodeResponse::Error {
                        message:
                            "FAIL_CLOSED: cliente IPC do governance-sidecar não configurado para liquidação de jobs"
                                .to_string(),
                    };
                };
                match client
                    .send(&IpcRequest::VerifyJobReceipt {
                        job_id,
                        receipt,
                        now_unix,
                    })
                    .await
                {
                    Ok(IpcResponse::JobState { record }) => {
                        let record = *record;
                        if record.state != JobState::Settled || record.halt_state.is_halted() {
                            return OmniNodeResponse::Error {
                                message: format!(
                                    "FAIL_CLOSED: liquidação rejeitada pois o job não está em estado SETTLED sem parada ({:?}, {:?})",
                                    record.state, record.halt_state
                                ),
                            };
                        }
                        OmniNodeResponse::JobSettled { record }
                    }
                    Ok(IpcResponse::Error { message }) => OmniNodeResponse::Error { message },
                    Ok(other) => OmniNodeResponse::Error {
                        message: format!(
                            "FAIL_CLOSED: resposta IPC inesperada do governance-sidecar em SettleJob: {other:?}"
                        ),
                    },
                    Err(err) => OmniNodeResponse::Error {
                        message: format!(
                            "FAIL_CLOSED: falha de comunicação IPC com governance-sidecar em SettleJob: {err}"
                        ),
                    },
                }
            }
            OmniNodeRequest::RequestJobHalt {
                job_id,
                reason,
                now_unix,
            } => {
                let Some(client) = &self.sidecar_ipc_client else {
                    return OmniNodeResponse::Error {
                        message:
                            "FAIL_CLOSED: cliente IPC do governance-sidecar não configurado para parada de jobs"
                                .to_string(),
                    };
                };
                match client
                    .send(&IpcRequest::RequestJobHalt {
                        job_id,
                        reason,
                        now_unix,
                    })
                    .await
                {
                    Ok(IpcResponse::JobHaltUpdated { record, stopped }) => {
                        let record = *record;
                        if stopped || record.is_stopped() {
                            return OmniNodeResponse::Error {
                                message:
                                    "FAIL_CLOSED: RequestJobHalt não pode transicionar diretamente para STOPPED (I-15)"
                                        .to_string(),
                            };
                        }
                        OmniNodeResponse::JobHaltRequested { record }
                    }
                    Ok(IpcResponse::Error { message }) => OmniNodeResponse::Error { message },
                    Ok(other) => OmniNodeResponse::Error {
                        message: format!(
                            "FAIL_CLOSED: resposta IPC inesperada do governance-sidecar em RequestJobHalt: {other:?}"
                        ),
                    },
                    Err(err) => OmniNodeResponse::Error {
                        message: format!(
                            "FAIL_CLOSED: falha de comunicação IPC com governance-sidecar em RequestJobHalt: {err}"
                        ),
                    },
                }
            }
            OmniNodeRequest::AckJobHalt {
                job_id,
                worker_did,
                acked_at,
            } => {
                let Some(client) = &self.sidecar_ipc_client else {
                    return OmniNodeResponse::Error {
                        message:
                            "FAIL_CLOSED: cliente IPC do governance-sidecar não configurado para AckJobHalt"
                                .to_string(),
                    };
                };
                match client
                    .send(&IpcRequest::RecordJobHaltAck {
                        job_id,
                        worker_did,
                        acked_at,
                    })
                    .await
                {
                    Ok(IpcResponse::JobHaltUpdated { record, stopped }) => {
                        let record = *record;
                        if stopped
                            || record.is_stopped()
                            || !matches!(record.halt_state, HaltState::HaltAck { .. })
                        {
                            return OmniNodeResponse::Error {
                                message:
                                    "FAIL_CLOSED: HALT_ACK nunca pode transicionar para STOPPED (ACK != STOPPED, I-15)"
                                        .to_string(),
                            };
                        }
                        OmniNodeResponse::JobHaltAcked { record }
                    }
                    Ok(IpcResponse::Error { message }) => OmniNodeResponse::Error { message },
                    Ok(other) => OmniNodeResponse::Error {
                        message: format!(
                            "FAIL_CLOSED: resposta IPC inesperada do governance-sidecar em AckJobHalt: {other:?}"
                        ),
                    },
                    Err(err) => OmniNodeResponse::Error {
                        message: format!(
                            "FAIL_CLOSED: falha de comunicação IPC com governance-sidecar em AckJobHalt: {err}"
                        ),
                    },
                }
            }
            OmniNodeRequest::ConfirmJobStopped {
                job_id,
                confirmation,
                now_unix,
            } => {
                let Some(client) = &self.sidecar_ipc_client else {
                    return OmniNodeResponse::Error {
                        message:
                            "FAIL_CLOSED: cliente IPC do governance-sidecar não configurado para ConfirmJobStopped"
                                .to_string(),
                    };
                };
                let confirmation = match confirmation {
                    StopConfirmation::SignedWorkerTermination(proof) => {
                        JobStopConfirmationInput::SignedWorkerTermination { proof }
                    }
                    StopConfirmation::LeaseExpiredWithIsolationConfirmed {
                        isolation_evidence_digest,
                        ..
                    } => JobStopConfirmationInput::LeaseExpiredWithIsolation {
                        isolation_evidence_digest,
                    },
                };
                match client
                    .send(&IpcRequest::ConfirmJobStopped {
                        job_id,
                        confirmation,
                        now_unix,
                    })
                    .await
                {
                    Ok(IpcResponse::JobHaltUpdated { record, stopped }) => {
                        let record = *record;
                        if !stopped || !record.is_stopped() {
                            return OmniNodeResponse::Error {
                                message:
                                    "FAIL_CLOSED: confirmação de parada não atingiu estado terminal STOPPED (I-15)"
                                        .to_string(),
                            };
                        }
                        OmniNodeResponse::JobStopped { record }
                    }
                    Ok(IpcResponse::Error { message }) => OmniNodeResponse::Error { message },
                    Ok(other) => OmniNodeResponse::Error {
                        message: format!(
                            "FAIL_CLOSED: resposta IPC inesperada do governance-sidecar em ConfirmJobStopped: {other:?}"
                        ),
                    },
                    Err(err) => OmniNodeResponse::Error {
                        message: format!(
                            "FAIL_CLOSED: falha de comunicação IPC com governance-sidecar em ConfirmJobStopped: {err}"
                        ),
                    },
                }
            }
            OmniNodeRequest::PutEncryptedChunk {
                cid,
                envelope,
                ciphertext,
            } => {
                if self.storage.p4_codec().is_none() {
                    return OmniNodeResponse::Error {
                        message:
                            "FAIL_CLOSED: armazenamento do OmniNode sem codec P4 AEAD configurado (I-07)"
                                .to_string(),
                    };
                }
                if cid.trim().is_empty() {
                    return OmniNodeResponse::Error {
                        message: "FAIL_CLOSED: cid vazio não é permitido em PutEncryptedChunk"
                            .to_string(),
                    };
                }
                let ciphertext_blake3 = envelope.ciphertext_blake3.clone();
                match self
                    .storage
                    .put_encrypted_by_cid_str_async(cid.clone(), envelope, ciphertext)
                    .await
                {
                    Ok(()) => OmniNodeResponse::EncryptedChunkStored {
                        cid,
                        ciphertext_blake3,
                    },
                    Err(err) => OmniNodeResponse::Error {
                        message: err.to_string(),
                    },
                }
            }
            OmniNodeRequest::GetEncryptedChunk { cid } => {
                if self.storage.p4_codec().is_none() {
                    return OmniNodeResponse::Error {
                        message:
                            "FAIL_CLOSED: armazenamento do OmniNode sem codec P4 AEAD configurado (I-07)"
                                .to_string(),
                    };
                }
                if cid.trim().is_empty() {
                    return OmniNodeResponse::Error {
                        message: "FAIL_CLOSED: cid vazio não é permitido em GetEncryptedChunk"
                            .to_string(),
                    };
                }
                match self
                    .storage
                    .get_encrypted_by_cid_str_async(cid.clone())
                    .await
                {
                    Ok(Some((envelope, ciphertext))) => OmniNodeResponse::EncryptedChunk {
                        cid,
                        envelope,
                        ciphertext,
                    },
                    Ok(None) => OmniNodeResponse::Error {
                        message: format!(
                            "FAIL_CLOSED: chunk cifrado P4 não encontrado para cid '{cid}'"
                        ),
                    },
                    Err(err) => OmniNodeResponse::Error {
                        message: err.to_string(),
                    },
                }
            }
        }
    }

    /// Executa o servidor `libp2p` unificado até receber o sinal de encerramento `shutdown`.
    pub async fn serve_until(&self, shutdown: oneshot::Receiver<()>) -> std::io::Result<()> {
        let health = OmniNodeHealthMonitor::new(self);
        self.serve_until_with_health(shutdown, &health).await
    }

    /// Executa o servidor `libp2p` unificado e notifica `(PeerId, Multiaddr)` assim que o listener estiver ativo.
    pub async fn serve_until_with_addr(
        &self,
        shutdown: oneshot::Receiver<()>,
        bound_tx: oneshot::Sender<(PeerId, Multiaddr)>,
    ) -> std::io::Result<()> {
        let health = OmniNodeHealthMonitor::new(self);
        self.serve_until_with_health_and_addr(shutdown, &health, Some(bound_tx))
            .await
    }

    /// Executa o servidor `libp2p` unificado atualizando o [`OmniNodeHealthMonitor`].
    pub async fn serve_until_with_health(
        &self,
        shutdown: oneshot::Receiver<()>,
        health: &OmniNodeHealthMonitor,
    ) -> std::io::Result<()> {
        self.serve_until_with_health_and_addr(shutdown, health, None)
            .await
    }

    /// Executa o servidor `libp2p` unificado atualizando o monitor de saúde e opcionalmente
    /// notificando o endereço vinculado via `bound_tx`.
    pub async fn serve_until_with_health_and_addr(
        &self,
        shutdown: oneshot::Receiver<()>,
        health: &OmniNodeHealthMonitor,
        bound_tx: Option<oneshot::Sender<(PeerId, Multiaddr)>>,
    ) -> std::io::Result<()> {
        serve_libp2p_until_with_health(self, shutdown, health, bound_tx).await
    }

    /// Executa o swarm `libp2p` unificado até concluir o futuro de encerramento `shutdown`,
    /// atualizando o [`OmniNodeHealthMonitor`].
    pub async fn serve_with_health_and_shutdown<F>(
        &self,
        shutdown: F,
        health: &OmniNodeHealthMonitor,
    ) -> std::io::Result<()>
    where
        F: std::future::Future<Output = ()>,
    {
        serve_libp2p_with_health_and_shutdown(self, shutdown, health, None).await
    }
    /// Executa o swarm `libp2p` unificado até receber o sinal de encerramento `shutdown`.
    pub async fn run_with_shutdown<F>(
        &self,
        health: &OmniNodeHealthMonitor,
        shutdown: F,
    ) -> std::io::Result<()>
    where
        F: std::future::Future<Output = ()>,
    {
        self.serve_with_health_and_shutdown(shutdown, health).await
    }

    pub async fn run(&self) -> std::io::Result<()> {
        let health = OmniNodeHealthMonitor::new(self);
        self.run_with_shutdown(&health, arkhe_telemetry::shutdown_signal())
            .await
    }

    /// Executa o swarm `libp2p` unificado até o sinal de encerramento do processo,
    /// atualizando o [`OmniNodeHealthMonitor`].
    pub async fn run_with_health(&self, health: &OmniNodeHealthMonitor) -> std::io::Result<()> {
        self.run_with_shutdown(health, arkhe_telemetry::shutdown_signal())
            .await
    }
}

const MAX_BROWSER_WS_FRAME_BYTES: usize = 64 * 1024;
/// Limite máximo padrão de conexões WebSocket concorrentes aceitas no handshake browser.
pub const MAX_BROWSER_WS_CONNECTIONS: usize = 64;
const BROWSER_WS_IDLE_TIMEOUT_SECS: u64 = 60;
const BROWSER_CHALLENGE_TTL_SECS: i64 = 30;
const ED25519_DID_KEY_MULTICODEC_PREFIX: [u8; 2] = [0xed, 0x01];

fn decode_ed25519_did_key(did: &str) -> Result<[u8; 32], String> {
    let multibase = did
        .strip_prefix("did:key:z")
        .ok_or_else(|| "DID deve usar prefixo W3C did:key:z".to_string())?;
    let decoded = bs58::decode(multibase)
        .into_vec()
        .map_err(|err| format!("DID Base58BTC inválido: {err}"))?;
    if decoded.len() != 34 || decoded[..2] != ED25519_DID_KEY_MULTICODEC_PREFIX {
        return Err(
            "Prefixo multicodec Ed25519 (0xed01) ou comprimento inválido no DID".to_string(),
        );
    }
    let mut key = [0u8; 32];
    key.copy_from_slice(&decoded[2..34]);
    Ok(key)
}

async fn send_ws_json<S, T>(ws_tx: &mut S, payload: &T) -> bool
where
    S: futures::Sink<WsMessage> + Unpin,
    T: Serialize,
{
    let Ok(text) = serde_json::to_string(payload) else {
        return false;
    };
    ws_tx.send(WsMessage::Text(text.into())).await.is_ok()
}

async fn send_ws_error<S>(ws_tx: &mut S, code: &str, message: impl Into<String>)
where
    S: futures::Sink<WsMessage> + Unpin,
{
    let err_msg = RelayHandshakeErrorMessage {
        kind: "error".to_string(),
        code: code.to_string(),
        message: message.into(),
    };
    let _ = send_ws_json(ws_tx, &err_msg).await;
    let _ = ws_tx.send(WsMessage::Close(None)).await;
}

fn resolve_browser_relay_url(
    hello_relay_url: Option<&str>,
    host_header: Option<&str>,
) -> Result<String, String> {
    if let Some(raw) = hello_relay_url {
        let trimmed = raw.trim();
        let valid_scheme = trimmed.starts_with("wss://") || trimmed.starts_with("ws://");
        if !valid_scheme {
            return Err("relayUrl inválido: esquema deve ser wss:// ou ws://".to_string());
        }
        let after_scheme = trimmed
            .strip_prefix("wss://")
            .or_else(|| trimmed.strip_prefix("ws://"))
            .unwrap_or("");
        let path = after_scheme
            .find('/')
            .map(|idx| &after_scheme[idx..])
            .unwrap_or("/");
        let path_only = path.split('?').next().unwrap_or(path);
        if path_only.trim_end_matches('/') != BROWSER_HANDSHAKE_PATH {
            return Err(format!(
                "relayUrl inválido: rota deve ser {BROWSER_HANDSHAKE_PATH}"
            ));
        }
        return Ok(trimmed.to_string());
    }

    let host = host_header.unwrap_or("127.0.0.1");
    let scheme = if host.starts_with("127.0.0.1")
        || host.starts_with("localhost")
        || host.starts_with("[::1]")
    {
        "ws"
    } else {
        "wss"
    };
    Ok(format!("{scheme}://{host}{BROWSER_HANDSHAKE_PATH}"))
}

async fn handle_browser_handshake_connection(
    server: OmniNodeServer,
    stream: tokio::net::TcpStream,
) {
    handle_browser_handshake_connection_with_idle_timeout(
        server,
        stream,
        std::time::Duration::from_secs(BROWSER_WS_IDLE_TIMEOUT_SECS),
    )
    .await;
}

async fn handle_browser_handshake_connection_with_idle_timeout(
    server: OmniNodeServer,
    stream: tokio::net::TcpStream,
    idle_timeout: std::time::Duration,
) {
    let mut captured_host: Option<String> = None;
    let ws_config = WebSocketConfig::default()
        .max_message_size(Some(MAX_BROWSER_WS_FRAME_BYTES))
        .max_frame_size(Some(MAX_BROWSER_WS_FRAME_BYTES));
    let ws_stream = match tokio_tungstenite::accept_hdr_async_with_config(
        stream,
        |req: &WsRequest, response: WsResponse| -> Result<WsResponse, ErrorResponse> {
            let path = req.uri().path().trim_end_matches('/');
            if path != BROWSER_HANDSHAKE_PATH {
                let mut err = ErrorResponse::new(Some(format!(
                    "Rota WebSocket não suportada; utilize {BROWSER_HANDSHAKE_PATH}"
                )));
                *err.status_mut() = StatusCode::NOT_FOUND;
                return Err(err);
            }
            if let Some(host) = req.headers().get("host").and_then(|v| v.to_str().ok()) {
                captured_host = Some(host.to_string());
            }
            Ok(response)
        },
        Some(ws_config),
    )
    .await
    {
        Ok(ws) => ws,
        Err(_) => return,
    };

    let (mut ws_tx, mut ws_rx) = ws_stream.split();

    let Ok(relay_ed25519) = server.identity().clone().try_into_ed25519() else {
        send_ws_error(
            &mut ws_tx,
            "RELAY_KEY_INVALID",
            "Identidade Ed25519 do omninode indisponível.",
        )
        .await;
        return;
    };
    let relay_peer_id = server.peer_id().to_string();
    let relay_pub_hex = hex::encode(relay_ed25519.public().to_bytes());

    // 1. Aguardar mensagem inicial `hello`.
    let hello = match tokio::time::timeout(std::time::Duration::from_secs(5), ws_rx.next()).await {
        Ok(Some(Ok(WsMessage::Text(text)))) if text.len() <= MAX_BROWSER_WS_FRAME_BYTES => {
            match arkhe_core::from_strict_json_slice::<BrowserHandshakeInbound>(text.as_bytes()) {
                Ok(BrowserHandshakeInbound::Hello(hello)) => hello,
                _ => {
                    send_ws_error(
                        &mut ws_tx,
                        "INVALID_HELLO",
                        "Primeira mensagem do handshake deve ser um envelope hello válido.",
                    )
                    .await;
                    return;
                }
            }
        }
        Ok(Some(Err(WsError::Capacity(_)))) => {
            send_ws_error(
                &mut ws_tx,
                "FRAME_TOO_LARGE",
                "Frame WebSocket excede o limite máximo permitido de 64 KiB (fail-closed).",
            )
            .await;
            return;
        }
        _ => {
            send_ws_error(
                &mut ws_tx,
                "HANDSHAKE_TIMEOUT",
                "Timeout ou frame inválido ao aguardar mensagem hello.",
            )
            .await;
            return;
        }
    };

    if hello.protocol_version != BROWSER_HANDSHAKE_PROTOCOL_VERSION
        || hello.client_role != "browser-light-client"
    {
        send_ws_error(
            &mut ws_tx,
            "UNSUPPORTED_PROTOCOL",
            "Versão de protocolo ou papel do cliente Browser Node incompatível.",
        )
        .await;
        return;
    }

    let client_pub_bytes = match decode_ed25519_did_key(&hello.did) {
        Ok(bytes) => bytes,
        Err(err) => {
            send_ws_error(&mut ws_tx, "INVALID_DID_FORMAT", err).await;
            return;
        }
    };
    if hello.public_key_hex.to_ascii_lowercase() != hex::encode(client_pub_bytes) {
        send_ws_error(
            &mut ws_tx,
            "INVALID_DID_FORMAT",
            "publicKeyHex diverge da chave pública Ed25519 derivada do DID:key.",
        )
        .await;
        return;
    }
    let Ok(client_verifying_key) = Ed25519VerifyingKey::from_bytes(&client_pub_bytes) else {
        send_ws_error(
            &mut ws_tx,
            "INVALID_DID_FORMAT",
            "Chave pública Ed25519 do cliente rejeitada criptograficamente.",
        )
        .await;
        return;
    };

    let relay_url =
        match resolve_browser_relay_url(hello.relay_url.as_deref(), captured_host.as_deref()) {
            Ok(url) => url,
            Err(err) => {
                send_ws_error(&mut ws_tx, "INVALID_RELAY_URL", err).await;
                return;
            }
        };

    // 2. Emitir desafio assinado em Ed25519 pela chave real do omninode.
    let mut nonce_bytes = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut nonce_bytes);
    let nonce = hex::encode(nonce_bytes);
    let now = Utc::now();
    let expires = now + ChronoDuration::seconds(BROWSER_CHALLENGE_TTL_SECS);
    let issued_at = now.to_rfc3339_opts(SecondsFormat::Millis, true);
    let expires_at = expires.to_rfc3339_opts(SecondsFormat::Millis, true);

    let challenge_transcript = build_browser_challenge_transcript(
        &relay_peer_id,
        &relay_pub_hex,
        &hello.did,
        &nonce,
        &issued_at,
        &expires_at,
    );
    let challenge_signature_hex = hex::encode(relay_ed25519.sign(&challenge_transcript));

    let challenge = RelayHandshakeChallenge {
        kind: "challenge".to_string(),
        relay_id: relay_peer_id.clone(),
        relay_peer_id: relay_peer_id.clone(),
        relay_public_key_hex: relay_pub_hex.clone(),
        nonce: nonce.clone(),
        issued_at: issued_at.clone(),
        expires_at: expires_at.clone(),
        challenge_signature_hex,
    };
    if !send_ws_json(&mut ws_tx, &challenge).await {
        return;
    }

    // 3. Aguardar `authenticate` e verificar assinatura Ed25519 do cliente.
    let auth = match tokio::time::timeout(std::time::Duration::from_secs(5), ws_rx.next()).await {
        Ok(Some(Ok(WsMessage::Text(text)))) if text.len() <= MAX_BROWSER_WS_FRAME_BYTES => {
            match arkhe_core::from_strict_json_slice::<BrowserHandshakeInbound>(text.as_bytes()) {
                Ok(BrowserHandshakeInbound::Authenticate(auth)) => auth,
                _ => {
                    send_ws_error(
                        &mut ws_tx,
                        "INVALID_AUTHENTICATE",
                        "Esperada mensagem authenticate assinada pelo Browser Node.",
                    )
                    .await;
                    return;
                }
            }
        }
        Ok(Some(Err(WsError::Capacity(_)))) => {
            send_ws_error(
                &mut ws_tx,
                "FRAME_TOO_LARGE",
                "Frame WebSocket excede o limite máximo permitido de 64 KiB (fail-closed).",
            )
            .await;
            return;
        }
        _ => {
            send_ws_error(
                &mut ws_tx,
                "HANDSHAKE_TIMEOUT",
                "Timeout ou frame inválido ao aguardar authenticate.",
            )
            .await;
            return;
        }
    };

    if Utc::now() > expires {
        send_ws_error(
            &mut ws_tx,
            "CHALLENGE_EXPIRED",
            "Desafio de handshake expirado antes da autenticação.",
        )
        .await;
        return;
    }
    if auth.did != hello.did || auth.nonce != nonce {
        send_ws_error(
            &mut ws_tx,
            "HANDSHAKE_MISMATCH",
            "DID ou nonce em authenticate diverge do desafio emitido.",
        )
        .await;
        return;
    }

    let Ok(sig_bytes) = hex::decode(&auth.signature_hex) else {
        send_ws_error(
            &mut ws_tx,
            "INVALID_SIGNATURE",
            "Assinatura hexadecimal malformada em authenticate.",
        )
        .await;
        return;
    };
    let Ok(sig_array): Result<[u8; 64], _> = sig_bytes.try_into() else {
        send_ws_error(
            &mut ws_tx,
            "INVALID_SIGNATURE",
            "Assinatura Ed25519 em authenticate deve ter exatamente 64 bytes.",
        )
        .await;
        return;
    };
    let client_sig = Ed25519Signature::from_bytes(&sig_array);
    let handshake_transcript = build_browser_handshake_transcript(
        &relay_url,
        &relay_peer_id,
        &hello.did,
        &nonce,
        &issued_at,
        &expires_at,
    );
    if client_verifying_key
        .verify_strict(&handshake_transcript, &client_sig)
        .is_err()
    {
        send_ws_error(
            &mut ws_tx,
            "INVALID_SIGNATURE",
            "Assinatura Ed25519 do Browser Node falhou na verificação estrita (fail-closed).",
        )
        .await;
        return;
    }

    // 4. Emitir `RelayHandshakeReceipt` assinado listando apenas peers verificados do libp2p_transport.
    let mut sess_bytes = [0u8; 8];
    rand::rngs::OsRng.fill_bytes(&mut sess_bytes);
    let session_id = format!("sess-{}", hex::encode(sess_bytes));
    let active_transport = "circuit-relay-v2".to_string();
    let verified_peer_ids = server.verified_libp2p_peer_ids();
    let verified_peer_count = verified_peer_ids.len();
    let server_time = Utc::now().to_rfc3339_opts(SecondsFormat::Millis, true);

    let receipt_transcript = build_browser_receipt_transcript(
        &relay_peer_id,
        &session_id,
        &hello.did,
        &nonce,
        &active_transport,
        &verified_peer_ids,
        verified_peer_count,
        &server_time,
    );
    let receipt_signature_hex = hex::encode(relay_ed25519.sign(&receipt_transcript));

    let receipt = RelayHandshakeReceipt {
        kind: "authenticated".to_string(),
        relay_id: relay_peer_id.clone(),
        relay_peer_id,
        relay_public_key_hex: relay_pub_hex,
        session_id: session_id.clone(),
        nonce,
        client_did: hello.did.clone(),
        active_transport,
        verified_peer_ids,
        verified_peer_count,
        server_time,
        receipt_signature_hex,
    };
    if !send_ws_json(&mut ws_tx, &receipt).await {
        return;
    }

    // Mantém a sessão autenticada aberta até o cliente encerrar, atingir inatividade ou enviar frame inválido.
    loop {
        let next_msg = match tokio::time::timeout(idle_timeout, ws_rx.next()).await {
            Ok(Some(Ok(msg))) => msg,
            Ok(Some(Err(WsError::Capacity(_)))) => {
                send_ws_error(
                    &mut ws_tx,
                    "FRAME_TOO_LARGE",
                    "Frame WebSocket excede o limite máximo permitido de 64 KiB (fail-closed).",
                )
                .await;
                break;
            }
            Ok(Some(Err(_))) | Ok(None) => break,
            Err(_) => {
                send_ws_error(
                    &mut ws_tx,
                    "SESSION_IDLE_TIMEOUT",
                    "Sessão WebSocket encerrada por inatividade (fail-closed).",
                )
                .await;
                break;
            }
        };

        match next_msg {
            WsMessage::Close(_) => break,
            WsMessage::Ping(payload) => {
                if ws_tx.send(WsMessage::Pong(payload)).await.is_err() {
                    break;
                }
            }
            WsMessage::Pong(_) => {}
            WsMessage::Text(text) if text.len() <= MAX_BROWSER_WS_FRAME_BYTES => {
                let Ok(BrowserHandshakeInbound::SignedFrame(RelaySignedFrameMessage {
                    frame_type,
                    did,
                    session_id: frame_session_id,
                    sent_at,
                    payload_base64,
                    signature_hex,
                })) =
                    arkhe_core::from_strict_json_slice::<BrowserHandshakeInbound>(text.as_bytes())
                else {
                    send_ws_error(
                        &mut ws_tx,
                        "INVALID_FRAME",
                        "Frame textual inválido, com chaves duplicadas ou campos desconhecidos (fail-closed).",
                    )
                    .await;
                    break;
                };

                if did != hello.did || frame_session_id != session_id {
                    send_ws_error(
                        &mut ws_tx,
                        "INVALID_FRAME",
                        "Frame assinado com DID ou sessionId divergente.",
                    )
                    .await;
                    break;
                }
                let frame_transcript = format!(
                    "arkhe-p2p-browser-frame-v1\nframeType={frame_type}\ndid={did}\nsessionId={frame_session_id}\nsentAt={sent_at}\npayloadBase64={payload_base64}"
                );
                let valid = hex::decode(&signature_hex)
                    .ok()
                    .and_then(|b| <[u8; 64]>::try_from(b).ok())
                    .map(|arr| Ed25519Signature::from_bytes(&arr))
                    .is_some_and(|sig| {
                        client_verifying_key
                            .verify_strict(frame_transcript.as_bytes(), &sig)
                            .is_ok()
                    });
                if !valid {
                    send_ws_error(
                        &mut ws_tx,
                        "INVALID_FRAME_SIGNATURE",
                        "Assinatura Ed25519 de frame inválida (fail-closed).",
                    )
                    .await;
                    break;
                }
            }
            WsMessage::Text(_) => {
                send_ws_error(
                    &mut ws_tx,
                    "FRAME_TOO_LARGE",
                    "Frame WebSocket excede o limite máximo permitido de 64 KiB (fail-closed).",
                )
                .await;
                break;
            }
            WsMessage::Binary(_) | WsMessage::Frame(_) => {
                send_ws_error(
                    &mut ws_tx,
                    "UNSUPPORTED_FRAME",
                    "Frame binário ou não suportado rejeitado na sessão autenticada (fail-closed).",
                )
                .await;
                break;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use arkhe_afir::{AfirSigner, ReplayPolicy};
    use arkhe_crypto::MlDsa65KeyPair;
    use arkhe_inference_router::{ProvenanceRoute, VerifiedProofArtifact};
    use arkhe_p2p_guard::PeerAllowlist;
    use arkhe_spice::{TeeQuote, INTEL_TDX_VENDOR};

    const TEST_NOW: u64 = 1_770_000_000;

    async fn spawn_test_server(
        router: SemanticInferenceRouter,
        admitted_peers: Vec<PeerId>,
        guard_policy: P2pGuardPolicy,
    ) -> (
        OmniNodeServer,
        PeerId,
        Multiaddr,
        oneshot::Sender<()>,
        tokio::task::JoinHandle<std::io::Result<()>>,
    ) {
        let server_identity = Keypair::generate_ed25519();
        let admission = Arc::new(PeerAllowlist::new(admitted_peers));
        let server = OmniNodeServer::with_libp2p(
            ChunkStorage::new(),
            "/ip4/127.0.0.1/tcp/0".parse().expect("loopback multiaddr"),
            server_identity,
            router,
            OmniNodeConfig::default(),
            admission,
            guard_policy,
        );
        let (shutdown_tx, shutdown_rx) = oneshot::channel();
        let (bound_tx, bound_rx) = oneshot::channel();
        let server_task = tokio::spawn({
            let server = server.clone();
            async move { server.serve_until_with_addr(shutdown_rx, bound_tx).await }
        });
        let (peer_id, addr) = bound_rx.await.expect("server bound");
        (server, peer_id, addr, shutdown_tx, server_task)
    }

    #[tokio::test]
    async fn tcp_server_routes_authenticated_afir_and_rejects_invalid_proofs_without_mutating_chain(
    ) {
        let signer = AfirSigner::new(MlDsa65KeyPair::generate());
        let router = SemanticInferenceRouter::new()
            .with_trusted_afir_keys(vec![signer.public_key().clone()])
            .with_replay_policy_and_clock(ReplayPolicy::new(16, 16, 60, 10), || TEST_NOW);

        let client_kp = Keypair::generate_ed25519();
        let (_server, peer_id, addr, tx, server_task) = spawn_test_server(
            router,
            vec![client_kp.public().to_peer_id()],
            P2pGuardPolicy::default(),
        )
        .await;

        let in_d = arkhe_core::hash_blake3(b"prompt-omninode");
        let out_d = arkhe_core::hash_blake3(b"completion-omninode");

        // 1. Preview next root over libp2p
        let preview = send_request(
            &client_kp,
            peer_id,
            addr.clone(),
            &OmniNodeRequest::PreviewNextRoot {
                input_digest: in_d,
                output_digest: out_d,
            },
        )
        .await
        .expect("preview request");
        let candidate_root = match preview {
            OmniNodeResponse::NextRoot {
                inference_root,
                chain_len,
            } => {
                assert_eq!(chain_len, 0);
                inference_root
            }
            other => panic!("expected NextRoot, got {other:?}"),
        };

        // 2. Valid AFiR receipt succeeds and mutates chain
        let receipt = signer
            .issue_receipt(
                "sess-omni-1",
                1,
                TEST_NOW,
                [0x55; 16],
                "bafk2-llama3",
                in_d,
                out_d,
                candidate_root,
            )
            .expect("valid receipt");

        let routed = send_request(
            &client_kp,
            peer_id,
            addr.clone(),
            &OmniNodeRequest::RouteInference {
                session_id: "sess-omni-1".to_string(),
                input_digest: in_d,
                output_digest: out_d,
                proof: AttestationProof::Afir(receipt.clone()),
            },
        )
        .await
        .expect("route request");

        match routed {
            OmniNodeResponse::Routed { envelope } => {
                assert_eq!(envelope.route, ProvenanceRoute::AfirDefault);
                assert_eq!(envelope.inference_root, candidate_root);
                assert_eq!(envelope.proof, VerifiedProofArtifact::Afir(receipt.clone()));
            }
            other => panic!("expected Routed, got {other:?}"),
        }

        // 3. Replaying the same AFiR receipt must fail without mutating the chain
        let replayed = send_request(
            &client_kp,
            peer_id,
            addr.clone(),
            &OmniNodeRequest::RouteInference {
                session_id: "sess-omni-1".to_string(),
                input_digest: in_d,
                output_digest: out_d,
                proof: AttestationProof::Afir(receipt),
            },
        )
        .await
        .expect("replay request");
        assert!(matches!(replayed, OmniNodeResponse::Error { .. }));

        // 4. Forged TEE quote must fail without mutating the chain
        let next_root = match send_request(
            &client_kp,
            peer_id,
            addr.clone(),
            &OmniNodeRequest::PreviewNextRoot {
                input_digest: in_d,
                output_digest: out_d,
            },
        )
        .await
        .expect("preview 2")
        {
            OmniNodeResponse::NextRoot {
                inference_root,
                chain_len,
            } => {
                assert_eq!(chain_len, 1);
                inference_root
            }
            other => panic!("expected NextRoot, got {other:?}"),
        };

        let forged_tee = TeeQuote {
            vendor: INTEL_TDX_VENDOR.to_string(),
            enclave_measurement: Digest32::ZERO,
            report_data: next_root,
            raw_quote: b"forged-tdx-bytes".to_vec(),
        };
        let tee_resp = send_request(
            &client_kp,
            peer_id,
            addr.clone(),
            &OmniNodeRequest::RouteInference {
                session_id: "sess-omni-2".to_string(),
                input_digest: in_d,
                output_digest: out_d,
                proof: AttestationProof::Tee(forged_tee),
            },
        )
        .await
        .expect("forged tee request");
        assert!(matches!(tee_resp, OmniNodeResponse::Error { .. }));

        // Chain length must still be 1 and root unchanged
        let status = send_request(&client_kp, peer_id, addr, &OmniNodeRequest::ChainStatus)
            .await
            .expect("chain status");
        match status {
            OmniNodeResponse::ChainStatus {
                inference_root,
                chain_len,
            } => {
                assert_eq!(chain_len, 1);
                assert_eq!(inference_root, candidate_root);
            }
            other => panic!("expected ChainStatus, got {other:?}"),
        }

        let _ = tx.send(());
        server_task.await.expect("server join").expect("clean exit");
    }

    fn test_verified_attestation(
        quote: &TeeQuote,
        expected_inference_root: &Digest32,
    ) -> Result<arkhe_spice::VerifiedTeeAttestation, arkhe_spice::TeeVerificationError> {
        if quote.vendor != INTEL_TDX_VENDOR {
            return Err(arkhe_spice::TeeVerificationError::UnsupportedVendor {
                vendor: quote.vendor.clone(),
            });
        }
        if quote.report_data != *expected_inference_root {
            return Err(
                arkhe_spice::TeeVerificationError::ClaimedReportDataMismatch {
                    expected: *expected_inference_root,
                    claimed: quote.report_data,
                },
            );
        }
        Ok(arkhe_spice::VerifiedTeeAttestation {
            vendor: INTEL_TDX_VENDOR.to_string(),
            quote_version: 4,
            report_kind: arkhe_tee::TdReportKind::Td10,
            mr_td: arkhe_tee::Digest48::from([0xaa; 48]),
            rtmrs: [arkhe_tee::Digest48::from([0x11; 48]); 4],
            report_data: arkhe_tee::ReportData64::from(arkhe_tee::derive_report_data(
                expected_inference_root.as_bytes(),
            )),
            tcb_status: "UpToDate".into(),
            advisory_ids: vec![],
            collateral_source: arkhe_tee::CollateralSource::LocalCache {
                path: "test-cache".into(),
            },
            collateral_validity: arkhe_tee::CollateralValidity::Fresh,
            degraded: false,
            verified_at_unix_us: 1_770_000_000_000_000,
            quote_digest: arkhe_core::hash_blake3(&quote.raw_quote),
        })
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn tcp_read_only_queries_do_not_block_behind_slow_verification() {
        struct GatedTeeBackend {
            started_tx: std::sync::Mutex<Option<oneshot::Sender<()>>>,
            release_rx: tokio::sync::Mutex<Option<oneshot::Receiver<()>>>,
        }

        #[async_trait::async_trait]
        impl arkhe_spice::TeeVerifierBackend for GatedTeeBackend {
            fn verify_quote(
                &self,
                quote: &TeeQuote,
                expected_inference_root: &Digest32,
            ) -> Result<arkhe_spice::VerifiedTeeAttestation, arkhe_spice::TeeVerificationError>
            {
                test_verified_attestation(quote, expected_inference_root)
            }

            async fn verify_quote_async(
                &self,
                quote: &TeeQuote,
                expected_inference_root: &Digest32,
            ) -> Result<arkhe_spice::VerifiedTeeAttestation, arkhe_spice::TeeVerificationError>
            {
                if let Some(tx) = self.started_tx.lock().unwrap().take() {
                    let _ = tx.send(());
                }
                if let Some(rx) = self.release_rx.lock().await.take() {
                    let _ = rx.await;
                }
                self.verify_quote(quote, expected_inference_root)
            }
        }

        let (started_tx, started_rx) = oneshot::channel();
        let (release_tx, release_rx) = oneshot::channel();
        let router = SemanticInferenceRouter::with_backends(
            GatedTeeBackend {
                started_tx: std::sync::Mutex::new(Some(started_tx)),
                release_rx: tokio::sync::Mutex::new(Some(release_rx)),
            },
            arkhe_spice::ZkmlVerifier::new(),
        );
        let client_slow = Keypair::generate_ed25519();
        let client_query = Keypair::generate_ed25519();
        let (_server, peer_id, addr, shutdown_tx, server_task) = spawn_test_server(
            router,
            vec![
                client_slow.public().to_peer_id(),
                client_query.public().to_peer_id(),
            ],
            P2pGuardPolicy::default(),
        )
        .await;

        let in_d = arkhe_core::hash_blake3(b"slow-in");
        let out_d = arkhe_core::hash_blake3(b"slow-out");
        let candidate_root = match send_request(
            &client_query,
            peer_id,
            addr.clone(),
            &OmniNodeRequest::PreviewNextRoot {
                input_digest: in_d,
                output_digest: out_d,
            },
        )
        .await
        .expect("initial preview")
        {
            OmniNodeResponse::NextRoot {
                inference_root,
                chain_len,
            } => {
                assert_eq!(chain_len, 0);
                inference_root
            }
            other => panic!("expected NextRoot, got {other:?}"),
        };

        let slow_route_task = tokio::spawn({
            let addr = addr.clone();
            let client_slow = client_slow.clone();
            async move {
                send_request(
                    &client_slow,
                    peer_id,
                    addr,
                    &OmniNodeRequest::RouteInference {
                        session_id: "sess-slow-tee".into(),
                        input_digest: in_d,
                        output_digest: out_d,
                        proof: AttestationProof::Tee(TeeQuote {
                            vendor: INTEL_TDX_VENDOR.into(),
                            enclave_measurement: Digest32::ZERO,
                            report_data: candidate_root,
                            raw_quote: b"valid-slow-quote".to_vec(),
                        }),
                    },
                )
                .await
                .expect("slow route request")
            }
        });

        // Aguarda a verificação lenta entrar em voo (lock já deve ter sido liberado)
        tokio::time::timeout(std::time::Duration::from_secs(2), started_rx)
            .await
            .expect("slow verification must start")
            .expect("started signal");

        // ChainStatus e PreviewNextRoot devem concluir imediatamente enquanto a verificação está bloqueada
        let status_resp = tokio::time::timeout(
            std::time::Duration::from_millis(500),
            send_request(
                &client_query,
                peer_id,
                addr.clone(),
                &OmniNodeRequest::ChainStatus,
            ),
        )
        .await
        .expect("ChainStatus não deve bloquear atrás de verificação TEE lenta")
        .expect("chain status io");
        assert!(matches!(
            status_resp,
            OmniNodeResponse::ChainStatus { chain_len: 0, .. }
        ));

        let preview_resp = tokio::time::timeout(
            std::time::Duration::from_millis(500),
            send_request(
                &client_query,
                peer_id,
                addr.clone(),
                &OmniNodeRequest::PreviewNextRoot {
                    input_digest: in_d,
                    output_digest: out_d,
                },
            ),
        )
        .await
        .expect("PreviewNextRoot não deve bloquear atrás de verificação TEE lenta")
        .expect("preview io");
        assert!(matches!(
            preview_resp,
            OmniNodeResponse::NextRoot { chain_len: 0, .. }
        ));

        // Libera a verificação lenta e confirma que o commit avança a cadeia para 1
        let _ = release_tx.send(());
        let slow_resp = slow_route_task.await.expect("slow route join");
        assert!(matches!(slow_resp, OmniNodeResponse::Routed { .. }));

        let final_status =
            send_request(&client_query, peer_id, addr, &OmniNodeRequest::ChainStatus)
                .await
                .expect("final status");
        assert!(matches!(
            final_status,
            OmniNodeResponse::ChainStatus {
                inference_root,
                chain_len: 1
            } if inference_root == candidate_root
        ));

        let _ = shutdown_tx.send(());
        server_task.await.expect("server join").expect("clean exit");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn tcp_parallel_route_inference_and_stale_root_bound_commit_fails_closed() {
        struct BarrierTeeBackend {
            barrier: Arc<tokio::sync::Barrier>,
        }

        #[async_trait::async_trait]
        impl arkhe_spice::TeeVerifierBackend for BarrierTeeBackend {
            fn verify_quote(
                &self,
                quote: &TeeQuote,
                expected_inference_root: &Digest32,
            ) -> Result<arkhe_spice::VerifiedTeeAttestation, arkhe_spice::TeeVerificationError>
            {
                test_verified_attestation(quote, expected_inference_root)
            }

            async fn verify_quote_async(
                &self,
                quote: &TeeQuote,
                expected_inference_root: &Digest32,
            ) -> Result<arkhe_spice::VerifiedTeeAttestation, arkhe_spice::TeeVerificationError>
            {
                tokio::time::timeout(std::time::Duration::from_secs(2), self.barrier.wait())
                    .await
                    .expect("duas requisições RouteInference devem verificar em paralelo");
                self.verify_quote(quote, expected_inference_root)
            }
        }

        let router = SemanticInferenceRouter::with_backends(
            BarrierTeeBackend {
                barrier: Arc::new(tokio::sync::Barrier::new(2)),
            },
            arkhe_spice::ZkmlVerifier::new(),
        );
        let client_a = Keypair::generate_ed25519();
        let client_b = Keypair::generate_ed25519();
        let (_server, peer_id, addr, shutdown_tx, server_task) = spawn_test_server(
            router,
            vec![
                client_a.public().to_peer_id(),
                client_b.public().to_peer_id(),
            ],
            P2pGuardPolicy::default(),
        )
        .await;

        let in_a = arkhe_core::hash_blake3(b"parallel-in-a");
        let out_a = arkhe_core::hash_blake3(b"parallel-out-a");
        let in_b = arkhe_core::hash_blake3(b"parallel-in-b");
        let out_b = arkhe_core::hash_blake3(b"parallel-out-b");

        let root_a = match send_request(
            &client_a,
            peer_id,
            addr.clone(),
            &OmniNodeRequest::PreviewNextRoot {
                input_digest: in_a,
                output_digest: out_a,
            },
        )
        .await
        .expect("preview a")
        {
            OmniNodeResponse::NextRoot { inference_root, .. } => inference_root,
            other => panic!("expected NextRoot, got {other:?}"),
        };
        let root_b = match send_request(
            &client_b,
            peer_id,
            addr.clone(),
            &OmniNodeRequest::PreviewNextRoot {
                input_digest: in_b,
                output_digest: out_b,
            },
        )
        .await
        .expect("preview b")
        {
            OmniNodeResponse::NextRoot { inference_root, .. } => inference_root,
            other => panic!("expected NextRoot, got {other:?}"),
        };

        // Ambas as requisições entram na barreira em paralelo e disputam o commit em chain_len == 0
        let payload_a = OmniNodeRequest::RouteInference {
            session_id: "sess-par-a".into(),
            input_digest: in_a,
            output_digest: out_a,
            proof: AttestationProof::Tee(TeeQuote {
                vendor: INTEL_TDX_VENDOR.into(),
                enclave_measurement: Digest32::ZERO,
                report_data: root_a,
                raw_quote: b"quote-a".to_vec(),
            }),
        };
        let payload_b = OmniNodeRequest::RouteInference {
            session_id: "sess-par-b".into(),
            input_digest: in_b,
            output_digest: out_b,
            proof: AttestationProof::Tee(TeeQuote {
                vendor: INTEL_TDX_VENDOR.into(),
                enclave_measurement: Digest32::ZERO,
                report_data: root_b,
                raw_quote: b"quote-b".to_vec(),
            }),
        };
        let req_a = send_request(&client_a, peer_id, addr.clone(), &payload_a);
        let req_b = send_request(&client_b, peer_id, addr.clone(), &payload_b);

        let (resp_a, resp_b) = tokio::join!(req_a, req_b);
        let resp_a = resp_a.expect("resp a io");
        let resp_b = resp_b.expect("resp b io");

        let routed_count = [&resp_a, &resp_b]
            .iter()
            .filter(|r| matches!(r, OmniNodeResponse::Routed { .. }))
            .count();
        let stale_err_count = [&resp_a, &resp_b]
            .iter()
            .filter(|r| {
                matches!(
                    r,
                    OmniNodeResponse::Error { message } if message.contains("InferenceChain")
                )
            })
            .count();

        assert_eq!(routed_count, 1, "apenas um commit root-bound deve vencer");
        assert_eq!(
            stale_err_count, 1,
            "o commit root-bound obsoleto deve falhar fechado com erro de cabeça obsoleta"
        );

        // InferenceChain deve conter exatamente 1 passo (o commit obsoleto não mutou a cadeia)
        let status = send_request(&client_a, peer_id, addr, &OmniNodeRequest::ChainStatus)
            .await
            .expect("chain status");
        assert!(matches!(
            status,
            OmniNodeResponse::ChainStatus { chain_len: 1, .. }
        ));

        let _ = shutdown_tx.send(());
        server_task.await.expect("server join").expect("clean exit");
    }

    struct BenchSlowTeeBackend {
        delay: std::time::Duration,
    }

    #[async_trait::async_trait]
    impl arkhe_spice::TeeVerifierBackend for BenchSlowTeeBackend {
        fn verify_quote(
            &self,
            quote: &TeeQuote,
            expected_inference_root: &Digest32,
        ) -> Result<arkhe_spice::VerifiedTeeAttestation, arkhe_spice::TeeVerificationError>
        {
            if quote.vendor != INTEL_TDX_VENDOR {
                return Err(arkhe_spice::TeeVerificationError::UnsupportedVendor {
                    vendor: quote.vendor.clone(),
                });
            }
            Ok(arkhe_spice::VerifiedTeeAttestation {
                vendor: INTEL_TDX_VENDOR.to_string(),
                quote_version: 4,
                report_kind: arkhe_tee::TdReportKind::Td10,
                mr_td: arkhe_tee::Digest48::from([0xaa; 48]),
                rtmrs: [arkhe_tee::Digest48::from([0x11; 48]); 4],
                report_data: arkhe_tee::ReportData64::from(arkhe_tee::derive_report_data(
                    expected_inference_root.as_bytes(),
                )),
                tcb_status: "UpToDate".into(),
                advisory_ids: vec![],
                collateral_source: arkhe_tee::CollateralSource::LocalCache {
                    path: "bench-cache".into(),
                },
                collateral_validity: arkhe_tee::CollateralValidity::Fresh,
                degraded: false,
                verified_at_unix_us: 1_770_000_000_000_000,
                quote_digest: arkhe_core::hash_blake3(&quote.raw_quote),
            })
        }

        async fn verify_quote_async(
            &self,
            quote: &TeeQuote,
            expected_inference_root: &Digest32,
        ) -> Result<arkhe_spice::VerifiedTeeAttestation, arkhe_spice::TeeVerificationError>
        {
            tokio::time::sleep(self.delay).await;
            self.verify_quote(quote, expected_inference_root)
        }
    }

    struct BenchSlowZkmlBackend {
        delay: std::time::Duration,
    }

    impl arkhe_spice::ZkmlBackend for BenchSlowZkmlBackend {
        fn verify(
            &self,
            _proof: &arkhe_spice::ZkmlProof,
            _input_digest: &Digest32,
            _output_digest: &Digest32,
        ) -> Result<(), arkhe_spice::ZkmlError> {
            std::thread::sleep(self.delay);
            Ok(())
        }
    }

    fn percentile_ms(sorted: &[std::time::Duration], p: f64) -> f64 {
        if sorted.is_empty() {
            return 0.0;
        }
        let idx = ((sorted.len() as f64 - 1.0) * p).round() as usize;
        sorted[idx.min(sorted.len() - 1)].as_secs_f64() * 1000.0
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    #[ignore = "Benchmark manual de latência e throughput concorrente (executar com --ignored --nocapture)"]
    async fn bench_concurrent_route_inference_and_chain_status() {
        let tee_delay = std::time::Duration::from_millis(50);
        let zkml_delay = std::time::Duration::from_millis(30);
        let route_concurrency: usize = 16;
        let status_requests: usize = 64;

        let router = SemanticInferenceRouter::with_backends(
            BenchSlowTeeBackend { delay: tee_delay },
            arkhe_spice::ZkmlVerifier::with_backend(BenchSlowZkmlBackend { delay: zkml_delay }),
        );
        let client_kp = Keypair::generate_ed25519();
        let bench_policy = P2pGuardPolicy {
            max_established_incoming: 256,
            max_established_total: 256,
            max_established_per_peer: 256,
            max_pending_incoming: 256,
            worker_pool_concurrency: 64,
            ..P2pGuardPolicy::default()
        };
        let (_server, peer_id, addr, shutdown_tx, server_task) =
            spawn_test_server(router, vec![client_kp.public().to_peer_id()], bench_policy).await;

        let start = std::time::Instant::now();

        let mut route_handles = Vec::with_capacity(route_concurrency);
        for i in 0..route_concurrency {
            let req_addr = addr.clone();
            let kp = client_kp.clone();
            route_handles.push(tokio::spawn(async move {
                let in_d = arkhe_core::hash_blake3(format!("bench-in-{i}").as_bytes());
                let out_d = arkhe_core::hash_blake3(format!("bench-out-{i}").as_bytes());
                let proof = if i % 2 == 0 {
                    AttestationProof::Tee(TeeQuote {
                        vendor: INTEL_TDX_VENDOR.into(),
                        enclave_measurement: Digest32::ZERO,
                        report_data: Digest32::ZERO,
                        raw_quote: format!("bench-quote-{i}").into_bytes(),
                    })
                } else {
                    AttestationProof::Zkml(arkhe_spice::ZkmlProof {
                        proof_system: "Halo2-KZG".into(),
                        model_commitment: arkhe_core::hash_blake3(b"bench-model"),
                        proof_bytes: vec![0xab; 32],
                    })
                };
                let t0 = std::time::Instant::now();
                let resp = send_request(
                    &kp,
                    peer_id,
                    req_addr,
                    &OmniNodeRequest::RouteInference {
                        session_id: format!("bench-sess-{i}"),
                        input_digest: in_d,
                        output_digest: out_d,
                        proof,
                    },
                )
                .await
                .expect("route request");
                let elapsed = t0.elapsed();
                assert!(matches!(
                    resp,
                    OmniNodeResponse::Routed { .. } | OmniNodeResponse::Error { .. }
                ));
                elapsed
            }));
        }

        tokio::time::sleep(std::time::Duration::from_millis(5)).await;

        let status_start = std::time::Instant::now();
        let barrier = Arc::new(tokio::sync::Barrier::new(status_requests));
        let mut status_handles = Vec::with_capacity(status_requests);
        for _ in 0..status_requests {
            let req_addr = addr.clone();
            let kp = client_kp.clone();
            let b = Arc::clone(&barrier);
            status_handles.push(tokio::spawn(async move {
                b.wait().await;
                let t0 = std::time::Instant::now();
                let resp = send_request(&kp, peer_id, req_addr, &OmniNodeRequest::ChainStatus)
                    .await
                    .expect("chain status request");
                let elapsed = t0.elapsed();
                assert!(matches!(resp, OmniNodeResponse::ChainStatus { .. }));
                elapsed
            }));
        }

        let mut status_latencies = Vec::with_capacity(status_requests);
        for h in status_handles {
            status_latencies.push(h.await.expect("status join"));
        }
        let status_wall = status_start.elapsed();

        let mut route_latencies = Vec::with_capacity(route_concurrency);
        for h in route_handles {
            route_latencies.push(h.await.expect("route join"));
        }
        let total_wall = start.elapsed();

        route_latencies.sort();
        status_latencies.sort();

        let total_reqs = (route_concurrency + status_requests) as f64;
        println!("=== BENCHMARK CONCORRENTE OMNINODE ===");
        println!(
            "RouteInference (n={route_concurrency}): p50={:.2}ms p95={:.2}ms p99={:.2}ms throughput={:.2} req/s",
            percentile_ms(&route_latencies, 0.50),
            percentile_ms(&route_latencies, 0.95),
            percentile_ms(&route_latencies, 0.99),
            route_concurrency as f64 / total_wall.as_secs_f64(),
        );
        println!(
            "ChainStatus    (n={status_requests}): p50={:.2}ms p95={:.2}ms p99={:.2}ms throughput={:.2} req/s",
            percentile_ms(&status_latencies, 0.50),
            percentile_ms(&status_latencies, 0.95),
            percentile_ms(&status_latencies, 0.99),
            status_requests as f64 / status_wall.as_secs_f64(),
        );
        println!(
            "Total          (n={}): wall={:.2}ms throughput={:.2} req/s",
            route_concurrency + status_requests,
            total_wall.as_secs_f64() * 1000.0,
            total_reqs / total_wall.as_secs_f64(),
        );

        let _ = shutdown_tx.send(());
        server_task.await.expect("server join").expect("clean exit");
    }

    #[test]
    fn parse_trusted_afir_keys_hex_handles_empty_and_multiple_valid_keys() {
        assert!(parse_trusted_afir_keys_hex("").unwrap().is_empty());
        assert!(parse_trusted_afir_keys_hex("   \t\n  ").unwrap().is_empty());

        let kp1 = MlDsa65KeyPair::generate();
        let kp2 = MlDsa65KeyPair::generate();
        let hex1 = hex::encode(&kp1.public.key_bytes);
        let hex2 = hex::encode(&kp2.public.key_bytes);

        let single = parse_trusted_afir_keys_hex(&hex1).expect("chave única válida");
        assert_eq!(single, vec![kp1.public.clone()]);

        let multi = parse_trusted_afir_keys_hex(&format!("  {hex1} , {hex2}  "))
            .expect("múltiplas chaves válidas separadas por vírgula");
        assert_eq!(multi, vec![kp1.public, kp2.public]);
    }

    #[test]
    fn parse_trusted_afir_keys_hex_rejects_malformed_entries_fail_closed() {
        let valid_hex = hex::encode(&MlDsa65KeyPair::generate().public.key_bytes);

        // Segmentos vazios
        assert!(parse_trusted_afir_keys_hex(",").is_err());
        assert!(parse_trusted_afir_keys_hex(&format!("{valid_hex},")).is_err());
        assert!(parse_trusted_afir_keys_hex(&format!(",{valid_hex}")).is_err());
        assert!(parse_trusted_afir_keys_hex(&format!("{valid_hex},,{valid_hex}")).is_err());

        // Hex inválido
        assert!(parse_trusted_afir_keys_hex("zzzz").is_err());
        assert!(parse_trusted_afir_keys_hex(&format!("{valid_hex},not-hex")).is_err());

        // Comprimento incorreto (diferente de 1952 bytes)
        assert!(parse_trusted_afir_keys_hex("deadbeef").is_err());
        let short_hex = hex::encode(vec![0xaa; MLDSA65_PUBLIC_KEY_LEN - 1]);
        assert!(parse_trusted_afir_keys_hex(&short_hex).is_err());
        let long_hex = hex::encode(vec![0xbb; MLDSA65_PUBLIC_KEY_LEN + 1]);
        assert!(parse_trusted_afir_keys_hex(&long_hex).is_err());
    }

    #[tokio::test]
    async fn route_inference_rolls_back_in_memory_state_when_sqlite_persistence_fails() {
        use crate::storage::{ChunkStorageError, ChunkStore};

        struct FailingRouterStateStore;

        impl ChunkStore for FailingRouterStateStore {
            fn put_chunk(&self, _cid: &str, _data: &[u8]) -> Result<(), ChunkStorageError> {
                Ok(())
            }

            fn get_chunk(&self, _cid: &str) -> Result<Option<Vec<u8>>, ChunkStorageError> {
                Ok(None)
            }

            fn health_check(&self) -> Result<(), ChunkStorageError> {
                Ok(())
            }

            fn load_router_state(&self) -> Result<Option<(Vec<u8>, Vec<u8>)>, ChunkStorageError> {
                Ok(None)
            }

            fn save_router_state(
                &self,
                _chain_cbor: &[u8],
                _replay_cbor: &[u8],
            ) -> Result<(), ChunkStorageError> {
                Err(ChunkStorageError::Persistence(
                    "erro simulado de escrita WAL".to_string(),
                ))
            }

            fn append_router_step(
                &self,
                _step: &PersistedStepRecord,
                _nonce: Option<&PersistedReplayNonce>,
            ) -> Result<(), ChunkStorageError> {
                Err(ChunkStorageError::Persistence(
                    "erro simulado de escrita WAL".to_string(),
                ))
            }
        }

        let signer = AfirSigner::new(MlDsa65KeyPair::generate());
        let router = SemanticInferenceRouter::new()
            .with_trusted_afir_keys(vec![signer.public_key().clone()])
            .with_replay_policy_and_clock(ReplayPolicy::new(16, 16, 60, 10), || TEST_NOW);

        let server = OmniNodeServer::with_router(
            ChunkStorage::with_store(Arc::new(FailingRouterStateStore)),
            "/ip4/127.0.0.1/tcp/0".parse().expect("loopback multiaddr"),
            Keypair::generate_ed25519(),
            router,
            Arc::new(PeerAllowlist::new(Vec::new())),
        );

        let in_d = arkhe_core::hash_blake3(b"rollback-in");
        let out_d = arkhe_core::hash_blake3(b"rollback-out");
        let candidate_root = match server
            .handle_request(OmniNodeRequest::PreviewNextRoot {
                input_digest: in_d,
                output_digest: out_d,
            })
            .await
        {
            OmniNodeResponse::NextRoot {
                inference_root,
                chain_len,
            } => {
                assert_eq!(chain_len, 0);
                inference_root
            }
            other => panic!("esperado NextRoot, obtido: {other:?}"),
        };

        let receipt = signer
            .issue_receipt(
                "sess-rollback",
                1,
                TEST_NOW,
                [0xaa; 16],
                "bafk2-rollback-model",
                in_d,
                out_d,
                candidate_root,
            )
            .expect("recibo válido");

        let resp = server
            .handle_request(OmniNodeRequest::RouteInference {
                session_id: "sess-rollback".to_string(),
                input_digest: in_d,
                output_digest: out_d,
                proof: AttestationProof::Afir(receipt),
            })
            .await;
        assert!(
            matches!(resp, OmniNodeResponse::Error { ref message } if message.contains("erro simulado de escrita WAL")),
            "falha de escrita SQLite WAL deve retornar erro fail-closed, obtido: {resp:?}"
        );

        let (root_after, len_after) = server.router_snapshot().await;
        assert_eq!(len_after, 0, "cadeia deve ser revertida após falha WAL");
        assert_eq!(
            root_after,
            Digest32::ZERO,
            "raiz deve permanecer zerada após rollback"
        );
        let exported = server.router.read().unwrap().export_persisted_state();
        assert!(
            exported.replay_snapshot.sessions.is_empty(),
            "replay_guard deve ser revertido após falha WAL"
        );
    }

    #[tokio::test]
    async fn chain_status_uses_frontier_root_and_route_inference_rejects_above_max_steps() {
        use crate::storage::{ChunkStorageError, ChunkStore};
        use std::sync::atomic::{AtomicBool, Ordering};

        struct ToggleFailStore {
            fail_saves: AtomicBool,
            inner: ChunkStorage,
        }

        impl ChunkStore for ToggleFailStore {
            fn put_chunk(&self, _cid: &str, _data: &[u8]) -> Result<(), ChunkStorageError> {
                Ok(())
            }

            fn get_chunk(&self, _cid: &str) -> Result<Option<Vec<u8>>, ChunkStorageError> {
                Ok(None)
            }

            fn health_check(&self) -> Result<(), ChunkStorageError> {
                Ok(())
            }

            fn load_router_state(&self) -> Result<Option<(Vec<u8>, Vec<u8>)>, ChunkStorageError> {
                self.inner.load_router_state()
            }

            fn save_router_state(
                &self,
                chain_cbor: &[u8],
                replay_cbor: &[u8],
            ) -> Result<(), ChunkStorageError> {
                if self.fail_saves.load(Ordering::SeqCst) {
                    return Err(ChunkStorageError::Persistence(
                        "falha transitória simulada WAL".to_string(),
                    ));
                }
                self.inner.save_router_state(chain_cbor, replay_cbor)
            }

            fn append_router_step(
                &self,
                step: &PersistedStepRecord,
                nonce: Option<&PersistedReplayNonce>,
            ) -> Result<(), ChunkStorageError> {
                if self.fail_saves.load(Ordering::SeqCst) {
                    return Err(ChunkStorageError::Persistence(
                        "falha transitória simulada WAL".to_string(),
                    ));
                }
                self.inner.append_router_step(step, nonce)
            }

            fn load_incremental_router_state(
                &self,
            ) -> Result<Option<crate::storage::PersistedIncrementalRouterState>, ChunkStorageError>
            {
                self.inner.load_incremental_router_state()
            }

            fn load_legacy_router_state(
                &self,
            ) -> Result<Option<(Vec<u8>, Vec<u8>)>, ChunkStorageError> {
                self.inner.load_legacy_router_state()
            }

            fn migrate_legacy_router_state(
                &self,
                steps: &[PersistedStepRecord],
                nonces: &[PersistedReplayNonce],
            ) -> Result<(), ChunkStorageError> {
                self.inner.migrate_legacy_router_state(steps, nonces)
            }
        }

        // Garante que o teto padrão exportado é aplicado por padrão no roteador.
        assert_eq!(
            SemanticInferenceRouter::new().max_chain_steps(),
            MAX_PERSISTED_CHAIN_STEPS
        );

        let toggle_store = Arc::new(ToggleFailStore {
            fail_saves: AtomicBool::new(false),
            inner: ChunkStorage::new(),
        });
        let signer = AfirSigner::new(MlDsa65KeyPair::generate());
        let router = SemanticInferenceRouter::new()
            .with_trusted_afir_keys(vec![signer.public_key().clone()])
            .with_replay_policy_and_clock(ReplayPolicy::new(16, 16, 60, 10), || TEST_NOW)
            .with_max_chain_steps(2);

        let server = OmniNodeServer::with_router(
            ChunkStorage::with_store(Arc::clone(&toggle_store) as Arc<dyn ChunkStore>),
            "/ip4/127.0.0.1/tcp/0".parse().expect("loopback multiaddr"),
            Keypair::generate_ed25519(),
            router,
            Arc::new(PeerAllowlist::new(Vec::new())),
        );

        // 1. Passo 1: roteia com sucesso e valida paridade entre ChainStatus (cached_root) e compute_root.
        let in0 = arkhe_core::hash_blake3(b"frontier-in-0");
        let out0 = arkhe_core::hash_blake3(b"frontier-out-0");
        let root0 = match server
            .handle_request(OmniNodeRequest::PreviewNextRoot {
                input_digest: in0,
                output_digest: out0,
            })
            .await
        {
            OmniNodeResponse::NextRoot {
                inference_root,
                chain_len,
            } => {
                assert_eq!(chain_len, 0);
                inference_root
            }
            other => panic!("esperado NextRoot, obtido: {other:?}"),
        };
        let receipt0 = signer
            .issue_receipt(
                "sess-frontier",
                1,
                TEST_NOW,
                [0x01; 16],
                "bafk2-frontier-model",
                in0,
                out0,
                root0,
            )
            .expect("recibo 0");
        match server
            .handle_request(OmniNodeRequest::RouteInference {
                session_id: "sess-frontier".to_string(),
                input_digest: in0,
                output_digest: out0,
                proof: AttestationProof::Afir(receipt0),
            })
            .await
        {
            OmniNodeResponse::Routed { envelope } => {
                assert_eq!(envelope.inference_root, root0);
            }
            other => panic!("esperado Routed no passo 1, obtido: {other:?}"),
        }

        match server.handle_request(OmniNodeRequest::ChainStatus).await {
            OmniNodeResponse::ChainStatus {
                inference_root,
                chain_len,
            } => {
                assert_eq!(chain_len, 1);
                assert_eq!(inference_root, root0);
                let persisted = server.router.read().unwrap().export_persisted_state();
                assert_eq!(inference_root, persisted.chain.cached_root());
                assert_eq!(inference_root, persisted.chain.compute_root());
            }
            other => panic!("esperado ChainStatus, obtido: {other:?}"),
        }

        // 2. Passo 2 com falha transitória WAL: rollback por delta preserva passo 1 e permite reenvio do mesmo nonce.
        let in1 = arkhe_core::hash_blake3(b"frontier-in-1");
        let out1 = arkhe_core::hash_blake3(b"frontier-out-1");
        let root1 = match server
            .handle_request(OmniNodeRequest::PreviewNextRoot {
                input_digest: in1,
                output_digest: out1,
            })
            .await
        {
            OmniNodeResponse::NextRoot {
                inference_root,
                chain_len,
            } => {
                assert_eq!(chain_len, 1);
                inference_root
            }
            other => panic!("esperado NextRoot, obtido: {other:?}"),
        };
        let receipt1 = signer
            .issue_receipt(
                "sess-frontier",
                2,
                TEST_NOW,
                [0x02; 16],
                "bafk2-frontier-model",
                in1,
                out1,
                root1,
            )
            .expect("recibo 1");

        toggle_store.fail_saves.store(true, Ordering::SeqCst);
        let failed_resp = server
            .handle_request(OmniNodeRequest::RouteInference {
                session_id: "sess-frontier".to_string(),
                input_digest: in1,
                output_digest: out1,
                proof: AttestationProof::Afir(receipt1.clone()),
            })
            .await;
        assert!(
            matches!(failed_resp, OmniNodeResponse::Error { ref message } if message.contains("falha transitória simulada WAL")),
            "falha WAL deve retornar erro fail-closed, obtido: {failed_resp:?}"
        );
        match server.handle_request(OmniNodeRequest::ChainStatus).await {
            OmniNodeResponse::ChainStatus {
                inference_root,
                chain_len,
            } => {
                assert_eq!(chain_len, 1, "rollback por delta deve manter chain_len=1");
                assert_eq!(
                    inference_root, root0,
                    "rollback por delta deve restaurar frontier root0"
                );
            }
            other => panic!("esperado ChainStatus, obtido: {other:?}"),
        }

        // Recupera WAL e reenvia o mesmo recibo/nonce: só funciona se o rollback reverteu o nonce.
        toggle_store.fail_saves.store(false, Ordering::SeqCst);
        match server
            .handle_request(OmniNodeRequest::RouteInference {
                session_id: "sess-frontier".to_string(),
                input_digest: in1,
                output_digest: out1,
                proof: AttestationProof::Afir(receipt1),
            })
            .await
        {
            OmniNodeResponse::Routed { envelope } => {
                assert_eq!(envelope.inference_root, root1);
            }
            other => panic!("reenvio após rollback por delta deve rotear, obtido: {other:?}"),
        }
        match server.handle_request(OmniNodeRequest::ChainStatus).await {
            OmniNodeResponse::ChainStatus {
                inference_root,
                chain_len,
            } => {
                assert_eq!(chain_len, 2);
                assert_eq!(inference_root, root1);
            }
            other => panic!("esperado ChainStatus, obtido: {other:?}"),
        }

        // 3. Passo 3 acima de max_chain_steps (=2): rejeição fail-closed sem mutar cadeia nem replay_guard.
        let in2 = arkhe_core::hash_blake3(b"frontier-in-2");
        let out2 = arkhe_core::hash_blake3(b"frontier-out-2");
        let root2 = match server
            .handle_request(OmniNodeRequest::PreviewNextRoot {
                input_digest: in2,
                output_digest: out2,
            })
            .await
        {
            OmniNodeResponse::NextRoot {
                inference_root,
                chain_len,
            } => {
                assert_eq!(chain_len, 2);
                inference_root
            }
            other => panic!("esperado NextRoot, obtido: {other:?}"),
        };
        let receipt2 = signer
            .issue_receipt(
                "sess-frontier",
                3,
                TEST_NOW,
                [0x03; 16],
                "bafk2-frontier-model",
                in2,
                out2,
                root2,
            )
            .expect("recibo 2");

        let capped_resp = server
            .handle_request(OmniNodeRequest::RouteInference {
                session_id: "sess-frontier".to_string(),
                input_digest: in2,
                output_digest: out2,
                proof: AttestationProof::Afir(receipt2),
            })
            .await;
        assert!(
            matches!(
                capped_resp,
                OmniNodeResponse::Error { ref message }
                    if message.contains("Capacidade máxima") && message.contains("2")
            ),
            "RouteInference acima do teto deve falhar fechado com ChainCapacityExceeded, obtido: {capped_resp:?}"
        );
        match server.handle_request(OmniNodeRequest::ChainStatus).await {
            OmniNodeResponse::ChainStatus {
                inference_root,
                chain_len,
            } => {
                assert_eq!(chain_len, 2, "cadeia não deve avançar acima do teto");
                assert_eq!(inference_root, root1);
            }
            other => panic!("esperado ChainStatus, obtido: {other:?}"),
        }
        let persisted_final = server.router.read().unwrap().export_persisted_state();
        assert_eq!(
            persisted_final.replay_snapshot.sessions["sess-frontier"].len(),
            2,
            "replay_guard não deve registrar nonce de inferência rejeitada pelo teto"
        );
    }

    #[test]
    fn test_omninode_request_and_response_reject_unknown_fields() {
        let valid_preview = OmniNodeRequest::PreviewNextRoot {
            input_digest: arkhe_core::hash_blake3(b"in"),
            output_digest: arkhe_core::hash_blake3(b"out"),
        };
        let mut preview_val = serde_json::to_value(&valid_preview).unwrap();
        preview_val
            .as_object_mut()
            .unwrap()
            .insert("shadow_arg".to_string(), serde_json::json!(42));
        let preview_err = arkhe_core::from_strict_json_slice::<OmniNodeRequest>(
            &serde_json::to_vec(&preview_val).unwrap(),
        )
        .expect_err("OmniNodeRequest::PreviewNextRoot deve rejeitar campo desconhecido");
        assert!(
            preview_err.to_string().contains("unknown field"),
            "erro de PreviewNextRoot deve citar unknown field: {preview_err}"
        );

        let resp_unknown = br#"{"status":"error","message":"falha","extra_field":1}"#;
        let resp_err = arkhe_core::from_strict_json_slice::<OmniNodeResponse>(resp_unknown)
            .expect_err("OmniNodeResponse deve rejeitar campo desconhecido");
        assert!(
            resp_err.to_string().contains("unknown field"),
            "erro de OmniNodeResponse deve citar unknown field: {resp_err}"
        );
    }

    #[cfg(feature = "risc0-prover")]
    #[tokio::test]
    async fn inference_receipt_dispatches_zk_proof_when_configured() {
        use crate::zk_prover::{
            InferenceProofBackend, InferenceProofDispatcher, PreflightBackedRisc0Backend,
            ProverDispatchError, RISC0_GROTH16_SELECTOR,
        };
        use arkhe_afir::AfirSigner;
        use arkhe_crypto::MlDsa65KeyPair;
        use std::time::Duration;

        struct BlockingInferenceBackend {
            gate: Arc<tokio::sync::Notify>,
        }

        #[async_trait::async_trait]
        impl InferenceProofBackend for BlockingInferenceBackend {
            fn image_id(&self) -> [u8; 32] {
                arkhe_zkvm_prover::PINNED_GUEST_IMAGE_ID
            }

            async fn prove_inference_claim(
                &self,
                input: arkhe_zkvm_prover::InferenceClaimInput,
            ) -> Result<arkhe_zkvm_prover::ProofOutput, arkhe_zkvm_prover::ProverError>
            {
                self.gate.notified().await;
                PreflightBackedRisc0Backend::new(RISC0_GROTH16_SELECTOR)
                    .prove_inference_claim(input)
                    .await
            }
        }

        let kp = MlDsa65KeyPair::generate();
        let trusted_pk = kp.public.clone();
        let signer = AfirSigner::new(kp);
        let router = SemanticInferenceRouter::new().with_trusted_afir_keys(vec![trusted_pk]);

        let backend: Arc<dyn InferenceProofBackend> =
            Arc::new(PreflightBackedRisc0Backend::new(RISC0_GROTH16_SELECTOR));
        let dispatcher = Arc::new(
            InferenceProofDispatcher::new_with_capacity(backend, 31_337, [0x77u8; 20], 4)
                .expect("inference dispatcher"),
        );

        let identity = Keypair::generate_ed25519();
        let listen_addr: Multiaddr = "/ip4/127.0.0.1/tcp/0".parse().unwrap();
        let server = OmniNodeServer::with_router(
            ChunkStorage::new(),
            listen_addr,
            identity,
            router,
            Arc::new(PeerAllowlist::empty()),
        )
        .with_inference_proof_dispatcher(Some(Arc::clone(&dispatcher)));

        let in_d = arkhe_core::hash_blake3(b"zk-prompt");
        let out_d = arkhe_core::hash_blake3(b"zk-completion");
        let next_root = match server
            .handle_request(OmniNodeRequest::PreviewNextRoot {
                input_digest: in_d,
                output_digest: out_d,
            })
            .await
        {
            OmniNodeResponse::NextRoot { inference_root, .. } => inference_root,
            other => panic!("esperado NextRoot, obtido: {other:?}"),
        };

        let now_secs = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("clock")
            .as_secs();
        let receipt = signer
            .issue_receipt(
                "sess-zk-dispatch",
                1,
                now_secs,
                [0x55u8; 16],
                "bafk2-llama3-zk",
                in_d,
                out_d,
                next_root,
            )
            .expect("emitir recibo AFiR v2");

        let resp = server
            .handle_request(OmniNodeRequest::RouteInference {
                session_id: "sess-zk-dispatch".to_string(),
                input_digest: in_d,
                output_digest: out_d,
                proof: AttestationProof::Afir(receipt),
            })
            .await;
        let envelope = match resp {
            OmniNodeResponse::Routed { envelope } => envelope,
            other => panic!("RouteInference com AFiR v2 válido deve rotear, obtido: {other:?}"),
        };

        // Falha imediatamente se InferenceProofDispatcher deixar de ser chamado após validação AFiR v2.
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        while dispatcher.metrics_snapshot().proved < 1 {
            assert!(
                tokio::time::Instant::now() < deadline,
                "InferenceProofDispatcher não provou o recibo AFiR v2 a tempo: {:?}",
                dispatcher.metrics_snapshot()
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let snap = dispatcher.metrics_snapshot();
        assert_eq!(snap.enqueued, 1);
        assert_eq!(snap.proved, 1);
        assert_eq!(snap.dropped_backpressure, 0);

        // Backpressure O(1): fila de capacidade 1 bloqueada deve retornar QueueFull sem bloquear.
        let gate = Arc::new(tokio::sync::Notify::new());
        let blocking = Arc::new(
            InferenceProofDispatcher::new_with_capacity(
                Arc::new(BlockingInferenceBackend {
                    gate: Arc::clone(&gate),
                }),
                31_337,
                [0x77u8; 20],
                1,
            )
            .expect("blocking dispatcher"),
        );
        let mut saw_queue_full = false;
        for _ in 0..8 {
            match blocking.try_enqueue_routed_inference(&envelope, "bafk2-llama3-zk") {
                Ok(()) => {}
                Err(ProverDispatchError::QueueFull { capacity: 1 }) => {
                    saw_queue_full = true;
                    break;
                }
                Err(other) => panic!("erro inesperado de backpressure: {other:?}"),
            }
        }
        assert!(
            saw_queue_full,
            "fila limitada de capacidade 1 deve retornar QueueFull"
        );
        assert!(blocking.metrics_snapshot().dropped_backpressure >= 1);
        gate.notify_waiters();
    }

    #[tokio::test]
    async fn route_inference_persists_incrementally_and_rolls_back_without_full_rewrite() {
        use crate::storage::{
            ChunkStorageError, ChunkStore, PersistedIncrementalRouterState, SqliteChunkStore,
        };
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

        struct CountingFaultChunkStore {
            inner: SqliteChunkStore,
            append_calls: AtomicUsize,
            full_save_calls: AtomicUsize,
            fail_next_append: AtomicBool,
        }

        impl ChunkStore for CountingFaultChunkStore {
            fn put_chunk(&self, cid: &str, data: &[u8]) -> Result<(), ChunkStorageError> {
                self.inner.put_chunk(cid, data)
            }

            fn get_chunk(&self, cid: &str) -> Result<Option<Vec<u8>>, ChunkStorageError> {
                self.inner.get_chunk(cid)
            }

            fn health_check(&self) -> Result<(), ChunkStorageError> {
                self.inner.health_check()
            }

            fn load_router_state(&self) -> Result<Option<(Vec<u8>, Vec<u8>)>, ChunkStorageError> {
                self.inner.load_router_state()
            }

            fn save_router_state(
                &self,
                chain_cbor: &[u8],
                replay_cbor: &[u8],
            ) -> Result<(), ChunkStorageError> {
                self.full_save_calls.fetch_add(1, Ordering::SeqCst);
                self.inner.save_router_state(chain_cbor, replay_cbor)
            }

            fn append_router_step(
                &self,
                step: &PersistedStepRecord,
                nonce: Option<&PersistedReplayNonce>,
            ) -> Result<(), ChunkStorageError> {
                self.append_calls.fetch_add(1, Ordering::SeqCst);
                if self.fail_next_append.swap(false, Ordering::SeqCst) {
                    return Err(ChunkStorageError::Persistence(
                        "falha injetada em append_router_step".to_string(),
                    ));
                }
                self.inner.append_router_step(step, nonce)
            }

            fn load_incremental_router_state(
                &self,
            ) -> Result<Option<PersistedIncrementalRouterState>, ChunkStorageError> {
                self.inner.load_incremental_router_state()
            }

            fn load_legacy_router_state(
                &self,
            ) -> Result<Option<(Vec<u8>, Vec<u8>)>, ChunkStorageError> {
                self.inner.load_legacy_router_state()
            }

            fn migrate_legacy_router_state(
                &self,
                steps: &[PersistedStepRecord],
                nonces: &[PersistedReplayNonce],
            ) -> Result<(), ChunkStorageError> {
                self.inner.migrate_legacy_router_state(steps, nonces)
            }
        }

        let dir = std::env::temp_dir().join(format!(
            "arkhe-omninode-incremental-server-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let db_path = dir.join("omninode.db");

        let store = Arc::new(CountingFaultChunkStore {
            inner: SqliteChunkStore::open(&db_path).expect("abrir SQLite WAL"),
            append_calls: AtomicUsize::new(0),
            full_save_calls: AtomicUsize::new(0),
            fail_next_append: AtomicBool::new(false),
        });

        let signer = AfirSigner::new(MlDsa65KeyPair::generate());
        let router = SemanticInferenceRouter::new()
            .with_trusted_afir_keys(vec![signer.public_key().clone()])
            .with_replay_policy_and_clock(ReplayPolicy::new(16, 16, 60, 10), || TEST_NOW);

        let server = OmniNodeServer::with_router(
            ChunkStorage::with_store(Arc::clone(&store) as Arc<dyn ChunkStore>),
            "/ip4/127.0.0.1/tcp/0".parse().expect("loopback multiaddr"),
            Keypair::generate_ed25519(),
            router,
            Arc::new(PeerAllowlist::new(Vec::new())),
        );

        let mut issued_receipts = Vec::new();
        let mut root_after_3 = Digest32::ZERO;

        for idx in 0..3u8 {
            let in_d = arkhe_core::hash_blake3(&[b'p', idx]);
            let out_d = arkhe_core::hash_blake3(&[b'c', idx]);
            let candidate_root = match server
                .handle_request(OmniNodeRequest::PreviewNextRoot {
                    input_digest: in_d,
                    output_digest: out_d,
                })
                .await
            {
                OmniNodeResponse::NextRoot {
                    inference_root,
                    chain_len,
                } => {
                    assert_eq!(chain_len, usize::from(idx));
                    inference_root
                }
                other => panic!("esperado NextRoot, obtido: {other:?}"),
            };

            let receipt = signer
                .issue_receipt(
                    "sess-inc",
                    u64::from(idx) + 1,
                    TEST_NOW,
                    [idx + 1; 16],
                    "bafk2-inc-model",
                    in_d,
                    out_d,
                    candidate_root,
                )
                .expect("recibo válido");
            let resp = server
                .handle_request(OmniNodeRequest::RouteInference {
                    session_id: "sess-inc".to_string(),
                    input_digest: in_d,
                    output_digest: out_d,
                    proof: AttestationProof::Afir(receipt.clone()),
                })
                .await;
            match resp {
                OmniNodeResponse::Routed { envelope } => {
                    assert_eq!(envelope.inference_root, candidate_root);
                    root_after_3 = envelope.inference_root;
                }
                other => panic!("esperado Routed, obtido: {other:?}"),
            }
            issued_receipts.push((in_d, out_d, receipt));

            let inc = store
                .load_incremental_router_state()
                .expect("carregar incremental")
                .expect("estado incremental deve existir");
            assert_eq!(
                inc.steps.len(),
                usize::from(idx) + 1,
                "cada RouteInference deve gravar exatamente 1 linha em omninode_chain_steps"
            );
        }

        // Nenhuma reescrita monolítica em omninode_router_state deve ocorrer no hot path
        assert_eq!(store.full_save_calls.load(Ordering::SeqCst), 0);
        assert_eq!(store.append_calls.load(Ordering::SeqCst), 3);
        assert_eq!(store.load_legacy_router_state().unwrap(), None);

        // Injeta falha no 4º append: memória (chain_len, cached_root e replay_guard) deve reverter em O(log N)
        let in_4 = arkhe_core::hash_blake3(b"prompt-4");
        let out_4 = arkhe_core::hash_blake3(b"completion-4");
        let root_4 = match server
            .handle_request(OmniNodeRequest::PreviewNextRoot {
                input_digest: in_4,
                output_digest: out_4,
            })
            .await
        {
            OmniNodeResponse::NextRoot {
                inference_root,
                chain_len,
            } => {
                assert_eq!(chain_len, 3);
                inference_root
            }
            other => panic!("esperado NextRoot 4, obtido: {other:?}"),
        };
        let receipt_4 = signer
            .issue_receipt(
                "sess-inc",
                4,
                TEST_NOW,
                [0x44; 16],
                "bafk2-inc-model",
                in_4,
                out_4,
                root_4,
            )
            .expect("recibo 4 válido");

        store.fail_next_append.store(true, Ordering::SeqCst);
        let failed_resp = server
            .handle_request(OmniNodeRequest::RouteInference {
                session_id: "sess-inc".to_string(),
                input_digest: in_4,
                output_digest: out_4,
                proof: AttestationProof::Afir(receipt_4.clone()),
            })
            .await;
        assert!(matches!(
            failed_resp,
            OmniNodeResponse::Error { ref message } if message.contains("falha injetada em append_router_step")
        ));

        let (root_after_fail, len_after_fail) = server.router_snapshot().await;
        assert_eq!(len_after_fail, 3);
        assert_eq!(root_after_fail, root_after_3);

        // Como o nonce também foi revertido, reenviar o recibo 4 agora deve suceder
        let retried_resp = server
            .handle_request(OmniNodeRequest::RouteInference {
                session_id: "sess-inc".to_string(),
                input_digest: in_4,
                output_digest: out_4,
                proof: AttestationProof::Afir(receipt_4.clone()),
            })
            .await;
        assert!(matches!(
            retried_resp,
            OmniNodeResponse::Routed { ref envelope } if envelope.inference_root == root_4
        ));
        assert_eq!(store.full_save_calls.load(Ordering::SeqCst), 0);

        // Reabrir o SQLite WAL via restore_router_from_storage deve reconstruir exatamente a mesma raiz e nonces
        let reopened_storage = ChunkStorage::open(&db_path).expect("reabrir SQLite WAL");
        let restored_router = restore_router_from_storage(
            SemanticInferenceRouter::new()
                .with_trusted_afir_keys(vec![signer.public_key().clone()])
                .with_replay_policy_and_clock(ReplayPolicy::new(16, 16, 60, 10), || TEST_NOW),
            &reopened_storage,
        )
        .expect("restaurar roteador a partir das tabelas incrementais");

        assert_eq!(restored_router.chain_len(), 4);
        assert_eq!(restored_router.current_inference_root(), root_4);
        assert_eq!(
            restored_router
                .export_persisted_state()
                .chain
                .compute_root(),
            root_4
        );

        // Migração única no boot a partir de tabela legada omninode_router_state
        let (legacy_chain_cbor, legacy_replay_cbor) = reopened_storage
            .load_router_state()
            .expect("exportar CBOR para simular DB legado")
            .expect("estado deve existir");
        let legacy_dir = dir.join("legacy-migration");
        let legacy_db = legacy_dir.join("omninode-legacy.db");
        let legacy_storage = ChunkStorage::open(&legacy_db).expect("abrir DB legado");
        legacy_storage
            .save_router_state(&legacy_chain_cbor, &legacy_replay_cbor)
            .expect("gravar estado legado");
        assert!(legacy_storage.load_legacy_router_state().unwrap().is_some());

        let migrated_router = restore_router_from_storage(
            SemanticInferenceRouter::new()
                .with_trusted_afir_keys(vec![signer.public_key().clone()])
                .with_replay_policy_and_clock(ReplayPolicy::new(16, 16, 60, 10), || TEST_NOW),
            &legacy_storage,
        )
        .expect("migrar estado legado no boot");
        assert_eq!(migrated_router.chain_len(), 4);
        assert_eq!(migrated_router.current_inference_root(), root_4);
        assert_eq!(
            legacy_storage.load_legacy_router_state().unwrap(),
            None,
            "linha legada omninode_router_state deve ser removida após migração"
        );
        assert_eq!(
            legacy_storage
                .load_incremental_router_state()
                .unwrap()
                .expect("passos migrados")
                .steps
                .len(),
            4
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn browser_handshake_ws_server_mutually_authenticates_and_lists_verified_libp2p_peers() {
        let server_identity = Keypair::generate_ed25519();
        let expected_relay_peer_id = server_identity.public().to_peer_id();
        let relay_ed25519_pub = server_identity
            .clone()
            .try_into_ed25519()
            .expect("ed25519")
            .public()
            .to_bytes();

        let verified_peer_kp = Keypair::generate_ed25519();
        let verified_peer_id = verified_peer_kp.public().to_peer_id();

        let server = OmniNodeServer::new(
            ChunkStorage::new(),
            "/ip4/127.0.0.1/tcp/0".parse().expect("loopback"),
            server_identity,
            Arc::new(PeerAllowlist::new(vec![verified_peer_id])),
        );
        // Registra peer autenticado no ActiveRouteTracker (mesma trilha do libp2p_transport).
        server.route_tracker().record_connection(
            &verified_peer_id,
            crate::transport_route::TransportRoute::DirectTcpNoise,
        );

        let (ws_addr, shutdown_tx, ws_handle) = server
            .spawn_browser_handshake_ws_server("127.0.0.1:0".parse().expect("loopback"))
            .await
            .expect("spawn browser ws server");

        // 1. Rota incorreta deve ser rejeitada (404).
        let bad_url = format!("ws://{ws_addr}/wrong-path");
        assert!(
            tokio_tungstenite::connect_async(&bad_url).await.is_err(),
            "rota diferente de /p2p/browser-handshake deve ser rejeitada"
        );

        // 2. Handshake Ed25519 mútuo completo em /p2p/browser-handshake.
        let ws_url = format!("ws://{ws_addr}{BROWSER_HANDSHAKE_PATH}");
        let (mut ws_stream, _) = tokio_tungstenite::connect_async(&ws_url)
            .await
            .expect("connect to /p2p/browser-handshake");

        let client_kp = Keypair::generate_ed25519()
            .try_into_ed25519()
            .expect("client ed25519");
        let client_pub = client_kp.public().to_bytes();
        let mut prefixed = Vec::with_capacity(34);
        prefixed.extend_from_slice(&ED25519_DID_KEY_MULTICODEC_PREFIX);
        prefixed.extend_from_slice(&client_pub);
        let client_did = format!("did:key:z{}", bs58::encode(prefixed).into_string());

        let hello_json = serde_json::json!({
            "type": "hello",
            "protocolVersion": BROWSER_HANDSHAKE_PROTOCOL_VERSION,
            "clientRole": "browser-light-client",
            "did": client_did,
            "publicKeyHex": hex::encode(client_pub),
            "relayUrl": ws_url,
        });
        ws_stream
            .send(WsMessage::Text(hello_json.to_string().into()))
            .await
            .expect("send hello");

        let challenge_text = match ws_stream
            .next()
            .await
            .expect("challenge frame")
            .expect("ok")
        {
            WsMessage::Text(t) => t,
            other => panic!("esperado Text challenge, recebido {other:?}"),
        };
        let challenge: RelayHandshakeChallenge =
            serde_json::from_str(challenge_text.as_str()).expect("parse challenge");
        assert_eq!(challenge.relay_peer_id, expected_relay_peer_id.to_string());
        assert_eq!(
            challenge.relay_public_key_hex,
            hex::encode(relay_ed25519_pub)
        );

        // Verifica assinatura Ed25519 do desafio emitida pelo omninode.
        let relay_vk =
            Ed25519VerifyingKey::from_bytes(&relay_ed25519_pub).expect("relay verifying key");
        let challenge_sig_bytes: [u8; 64] = hex::decode(&challenge.challenge_signature_hex)
            .expect("challenge sig hex")
            .try_into()
            .expect("64 bytes");
        let challenge_transcript = build_browser_challenge_transcript(
            &challenge.relay_peer_id,
            &challenge.relay_public_key_hex,
            &client_did,
            &challenge.nonce,
            &challenge.issued_at,
            &challenge.expires_at,
        );
        relay_vk
            .verify_strict(
                &challenge_transcript,
                &Ed25519Signature::from_bytes(&challenge_sig_bytes),
            )
            .expect("assinatura do desafio do omninode deve verificar");

        // Envia authenticate assinado pelo Browser Node.
        let hs_transcript = build_browser_handshake_transcript(
            &ws_url,
            &challenge.relay_id,
            &client_did,
            &challenge.nonce,
            &challenge.issued_at,
            &challenge.expires_at,
        );
        let client_sig_hex = hex::encode(client_kp.sign(&hs_transcript));
        let auth_json = serde_json::json!({
            "type": "authenticate",
            "did": client_did,
            "nonce": challenge.nonce,
            "signatureHex": client_sig_hex,
        });
        ws_stream
            .send(WsMessage::Text(auth_json.to_string().into()))
            .await
            .expect("send authenticate");

        let receipt_text = match ws_stream.next().await.expect("receipt frame").expect("ok") {
            WsMessage::Text(t) => t,
            other => panic!("esperado Text receipt, recebido {other:?}"),
        };
        let receipt: RelayHandshakeReceipt =
            serde_json::from_str(receipt_text.as_str()).expect("parse receipt");
        assert_eq!(receipt.relay_peer_id, expected_relay_peer_id.to_string());
        assert_eq!(
            receipt.verified_peer_ids,
            vec![verified_peer_id.to_string()]
        );
        assert_eq!(receipt.verified_peer_count, 1);

        let receipt_sig_bytes: [u8; 64] = hex::decode(&receipt.receipt_signature_hex)
            .expect("receipt sig hex")
            .try_into()
            .expect("64 bytes");
        let receipt_transcript = build_browser_receipt_transcript(
            &receipt.relay_peer_id,
            &receipt.session_id,
            &receipt.client_did,
            &receipt.nonce,
            &receipt.active_transport,
            &receipt.verified_peer_ids,
            receipt.verified_peer_count,
            &receipt.server_time,
        );
        relay_vk
            .verify_strict(
                &receipt_transcript,
                &Ed25519Signature::from_bytes(&receipt_sig_bytes),
            )
            .expect("assinatura do recibo do omninode deve verificar");

        let _ = ws_stream.close(None).await;
        let _ = shutdown_tx.send(());
        let _ = ws_handle.await;
    }

    type TestWsStream = tokio_tungstenite::WebSocketStream<
        tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>,
    >;

    fn make_test_browser_client_identity() -> (libp2p_identity::ed25519::Keypair, String, String) {
        let client_kp = Keypair::generate_ed25519()
            .try_into_ed25519()
            .expect("client ed25519");
        let client_pub = client_kp.public().to_bytes();
        let mut prefixed = Vec::with_capacity(34);
        prefixed.extend_from_slice(&ED25519_DID_KEY_MULTICODEC_PREFIX);
        prefixed.extend_from_slice(&client_pub);
        let client_did = format!("did:key:z{}", bs58::encode(prefixed).into_string());
        (client_kp, client_did, hex::encode(client_pub))
    }

    async fn connect_and_authenticate_browser_ws(
        ws_url: &str,
    ) -> (
        TestWsStream,
        libp2p_identity::ed25519::Keypair,
        String,
        RelayHandshakeReceipt,
    ) {
        let (mut ws_stream, _) = tokio_tungstenite::connect_async(ws_url)
            .await
            .expect("connect to /p2p/browser-handshake");
        let (client_kp, client_did, client_pub_hex) = make_test_browser_client_identity();

        let hello_json = serde_json::json!({
            "type": "hello",
            "protocolVersion": BROWSER_HANDSHAKE_PROTOCOL_VERSION,
            "clientRole": "browser-light-client",
            "did": client_did,
            "publicKeyHex": client_pub_hex,
            "relayUrl": ws_url,
        });
        ws_stream
            .send(WsMessage::Text(hello_json.to_string().into()))
            .await
            .expect("send hello");

        let challenge_text = match ws_stream
            .next()
            .await
            .expect("challenge frame")
            .expect("ok")
        {
            WsMessage::Text(t) => t,
            other => panic!("esperado Text challenge, recebido {other:?}"),
        };
        let challenge: RelayHandshakeChallenge =
            serde_json::from_str(challenge_text.as_str()).expect("parse challenge");

        let hs_transcript = build_browser_handshake_transcript(
            ws_url,
            &challenge.relay_id,
            &client_did,
            &challenge.nonce,
            &challenge.issued_at,
            &challenge.expires_at,
        );
        let client_sig_hex = hex::encode(client_kp.sign(&hs_transcript));
        let auth_json = serde_json::json!({
            "type": "authenticate",
            "did": client_did,
            "nonce": challenge.nonce,
            "signatureHex": client_sig_hex,
        });
        ws_stream
            .send(WsMessage::Text(auth_json.to_string().into()))
            .await
            .expect("send authenticate");

        let receipt_text = match ws_stream.next().await.expect("receipt frame").expect("ok") {
            WsMessage::Text(t) => t,
            other => panic!("esperado Text receipt, recebido {other:?}"),
        };
        let receipt: RelayHandshakeReceipt =
            serde_json::from_str(receipt_text.as_str()).expect("parse receipt");

        (ws_stream, client_kp, client_did, receipt)
    }

    async fn assert_ws_error_and_closed(ws_stream: &mut TestWsStream, expected_code: &str) {
        let first = tokio::time::timeout(std::time::Duration::from_secs(3), ws_stream.next())
            .await
            .expect("timeout aguardando resposta de erro fail-closed");
        let text = match first {
            Some(Ok(WsMessage::Text(t))) => t,
            other => panic!("esperado frame Text de erro {expected_code}, recebido {other:?}"),
        };
        let err: RelayHandshakeErrorMessage =
            arkhe_core::from_strict_json_slice(text.as_bytes()).expect("parse error envelope");
        assert_eq!(err.kind, "error");
        assert_eq!(err.code, expected_code);

        // Após o erro, o servidor deve encerrar a conexão (Close ou EOF).
        let next = tokio::time::timeout(std::time::Duration::from_secs(3), ws_stream.next())
            .await
            .expect("timeout aguardando encerramento após erro");
        assert!(
            matches!(next, None | Some(Ok(WsMessage::Close(_))) | Some(Err(_))),
            "conexão deveria ser encerrada após {expected_code}, recebido {next:?}"
        );
    }

    #[tokio::test]
    async fn browser_handshake_ws_rejects_oversized_frame_at_tungstenite_layer() {
        let server = OmniNodeServer::new(
            ChunkStorage::new(),
            "/ip4/127.0.0.1/tcp/0".parse().expect("loopback"),
            Keypair::generate_ed25519(),
            Arc::new(PeerAllowlist::new(vec![])),
        );
        let (ws_addr, shutdown_tx, ws_handle) = server
            .spawn_browser_handshake_ws_server("127.0.0.1:0".parse().expect("loopback"))
            .await
            .expect("spawn browser ws server");
        let ws_url = format!("ws://{ws_addr}{BROWSER_HANDSHAKE_PATH}");

        // 1. Frame > 64 KiB na fase hello deve ser rejeitado no nível tungstenite (WsError::Capacity -> FRAME_TOO_LARGE).
        let (mut ws_stream, _) = tokio_tungstenite::connect_async(&ws_url)
            .await
            .expect("connect");
        let oversized = "a".repeat(MAX_BROWSER_WS_FRAME_BYTES + 1);
        let _ = ws_stream.send(WsMessage::Text(oversized.into())).await;
        let first = tokio::time::timeout(std::time::Duration::from_secs(3), ws_stream.next())
            .await
            .expect("timeout aguardando rejeição de frame > 64 KiB");
        match first {
            Some(Ok(WsMessage::Text(t))) => {
                let err: RelayHandshakeErrorMessage =
                    arkhe_core::from_strict_json_slice(t.as_bytes()).expect("error json");
                assert_eq!(err.code, "FRAME_TOO_LARGE");
            }
            Some(Ok(WsMessage::Close(Some(frame)))) => {
                assert_eq!(
                    frame.code,
                    tokio_tungstenite::tungstenite::protocol::frame::coding::CloseCode::Size
                );
            }
            Some(Ok(WsMessage::Close(None))) | Some(Err(_)) | None => {}
            other => panic!("frame > 64 KiB não foi rejeitado fail-closed: {other:?}"),
        }

        // 2. Frame > 64 KiB após autenticação também deve ser rejeitado no nível tungstenite.
        let (mut authed_ws, _kp, _did, _receipt) =
            connect_and_authenticate_browser_ws(&ws_url).await;
        let oversized_post_auth = "b".repeat(MAX_BROWSER_WS_FRAME_BYTES + 1024);
        let _ = authed_ws
            .send(WsMessage::Text(oversized_post_auth.into()))
            .await;
        let second = tokio::time::timeout(std::time::Duration::from_secs(3), authed_ws.next())
            .await
            .expect("timeout aguardando rejeição pós-autenticação de frame > 64 KiB");
        match second {
            Some(Ok(WsMessage::Text(t))) => {
                let err: RelayHandshakeErrorMessage =
                    arkhe_core::from_strict_json_slice(t.as_bytes()).expect("error json");
                assert_eq!(err.code, "FRAME_TOO_LARGE");
            }
            Some(Ok(WsMessage::Close(Some(frame)))) => {
                assert_eq!(
                    frame.code,
                    tokio_tungstenite::tungstenite::protocol::frame::coding::CloseCode::Size
                );
            }
            Some(Ok(WsMessage::Close(None))) | Some(Err(_)) | None => {}
            other => {
                panic!("frame > 64 KiB pós-autenticação não foi rejeitado fail-closed: {other:?}")
            }
        }

        let _ = shutdown_tx.send(());
        let _ = ws_handle.await;
    }

    #[tokio::test]
    async fn browser_handshake_ws_rejects_duplicate_json_keys_and_unknown_signed_frame_fields() {
        let server = OmniNodeServer::new(
            ChunkStorage::new(),
            "/ip4/127.0.0.1/tcp/0".parse().expect("loopback"),
            Keypair::generate_ed25519(),
            Arc::new(PeerAllowlist::new(vec![])),
        );
        let (ws_addr, shutdown_tx, ws_handle) = server
            .spawn_browser_handshake_ws_server("127.0.0.1:0".parse().expect("loopback"))
            .await
            .expect("spawn browser ws server");
        let ws_url = format!("ws://{ws_addr}{BROWSER_HANDSHAKE_PATH}");

        // 1. Chaves duplicadas em `hello` devem ser rejeitadas com INVALID_HELLO.
        {
            let (mut ws_stream, _) = tokio_tungstenite::connect_async(&ws_url)
                .await
                .expect("connect");
            let (_kp, client_did, client_pub_hex) = make_test_browser_client_identity();
            let dup_hello = format!(
                r#"{{"type":"hello","protocolVersion":"{BROWSER_HANDSHAKE_PROTOCOL_VERSION}","clientRole":"browser-light-client","did":"{client_did}","did":"{client_did}","publicKeyHex":"{client_pub_hex}","relayUrl":"{ws_url}"}}"#
            );
            ws_stream
                .send(WsMessage::Text(dup_hello.into()))
                .await
                .expect("send dup hello");
            assert_ws_error_and_closed(&mut ws_stream, "INVALID_HELLO").await;
        }

        // 2. Chaves duplicadas em `authenticate` devem ser rejeitadas com INVALID_AUTHENTICATE.
        {
            let (mut ws_stream, _) = tokio_tungstenite::connect_async(&ws_url)
                .await
                .expect("connect");
            let (client_kp, client_did, client_pub_hex) = make_test_browser_client_identity();
            let hello_json = serde_json::json!({
                "type": "hello",
                "protocolVersion": BROWSER_HANDSHAKE_PROTOCOL_VERSION,
                "clientRole": "browser-light-client",
                "did": client_did,
                "publicKeyHex": client_pub_hex,
                "relayUrl": ws_url,
            });
            ws_stream
                .send(WsMessage::Text(hello_json.to_string().into()))
                .await
                .expect("send hello");
            let challenge_text = match ws_stream.next().await.expect("challenge").expect("ok") {
                WsMessage::Text(t) => t,
                other => panic!("esperado challenge, recebido {other:?}"),
            };
            let challenge: RelayHandshakeChallenge =
                serde_json::from_str(challenge_text.as_str()).expect("parse challenge");
            let hs_transcript = build_browser_handshake_transcript(
                &ws_url,
                &challenge.relay_id,
                &client_did,
                &challenge.nonce,
                &challenge.issued_at,
                &challenge.expires_at,
            );
            let client_sig_hex = hex::encode(client_kp.sign(&hs_transcript));
            let dup_auth = format!(
                r#"{{"type":"authenticate","did":"{client_did}","nonce":"{}","nonce":"{}","signatureHex":"{client_sig_hex}"}}"#,
                challenge.nonce, challenge.nonce
            );
            ws_stream
                .send(WsMessage::Text(dup_auth.into()))
                .await
                .expect("send dup auth");
            assert_ws_error_and_closed(&mut ws_stream, "INVALID_AUTHENTICATE").await;
        }

        // 3. Chaves duplicadas em `signed-frame` devem ser rejeitadas com INVALID_FRAME.
        {
            let (mut ws_stream, client_kp, client_did, receipt) =
                connect_and_authenticate_browser_ws(&ws_url).await;
            let sent_at = "2026-12-29T19:00:00.000Z";
            let payload_b64 = "aGVsbG8=";
            let transcript = format!(
                "arkhe-p2p-browser-frame-v1\nframeType=ping\ndid={client_did}\nsessionId={}\nsentAt={sent_at}\npayloadBase64={payload_b64}",
                receipt.session_id
            );
            let sig_hex = hex::encode(client_kp.sign(transcript.as_bytes()));
            let dup_frame = format!(
                r#"{{"type":"signed-frame","frameType":"ping","frameType":"ping","did":"{client_did}","sessionId":"{}","sentAt":"{sent_at}","payloadBase64":"{payload_b64}","signatureHex":"{sig_hex}"}}"#,
                receipt.session_id
            );
            ws_stream
                .send(WsMessage::Text(dup_frame.into()))
                .await
                .expect("send dup signed-frame");
            assert_ws_error_and_closed(&mut ws_stream, "INVALID_FRAME").await;
        }

        // 4. Campos desconhecidos em `signed-frame` devem ser rejeitados com INVALID_FRAME (deny_unknown_fields).
        {
            let (mut ws_stream, client_kp, client_did, receipt) =
                connect_and_authenticate_browser_ws(&ws_url).await;
            let sent_at = "2026-12-29T19:00:00.000Z";
            let payload_b64 = "aGVsbG8=";
            let transcript = format!(
                "arkhe-p2p-browser-frame-v1\nframeType=ping\ndid={client_did}\nsessionId={}\nsentAt={sent_at}\npayloadBase64={payload_b64}",
                receipt.session_id
            );
            let sig_hex = hex::encode(client_kp.sign(transcript.as_bytes()));
            let unknown_field_frame = serde_json::json!({
                "type": "signed-frame",
                "frameType": "ping",
                "did": client_did,
                "sessionId": receipt.session_id,
                "sentAt": sent_at,
                "payloadBase64": payload_b64,
                "signatureHex": sig_hex,
                "injectedExtra": "should-fail-closed",
            });
            ws_stream
                .send(WsMessage::Text(unknown_field_frame.to_string().into()))
                .await
                .expect("send unknown field signed-frame");
            assert_ws_error_and_closed(&mut ws_stream, "INVALID_FRAME").await;
        }

        // 5. `signed-frame` válido e bem assinado é aceito sem derrubar a sessão.
        {
            let (mut ws_stream, client_kp, client_did, receipt) =
                connect_and_authenticate_browser_ws(&ws_url).await;
            let sent_at = "2026-12-29T19:00:00.000Z";
            let payload_b64 = "aGVsbG8=";
            let transcript = format!(
                "arkhe-p2p-browser-frame-v1\nframeType=ping\ndid={client_did}\nsessionId={}\nsentAt={sent_at}\npayloadBase64={payload_b64}",
                receipt.session_id
            );
            let sig_hex = hex::encode(client_kp.sign(transcript.as_bytes()));
            let valid_frame = BrowserHandshakeInbound::SignedFrame(RelaySignedFrameMessage {
                frame_type: "ping".to_string(),
                did: client_did,
                session_id: receipt.session_id,
                sent_at: sent_at.to_string(),
                payload_base64: payload_b64.to_string(),
                signature_hex: sig_hex,
            });
            ws_stream
                .send(WsMessage::Text(
                    serde_json::to_string(&valid_frame)
                        .expect("serialize signed frame")
                        .into(),
                ))
                .await
                .expect("send valid signed-frame");
            ws_stream
                .send(WsMessage::Ping(b"alive".to_vec().into()))
                .await
                .expect("send ping");
            let pong = tokio::time::timeout(std::time::Duration::from_secs(3), ws_stream.next())
                .await
                .expect("timeout pong")
                .expect("pong frame")
                .expect("ok");
            assert_eq!(pong, WsMessage::Pong(b"alive".to_vec().into()));
            let _ = ws_stream.close(None).await;
        }

        let _ = shutdown_tx.send(());
        let _ = ws_handle.await;
    }

    #[tokio::test]
    async fn browser_handshake_ws_closes_fail_closed_on_post_auth_binary_invalid_text_and_idle_timeout(
    ) {
        let server = OmniNodeServer::new(
            ChunkStorage::new(),
            "/ip4/127.0.0.1/tcp/0".parse().expect("loopback"),
            Keypair::generate_ed25519(),
            Arc::new(PeerAllowlist::new(vec![])),
        );
        let (ws_addr, shutdown_tx, ws_handle) = server
            .spawn_browser_handshake_ws_server("127.0.0.1:0".parse().expect("loopback"))
            .await
            .expect("spawn browser ws server");
        let ws_url = format!("ws://{ws_addr}{BROWSER_HANDSHAKE_PATH}");

        // 1. Frame Binary pós-autenticação deve encerrar fail-closed com UNSUPPORTED_FRAME.
        {
            let (mut ws_stream, _kp, _did, _receipt) =
                connect_and_authenticate_browser_ws(&ws_url).await;
            ws_stream
                .send(WsMessage::Binary(vec![0xde, 0xad, 0xbe, 0xef].into()))
                .await
                .expect("send binary");
            assert_ws_error_and_closed(&mut ws_stream, "UNSUPPORTED_FRAME").await;
        }

        // 2. Texto JSON inválido pós-autenticação deve encerrar fail-closed com INVALID_FRAME.
        {
            let (mut ws_stream, _kp, _did, _receipt) =
                connect_and_authenticate_browser_ws(&ws_url).await;
            ws_stream
                .send(WsMessage::Text("{not-valid-json".into()))
                .await
                .expect("send malformed text");
            assert_ws_error_and_closed(&mut ws_stream, "INVALID_FRAME").await;
        }

        // 3. Timeout de inatividade pós-autenticação deve encerrar fail-closed com SESSION_IDLE_TIMEOUT.
        {
            let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
            let idle_addr = listener.local_addr().expect("local addr");
            let srv = server.clone();
            let idle_task = tokio::spawn(async move {
                let (stream, _) = listener.accept().await.expect("accept");
                handle_browser_handshake_connection_with_idle_timeout(
                    srv,
                    stream,
                    std::time::Duration::from_millis(100),
                )
                .await;
            });
            let idle_url = format!("ws://{idle_addr}{BROWSER_HANDSHAKE_PATH}");
            let (mut ws_stream, _kp, _did, _receipt) =
                connect_and_authenticate_browser_ws(&idle_url).await;
            assert_ws_error_and_closed(&mut ws_stream, "SESSION_IDLE_TIMEOUT").await;
            idle_task.await.expect("idle task finished");
        }

        let _ = shutdown_tx.send(());
        let _ = ws_handle.await;
    }

    #[tokio::test]
    async fn browser_handshake_ws_enforces_connection_concurrency_semaphore() {
        let guard_policy = P2pGuardPolicy {
            max_established_incoming: 2,
            ..P2pGuardPolicy::default()
        };
        let server = OmniNodeServer::with_libp2p(
            ChunkStorage::new(),
            "/ip4/127.0.0.1/tcp/0".parse().expect("loopback"),
            Keypair::generate_ed25519(),
            SemanticInferenceRouter::new(),
            OmniNodeConfig::default(),
            Arc::new(PeerAllowlist::new(vec![])),
            guard_policy,
        );
        let (ws_addr, shutdown_tx, ws_handle) = server
            .spawn_browser_handshake_ws_server("127.0.0.1:0".parse().expect("loopback"))
            .await
            .expect("spawn browser ws server");
        let ws_url = format!("ws://{ws_addr}{BROWSER_HANDSHAKE_PATH}");

        // Ocupa ambos os permits (limite = 2).
        let (mut conn1, _kp1, _did1, _r1) = connect_and_authenticate_browser_ws(&ws_url).await;
        let (mut conn2, _kp2, _did2, _r2) = connect_and_authenticate_browser_ws(&ws_url).await;

        // 3ª conexão concorrente deve ser descartada fail-closed enquanto o semáforo estiver esgotado.
        let third_result = tokio::time::timeout(
            std::time::Duration::from_secs(2),
            tokio_tungstenite::connect_async(&ws_url),
        )
        .await
        .expect("timeout ao tentar 3ª conexão");
        assert!(
            third_result.is_err(),
            "3ª conexão WebSocket deveria ser rejeitada fail-closed pelo semáforo (limite = 2)"
        );

        // Encerra uma conexão ativa e confirma liberação do permit.
        let _ = conn1.close(None).await;
        drop(conn1);
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;

        let (mut conn3, _kp3, _did3, _r3) = connect_and_authenticate_browser_ws(&ws_url).await;
        let _ = conn2.close(None).await;
        let _ = conn3.close(None).await;

        let _ = shutdown_tx.send(());
        let _ = ws_handle.await;
    }
}
