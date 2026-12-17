use std::net::SocketAddr;
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

use arkhe_core::Digest32;
use arkhe_inference_router::{
    verify_prepared_async, AttestationProof, RoutedInferenceEnvelope, SemanticInferenceRouter,
};
use arkhe_p2p_guard::{BoundedWorkerPool, P2pGuardPolicy, SubmitterAcl, TokenBucketRateLimiter};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use opentelemetry::KeyValue;
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{oneshot, Semaphore};

use crate::health::OmniNodeHealthMonitor;
use crate::storage::ChunkStorage;

/// Limite máximo de bytes por requisição JSON-line recebida via TCP.
pub const MAX_REQUEST_BYTES: usize = 4 * 1024 * 1024;

/// Tempo limite padrão de leitura de uma requisição TCP JSON-line.
pub const DEFAULT_READ_TIMEOUT: Duration = Duration::from_secs(10);

/// Separador de domínio canônico para assinatura Ed25519 de requisições TCP do `OmniNodeServer`.
const REQUEST_ENVELOPE_DOMAIN: &[u8] = b"ARKHE-OMNINODE-TCP-REQ-V1:";

/// Capacidade padrão do canal limitado `mpsc` do ator de commit.
const DEFAULT_COMMIT_CHANNEL_CAPACITY: usize = 256;

fn default_max_concurrent_verifications() -> usize {
    std::thread::available_parallelism()
        .map(|n| n.get().saturating_mul(2))
        .unwrap_or(8)
        .clamp(4, 64)
}

/// Configuração de concorrência, limites de canal e proteção P2P do `OmniNodeServer`.
#[derive(Clone, Debug, PartialEq)]
pub struct OmniNodeConfig {
    /// Número máximo de verificações TEE/ZKML/AFiR simultâneas permitidas pelo semáforo.
    pub max_concurrent_verifications: usize,
    /// Capacidade máxima do canal limitado `mpsc` enviado ao ator de commit.
    pub commit_channel_capacity: usize,
    /// Política de proteção P2P (`arkhe-p2p-guard`) para pool de workers e limitação de taxa.
    pub p2p_guard: P2pGuardPolicy,
    /// Prazo máximo de leitura de uma linha de requisição TCP antes de encerrar a conexão.
    pub read_timeout: Duration,
}

impl Default for OmniNodeConfig {
    fn default() -> Self {
        Self {
            max_concurrent_verifications: default_max_concurrent_verifications(),
            commit_channel_capacity: DEFAULT_COMMIT_CHANNEL_CAPACITY,
            p2p_guard: P2pGuardPolicy::default(),
            read_timeout: DEFAULT_READ_TIMEOUT,
        }
    }
}

impl OmniNodeConfig {
    fn normalized(self) -> Self {
        Self {
            max_concurrent_verifications: self.max_concurrent_verifications.max(1),
            commit_channel_capacity: self.commit_channel_capacity.max(1),
            p2p_guard: self.p2p_guard,
            read_timeout: self.read_timeout.max(Duration::from_millis(10)),
        }
    }
}

/// Envelope autenticado Ed25519 para requisições enviadas ao `OmniNodeServer` sobre TCP.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AuthenticatedOmniNodeRequest {
    /// Chave pública Ed25519 do remetente (`[u8; 32]`).
    pub sender_pubkey: [u8; 32],
    /// Payload JSON serializado de [`OmniNodeRequest`].
    pub payload: Vec<u8>,
    /// Assinatura Ed25519 (64 bytes) sobre domínio + chave pública + comprimento + payload.
    pub signature: Vec<u8>,
}

impl AuthenticatedOmniNodeRequest {
    fn signing_bytes(sender_pubkey: &[u8; 32], payload: &[u8]) -> Vec<u8> {
        let mut buf = Vec::with_capacity(REQUEST_ENVELOPE_DOMAIN.len() + 32 + 4 + payload.len());
        buf.extend_from_slice(REQUEST_ENVELOPE_DOMAIN);
        buf.extend_from_slice(sender_pubkey);
        buf.extend_from_slice(&(payload.len() as u32).to_be_bytes());
        buf.extend_from_slice(payload);
        buf
    }

    /// Assina uma [`OmniNodeRequest`] com a chave privada Ed25519 do remetente.
    pub fn sign(
        signing_key: &SigningKey,
        request: &OmniNodeRequest,
    ) -> Result<Self, serde_json::Error> {
        let payload = serde_json::to_vec(request)?;
        let sender_pubkey = signing_key.verifying_key().to_bytes();
        let msg = Self::signing_bytes(&sender_pubkey, &payload);
        let sig = signing_key.sign(&msg);
        Ok(Self {
            sender_pubkey,
            payload,
            signature: sig.to_bytes().to_vec(),
        })
    }

    /// Verifica a assinatura Ed25519 do envelope e desserializa a [`OmniNodeRequest`].
    pub fn verify_and_decode(&self) -> Result<OmniNodeRequest, String> {
        let verifying_key = VerifyingKey::from_bytes(&self.sender_pubkey)
            .map_err(|_| "Chave pública Ed25519 inválida no envelope da requisição".to_string())?;
        let sig_bytes: [u8; 64] = self
            .signature
            .as_slice()
            .try_into()
            .map_err(|_| "Assinatura Ed25519 com tamanho inválido no envelope".to_string())?;
        let signature = Signature::from_bytes(&sig_bytes);
        let msg = Self::signing_bytes(&self.sender_pubkey, &self.payload);
        verifying_key
            .verify(&msg, &signature)
            .map_err(|_| "Assinatura Ed25519 inválida no envelope da requisição".to_string())?;
        serde_json::from_slice(&self.payload)
            .map_err(|err| format!("Payload JSON inválido no envelope da requisição: {err}"))
    }
}

/// Requisições suportadas pelo servidor TCP assíncrono do `omninode`.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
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
}

/// Respostas retornadas pelo servidor TCP assíncrono do `omninode`.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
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
    Error {
        message: String,
    },
}

#[derive(Clone)]
pub struct OmniNodeServer {
    pub node_id: String,
    pub storage: ChunkStorage,
    pub port: u16,
    router: Arc<RwLock<SemanticInferenceRouter>>,
    config: OmniNodeConfig,
    verification_semaphore: Arc<Semaphore>,
    submitter_acl: SubmitterAcl,
    rate_limiter: TokenBucketRateLimiter<[u8; 32]>,
    worker_pool: BoundedWorkerPool,
}

impl OmniNodeServer {
    /// Inicializa o servidor OmniNode com política fail-closed (ACL vazia).
    pub fn new(storage: ChunkStorage, port: u16) -> Self {
        Self::with_router(storage, port, SemanticInferenceRouter::new())
    }

    pub fn with_router(storage: ChunkStorage, port: u16, router: SemanticInferenceRouter) -> Self {
        Self::with_router_and_config(storage, port, router, OmniNodeConfig::default())
    }

    /// Inicializa o servidor com limites configuráveis de semáforo, canal de commit e `arkhe-p2p-guard`.
    /// A `SubmitterAcl` inicia vazia (fail-closed) até que clientes/peers sejam autorizados explicitamente.
    pub fn with_router_and_config(
        storage: ChunkStorage,
        port: u16,
        router: SemanticInferenceRouter,
        config: OmniNodeConfig,
    ) -> Self {
        let config = config.normalized();
        let verification_semaphore = Arc::new(Semaphore::new(config.max_concurrent_verifications));
        let rate_limiter = TokenBucketRateLimiter::from_policy(&config.p2p_guard);
        let worker_pool = BoundedWorkerPool::from_policy(&config.p2p_guard);

        Self {
            node_id: format!("omninode-{port}"),
            storage,
            port,
            router: Arc::new(RwLock::new(router)),
            config,
            verification_semaphore,
            submitter_acl: SubmitterAcl::empty(),
            rate_limiter,
            worker_pool,
        }
    }

    /// Substitui a `SubmitterAcl` fail-closed do servidor.
    pub fn with_submitter_acl(mut self, acl: SubmitterAcl) -> Self {
        self.submitter_acl = acl;
        self
    }

    /// Retorna referência à `SubmitterAcl` fail-closed do servidor.
    pub fn submitter_acl(&self) -> &SubmitterAcl {
        &self.submitter_acl
    }

    /// Autoriza uma chave pública Ed25519 de cliente na `SubmitterAcl`.
    pub fn allow_client(&self, pubkey: [u8; 32]) {
        self.submitter_acl.allow_client(pubkey);
    }

    /// Autoriza uma chave pública Ed25519 de peer na `SubmitterAcl`.
    pub fn allow_peer(&self, pubkey: [u8; 32]) {
        self.submitter_acl.allow_peer(pubkey);
    }

    /// Retorna a configuração efetiva de concorrência e proteção P2P do servidor.
    pub fn config(&self) -> OmniNodeConfig {
        self.config.clone()
    }

    /// Retorna o número atual de permissões disponíveis no semáforo de verificação.
    pub fn available_verification_permits(&self) -> usize {
        self.verification_semaphore.available_permits()
    }

    /// Retorna o número atual de slots disponíveis no `BoundedWorkerPool`.
    pub fn available_worker_permits(&self) -> usize {
        self.worker_pool.available_permits()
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

    fn record_worker_pool_saturation() {
        Self::record_omninode_metrics("worker_pool_saturated", false, Duration::ZERO);
        arkhe_telemetry::meter("omninode")
            .u64_counter("omninode.worker_pool.saturated")
            .with_description(
                "Total OmniNode TCP connections rejected due to worker pool saturation",
            )
            .build()
            .add(1, &[]);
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

                let result = {
                    let router = self.router.write().unwrap_or_else(|e| e.into_inner());
                    router.commit_verified(
                        expected_chain_len,
                        input_digest,
                        output_digest,
                        verified,
                    )
                };

                match result {
                    Ok(envelope) => OmniNodeResponse::Routed { envelope },
                    Err(err) => OmniNodeResponse::Error {
                        message: err.to_string(),
                    },
                }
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
        }
    }

    /// Abre o `TcpListener` no endereço configurado (`0.0.0.0:{port}`).
    pub async fn bind(&self) -> std::io::Result<TcpListener> {
        TcpListener::bind(("0.0.0.0", self.port)).await
    }

    /// Abre o `TcpListener` em `127.0.0.1:{port}` (ideal para testes locais com porta efêmera `0`).
    pub async fn bind_loopback(&self) -> std::io::Result<TcpListener> {
        TcpListener::bind(("127.0.0.1", self.port)).await
    }

    async fn handle_connection(server: OmniNodeServer, stream: TcpStream) {
        let (reader, mut writer) = stream.into_split();
        let mut buf_reader = BufReader::new(reader);
        let mut raw_line = Vec::new();

        loop {
            raw_line.clear();
            let read_result = tokio::time::timeout(server.config.read_timeout, async {
                let mut limited = (&mut buf_reader).take((MAX_REQUEST_BYTES + 1) as u64);
                limited.read_until(b'\n', &mut raw_line).await
            })
            .await;

            let read_bytes = match read_result {
                Ok(Ok(0)) => break,
                Ok(Ok(n)) => n,
                Ok(Err(_)) => break,
                Err(_) => {
                    Self::record_omninode_metrics(
                        "read_timeout",
                        false,
                        server.config.read_timeout,
                    );
                    let resp = OmniNodeResponse::Error {
                        message: "Tempo limite de leitura da requisição excedido".to_string(),
                    };
                    if let Ok(encoded) = serde_json::to_string(&resp) {
                        let _ = writer.write_all(encoded.as_bytes()).await;
                        let _ = writer.write_all(b"\n").await;
                        let _ = writer.flush().await;
                    }
                    break;
                }
            };

            if read_bytes > MAX_REQUEST_BYTES {
                Self::record_omninode_metrics("oversize", false, Duration::ZERO);
                let resp = OmniNodeResponse::Error {
                    message: "Requisição excede o tamanho máximo permitido".to_string(),
                };
                if let Ok(encoded) = serde_json::to_string(&resp) {
                    let _ = writer.write_all(encoded.as_bytes()).await;
                    let _ = writer.write_all(b"\n").await;
                    let _ = writer.flush().await;
                }
                break;
            }

            let line = match std::str::from_utf8(&raw_line) {
                Ok(text) => text,
                Err(_) => {
                    Self::record_omninode_metrics("invalid_utf8", false, Duration::ZERO);
                    let resp = OmniNodeResponse::Error {
                        message: "Requisição contém sequência UTF-8 inválida".to_string(),
                    };
                    if let Ok(encoded) = serde_json::to_string(&resp) {
                        let _ = writer.write_all(encoded.as_bytes()).await;
                        let _ = writer.write_all(b"\n").await;
                        let _ = writer.flush().await;
                    }
                    break;
                }
            };

            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }

            let response = match serde_json::from_str::<AuthenticatedOmniNodeRequest>(trimmed) {
                Ok(envelope) => {
                    if !server
                        .submitter_acl
                        .is_authorized_submitter(&envelope.sender_pubkey)
                    {
                        Self::record_omninode_metrics("unauthorized", false, Duration::ZERO);
                        OmniNodeResponse::Error {
                            message: "Remetente não autorizado na ACL do OmniNode".to_string(),
                        }
                    } else {
                        match envelope.verify_and_decode() {
                            Ok(req) => {
                                if !server
                                    .rate_limiter
                                    .check_and_consume(&envelope.sender_pubkey)
                                {
                                    Self::record_omninode_metrics(
                                        "rate_limited",
                                        false,
                                        Duration::ZERO,
                                    );
                                    OmniNodeResponse::Error {
                                        message: "Limite de taxa excedido para o remetente"
                                            .to_string(),
                                    }
                                } else {
                                    server.handle_request(req).await
                                }
                            }
                            Err(message) => {
                                Self::record_omninode_metrics(
                                    "invalid_signature",
                                    false,
                                    Duration::ZERO,
                                );
                                OmniNodeResponse::Error { message }
                            }
                        }
                    }
                }
                Err(err) => {
                    Self::record_omninode_metrics("invalid_json", false, Duration::ZERO);
                    OmniNodeResponse::Error {
                        message: format!("Envelope autenticado JSON inválido: {err}"),
                    }
                }
            };

            match serde_json::to_string(&response) {
                Ok(encoded) => {
                    if writer.write_all(encoded.as_bytes()).await.is_err()
                        || writer.write_all(b"\n").await.is_err()
                        || writer.flush().await.is_err()
                    {
                        break;
                    }
                }
                Err(_) => break,
            }
        }
    }

    fn dispatch_connection(&self, stream: TcpStream, peer_addr: SocketAddr) {
        let server = self.clone();
        if let Err(err) = self.worker_pool.try_spawn(async move {
            Self::handle_connection(server, stream).await;
        }) {
            Self::record_worker_pool_saturation();
            tracing::warn!(
                service = "omninode",
                peer = %peer_addr,
                error = %err,
                "Conexão TCP rejeitada fail-closed por saturação do BoundedWorkerPool"
            );
        }
    }
    /// Aceita conexões até receber o sinal de encerramento `shutdown`.
    pub async fn serve_until(
        &self,
        listener: TcpListener,
        shutdown: oneshot::Receiver<()>,
    ) -> std::io::Result<()> {
        let health = OmniNodeHealthMonitor::new(self);
        self.serve_until_with_health(listener, shutdown, &health)
            .await
    }

    /// Aceita conexões até receber o sinal de encerramento `shutdown`, atualizando o monitor de saúde.
    pub async fn serve_until_with_health(
        &self,
        listener: TcpListener,
        shutdown: oneshot::Receiver<()>,
        health: &OmniNodeHealthMonitor,
    ) -> std::io::Result<()> {
        self.serve_with_health_and_shutdown(
            listener,
            async move {
                let _ = shutdown.await;
            },
            health,
        )
        .await
    }

    /// Aceita conexões até concluir o futuro de encerramento `shutdown`, atualizando o [`OmniNodeHealthMonitor`].
    pub async fn serve_with_health_and_shutdown<F>(
        &self,
        listener: TcpListener,
        shutdown: F,
        health: &OmniNodeHealthMonitor,
    ) -> std::io::Result<()>
    where
        F: std::future::Future<Output = ()>,
    {
        let _guard = health.loop_exit_guard();
        health.set_listener_ready(true);
        health.beat();

        let mut heartbeat_ticker = tokio::time::interval(health.heartbeat_interval());
        heartbeat_ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        tokio::pin!(shutdown);

        loop {
            tokio::select! {
                _ = &mut shutdown => {
                    break;
                }
                _ = heartbeat_ticker.tick() => {
                    health.beat();
                }
                accepted = listener.accept() => {
                    let (stream, addr) = accepted?;
                    health.beat();
                    self.dispatch_connection(stream, addr);
                }
            }
        }
        Ok(())
    }

    /// Vincula o listener TCP e executa o loop de aceite até receber o sinal de encerramento `shutdown`.
    pub async fn run_with_shutdown<F>(
        &self,
        health: &OmniNodeHealthMonitor,
        shutdown: F,
    ) -> std::io::Result<()>
    where
        F: std::future::Future<Output = ()>,
    {
        let listener = self.bind().await?;
        let local_addr = listener.local_addr()?;
        tracing::info!(service = "omninode", listen = %local_addr, "Servidor OmniNode escutando");
        self.serve_with_health_and_shutdown(listener, shutdown, health)
            .await
    }

    pub async fn run(&self) -> std::io::Result<()> {
        let health = OmniNodeHealthMonitor::new(self);
        self.run_with_shutdown(&health, arkhe_telemetry::shutdown_signal())
            .await
    }
}

/// Cliente TCP auxiliar para enviar uma requisição JSON-line autenticada ao `OmniNodeServer`.
pub async fn send_request(
    addr: SocketAddr,
    signing_key: &SigningKey,
    request: &OmniNodeRequest,
) -> std::io::Result<OmniNodeResponse> {
    let mut stream = TcpStream::connect(addr).await?;
    let envelope = AuthenticatedOmniNodeRequest::sign(signing_key, request)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, e))?;
    let payload = serde_json::to_string(&envelope)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, e))?;
    stream.write_all(payload.as_bytes()).await?;
    stream.write_all(b"\n").await?;
    stream.flush().await?;

    let mut reader = BufReader::new(stream);
    let mut response_line = String::new();
    reader.read_line(&mut response_line).await?;
    serde_json::from_str(response_line.trim())
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))
}

#[cfg(test)]
mod tests {
    use super::*;
    use arkhe_afir::{AfirSigner, ReplayPolicy};
    use arkhe_crypto::MlDsa65KeyPair;
    use arkhe_inference_router::{ProvenanceRoute, VerifiedProofArtifact};
    use arkhe_spice::{TeeQuote, INTEL_TDX_VENDOR};

    const TEST_NOW: u64 = 1_770_000_000;

    #[tokio::test]
    async fn tcp_server_routes_authenticated_afir_and_rejects_invalid_proofs_without_mutating_chain(
    ) {
        let signer = AfirSigner::new(MlDsa65KeyPair::generate());
        let router = SemanticInferenceRouter::new()
            .with_trusted_afir_keys(vec![signer.public_key().clone()])
            .with_replay_policy_and_clock(ReplayPolicy::new(16, 16, 60, 10), || TEST_NOW);

        let server = OmniNodeServer::with_router(ChunkStorage::new(), 0, router);
        let client_key = SigningKey::from_bytes(&[0x11; 32]);
        server.allow_client(client_key.verifying_key().to_bytes());
        let listener = server.bind_loopback().await.expect("bind loopback");
        let addr = listener.local_addr().expect("local addr");

        let (tx, rx) = oneshot::channel();
        let server_task = tokio::spawn({
            let server = server.clone();
            async move { server.serve_until(listener, rx).await }
        });

        let in_d = arkhe_core::hash_blake3(b"prompt-omninode");
        let out_d = arkhe_core::hash_blake3(b"completion-omninode");

        // 1. Preview next root over TCP
        let preview = send_request(
            addr,
            &client_key,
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
            addr,
            &client_key,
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
            addr,
            &client_key,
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
            addr,
            &client_key,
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
            addr,
            &client_key,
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
        let status = send_request(addr, &client_key, &OmniNodeRequest::ChainStatus)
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
        let server = OmniNodeServer::with_router(ChunkStorage::new(), 0, router);
        let client_key = SigningKey::from_bytes(&[0x22; 32]);
        server.allow_client(client_key.verifying_key().to_bytes());
        let listener = server.bind_loopback().await.expect("bind loopback");
        let addr = listener.local_addr().expect("local addr");

        let (shutdown_tx, shutdown_rx) = oneshot::channel();
        let server_task = tokio::spawn({
            let server = server.clone();
            async move { server.serve_until(listener, shutdown_rx).await }
        });

        let in_d = arkhe_core::hash_blake3(b"slow-in");
        let out_d = arkhe_core::hash_blake3(b"slow-out");
        let candidate_root = match send_request(
            addr,
            &client_key,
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

        let slow_client_key = client_key.clone();
        let slow_route_task = tokio::spawn(async move {
            send_request(
                addr,
                &slow_client_key,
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
        });

        // Aguarda a verificação lenta entrar em voo (lock já deve ter sido liberado)
        tokio::time::timeout(std::time::Duration::from_secs(2), started_rx)
            .await
            .expect("slow verification must start")
            .expect("started signal");

        // ChainStatus e PreviewNextRoot devem concluir imediatamente enquanto a verificação está bloqueada
        let status_resp = tokio::time::timeout(
            std::time::Duration::from_millis(500),
            send_request(addr, &client_key, &OmniNodeRequest::ChainStatus),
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
                addr,
                &client_key,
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

        let final_status = send_request(addr, &client_key, &OmniNodeRequest::ChainStatus)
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
        let server = OmniNodeServer::with_router(ChunkStorage::new(), 0, router);
        let client_key = SigningKey::from_bytes(&[0x33; 32]);
        server.allow_client(client_key.verifying_key().to_bytes());
        let listener = server.bind_loopback().await.expect("bind loopback");
        let addr = listener.local_addr().expect("local addr");

        let (shutdown_tx, shutdown_rx) = oneshot::channel();
        let server_task = tokio::spawn({
            let server = server.clone();
            async move { server.serve_until(listener, shutdown_rx).await }
        });

        let in_a = arkhe_core::hash_blake3(b"parallel-in-a");
        let out_a = arkhe_core::hash_blake3(b"parallel-out-a");
        let in_b = arkhe_core::hash_blake3(b"parallel-in-b");
        let out_b = arkhe_core::hash_blake3(b"parallel-out-b");

        let root_a = match send_request(
            addr,
            &client_key,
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
            addr,
            &client_key,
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
        let req_a = send_request(addr, &client_key, &payload_a);
        let req_b = send_request(addr, &client_key, &payload_b);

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
        let status = send_request(addr, &client_key, &OmniNodeRequest::ChainStatus)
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
        let server = OmniNodeServer::with_router(ChunkStorage::new(), 0, router);
        let client_key = SigningKey::from_bytes(&[0x44; 32]);
        server.allow_client(client_key.verifying_key().to_bytes());
        let listener = server.bind_loopback().await.expect("bind loopback");
        let addr = listener.local_addr().expect("local addr");

        let (shutdown_tx, shutdown_rx) = oneshot::channel();
        let server_task = tokio::spawn({
            let server = server.clone();
            async move { server.serve_until(listener, shutdown_rx).await }
        });

        let start = std::time::Instant::now();

        let mut route_handles = Vec::with_capacity(route_concurrency);
        for i in 0..route_concurrency {
            let req_addr = addr;
            let key = client_key.clone();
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
                    req_addr,
                    &key,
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
            let req_addr = addr;
            let key = client_key.clone();
            let b = Arc::clone(&barrier);
            status_handles.push(tokio::spawn(async move {
                b.wait().await;
                let t0 = std::time::Instant::now();
                let resp = send_request(req_addr, &key, &OmniNodeRequest::ChainStatus)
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
}
