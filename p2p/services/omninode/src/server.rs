use std::net::SocketAddr;
use std::sync::Arc;

use arkhe_core::Digest32;
use arkhe_inference_router::{
    AttestationProof, RoutedInferenceEnvelope, RoutingError, SemanticInferenceRouter,
    VerificationContext, VerifiedProofArtifact,
};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, oneshot, watch, Mutex, Semaphore};
use tokio::task::JoinHandle;

use crate::health::OmniNodeHealthMonitor;
use crate::storage::ChunkStorage;

/// Limite máximo de bytes por requisição JSON-line recebida via TCP.
const MAX_REQUEST_BYTES: usize = 4 * 1024 * 1024;

/// Capacidade padrão do canal limitado `mpsc` do ator de commit.
const DEFAULT_COMMIT_CHANNEL_CAPACITY: usize = 256;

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

enum CommitActorCommand {
    PreviewNextRoot {
        input_digest: Digest32,
        output_digest: Digest32,
        reply: oneshot::Sender<(Digest32, usize)>,
    },
    Commit {
        session_id: String,
        input_digest: Digest32,
        output_digest: Digest32,
        expected_chain_len: usize,
        artifact: Box<VerifiedProofArtifact>,
        reply: oneshot::Sender<Result<RoutedInferenceEnvelope, RoutingError>>,
    },
}

struct CommitActorHandle {
    cmd_tx: mpsc::Sender<CommitActorCommand>,
    shutdown_tx: watch::Sender<bool>,
    task_handle: Mutex<Option<JoinHandle<()>>>,
}

impl CommitActorHandle {
    async fn shutdown(&self) {
        let _ = self.shutdown_tx.send(true);
        let handle = self.task_handle.lock().await.take();
        if let Some(handle) = handle {
            let _ = handle.await;
        }
    }
}

impl Drop for CommitActorHandle {
    fn drop(&mut self) {
        let _ = self.shutdown_tx.send(true);
    }
}

async fn run_commit_actor(
    mut router: SemanticInferenceRouter,
    mut cmd_rx: mpsc::Receiver<CommitActorCommand>,
    snapshot_tx: watch::Sender<(Digest32, usize)>,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    let _ = snapshot_tx.send((router.current_inference_root(), router.chain_len()));

    loop {
        tokio::select! {
            biased;
            changed = shutdown_rx.changed() => {
                if changed.is_err() || *shutdown_rx.borrow() {
                    break;
                }
            }
            cmd = cmd_rx.recv() => {
                match cmd {
                    Some(CommitActorCommand::PreviewNextRoot {
                        input_digest,
                        output_digest,
                        reply,
                    }) => {
                        let root = router.preview_next_root(input_digest, output_digest);
                        let len = router.chain_len();
                        let _ = reply.send((root, len));
                    }
                    Some(CommitActorCommand::Commit {
                        session_id,
                        input_digest,
                        output_digest,
                        expected_chain_len,
                        artifact,
                        reply,
                    }) => {
                        let result = router.commit_verified_artifact(
                            &session_id,
                            input_digest,
                            output_digest,
                            expected_chain_len,
                            *artifact,
                        );
                        if result.is_ok() {
                            let _ = snapshot_tx.send((
                                router.current_inference_root(),
                                router.chain_len(),
                            ));
                        }
                        let _ = reply.send(result);
                    }
                    None => break,
                }
            }
        }
    }
}

#[derive(Clone)]
pub struct OmniNodeServer {
    pub node_id: String,
    pub storage: ChunkStorage,
    pub port: u16,
    actor: Arc<CommitActorHandle>,
    snapshot_rx: watch::Receiver<(Digest32, usize)>,
    verification_ctx: VerificationContext,
    verification_semaphore: Arc<Semaphore>,
    config: OmniNodeConfig,
}

impl OmniNodeServer {
    /// Initializes the OmniNode server with an empty (fail-closed) gateway trust policy.
    pub fn new(storage: ChunkStorage, port: u16) -> Self {
        Self::with_router(storage, port, SemanticInferenceRouter::new())
    }

    pub fn with_router(storage: ChunkStorage, port: u16, router: SemanticInferenceRouter) -> Self {
        Self::with_router_and_config(storage, port, router, OmniNodeConfig::default())
    }

    /// Inicializa o servidor com limites configuráveis de semáforo de verificação e canal de commit.
    pub fn with_router_and_config(
        storage: ChunkStorage,
        port: u16,
        router: SemanticInferenceRouter,
        config: OmniNodeConfig,
    ) -> Self {
        let config = config.normalized();
        let verification_ctx = router.verification_context();
        let initial_snapshot = (router.current_inference_root(), router.chain_len());
        let (snapshot_tx, snapshot_rx) = watch::channel(initial_snapshot);
        let (cmd_tx, cmd_rx) = mpsc::channel(config.commit_channel_capacity);
        let (shutdown_tx, shutdown_rx) = watch::channel(false);

        let task_handle = tokio::spawn(run_commit_actor(router, cmd_rx, snapshot_tx, shutdown_rx));

        let actor = Arc::new(CommitActorHandle {
            cmd_tx,
            shutdown_tx,
            task_handle: Mutex::new(Some(task_handle)),
        });

        Self {
            node_id: format!("omninode-{port}"),
            storage,
            port,
            actor,
            snapshot_rx,
            verification_ctx,
            verification_semaphore: Arc::new(Semaphore::new(config.max_concurrent_verifications)),
            config,
        }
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
        *self.snapshot_rx.borrow()
    }

    async fn preview_next_root_from_actor(
        &self,
        input_digest: Digest32,
        output_digest: Digest32,
    ) -> Result<(Digest32, usize), String> {
        let (reply_tx, reply_rx) = oneshot::channel();
        self.actor
            .cmd_tx
            .send(CommitActorCommand::PreviewNextRoot {
                input_digest,
                output_digest,
                reply: reply_tx,
            })
            .await
            .map_err(|_| "Ator de commit do OmniNode encerrado".to_string())?;
        reply_rx
            .await
            .map_err(|_| "Ator de commit do OmniNode encerrou antes de responder".to_string())
    }

    async fn commit_verified_to_actor(
        &self,
        session_id: String,
        input_digest: Digest32,
        output_digest: Digest32,
        expected_chain_len: usize,
        artifact: VerifiedProofArtifact,
    ) -> Result<RoutedInferenceEnvelope, String> {
        let (reply_tx, reply_rx) = oneshot::channel();
        self.actor
            .cmd_tx
            .send(CommitActorCommand::Commit {
                session_id,
                input_digest,
                output_digest,
                expected_chain_len,
                artifact: Box::new(artifact),
                reply: reply_tx,
            })
            .await
            .map_err(|_| "Ator de commit do OmniNode encerrado".to_string())?;
        reply_rx
            .await
            .map_err(|_| "Ator de commit do OmniNode encerrou antes de confirmar".to_string())?
            .map_err(|err| err.to_string())
    }

    /// Verifica se o ator de commit do roteador de inferência semântica responde sem bloqueio.
    pub async fn is_router_healthy(&self) -> bool {
        self.preview_next_root_from_actor(Digest32::ZERO, Digest32::ZERO)
            .await
            .is_ok()
    }

    pub async fn handle_request(&self, request: OmniNodeRequest) -> OmniNodeResponse {
        match request {
            OmniNodeRequest::ChainStatus => {
                let (inference_root, chain_len) = *self.snapshot_rx.borrow();
                OmniNodeResponse::ChainStatus {
                    inference_root,
                    chain_len,
                }
            }
            OmniNodeRequest::PreviewNextRoot {
                input_digest,
                output_digest,
            } => match self
                .preview_next_root_from_actor(input_digest, output_digest)
                .await
            {
                Ok((inference_root, chain_len)) => OmniNodeResponse::NextRoot {
                    inference_root,
                    chain_len,
                },
                Err(message) => OmniNodeResponse::Error { message },
            },
            OmniNodeRequest::RouteInference {
                session_id,
                input_digest,
                output_digest,
                proof,
            } => {
                let permit = match self.verification_semaphore.acquire().await {
                    Ok(permit) => permit,
                    Err(_) => {
                        return OmniNodeResponse::Error {
                            message: "Semáforo de verificação do OmniNode fechado".to_string(),
                        };
                    }
                };

                let (candidate_root, expected_chain_len) =
                    if matches!(proof, AttestationProof::Zkml(_)) {
                        (Digest32::ZERO, self.snapshot_rx.borrow().1)
                    } else {
                        match self
                            .preview_next_root_from_actor(input_digest, output_digest)
                            .await
                        {
                            Ok(preview) => preview,
                            Err(message) => return OmniNodeResponse::Error { message },
                        }
                    };

                let verified = self
                    .verification_ctx
                    .verify_proof_async(
                        &session_id,
                        input_digest,
                        output_digest,
                        candidate_root,
                        proof,
                    )
                    .await;

                drop(permit);

                let artifact = match verified {
                    Ok(artifact) => artifact,
                    Err(err) => {
                        return OmniNodeResponse::Error {
                            message: err.to_string(),
                        };
                    }
                };

                match self
                    .commit_verified_to_actor(
                        session_id,
                        input_digest,
                        output_digest,
                        expected_chain_len,
                        artifact,
                    )
                    .await
                {
                    Ok(envelope) => OmniNodeResponse::Routed { envelope },
                    Err(message) => OmniNodeResponse::Error { message },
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
        let mut line = String::new();

        loop {
            line.clear();
            let read_bytes = match buf_reader.read_line(&mut line).await {
                Ok(0) => break,
                Ok(n) => n,
                Err(_) => break,
            };
            if read_bytes > MAX_REQUEST_BYTES {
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

            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }

            let response = match serde_json::from_str::<OmniNodeRequest>(trimmed) {
                Ok(req) => server.handle_request(req).await,
                Err(err) => OmniNodeResponse::Error {
                    message: format!("Requisição JSON inválida: {err}"),
                },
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
    /// Aceita conexões até receber o sinal de encerramento `shutdown`.
    pub async fn serve_until(
        &self,
        listener: TcpListener,
        mut shutdown: oneshot::Receiver<()>,
    ) -> std::io::Result<()> {
        loop {
            tokio::select! {
                _ = &mut shutdown => {
                    break;
                }
                accepted = listener.accept() => {
                    let (stream, _addr) = accepted?;
                    let server = self.clone();
                    tokio::spawn(async move {
                        Self::handle_connection(server, stream).await;
                    });
                }
            }
        }
        self.actor.shutdown().await;
        Ok(())
    }

    /// Aceita conexões até receber o sinal de encerramento `shutdown`, atualizando o monitor de saúde.
    pub async fn serve_until_with_health(
        &self,
        listener: TcpListener,
        mut shutdown: oneshot::Receiver<()>,
        health: &OmniNodeHealthMonitor,
    ) -> std::io::Result<()> {
        let _guard = health.loop_exit_guard();
        health.set_listener_ready(true);
        health.beat();

        let mut heartbeat_ticker = tokio::time::interval(health.heartbeat_interval());
        heartbeat_ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

        loop {
            tokio::select! {
                _ = &mut shutdown => {
                    break;
                }
                _ = heartbeat_ticker.tick() => {
                    health.beat();
                }
                accepted = listener.accept() => {
                    let (stream, _addr) = accepted?;
                    health.beat();
                    let server = self.clone();
                    tokio::spawn(async move {
                        Self::handle_connection(server, stream).await;
                    });
                }
            }
        }
        self.actor.shutdown().await;
        Ok(())
    }

    pub async fn run(&self) -> std::io::Result<()> {
        let listener = self.bind().await?;
        let local_addr = listener.local_addr()?;
        tracing::info!(service = "omninode", listen = %local_addr, "Servidor OmniNode escutando");
        loop {
            let (stream, _addr) = listener.accept().await?;
            let server = self.clone();
            tokio::spawn(async move {
                Self::handle_connection(server, stream).await;
            });
        }
    }

    /// Vincula o listener TCP e executa o loop de aceite atualizando o [`OmniNodeHealthMonitor`].
    pub async fn run_with_health(&self, health: &OmniNodeHealthMonitor) -> std::io::Result<()> {
        let listener = self.bind().await?;
        let local_addr = listener.local_addr()?;
        let _guard = health.loop_exit_guard();
        health.set_listener_ready(true);
        health.beat();
        tracing::info!(service = "omninode", listen = %local_addr, "Servidor OmniNode escutando");

        let mut heartbeat_ticker = tokio::time::interval(health.heartbeat_interval());
        heartbeat_ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

        loop {
            tokio::select! {
                _ = heartbeat_ticker.tick() => {
                    health.beat();
                }
                accepted = listener.accept() => {
                    let (stream, _addr) = accepted?;
                    health.beat();
                    let server = self.clone();
                    tokio::spawn(async move {
                        Self::handle_connection(server, stream).await;
                    });
                }
            }
        }
    }
}

/// Cliente TCP auxiliar para enviar uma requisição JSON-line ao `OmniNodeServer`.
pub async fn send_request(
    addr: SocketAddr,
    request: &OmniNodeRequest,
) -> std::io::Result<OmniNodeResponse> {
    let mut stream = TcpStream::connect(addr).await?;
    let payload = serde_json::to_string(request)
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
        let status = send_request(addr, &OmniNodeRequest::ChainStatus)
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

    struct SlowTrackingTeeBackend {
        delay: std::time::Duration,
        active: Arc<std::sync::atomic::AtomicUsize>,
        peak: Arc<std::sync::atomic::AtomicUsize>,
        on_drop: Option<Arc<std::sync::atomic::AtomicBool>>,
    }

    impl Drop for SlowTrackingTeeBackend {
        fn drop(&mut self) {
            if let Some(ref flag) = self.on_drop {
                flag.store(true, std::sync::atomic::Ordering::SeqCst);
            }
        }
    }

    #[async_trait::async_trait]
    impl arkhe_spice::TeeVerifierBackend for SlowTrackingTeeBackend {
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

        async fn verify_quote_async(
            &self,
            quote: &TeeQuote,
            expected_inference_root: &Digest32,
        ) -> Result<arkhe_spice::VerifiedTeeAttestation, arkhe_spice::TeeVerificationError>
        {
            let cur = self
                .active
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst)
                + 1;
            self.peak
                .fetch_max(cur, std::sync::atomic::Ordering::SeqCst);
            tokio::time::sleep(self.delay).await;
            self.active
                .fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
            self.verify_quote(quote, expected_inference_root)
        }
    }

    struct SlowTrackingZkmlBackend {
        delay: std::time::Duration,
        active: Arc<std::sync::atomic::AtomicUsize>,
        peak: Arc<std::sync::atomic::AtomicUsize>,
    }

    impl arkhe_spice::ZkmlBackend for SlowTrackingZkmlBackend {
        fn verify(
            &self,
            _proof: &arkhe_spice::ZkmlProof,
            _input_digest: &Digest32,
            _output_digest: &Digest32,
        ) -> Result<(), arkhe_spice::ZkmlError> {
            let cur = self
                .active
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst)
                + 1;
            self.peak
                .fetch_max(cur, std::sync::atomic::Ordering::SeqCst);
            std::thread::sleep(self.delay);
            self.active
                .fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
            Ok(())
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn tcp_status_and_preview_complete_immediately_while_slow_tee_and_zkml_saturate_semaphore(
    ) {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::time::{Duration, Instant};

        let active = Arc::new(AtomicUsize::new(0));
        let peak = Arc::new(AtomicUsize::new(0));

        let router = SemanticInferenceRouter::with_backends(
            SlowTrackingTeeBackend {
                delay: Duration::from_millis(250),
                active: Arc::clone(&active),
                peak: Arc::clone(&peak),
                on_drop: None,
            },
            arkhe_spice::ZkmlVerifier::with_backend(SlowTrackingZkmlBackend {
                delay: Duration::from_millis(250),
                active: Arc::clone(&active),
                peak: Arc::clone(&peak),
            }),
        );

        let server = OmniNodeServer::with_router_and_config(
            ChunkStorage::new(),
            0,
            router,
            OmniNodeConfig {
                max_concurrent_verifications: 2,
                commit_channel_capacity: 32,
            },
        );
        let listener = server.bind_loopback().await.expect("bind loopback");
        let addr = listener.local_addr().expect("local addr");

        let (tx, rx) = oneshot::channel();
        let server_task = tokio::spawn({
            let server = server.clone();
            async move { server.serve_until(listener, rx).await }
        });

        let in_tee = arkhe_core::hash_blake3(b"slow-tee-in");
        let out_tee = arkhe_core::hash_blake3(b"slow-tee-out");
        let tee_root = match send_request(
            addr,
            &OmniNodeRequest::PreviewNextRoot {
                input_digest: in_tee,
                output_digest: out_tee,
            },
        )
        .await
        .expect("preview tee")
        {
            OmniNodeResponse::NextRoot { inference_root, .. } => inference_root,
            other => panic!("expected NextRoot, got {other:?}"),
        };

        let tee_req = tokio::spawn(async move {
            send_request(
                addr,
                &OmniNodeRequest::RouteInference {
                    session_id: "sess-slow-tee".into(),
                    input_digest: in_tee,
                    output_digest: out_tee,
                    proof: AttestationProof::Tee(TeeQuote {
                        vendor: INTEL_TDX_VENDOR.into(),
                        enclave_measurement: Digest32::ZERO,
                        report_data: tee_root,
                        raw_quote: b"VALID_TEST_TDX_QUOTE".to_vec(),
                    }),
                },
            )
            .await
            .expect("tee request")
        });

        let in_zk = arkhe_core::hash_blake3(b"slow-zk-in");
        let out_zk = arkhe_core::hash_blake3(b"slow-zk-out");
        let zk_req = tokio::spawn(async move {
            send_request(
                addr,
                &OmniNodeRequest::RouteInference {
                    session_id: "sess-slow-zk".into(),
                    input_digest: in_zk,
                    output_digest: out_zk,
                    proof: AttestationProof::Zkml(arkhe_spice::ZkmlProof {
                        proof_system: "Halo2-KZG".into(),
                        model_commitment: arkhe_core::hash_blake3(b"slow-model"),
                        proof_bytes: vec![0x42; 32],
                    }),
                },
            )
            .await
            .expect("zkml request")
        });

        // Wait until both permits are actively occupied by the slow TEE and ZKML verifications
        let wait_start = Instant::now();
        while active.load(Ordering::SeqCst) < 2 {
            assert!(
                wait_start.elapsed() < Duration::from_secs(2),
                "timed out waiting for slow verifications to occupy semaphore"
            );
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert_eq!(server.available_verification_permits(), 0);

        // ChainStatus, router_snapshot, and PreviewNextRoot MUST complete immediately (<100ms)
        let probe_start = Instant::now();
        let status_resp = send_request(addr, &OmniNodeRequest::ChainStatus)
            .await
            .expect("chain status while saturated");
        assert!(matches!(status_resp, OmniNodeResponse::ChainStatus { .. }));

        let (_snap_root, _snap_len) = server.router_snapshot().await;

        let preview_resp = send_request(
            addr,
            &OmniNodeRequest::PreviewNextRoot {
                input_digest: arkhe_core::hash_blake3(b"probe-in"),
                output_digest: arkhe_core::hash_blake3(b"probe-out"),
            },
        )
        .await
        .expect("preview next root while saturated");
        assert!(matches!(preview_resp, OmniNodeResponse::NextRoot { .. }));
        let probe_elapsed = probe_start.elapsed();
        assert!(
            probe_elapsed < Duration::from_millis(100),
            "read-only probes stalled behind saturated semaphore: {probe_elapsed:?}"
        );

        let tee_resp = tee_req.await.expect("tee join");
        let zk_resp = zk_req.await.expect("zk join");
        assert!(matches!(zk_resp, OmniNodeResponse::Routed { .. }));
        // Either TEE committed first (both succeed, len=2) or ZKML committed first (TEE gets stale conflict, len=1)
        let expected_len = if matches!(tee_resp, OmniNodeResponse::Routed { .. }) {
            2
        } else {
            1
        };
        let (_final_root, final_len) = server.router_snapshot().await;
        assert_eq!(final_len, expected_len);
        assert_eq!(peak.load(Ordering::SeqCst), 2);

        let _ = tx.send(());
        server_task.await.expect("server join").expect("clean exit");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn semaphore_bounds_parallel_verifications_and_rejects_stale_root_conflict() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::time::Duration;

        let permit_limit = 4usize;
        let total_requests = 16usize;
        let active = Arc::new(AtomicUsize::new(0));
        let peak = Arc::new(AtomicUsize::new(0));

        let router = SemanticInferenceRouter::with_backends(
            SlowTrackingTeeBackend {
                delay: Duration::from_millis(40),
                active: Arc::clone(&active),
                peak: Arc::clone(&peak),
                on_drop: None,
            },
            arkhe_spice::ZkmlVerifier::with_backend(SlowTrackingZkmlBackend {
                delay: Duration::from_millis(30),
                active: Arc::clone(&active),
                peak: Arc::clone(&peak),
            }),
        );

        let server = OmniNodeServer::with_router_and_config(
            ChunkStorage::new(),
            0,
            router,
            OmniNodeConfig {
                max_concurrent_verifications: permit_limit,
                commit_channel_capacity: 64,
            },
        );
        assert_eq!(server.config().max_concurrent_verifications, permit_limit);

        let listener = server.bind_loopback().await.expect("bind loopback");
        let addr = listener.local_addr().expect("local addr");
        let (tx, rx) = oneshot::channel();
        let server_task = tokio::spawn({
            let server = server.clone();
            async move { server.serve_until(listener, rx).await }
        });

        let mut tasks = Vec::with_capacity(total_requests);
        for i in 0..total_requests {
            let in_d = arkhe_core::hash_blake3(format!("par-in-{i}").as_bytes());
            let out_d = arkhe_core::hash_blake3(format!("par-out-{i}").as_bytes());
            let proof = arkhe_spice::ZkmlProof {
                proof_system: "Halo2-KZG".into(),
                model_commitment: arkhe_core::hash_blake3(b"par-model"),
                proof_bytes: vec![0xBB; 32],
            };
            tasks.push(tokio::spawn(async move {
                send_request(
                    addr,
                    &OmniNodeRequest::RouteInference {
                        session_id: format!("par-sess-{i}"),
                        input_digest: in_d,
                        output_digest: out_d,
                        proof: AttestationProof::Zkml(proof),
                    },
                )
                .await
                .expect("route")
            }));
        }

        for t in tasks {
            let resp = t.await.expect("join");
            assert!(matches!(resp, OmniNodeResponse::Routed { .. }));
        }

        let observed_peak = peak.load(Ordering::SeqCst);
        assert!(
            observed_peak >= 2,
            "expected concurrent verification > 1, got {observed_peak}"
        );
        assert!(
            observed_peak <= permit_limit,
            "concurrency {observed_peak} exceeded semaphore limit {permit_limit}"
        );
        assert_eq!(server.router_snapshot().await.1, total_requests);

        // Two concurrent root-bound TEE proofs built for the same chain_len:
        // exactly one commits and the second fails closed with optimistic conflict.
        let in_t1 = arkhe_core::hash_blake3(b"tee-race-1-in");
        let out_t1 = arkhe_core::hash_blake3(b"tee-race-1-out");
        let in_t2 = arkhe_core::hash_blake3(b"tee-race-2-in");
        let out_t2 = arkhe_core::hash_blake3(b"tee-race-2-out");

        let root_t1 = match send_request(
            addr,
            &OmniNodeRequest::PreviewNextRoot {
                input_digest: in_t1,
                output_digest: out_t1,
            },
        )
        .await
        .expect("preview t1")
        {
            OmniNodeResponse::NextRoot { inference_root, .. } => inference_root,
            other => panic!("expected NextRoot, got {other:?}"),
        };
        let root_t2 = match send_request(
            addr,
            &OmniNodeRequest::PreviewNextRoot {
                input_digest: in_t2,
                output_digest: out_t2,
            },
        )
        .await
        .expect("preview t2")
        {
            OmniNodeResponse::NextRoot { inference_root, .. } => inference_root,
            other => panic!("expected NextRoot, got {other:?}"),
        };

        let req_t1 = OmniNodeRequest::RouteInference {
            session_id: "race-1".into(),
            input_digest: in_t1,
            output_digest: out_t1,
            proof: AttestationProof::Tee(TeeQuote {
                vendor: INTEL_TDX_VENDOR.into(),
                enclave_measurement: Digest32::ZERO,
                report_data: root_t1,
                raw_quote: b"VALID_TEST_TDX_QUOTE".to_vec(),
            }),
        };
        let req_t2 = OmniNodeRequest::RouteInference {
            session_id: "race-2".into(),
            input_digest: in_t2,
            output_digest: out_t2,
            proof: AttestationProof::Tee(TeeQuote {
                vendor: INTEL_TDX_VENDOR.into(),
                enclave_measurement: Digest32::ZERO,
                report_data: root_t2,
                raw_quote: b"VALID_TEST_TDX_QUOTE".to_vec(),
            }),
        };
        let (r1, r2) = tokio::join!(send_request(addr, &req_t1), send_request(addr, &req_t2));
        let r1 = r1.expect("race 1");
        let r2 = r2.expect("race 2");
        let routed_count = [&r1, &r2]
            .iter()
            .filter(|r| matches!(r, OmniNodeResponse::Routed { .. }))
            .count();
        let error_count = [&r1, &r2]
            .iter()
            .filter(|r| matches!(r, OmniNodeResponse::Error { .. }))
            .count();
        assert_eq!(routed_count, 1);
        assert_eq!(error_count, 1);
        assert_eq!(server.router_snapshot().await.1, total_requests + 1);

        let _ = tx.send(());
        server_task.await.expect("server join").expect("clean exit");
    }

    #[tokio::test]
    async fn serve_until_and_drop_shut_down_commit_actor_cleanly_without_leaking_tasks() {
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
        use std::time::Duration;

        // 1. Shutdown via serve_until stops the commit actor cleanly without hanging
        let dropped_serve = Arc::new(AtomicBool::new(false));
        let router_serve = SemanticInferenceRouter::with_backends(
            SlowTrackingTeeBackend {
                delay: Duration::from_millis(1),
                active: Arc::new(AtomicUsize::new(0)),
                peak: Arc::new(AtomicUsize::new(0)),
                on_drop: Some(Arc::clone(&dropped_serve)),
            },
            arkhe_spice::ZkmlVerifier::new(),
        );
        let server = OmniNodeServer::with_router(ChunkStorage::new(), 0, router_serve);
        let listener = server.bind_loopback().await.expect("bind loopback");
        let addr = listener.local_addr().expect("local addr");
        let (tx, rx) = oneshot::channel();
        let server_task = tokio::spawn({
            let server = server.clone();
            async move { server.serve_until(listener, rx).await }
        });

        let status = send_request(addr, &OmniNodeRequest::ChainStatus)
            .await
            .expect("status");
        assert!(matches!(
            status,
            OmniNodeResponse::ChainStatus { chain_len: 0, .. }
        ));

        let _ = tx.send(());
        tokio::time::timeout(Duration::from_secs(2), server_task)
            .await
            .expect("serve_until must exit promptly")
            .expect("server join")
            .expect("clean exit");

        // Commit actor task was already joined by serve_until
        assert!(
            server.actor.task_handle.lock().await.is_none(),
            "serve_until must join the commit actor task before returning"
        );
        // Snapshot remains readable wait-free after shutdown
        assert_eq!(server.router_snapshot().await.1, 0);
        // Dropping server releases remaining Arc<dyn TeeVerifierBackend> once connection EOF completes
        drop(server);
        let wait_serve = std::time::Instant::now();
        while !dropped_serve.load(Ordering::SeqCst) {
            assert!(
                wait_serve.elapsed() < Duration::from_secs(2),
                "commit actor or connection handler leaked SemanticInferenceRouter"
            );
            tokio::time::sleep(Duration::from_millis(5)).await;
        }

        // 2. Dropping OmniNodeServer without calling serve_until also stops the commit actor
        let dropped_standalone = Arc::new(AtomicBool::new(false));
        let router_standalone = SemanticInferenceRouter::with_backends(
            SlowTrackingTeeBackend {
                delay: Duration::from_millis(1),
                active: Arc::new(AtomicUsize::new(0)),
                peak: Arc::new(AtomicUsize::new(0)),
                on_drop: Some(Arc::clone(&dropped_standalone)),
            },
            arkhe_spice::ZkmlVerifier::new(),
        );
        let standalone = OmniNodeServer::with_router(ChunkStorage::new(), 0, router_standalone);
        assert_eq!(standalone.router_snapshot().await.1, 0);
        drop(standalone);

        let wait_start = std::time::Instant::now();
        while !dropped_standalone.load(Ordering::SeqCst) {
            assert!(
                wait_start.elapsed() < Duration::from_secs(2),
                "commit actor leaked after OmniNodeServer drop"
            );
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    }
}
