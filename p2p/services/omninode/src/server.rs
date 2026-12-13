use std::net::SocketAddr;
use std::sync::Arc;

use arkhe_core::Digest32;
use arkhe_inference_router::{AttestationProof, RoutedInferenceEnvelope, SemanticInferenceRouter};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;

use crate::health::OmniNodeHealthMonitor;
use crate::storage::ChunkStorage;

/// Limite máximo de bytes por requisição JSON-line recebida via TCP.
const MAX_REQUEST_BYTES: usize = 4 * 1024 * 1024;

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
    router: Arc<SemanticInferenceRouter>,
}

impl OmniNodeServer {
    /// Initializes the OmniNode server with an empty (fail-closed) gateway trust policy.
    pub fn new(storage: ChunkStorage, port: u16) -> Self {
        Self::with_router(storage, port, SemanticInferenceRouter::new())
    }

    pub fn with_router(storage: ChunkStorage, port: u16, router: SemanticInferenceRouter) -> Self {
        Self {
            node_id: format!("omninode-{port}"),
            storage,
            port,
            router: Arc::new(router),
        }
    }

    pub async fn router_snapshot(&self) -> (Digest32, usize) {
        self.router.chain_snapshot()
    }

    /// Verifica se o roteador de inferência semântica responde sem bloqueio indefinido.
    pub async fn is_router_healthy(&self) -> bool {
        let _ = self.router.chain_snapshot();
        true
    }

    pub async fn handle_request(&self, request: OmniNodeRequest) -> OmniNodeResponse {
        match request {
            OmniNodeRequest::PreviewNextRoot {
                input_digest,
                output_digest,
            } => {
                let (inference_root, chain_len) = self
                    .router
                    .preview_next_root_with_len(input_digest, output_digest);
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
            } => match self
                .router
                .route_inference_async(&session_id, input_digest, output_digest, proof)
                .await
            {
                Ok(envelope) => OmniNodeResponse::Routed { envelope },
                Err(err) => OmniNodeResponse::Error {
                    message: err.to_string(),
                },
            },
            OmniNodeRequest::ChainStatus => {
                let (inference_root, chain_len) = self.router.chain_snapshot();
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

    fn make_verified_tdx_attestation(
        quote: &TeeQuote,
        expected_inference_root: &Digest32,
    ) -> arkhe_spice::VerifiedTeeAttestation {
        arkhe_spice::VerifiedTeeAttestation {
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
        }
    }

    struct GatedTeeBackend {
        started: Arc<tokio::sync::Notify>,
        release: Arc<tokio::sync::Notify>,
    }

    #[async_trait::async_trait]
    impl arkhe_spice::TeeVerifierBackend for GatedTeeBackend {
        fn verify_quote(
            &self,
            quote: &TeeQuote,
            expected_inference_root: &Digest32,
        ) -> Result<arkhe_spice::VerifiedTeeAttestation, arkhe_spice::TeeVerificationError>
        {
            Ok(make_verified_tdx_attestation(
                quote,
                expected_inference_root,
            ))
        }

        async fn verify_quote_async(
            &self,
            quote: &TeeQuote,
            expected_inference_root: &Digest32,
        ) -> Result<arkhe_spice::VerifiedTeeAttestation, arkhe_spice::TeeVerificationError>
        {
            self.started.notify_one();
            self.release.notified().await;
            Ok(make_verified_tdx_attestation(
                quote,
                expected_inference_root,
            ))
        }
    }

    struct DelayedZkmlBackend {
        delay: std::time::Duration,
    }

    impl arkhe_spice::ZkmlBackend for DelayedZkmlBackend {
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
            Ok(make_verified_tdx_attestation(
                quote,
                expected_inference_root,
            ))
        }

        async fn verify_quote_async(
            &self,
            quote: &TeeQuote,
            expected_inference_root: &Digest32,
        ) -> Result<arkhe_spice::VerifiedTeeAttestation, arkhe_spice::TeeVerificationError>
        {
            self.barrier.wait().await;
            Ok(make_verified_tdx_attestation(
                quote,
                expected_inference_root,
            ))
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn tcp_status_and_preview_complete_while_slow_tee_verification_is_in_flight() {
        let started = Arc::new(tokio::sync::Notify::new());
        let release = Arc::new(tokio::sync::Notify::new());
        let router = SemanticInferenceRouter::with_backends(
            GatedTeeBackend {
                started: Arc::clone(&started),
                release: Arc::clone(&release),
            },
            arkhe_spice::ZkmlVerifier::new(),
        );
        let server = OmniNodeServer::with_router(ChunkStorage::new(), 0, router);
        let listener = server.bind_loopback().await.expect("bind loopback");
        let addr = listener.local_addr().expect("local addr");

        let (tx, rx) = oneshot::channel();
        let server_task = tokio::spawn({
            let server = server.clone();
            async move { server.serve_until(listener, rx).await }
        });

        let in_d = arkhe_core::hash_blake3(b"slow-tee-in");
        let out_d = arkhe_core::hash_blake3(b"slow-tee-out");
        let candidate_root = match send_request(
            addr,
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

        let quote = TeeQuote {
            vendor: INTEL_TDX_VENDOR.to_string(),
            enclave_measurement: Digest32::ZERO,
            report_data: candidate_root,
            raw_quote: b"VALID_SLOW_TDX_QUOTE".to_vec(),
        };

        // Inicia verificação TEE lenta em segundo plano; ela permanecerá bloqueada até `release`.
        let slow_route = tokio::spawn(async move {
            send_request(
                addr,
                &OmniNodeRequest::RouteInference {
                    session_id: "sess-slow-tee".to_string(),
                    input_digest: in_d,
                    output_digest: out_d,
                    proof: AttestationProof::Tee(quote),
                },
            )
            .await
        });

        started.notified().await;

        // Enquanto a verificação TEE ainda está em andamento, ChainStatus e PreviewNextRoot
        // devem responder imediatamente via trava compartilhada de leitura.
        let status = tokio::time::timeout(
            std::time::Duration::from_millis(200),
            send_request(addr, &OmniNodeRequest::ChainStatus),
        )
        .await
        .expect("ChainStatus não pode bloquear durante verificação TEE lenta")
        .expect("chain status io");
        assert!(matches!(
            status,
            OmniNodeResponse::ChainStatus { chain_len: 0, .. }
        ));

        let preview = tokio::time::timeout(
            std::time::Duration::from_millis(200),
            send_request(
                addr,
                &OmniNodeRequest::PreviewNextRoot {
                    input_digest: in_d,
                    output_digest: out_d,
                },
            ),
        )
        .await
        .expect("PreviewNextRoot não pode bloquear durante verificação TEE lenta")
        .expect("preview io");
        assert!(matches!(
            preview,
            OmniNodeResponse::NextRoot {
                inference_root,
                chain_len: 0,
            } if inference_root == candidate_root
        ));

        // Libera a verificação TEE e confirma que a requisição conclui e avança a cadeia.
        release.notify_one();
        let routed = slow_route
            .await
            .expect("slow route join")
            .expect("slow route io");
        assert!(matches!(
            routed,
            OmniNodeResponse::Routed { envelope }
                if envelope.route == ProvenanceRoute::TeeAccelerated
                    && envelope.inference_root == candidate_root
        ));

        let final_status = send_request(addr, &OmniNodeRequest::ChainStatus)
            .await
            .expect("final status");
        assert!(matches!(
            final_status,
            OmniNodeResponse::ChainStatus {
                inference_root,
                chain_len: 1,
            } if inference_root == candidate_root
        ));

        let _ = tx.send(());
        server_task.await.expect("server join").expect("clean exit");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn tcp_parallel_zkml_requests_complete_in_parallel_not_serially() {
        let delay = std::time::Duration::from_millis(60);
        let n = 6usize;
        let router = SemanticInferenceRouter::with_verifiers(
            arkhe_spice::TeeQuoteVerifier::strict_default(),
            arkhe_spice::ZkmlVerifier::with_backend(DelayedZkmlBackend { delay }),
        );
        let server = OmniNodeServer::with_router(ChunkStorage::new(), 0, router);
        let listener = server.bind_loopback().await.expect("bind loopback");
        let addr = listener.local_addr().expect("local addr");

        let (tx, rx) = oneshot::channel();
        let server_task = tokio::spawn({
            let server = server.clone();
            async move { server.serve_until(listener, rx).await }
        });

        let start = std::time::Instant::now();
        let mut handles = Vec::with_capacity(n);
        for i in 0..n {
            handles.push(tokio::spawn(async move {
                let in_d = arkhe_core::hash_blake3(format!("tcp-zk-in-{i}").as_bytes());
                let out_d = arkhe_core::hash_blake3(format!("tcp-zk-out-{i}").as_bytes());
                let proof = arkhe_spice::ZkmlProof {
                    proof_system: arkhe_spice::HALO2_PROOF_SYSTEM.into(),
                    model_commitment: arkhe_core::hash_blake3(b"tcp-zk-model"),
                    proof_bytes: vec![0x10, 0x20, 0x30],
                };
                send_request(
                    addr,
                    &OmniNodeRequest::RouteInference {
                        session_id: format!("sess-tcp-zk-{i}"),
                        input_digest: in_d,
                        output_digest: out_d,
                        proof: AttestationProof::Zkml(proof),
                    },
                )
                .await
            }));
        }

        for h in handles {
            let resp = h.await.expect("join").expect("tcp route");
            assert!(matches!(resp, OmniNodeResponse::Routed { .. }));
        }
        let elapsed = start.elapsed();

        let status = send_request(addr, &OmniNodeRequest::ChainStatus)
            .await
            .expect("chain status");
        assert!(matches!(
            status,
            OmniNodeResponse::ChainStatus { chain_len, .. } if chain_len == n
        ));
        assert!(
            elapsed < std::time::Duration::from_millis(240),
            "esperava execução TCP paralela (~1x), mas levou {elapsed:?}"
        );

        let _ = tx.send(());
        server_task.await.expect("server join").expect("clean exit");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn tcp_concurrent_root_bound_tee_race_commits_only_once() {
        let barrier = Arc::new(tokio::sync::Barrier::new(2));
        let router = SemanticInferenceRouter::with_backends(
            BarrierTeeBackend { barrier },
            arkhe_spice::ZkmlVerifier::new(),
        );
        let server = OmniNodeServer::with_router(ChunkStorage::new(), 0, router);
        let listener = server.bind_loopback().await.expect("bind loopback");
        let addr = listener.local_addr().expect("local addr");

        let (tx, rx) = oneshot::channel();
        let server_task = tokio::spawn({
            let server = server.clone();
            async move { server.serve_until(listener, rx).await }
        });

        let in_a = arkhe_core::hash_blake3(b"tcp-race-a-in");
        let out_a = arkhe_core::hash_blake3(b"tcp-race-a-out");
        let root_a = match send_request(
            addr,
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

        let in_b = arkhe_core::hash_blake3(b"tcp-race-b-in");
        let out_b = arkhe_core::hash_blake3(b"tcp-race-b-out");
        let root_b = match send_request(
            addr,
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

        let quote_a = TeeQuote {
            vendor: INTEL_TDX_VENDOR.to_string(),
            enclave_measurement: Digest32::ZERO,
            report_data: root_a,
            raw_quote: b"RACE_QUOTE_A".to_vec(),
        };
        let quote_b = TeeQuote {
            vendor: INTEL_TDX_VENDOR.to_string(),
            enclave_measurement: Digest32::ZERO,
            report_data: root_b,
            raw_quote: b"RACE_QUOTE_B".to_vec(),
        };

        let req_a = OmniNodeRequest::RouteInference {
            session_id: "sess-tcp-race-a".to_string(),
            input_digest: in_a,
            output_digest: out_a,
            proof: AttestationProof::Tee(quote_a),
        };
        let req_b = OmniNodeRequest::RouteInference {
            session_id: "sess-tcp-race-b".to_string(),
            input_digest: in_b,
            output_digest: out_b,
            proof: AttestationProof::Tee(quote_b),
        };

        let (resp_a, resp_b) = tokio::join!(send_request(addr, &req_a), send_request(addr, &req_b));

        let (ok_env, err_msg) = match (resp_a.expect("io a"), resp_b.expect("io b")) {
            (OmniNodeResponse::Routed { envelope }, OmniNodeResponse::Error { message })
            | (OmniNodeResponse::Error { message }, OmniNodeResponse::Routed { envelope }) => {
                (envelope, message)
            }
            other => {
                panic!("esperava 1 Routed e 1 Error por cabeça desatualizada, recebeu {other:?}")
            }
        };

        assert!(
            err_msg.contains("desatualizada"),
            "mensagem de erro deve indicar cabeça desatualizada, recebeu: {err_msg}"
        );

        let status = send_request(addr, &OmniNodeRequest::ChainStatus)
            .await
            .expect("final status");
        assert!(matches!(
            status,
            OmniNodeResponse::ChainStatus {
                inference_root,
                chain_len: 1,
            } if inference_root == ok_env.inference_root
        ));

        let _ = tx.send(());
        server_task.await.expect("server join").expect("clean exit");
    }
}
