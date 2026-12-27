//! Geração de provas BN254 Groth16 RISC Zero 3.1.0 em segundo plano para atestações de
//! inferência (`AFiR`, Intel TDX e ZKML) no serviço `omninode`.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use arkhe_inference_router::{ProvenanceRoute, RoutedInferenceEnvelope, VerifiedProofArtifact};
pub use arkhe_zkvm_prover::RISC0_GROTH16_SELECTOR;
use arkhe_zkvm_prover::{
    guest_image_id, hash_blake3, hash_keccak256, AfirReceiptClaimInput, EmbeddedZkvmProver,
    GuestProvenanceRoute, InferenceClaimInput, ProofOutput, ProverConfig, ProverError,
};
use async_trait::async_trait;
use opentelemetry::KeyValue;
use tokio::sync::mpsc;
use tokio::task::JoinHandle;

/// Capacidade padrão da fila limitada O(1) do despachante zkVM de inferência.
pub const DEFAULT_PROVER_QUEUE_CAPACITY: usize = 64;

/// Erros de despacho assíncrono com fila limitada O(1) para provas zkVM.
#[derive(thiserror::Error, Debug)]
pub enum ProverDispatchError {
    #[error("fila limitada do despachante zkVM cheia (capacidade {capacity}); trabalho descartado por backpressure")]
    QueueFull { capacity: usize },
    #[error("canal do worker zkVM encerrado ou runtime Tokio indisponível")]
    ChannelClosed,
    #[error("entrada de prova zkVM inválida: {0}")]
    InvalidInput(String),
    #[error("falha no backend do provador zkVM: {0}")]
    BackendFailed(#[from] ProverError),
}

/// Instantâneo imutável dos contadores de despacho zkVM.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ProverDispatchMetricsSnapshot {
    pub enqueued: u64,
    pub proved: u64,
    pub dropped_backpressure: u64,
    pub failed: u64,
}

/// Contadores atômicos e OpenTelemetry do despachante zkVM de inferência.
#[derive(Default)]
pub struct ProverDispatchMetrics {
    enqueued: AtomicU64,
    proved: AtomicU64,
    dropped_backpressure: AtomicU64,
    failed: AtomicU64,
}

impl ProverDispatchMetrics {
    pub fn record_enqueued(&self) {
        self.enqueued.fetch_add(1, Ordering::Relaxed);
        opentelemetry::global::meter("arkhe.omninode")
            .u64_counter("omninode.zkvm.inference_proofs")
            .build()
            .add(1, &[KeyValue::new("outcome", "enqueued")]);
    }

    pub fn record_proved(&self) {
        self.proved.fetch_add(1, Ordering::Relaxed);
        opentelemetry::global::meter("arkhe.omninode")
            .u64_counter("omninode.zkvm.inference_proofs")
            .build()
            .add(1, &[KeyValue::new("outcome", "proved")]);
    }

    pub fn record_dropped_backpressure(&self) {
        self.dropped_backpressure.fetch_add(1, Ordering::Relaxed);
        opentelemetry::global::meter("arkhe.omninode")
            .u64_counter("omninode.zkvm.inference_proofs")
            .build()
            .add(1, &[KeyValue::new("outcome", "dropped_backpressure")]);
    }

    pub fn record_failed(&self) {
        self.failed.fetch_add(1, Ordering::Relaxed);
        opentelemetry::global::meter("arkhe.omninode")
            .u64_counter("omninode.zkvm.inference_proofs")
            .build()
            .add(1, &[KeyValue::new("outcome", "failed")]);
    }

    pub fn snapshot(&self) -> ProverDispatchMetricsSnapshot {
        ProverDispatchMetricsSnapshot {
            enqueued: self.enqueued.load(Ordering::Relaxed),
            proved: self.proved.load(Ordering::Relaxed),
            dropped_backpressure: self.dropped_backpressure.load(Ordering::Relaxed),
            failed: self.failed.load(Ordering::Relaxed),
        }
    }
}

/// Decodifica e valida fail-closed um endereço EVM hexadecimal de 20 bytes não zerado.
pub fn parse_non_zero_evm_address(raw: &str) -> Result<[u8; 20], ProverError> {
    let trimmed = raw.trim();
    let hex_str = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
        .unwrap_or(trimmed);
    let decoded = hex::decode(hex_str).map_err(|err| {
        ProverError::InvalidConfig(format!(
            "endereço de contrato verificador EVM inválido '{raw}': {err}"
        ))
    })?;
    let address: [u8; 20] = decoded.try_into().map_err(|_| {
        ProverError::InvalidConfig(format!(
            "endereço de contrato verificador EVM deve possuir exatamente 20 bytes: '{raw}'"
        ))
    })?;
    if address == [0u8; 20] {
        return Err(ProverError::InvalidConfig(
            "endereço de contrato verificador EVM não pode ser 0x0000000000000000000000000000000000000000"
                .into(),
        ));
    }
    Ok(address)
}

fn parse_opt_in_bool_env(var_name: &str) -> Result<Option<bool>, ProverError> {
    match std::env::var(var_name) {
        Ok(raw) => match raw.trim().to_ascii_lowercase().as_str() {
            "" => Ok(None),
            "1" | "true" | "yes" | "on" => Ok(Some(true)),
            "0" | "false" | "no" | "off" => Ok(Some(false)),
            other => Err(ProverError::InvalidConfig(format!(
                "{var_name} inválido: '{other}' (use true/false ou 1/0)"
            ))),
        },
        Err(std::env::VarError::NotPresent) => Ok(None),
        Err(std::env::VarError::NotUnicode(_)) => Err(ProverError::InvalidConfig(format!(
            "{var_name} contém UTF-8 inválido"
        ))),
    }
}

fn parse_optional_queue_capacity_env(var_name: &str) -> Result<Option<usize>, ProverError> {
    match std::env::var(var_name) {
        Ok(raw) => {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                return Ok(None);
            }
            let parsed = trimmed
                .parse::<usize>()
                .map_err(|_| ProverError::InvalidConfig(format!("{var_name} inválido: '{raw}'")))?;
            if parsed == 0 {
                return Err(ProverError::InvalidConfig(format!(
                    "{var_name} deve ser >= 1"
                )));
            }
            Ok(Some(parsed))
        }
        Err(std::env::VarError::NotPresent) => Ok(None),
        Err(std::env::VarError::NotUnicode(_)) => Err(ProverError::InvalidConfig(format!(
            "{var_name} contém UTF-8 inválido"
        ))),
    }
}

fn parse_inference_evm_target(
    raw_chain_id: Option<&str>,
    raw_contract: Option<&str>,
    prover_backend_configured: bool,
) -> Result<Option<(u64, [u8; 20])>, ProverError> {
    if raw_chain_id.is_none() && raw_contract.is_none() && !prover_backend_configured {
        return Ok(None);
    }

    let raw_chain_id = raw_chain_id.ok_or_else(|| {
        ProverError::InvalidConfig(
            "ARKHE_RISC0_CHAIN_ID (ou ARKHE_INFERENCE_EVM_CHAIN_ID) é obrigatório quando o provador RISC Zero está habilitado"
                .into(),
        )
    })?;
    let chain_id = raw_chain_id.trim().parse::<u64>().map_err(|_| {
        ProverError::InvalidConfig(format!("ARKHE_RISC0_CHAIN_ID inválido: '{raw_chain_id}'"))
    })?;
    if chain_id == 0 {
        return Err(ProverError::InvalidConfig(
            "ARKHE_RISC0_CHAIN_ID deve ser maior que zero".into(),
        ));
    }

    let raw_contract = raw_contract.ok_or_else(|| {
        ProverError::InvalidConfig(
            "ARKHE_RISC0_VERIFYING_CONTRACT (ou ARKHE_INFERENCE_ATTESTATION_CONTRACT) é obrigatório quando o provador RISC Zero está habilitado"
                .into(),
        )
    })?;
    let verifying_contract = parse_non_zero_evm_address(raw_contract)?;
    Ok(Some((chain_id, verifying_contract)))
}

/// Tamanho canônico da prova BN254 Groth16 bruta `(A, B, C)` em bytes.
pub const RISC0_RAW_GROTH16_PROOF_LEN: usize = 256;

/// Tamanho canônico do selo RISC Zero 3.1.0 aceito por `ArkheZkVerifier.sol`
/// (`0xe71e6620 || proof[256]`).
pub const RISC0_CANONICAL_SEAL_LEN: usize = 4 + RISC0_RAW_GROTH16_PROOF_LEN;

/// Valida fail-closed o selo canônico RISC Zero 3.1.0 de 260 bytes (`0xe71e6620 || proof[256]`).
pub fn validate_canonical_risc0_seal(proof_bytes: &[u8]) -> Result<&[u8], ProverError> {
    if proof_bytes.len() != RISC0_CANONICAL_SEAL_LEN {
        return Err(ProverError::ReceiptVerificationFailed(format!(
            "tamanho de selo RISC Zero inválido: esperado {} bytes, obtido {}",
            RISC0_CANONICAL_SEAL_LEN,
            proof_bytes.len()
        )));
    }
    if proof_bytes[..4] != RISC0_GROTH16_SELECTOR {
        return Err(ProverError::ReceiptVerificationFailed(format!(
            "seletor RISC Zero divergente: esperado 0x{}, obtido 0x{}",
            hex::encode(RISC0_GROTH16_SELECTOR),
            hex::encode(&proof_bytes[..4])
        )));
    }
    let raw_proof = &proof_bytes[4..];
    if raw_proof.iter().all(|&b| b == 0) {
        return Err(ProverError::ReceiptVerificationFailed(
            "selo Groth16 RISC Zero todo zerado é inválido".into(),
        ));
    }
    Ok(raw_proof)
}

/// Contrato unificado de backend de provas de inferência para o `omninode`,
/// emitindo selos canônicos RISC Zero 3.1.0 de 260 bytes (`0xe71e6620 || proof[256]`).
#[async_trait]
pub trait InferenceProofBackend: Send + Sync {
    /// Retorna o `image_id` determinístico do guest RISC Zero 3.1.0 (`programVKey` em `ArkheZkVerifier.sol`).
    fn image_id(&self) -> [u8; 32];

    /// Gera a prova BN254 Groth16 para uma reivindicação de inferência com selo canônico de 260 bytes.
    async fn prove_inference_claim(
        &self,
        input: InferenceClaimInput,
    ) -> Result<ProofOutput, ProverError>;
}

#[async_trait]
impl InferenceProofBackend for EmbeddedZkvmProver {
    fn image_id(&self) -> [u8; 32] {
        guest_image_id()
    }

    async fn prove_inference_claim(
        &self,
        input: InferenceClaimInput,
    ) -> Result<ProofOutput, ProverError> {
        let output = EmbeddedZkvmProver::prove_inference_claim(self, input).await?;
        validate_canonical_risc0_seal(&output.proof_bytes)?;
        Ok(output)
    }
}

/// Constrói um provador embutido RISC Zero configurado a partir de variáveis de ambiente.
pub fn prover_from_env() -> Result<EmbeddedZkvmProver, ProverError> {
    EmbeddedZkvmProver::new(ProverConfig::from_env()?)
}

/// Converte um [`RoutedInferenceEnvelope`] validado pelo `SemanticInferenceRouter`
/// em [`InferenceClaimInput`] para `arkhe-zkvm-prover`.
pub fn inference_claim_from_envelope(
    chain_id: u64,
    verifying_contract: [u8; 20],
    envelope: &RoutedInferenceEnvelope,
    model_weights_cid: &str,
) -> Result<InferenceClaimInput, ProverError> {
    if chain_id == 0 {
        return Err(ProverError::InvalidConfig(
            "chain_id não pode ser zero para atestação de inferência".into(),
        ));
    }
    if verifying_contract == [0u8; 20] {
        return Err(ProverError::InvalidConfig(
            "verifying_contract não pode ser o endereço zero".into(),
        ));
    }

    if model_weights_cid.is_empty() {
        return Err(ProverError::InvalidConfig(
            "model_weights_cid não pode ser vazio para atestação de inferência".into(),
        ));
    }

    let model_weights_cid_hash = hash_keccak256(model_weights_cid.as_bytes());
    let inference_root = *envelope.inference_root.as_bytes();

    match (&envelope.route, &envelope.proof) {
        (ProvenanceRoute::AfirDefault, VerifiedProofArtifact::Afir(receipt)) => {
            if receipt.model_weights_cid != model_weights_cid {
                return Err(ProverError::InvalidConfig(
                    "model_weights_cid informado diverge do recibo AFiR v2 assinado".into(),
                ));
            }
            let evidence = receipt.signature.sig_bytes.clone();
            let proof_digest = hash_blake3(&evidence);
            Ok(InferenceClaimInput {
                chain_id,
                verifying_contract,
                inference_root,
                model_weights_cid_hash,
                provenance_route: GuestProvenanceRoute::AfirDefault,
                proof_digest,
                measurement_digest: [0u8; 32],
                prover_pubkey: receipt.signer_public_key.key_bytes.clone(),
                signature_or_evidence: evidence,
                afir_receipt: Some(AfirReceiptClaimInput {
                    version: receipt.version,
                    session_id: receipt.session_id.clone(),
                    sequence_number: receipt.sequence_number,
                    timestamp: receipt.timestamp,
                    nonce: receipt.nonce,
                    model_weights_cid: receipt.model_weights_cid.clone(),
                    input_digest: *receipt.input_digest.as_bytes(),
                    output_digest: *receipt.output_digest.as_bytes(),
                }),
                tdx_collateral: None,
                zkml_input: None,
            })
        }
        (ProvenanceRoute::TeeAccelerated, VerifiedProofArtifact::Tee(_)) => {
            Err(ProverError::InvalidConfig(
                "rota TeeAccelerated exige cotação Intel TDX DCAP completa e colateral".into(),
            ))
        }
        (ProvenanceRoute::ZkmlCertified, VerifiedProofArtifact::Zkml(_))
        | (ProvenanceRoute::DualTeeZkml, VerifiedProofArtifact::DualTeeZkml { .. }) => {
            Err(ProverError::InvalidConfig(
                "rota ZKML exige chave de verificação fixada e compromisso vinculado à cadeia"
                    .into(),
            ))
        }
        _ => Err(ProverError::InvalidConfig(
            "combinação inválida ou não suportada de rota de proveniência e artefato".into(),
        )),
    }
}

/// Despachante assíncrono de provas RISC Zero 3.1.0 BN254 Groth16 para atestações de
/// inferência (`AFiR`, Intel TDX e ZKML) no serviço `omninode`, protegido por fila limitada
/// `tokio::sync::mpsc` com `try_send` O(1).
#[derive(Clone)]
pub struct InferenceProofDispatcher {
    backend: Arc<dyn InferenceProofBackend>,
    chain_id: u64,
    verifying_contract: [u8; 20],
    tx: mpsc::Sender<InferenceClaimInput>,
    pending_rx: Arc<Mutex<Option<mpsc::Receiver<InferenceClaimInput>>>>,
    capacity: usize,
    metrics: Arc<ProverDispatchMetrics>,
}

impl InferenceProofDispatcher {
    /// Cria um despachante validando fail-closed `chain_id` e `verifying_contract` não zerados,
    /// com capacidade padrão de fila (`DEFAULT_PROVER_QUEUE_CAPACITY`).
    pub fn new(
        backend: Arc<dyn InferenceProofBackend>,
        chain_id: u64,
        verifying_contract: [u8; 20],
    ) -> Result<Self, ProverError> {
        Self::new_with_capacity(
            backend,
            chain_id,
            verifying_contract,
            DEFAULT_PROVER_QUEUE_CAPACITY,
        )
    }

    /// Cria um despachante validando fail-closed `chain_id`, `verifying_contract` e `capacity >= 1`.
    pub fn new_with_capacity(
        backend: Arc<dyn InferenceProofBackend>,
        chain_id: u64,
        verifying_contract: [u8; 20],
        capacity: usize,
    ) -> Result<Self, ProverError> {
        if chain_id == 0 {
            return Err(ProverError::InvalidConfig(
                "chain_id não pode ser zero no InferenceProofDispatcher".into(),
            ));
        }
        if verifying_contract == [0u8; 20] {
            return Err(ProverError::InvalidConfig(
                "verifying_contract não pode ser o endereço zero no InferenceProofDispatcher"
                    .into(),
            ));
        }
        if capacity == 0 {
            return Err(ProverError::InvalidConfig(
                "capacidade da fila do InferenceProofDispatcher deve ser >= 1".into(),
            ));
        }
        let (tx, rx) = mpsc::channel(capacity);
        let dispatcher = Self {
            backend,
            chain_id,
            verifying_contract,
            tx,
            pending_rx: Arc::new(Mutex::new(Some(rx))),
            capacity,
            metrics: Arc::new(ProverDispatchMetrics::default()),
        };
        dispatcher.ensure_worker_started();
        Ok(dispatcher)
    }

    /// Cria um despachante respaldado diretamente por [`EmbeddedZkvmProver`].
    pub fn from_embedded_prover(
        prover: EmbeddedZkvmProver,
        chain_id: u64,
        verifying_contract: [u8; 20],
    ) -> Result<Self, ProverError> {
        Self::new(Arc::new(prover), chain_id, verifying_contract)
    }

    /// Inicializa um despachante RISC Zero a partir das variáveis de ambiente.
    pub fn from_env(chain_id: u64, verifying_contract: [u8; 20]) -> Result<Self, ProverError> {
        let prover = prover_from_env()?;
        Self::from_embedded_prover(prover, chain_id, verifying_contract)
    }

    /// Inicializa o despachante opcionalmente via variáveis de ambiente (`ARKHE_RISC0_*`).
    /// Retorna `Ok(None)` quando desabilitado; falha fechada se mal configurado.
    pub fn try_from_env() -> Result<Option<Self>, ProverError> {
        let enabled = parse_opt_in_bool_env("ARKHE_RISC0_INFERENCE_ENABLED")?;
        if enabled == Some(false) {
            return Ok(None);
        }
        let queue_capacity_env = parse_optional_queue_capacity_env("ARKHE_RISC0_QUEUE_CAPACITY")?;
        let raw_chain_id = std::env::var("ARKHE_RISC0_CHAIN_ID")
            .ok()
            .or_else(|| std::env::var("ARKHE_INFERENCE_EVM_CHAIN_ID").ok());
        let raw_contract = std::env::var("ARKHE_RISC0_VERIFYING_CONTRACT")
            .ok()
            .or_else(|| std::env::var("ARKHE_INFERENCE_ATTESTATION_CONTRACT").ok());
        let backend_configured = enabled == Some(true)
            || queue_capacity_env.is_some()
            || std::env::var_os("ARKHE_ZKVM_PROVER_BACKEND").is_some()
            || std::env::var_os("BONSAI_API_URL").is_some();

        let Some((chain_id, verifying_contract)) = parse_inference_evm_target(
            raw_chain_id.as_deref(),
            raw_contract.as_deref(),
            backend_configured,
        )?
        else {
            return Ok(None);
        };

        let capacity = queue_capacity_env.unwrap_or(DEFAULT_PROVER_QUEUE_CAPACITY);
        let prover = prover_from_env()?;
        Ok(Some(Self::new_with_capacity(
            Arc::new(prover),
            chain_id,
            verifying_contract,
            capacity,
        )?))
    }

    /// Retorna o `image_id` determinístico do guest RISC Zero 3.1.0 (`programVKey` on-chain).
    pub fn image_id(&self) -> [u8; 32] {
        self.backend.image_id()
    }

    /// Retorna o `chain_id` EVM fixado neste despachante.
    pub fn chain_id(&self) -> u64 {
        self.chain_id
    }

    /// Retorna o endereço do contrato verificador EVM fixado neste despachante.
    pub fn verifying_contract(&self) -> [u8; 20] {
        self.verifying_contract
    }

    /// Retorna a capacidade máxima configurada da fila limitada O(1).
    pub fn queue_capacity(&self) -> usize {
        self.capacity
    }

    /// Retorna um instantâneo dos contadores `enqueued`, `proved`, `dropped_backpressure` e `failed`.
    pub fn metrics_snapshot(&self) -> ProverDispatchMetricsSnapshot {
        self.metrics.snapshot()
    }

    fn ensure_worker_started(&self) -> bool {
        let Ok(handle) = tokio::runtime::Handle::try_current() else {
            return false;
        };
        let rx_opt = {
            let mut guard = self.pending_rx.lock().unwrap_or_else(|e| e.into_inner());
            guard.take()
        };
        if let Some(mut rx) = rx_opt {
            let backend = Arc::clone(&self.backend);
            let metrics = Arc::clone(&self.metrics);
            handle.spawn(async move {
                while let Some(input) = rx.recv().await {
                    let root_hex = hex::encode(input.inference_root);
                    match spawn_inference_claim_backend_task(Arc::clone(&backend), input).await {
                        Ok(Ok(output)) => {
                            let expected_image_id = backend.image_id();
                            if output.image_id != expected_image_id {
                                metrics.record_failed();
                                tracing::warn!(
                                    service = "omninode",
                                    inference_root = %root_hex,
                                    "image_id divergente na prova RISC Zero 3.1.0 de inferência"
                                );
                            } else {
                                metrics.record_proved();
                                tracing::info!(
                                    service = "omninode",
                                    inference_root = %root_hex,
                                    journal_digest = %hex::encode(output.journal_digest),
                                    "Prova RISC Zero 3.1.0 de inferência gerada com sucesso"
                                );
                            }
                        }
                        Ok(Err(err)) => {
                            metrics.record_failed();
                            tracing::warn!(
                                service = "omninode",
                                inference_root = %root_hex,
                                error = %err,
                                "Falha ao gerar prova RISC Zero 3.1.0 de inferência"
                            );
                        }
                        Err(join_err) => {
                            metrics.record_failed();
                            tracing::warn!(
                                service = "omninode",
                                inference_root = %root_hex,
                                error = %join_err,
                                "Tarefa de prova RISC Zero 3.1.0 de inferência abortada"
                            );
                        }
                    }
                }
            });
        }
        true
    }

    /// Enfileira uma atestação de inferência roteada em tempo O(1) via `try_send`, sem bloquear o hot path.
    pub fn try_enqueue_routed_inference(
        &self,
        envelope: &RoutedInferenceEnvelope,
        model_weights_cid: &str,
    ) -> Result<(), ProverDispatchError> {
        let input = inference_claim_from_envelope(
            self.chain_id,
            self.verifying_contract,
            envelope,
            model_weights_cid,
        )?;
        self.ensure_worker_started();
        match self.tx.try_send(input) {
            Ok(()) => {
                self.metrics.record_enqueued();
                tracing::debug!(
                    service = "omninode",
                    session_id = %envelope.session_id,
                    inference_root = %envelope.inference_root.to_hex(),
                    queue_capacity = self.capacity,
                    "Atestação de inferência enfileirada para prova RISC Zero"
                );
                Ok(())
            }
            Err(mpsc::error::TrySendError::Full(_)) => {
                self.metrics.record_dropped_backpressure();
                tracing::warn!(
                    service = "omninode",
                    session_id = %envelope.session_id,
                    inference_root = %envelope.inference_root.to_hex(),
                    queue_capacity = self.capacity,
                    "Fila limitada do provador RISC Zero cheia; inferência descartada por backpressure"
                );
                Err(ProverDispatchError::QueueFull {
                    capacity: self.capacity,
                })
            }
            Err(mpsc::error::TrySendError::Closed(_)) => Err(ProverDispatchError::ChannelClosed),
        }
    }

    /// Submete e aguarda a prova RISC Zero BN254 Groth16 da atestação de inferência,
    /// validando fail-closed o selo canônico de 260 bytes e o `image_id`.
    pub async fn prove_routed_inference(
        &self,
        envelope: &RoutedInferenceEnvelope,
        model_weights_cid: &str,
    ) -> Result<ProofOutput, ProverError> {
        let input = inference_claim_from_envelope(
            self.chain_id,
            self.verifying_contract,
            envelope,
            model_weights_cid,
        )?;
        let output = self.backend.prove_inference_claim(input).await?;
        validate_canonical_risc0_seal(&output.proof_bytes)?;
        let expected_image_id = self.backend.image_id();
        if output.image_id != expected_image_id {
            return Err(ProverError::ReceiptVerificationFailed(format!(
                "image_id divergente: esperado 0x{}, obtido 0x{}",
                hex::encode(expected_image_id),
                hex::encode(output.image_id)
            )));
        }
        Ok(output)
    }

    /// Inicia tarefa Tokio em segundo plano para provar uma atestação de inferência roteada.
    pub fn spawn_routed_inference_proof(
        &self,
        envelope: &RoutedInferenceEnvelope,
        model_weights_cid: &str,
    ) -> Result<JoinHandle<Result<ProofOutput, ProverError>>, ProverError> {
        let input = inference_claim_from_envelope(
            self.chain_id,
            self.verifying_contract,
            envelope,
            model_weights_cid,
        )?;
        Ok(spawn_inference_claim_backend_task(
            Arc::clone(&self.backend),
            input,
        ))
    }
}

/// Inicia tarefa Tokio em segundo plano para provar uma reivindicação de inferência via `EmbeddedZkvmProver`.
pub fn spawn_inference_claim_proof_task(
    prover: EmbeddedZkvmProver,
    input: InferenceClaimInput,
) -> JoinHandle<Result<ProofOutput, ProverError>> {
    spawn_inference_claim_backend_task(Arc::new(prover), input)
}

/// Inicia tarefa Tokio em segundo plano para provar um [`InferenceClaimInput`] por meio
/// de qualquer implementação de [`InferenceProofBackend`], validando fail-closed o selo de 260 bytes.
pub fn spawn_inference_claim_backend_task(
    backend: Arc<dyn InferenceProofBackend>,
    input: InferenceClaimInput,
) -> JoinHandle<Result<ProofOutput, ProverError>> {
    tokio::spawn(async move {
        let output = backend.prove_inference_claim(input).await?;
        validate_canonical_risc0_seal(&output.proof_bytes)?;
        Ok(output)
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use arkhe_afir::AfirSigner;
    use arkhe_crypto::MlDsa65KeyPair;
    use arkhe_zkvm_prover::{
        encode_canonical_risc0_seal, sha256_bytes, GuestRequest, InferencePublicValues,
        INFERENCE_CLAIM_WORKLOAD_ID, PINNED_GUEST_IMAGE_ID, ZKVM_JOURNAL_ABI_VERSION,
    };

    /// Backend de teste respaldado pelo `EmbeddedZkvmProver::preflight` real: executa a
    /// verificação determinística completa do guest (`arkhe-zkvm-guest`) sobre `input` e
    /// compromete o journal ABI real (320 bytes), rejeitando qualquer assinatura ou hash inválido.
    struct PreflightBackedRisc0Backend {
        prover: EmbeddedZkvmProver,
        selector: [u8; 4],
    }

    impl PreflightBackedRisc0Backend {
        fn new(selector: [u8; 4]) -> Self {
            Self {
                prover: EmbeddedZkvmProver::new(ProverConfig::local()).expect("local prover"),
                selector,
            }
        }
    }

    #[async_trait]
    impl InferenceProofBackend for PreflightBackedRisc0Backend {
        fn image_id(&self) -> [u8; 32] {
            PINNED_GUEST_IMAGE_ID
        }

        async fn prove_inference_claim(
            &self,
            input: InferenceClaimInput,
        ) -> Result<ProofOutput, ProverError> {
            let public_values = self
                .prover
                .preflight(&GuestRequest::InferenceClaim(input))?;
            let raw_seal = vec![0x77u8; RISC0_RAW_GROTH16_PROOF_LEN];
            let proof_bytes = encode_canonical_risc0_seal(self.selector, &raw_seal);
            let journal_digest = sha256_bytes(&public_values);
            Ok(ProofOutput {
                image_id: self.image_id(),
                public_values,
                proof_bytes,
                raw_seal,
                journal_digest,
            })
        }
    }

    fn sample_routed_inference_envelope() -> RoutedInferenceEnvelope {
        let signer = AfirSigner::new(MlDsa65KeyPair::generate());
        let in_d = arkhe_core::hash_blake3(b"prompt");
        let out_d = arkhe_core::hash_blake3(b"completion");
        let root = arkhe_core::hash_blake3(b"root");
        let receipt = signer
            .issue_receipt(
                "sess-risc0",
                1,
                1_770_000_000,
                [0x44u8; 16],
                "bafk2-llama3",
                in_d,
                out_d,
                root,
            )
            .expect("receipt");

        RoutedInferenceEnvelope {
            route: ProvenanceRoute::AfirDefault,
            session_id: "sess-risc0".to_string(),
            inference_root: root,
            proof: VerifiedProofArtifact::Afir(receipt),
        }
    }

    #[test]
    fn omninode_afir_receipt_passes_zkvm_preflight_and_matches_evm_keccak_cid() {
        let model_weights_cid = "bafk2-llama3";
        let chain_id = 31_337u64;
        let verifying_contract = [0x77u8; 20];
        let envelope = sample_routed_inference_envelope();

        let input = inference_claim_from_envelope(
            chain_id,
            verifying_contract,
            &envelope,
            model_weights_cid,
        )
        .expect("inference_claim_from_envelope deve construir entrada AFiR v2 válida");

        let prover = EmbeddedZkvmProver::new(ProverConfig::local()).expect("prover");
        let journal = prover
            .preflight(&GuestRequest::InferenceClaim(input.clone()))
            .expect("AfirReceipt real emitido por AfirSigner::issue_receipt deve passar no preflight do guest zkVM");

        assert_eq!(journal.len(), InferencePublicValues::ABI_ENCODED_LEN);
        let pv = InferencePublicValues::abi_decode(&journal)
            .expect("journal ABI emitido pelo guest deve decodificar com paridade EVM");

        let expected_keccak_cid = hash_keccak256(model_weights_cid.as_bytes());
        let blake3_cid = hash_blake3(model_weights_cid.as_bytes());
        assert_eq!(pv.header.workload_id, INFERENCE_CLAIM_WORKLOAD_ID);
        assert_eq!(pv.header.abi_version, ZKVM_JOURNAL_ABI_VERSION);
        assert_eq!(pv.chain_id, chain_id);
        assert_eq!(pv.verifying_contract, verifying_contract);
        assert_eq!(pv.inference_root, *envelope.inference_root.as_bytes());
        assert_eq!(pv.model_weights_cid_hash, expected_keccak_cid);
        assert_ne!(pv.model_weights_cid_hash, blake3_cid);
        assert_eq!(pv.provenance_route, GuestProvenanceRoute::AfirDefault);

        // Regressão fail-closed: substituir model_weights_cid_hash por BLAKE3 deve falhar no preflight.
        let mut blake3_input = input.clone();
        blake3_input.model_weights_cid_hash = blake3_cid;
        let err = prover
            .preflight(&GuestRequest::InferenceClaim(blake3_input))
            .expect_err("hash BLAKE3 divergente de keccak256 deve ser rejeitado fail-closed");
        assert!(matches!(err, ProverError::PreflightFailed(_)));

        // Regressão fail-closed: adulterar a assinatura ML-DSA-65 deve falhar no preflight.
        let mut tampered_sig = input;
        tampered_sig.signature_or_evidence[0] ^= 0xff;
        tampered_sig.proof_digest = hash_blake3(&tampered_sig.signature_or_evidence);
        let err = prover
            .preflight(&GuestRequest::InferenceClaim(tampered_sig))
            .expect_err("assinatura ML-DSA-65 adulterada deve ser rejeitada fail-closed");
        assert!(matches!(err, ProverError::PreflightFailed(_)));
    }

    #[tokio::test]
    async fn inference_proof_dispatcher_emits_risc0_selector() {
        let backend: Arc<dyn InferenceProofBackend> =
            Arc::new(PreflightBackedRisc0Backend::new(RISC0_GROTH16_SELECTOR));
        let dispatcher =
            InferenceProofDispatcher::new(backend, 31_337, [0x77u8; 20]).expect("dispatcher");
        assert_eq!(dispatcher.image_id(), PINNED_GUEST_IMAGE_ID);
        assert_eq!(dispatcher.chain_id(), 31_337);
        assert_eq!(dispatcher.verifying_contract(), [0x77u8; 20]);

        let envelope = sample_routed_inference_envelope();
        let proof = dispatcher
            .spawn_routed_inference_proof(&envelope, "bafk2-llama3")
            .expect("spawn")
            .await
            .expect("join")
            .expect("prova RISC Zero canônica de 260 bytes deve passar");

        assert_eq!(proof.proof_bytes.len(), RISC0_CANONICAL_SEAL_LEN);
        assert_eq!(&proof.proof_bytes[..4], &[0xe7, 0x1e, 0x66, 0x20]);
        assert_eq!(&proof.proof_bytes[..4], &RISC0_GROTH16_SELECTOR);
        assert_eq!(proof.image_id, PINNED_GUEST_IMAGE_ID);

        let pv = InferencePublicValues::abi_decode(&proof.public_values)
            .expect("public_values do despachante deve ser um journal ABI válido");
        assert_eq!(
            pv.model_weights_cid_hash,
            hash_keccak256(b"bafk2-llama3"),
            "journal ABI emitido deve usar keccak256(bytes(model_weights_cid))"
        );

        // Verifica alinhamento direto contra contracts/p2p/ArkheZkVerifier.sol.
        let verifier_sol = std::fs::read_to_string(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../../contracts/p2p/ArkheZkVerifier.sol"
        ))
        .expect("contracts/p2p/ArkheZkVerifier.sol deve existir no repositório");
        assert!(
            verifier_sol.contains("0xe71e6620"),
            "ArkheZkVerifier.sol deve fixar o seletor RISC Zero 3.1.0 0xe71e6620"
        );
    }

    #[tokio::test]
    async fn rejects_legacy_sp1_selector_zero_seal_and_zero_contract_fail_closed() {
        let envelope = sample_routed_inference_envelope();

        // Endereço de contrato zerado deve ser rejeitado fail-closed.
        let valid_backend: Arc<dyn InferenceProofBackend> =
            Arc::new(PreflightBackedRisc0Backend::new(RISC0_GROTH16_SELECTOR));
        assert!(
            InferenceProofDispatcher::new(Arc::clone(&valid_backend), 31_337, [0u8; 20]).is_err()
        );
        assert!(InferenceProofDispatcher::new(valid_backend, 0, [0x77u8; 20]).is_err());

        // Seletor legado SP1 v5 (`0xa4594c59`) deve ser rejeitado fail-closed.
        let legacy_backend: Arc<dyn InferenceProofBackend> =
            Arc::new(PreflightBackedRisc0Backend::new([0xa4, 0x59, 0x4c, 0x59]));
        let dispatcher = InferenceProofDispatcher::new(legacy_backend, 31_337, [0x77u8; 20])
            .expect("dispatcher");
        let err = dispatcher
            .prove_routed_inference(&envelope, "bafk2-llama3")
            .await
            .expect_err("seletor SP1 legado deve ser rejeitado");
        assert!(matches!(err, ProverError::ReceiptVerificationFailed(_)));

        // Selo todo zerado e selo truncado devem ser rejeitados fail-closed.
        let zero_seal = encode_canonical_risc0_seal(
            RISC0_GROTH16_SELECTOR,
            &[0u8; RISC0_RAW_GROTH16_PROOF_LEN],
        );
        assert!(validate_canonical_risc0_seal(&zero_seal).is_err());
        assert!(validate_canonical_risc0_seal(&[0x55u8; RISC0_RAW_GROTH16_PROOF_LEN]).is_err());
    }
}
