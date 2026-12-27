//! Geração de provas BN254 Groth16 RISC Zero 3.1.0 em segundo plano para ratificação de
//! quórum BFT OpenCLAW no serviço `governance-sidecar`.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use arkhe_openclaw::{QuorumCertificate, ValidatorSet};
pub use arkhe_zkvm_prover::RISC0_GROTH16_SELECTOR;
use arkhe_zkvm_prover::{
    guest_image_id, BftQuorumInput, EmbeddedZkvmProver, GuestBftVote, GuestQuorumCertificate,
    GuestValidatorSet, ProofOutput, ProverConfig, ProverError,
};
use async_trait::async_trait;
use opentelemetry::KeyValue;
use tokio::sync::mpsc;
use tokio::task::JoinHandle;

/// Capacidade padrão da fila limitada O(1) do despachante zkVM BFT.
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

/// Contadores atômicos e OpenTelemetry do despachante zkVM BFT.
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
        opentelemetry::global::meter("arkhe.governance.sidecar")
            .u64_counter("governance.sidecar.zkvm.bft_proofs")
            .build()
            .add(1, &[KeyValue::new("outcome", "enqueued")]);
    }

    pub fn record_proved(&self) {
        self.proved.fetch_add(1, Ordering::Relaxed);
        opentelemetry::global::meter("arkhe.governance.sidecar")
            .u64_counter("governance.sidecar.zkvm.bft_proofs")
            .build()
            .add(1, &[KeyValue::new("outcome", "proved")]);
    }

    pub fn record_dropped_backpressure(&self) {
        self.dropped_backpressure.fetch_add(1, Ordering::Relaxed);
        opentelemetry::global::meter("arkhe.governance.sidecar")
            .u64_counter("governance.sidecar.zkvm.bft_proofs")
            .build()
            .add(1, &[KeyValue::new("outcome", "dropped_backpressure")]);
    }

    pub fn record_failed(&self) {
        self.failed.fetch_add(1, Ordering::Relaxed);
        opentelemetry::global::meter("arkhe.governance.sidecar")
            .u64_counter("governance.sidecar.zkvm.bft_proofs")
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

/// Decodifica e valida fail-closed um endereço EVM hexadecimal de 20 bytes não zerado.
pub fn parse_non_zero_evm_address(raw: &str) -> Result<[u8; 20], ProverError> {
    let trimmed = raw.trim();
    let hex_str = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
        .unwrap_or(trimmed);
    let decoded = hex::decode(hex_str).map_err(|err| {
        ProverError::InvalidConfig(format!(
            "endereço de contrato de governança EVM inválido '{raw}': {err}"
        ))
    })?;
    let address: [u8; 20] = decoded.try_into().map_err(|_| {
        ProverError::InvalidConfig(format!(
            "endereço de contrato de governança EVM deve possuir exatamente 20 bytes: '{raw}'"
        ))
    })?;
    if address == [0u8; 20] {
        return Err(ProverError::InvalidConfig(
            "endereço de contrato de governança EVM não pode ser 0x0000000000000000000000000000000000000000"
                .into(),
        ));
    }
    Ok(address)
}

/// Resolve e valida fail-closed `(evm_chain_id, governance_contract)` a partir de valores opcionais
/// de configuração. Retorna `Ok(None)` somente quando o provador RISC Zero não foi configurado.
fn parse_governance_evm_target(
    raw_chain_id: Option<&str>,
    raw_contract: Option<&str>,
    prover_backend_configured: bool,
) -> Result<Option<(u64, [u8; 20])>, ProverError> {
    if raw_chain_id.is_none() && raw_contract.is_none() && !prover_backend_configured {
        return Ok(None);
    }

    let raw_chain_id = raw_chain_id.ok_or_else(|| {
        ProverError::InvalidConfig(
            "ARKHE_GOVERNANCE_EVM_CHAIN_ID é obrigatório quando o provador RISC Zero está habilitado"
                .into(),
        )
    })?;
    let evm_chain_id = raw_chain_id.trim().parse::<u64>().map_err(|_| {
        ProverError::InvalidConfig(format!(
            "ARKHE_GOVERNANCE_EVM_CHAIN_ID inválido: '{raw_chain_id}'"
        ))
    })?;
    if evm_chain_id == 0 {
        return Err(ProverError::InvalidConfig(
            "ARKHE_GOVERNANCE_EVM_CHAIN_ID deve ser maior que zero".into(),
        ));
    }

    let raw_contract = raw_contract.ok_or_else(|| {
        ProverError::InvalidConfig(
            "ARKHE_GOVERNANCE_CONTRACT é obrigatório quando o provador RISC Zero está habilitado"
                .into(),
        )
    })?;
    let governance_contract = parse_non_zero_evm_address(raw_contract)?;

    Ok(Some((evm_chain_id, governance_contract)))
}

/// Contrato unificado de backend de provas de quórum BFT para o `governance-sidecar`,
/// emitindo selos canônicos RISC Zero 3.1.0 de 260 bytes (`0xe71e6620 || proof[256]`).
#[async_trait]
pub trait BftQuorumProofBackend: Send + Sync {
    /// Retorna o `image_id` determinístico do guest RISC Zero 3.1.0 (`programVKey` em `ArkheZkVerifier.sol`).
    fn image_id(&self) -> [u8; 32];

    /// Gera a prova BN254 Groth16 para um certificado de quórum BFT com selo canônico de 260 bytes.
    async fn prove_bft_quorum(&self, input: BftQuorumInput) -> Result<ProofOutput, ProverError>;
}

#[async_trait]
impl BftQuorumProofBackend for EmbeddedZkvmProver {
    fn image_id(&self) -> [u8; 32] {
        guest_image_id()
    }

    async fn prove_bft_quorum(&self, input: BftQuorumInput) -> Result<ProofOutput, ProverError> {
        let output = EmbeddedZkvmProver::prove_bft_quorum(self, input).await?;
        validate_canonical_risc0_seal(&output.proof_bytes)?;
        Ok(output)
    }
}

/// Constrói um provador embutido RISC Zero configurado a partir de variáveis de ambiente.
pub fn prover_from_env() -> Result<EmbeddedZkvmProver, ProverError> {
    EmbeddedZkvmProver::new(ProverConfig::from_env()?)
}

/// Constrói um [`BftQuorumInput`] para `arkhe-zkvm-prover` a partir de um [`ValidatorSet`]
/// e de um [`QuorumCertificate`] do `arkhe-openclaw`.
pub fn bft_quorum_from_openclaw(
    evm_chain_id: u64,
    governance_contract: [u8; 20],
    validator_set: &ValidatorSet,
    certificate: &QuorumCertificate,
) -> Result<BftQuorumInput, ProverError> {
    if evm_chain_id == 0 {
        return Err(ProverError::InvalidConfig(
            "evm_chain_id não pode ser zero para prova de quórum BFT".into(),
        ));
    }
    if governance_contract == [0u8; 20] {
        return Err(ProverError::InvalidConfig(
            "governance_contract não pode ser o endereço zero".into(),
        ));
    }

    let validator_set_hash = *validator_set.validator_set_hash().as_bytes();
    let guest_vs = GuestValidatorSet {
        chain_id: validator_set.chain_id().to_string(),
        epoch: validator_set.epoch(),
        byzantine_nodes: validator_set.byzantine_nodes(),
        validators: validator_set.validators().clone(),
        validator_set_hash,
    };

    let votes = certificate
        .votes
        .iter()
        .map(|vote| GuestBftVote {
            chain_id: vote.chain_id.clone(),
            epoch: vote.epoch,
            validator_set_hash: *vote.validator_set_hash.as_bytes(),
            voter_id: vote.voter_id.clone(),
            proposal_id: *vote.proposal_id.as_bytes(),
            approve: vote.approve,
            round: vote.round,
            signature: vote.signature.clone(),
            consensus_core_signature: vote.consensus_core_signature.clone(),
        })
        .collect();

    let guest_cert = GuestQuorumCertificate {
        chain_id: certificate.chain_id.clone(),
        epoch: certificate.epoch,
        validator_set_hash: *certificate.validator_set_hash.as_bytes(),
        proposal_id: *certificate.proposal_id.as_bytes(),
        round: certificate.round,
        approve: certificate.approve,
        votes,
        certificate_hash: *certificate.certificate_hash.as_bytes(),
    };

    Ok(BftQuorumInput {
        evm_chain_id,
        governance_contract,
        expected_validator_set_hash: validator_set_hash,
        expected_epoch: validator_set.epoch(),
        validator_set: guest_vs,
        certificate: guest_cert,
    })
}

/// Despachante assíncrono de provas RISC Zero 3.1.0 BN254 Groth16 para ratificação de
/// quórum BFT OpenCLAW no serviço `governance-sidecar`, protegido por fila limitada
/// `tokio::sync::mpsc` com `try_send` O(1).
#[derive(Clone)]
pub struct BftQuorumProofDispatcher {
    backend: Arc<dyn BftQuorumProofBackend>,
    evm_chain_id: u64,
    governance_contract: [u8; 20],
    tx: mpsc::Sender<BftQuorumInput>,
    pending_rx: Arc<Mutex<Option<mpsc::Receiver<BftQuorumInput>>>>,
    capacity: usize,
    metrics: Arc<ProverDispatchMetrics>,
}

impl BftQuorumProofDispatcher {
    /// Cria um despachante validando fail-closed `evm_chain_id` e `governance_contract` não zerados,
    /// com capacidade padrão de fila (`DEFAULT_PROVER_QUEUE_CAPACITY`).
    pub fn new(
        backend: Arc<dyn BftQuorumProofBackend>,
        evm_chain_id: u64,
        governance_contract: [u8; 20],
    ) -> Result<Self, ProverError> {
        Self::new_with_capacity(
            backend,
            evm_chain_id,
            governance_contract,
            DEFAULT_PROVER_QUEUE_CAPACITY,
        )
    }

    /// Cria um despachante validando fail-closed `evm_chain_id`, `governance_contract` e `capacity >= 1`.
    pub fn new_with_capacity(
        backend: Arc<dyn BftQuorumProofBackend>,
        evm_chain_id: u64,
        governance_contract: [u8; 20],
        capacity: usize,
    ) -> Result<Self, ProverError> {
        if evm_chain_id == 0 {
            return Err(ProverError::InvalidConfig(
                "evm_chain_id não pode ser zero no BftQuorumProofDispatcher".into(),
            ));
        }
        if governance_contract == [0u8; 20] {
            return Err(ProverError::InvalidConfig(
                "governance_contract não pode ser o endereço zero no BftQuorumProofDispatcher"
                    .into(),
            ));
        }
        if capacity == 0 {
            return Err(ProverError::InvalidConfig(
                "capacidade da fila do BftQuorumProofDispatcher deve ser >= 1".into(),
            ));
        }
        let (tx, rx) = mpsc::channel(capacity);
        let dispatcher = Self {
            backend,
            evm_chain_id,
            governance_contract,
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
        evm_chain_id: u64,
        governance_contract: [u8; 20],
    ) -> Result<Self, ProverError> {
        Self::new(Arc::new(prover), evm_chain_id, governance_contract)
    }

    /// Tenta inicializar o despachante RISC Zero a partir das variáveis de ambiente
    /// (`ARKHE_RISC0_*`, `ARKHE_GOVERNANCE_EVM_CHAIN_ID`, `ARKHE_GOVERNANCE_CONTRACT` e `ProverConfig`).
    ///
    /// Retorna `Ok(None)` quando nenhuma dessas variáveis está definida ou quando
    /// `ARKHE_RISC0_BFT_ENABLED=false`; caso contrário valida fail-closed o `chain_id`,
    /// o endereço EVM não zerado e a capacidade da fila antes de instanciar `EmbeddedZkvmProver`.
    pub fn try_from_env() -> Result<Option<Self>, ProverError> {
        let enabled = parse_opt_in_bool_env("ARKHE_RISC0_BFT_ENABLED")?;
        if enabled == Some(false) {
            return Ok(None);
        }
        let queue_capacity_env = parse_optional_queue_capacity_env("ARKHE_RISC0_QUEUE_CAPACITY")?;
        let raw_chain_id = std::env::var("ARKHE_GOVERNANCE_EVM_CHAIN_ID")
            .ok()
            .or_else(|| std::env::var("ARKHE_RISC0_CHAIN_ID").ok());
        let raw_contract = std::env::var("ARKHE_GOVERNANCE_CONTRACT")
            .ok()
            .or_else(|| std::env::var("ARKHE_RISC0_GOVERNANCE_CONTRACT").ok());
        let backend_configured = enabled == Some(true)
            || queue_capacity_env.is_some()
            || std::env::var_os("ARKHE_ZKVM_PROVER_BACKEND").is_some()
            || std::env::var_os("BONSAI_API_URL").is_some();

        let Some((evm_chain_id, governance_contract)) = parse_governance_evm_target(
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
            evm_chain_id,
            governance_contract,
            capacity,
        )?))
    }

    /// Retorna o `image_id` determinístico do guest RISC Zero 3.1.0 (`programVKey` on-chain).
    pub fn image_id(&self) -> [u8; 32] {
        self.backend.image_id()
    }

    /// Retorna o `evm_chain_id` vinculado ao contrato de governança.
    pub fn evm_chain_id(&self) -> u64 {
        self.evm_chain_id
    }

    /// Retorna o endereço EVM do contrato de governança vinculado às provas.
    pub fn governance_contract(&self) -> [u8; 20] {
        self.governance_contract
    }

    /// Retorna a capacidade máxima da fila limitada O(1).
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
                    let proposal_hex = hex::encode(input.certificate.proposal_id);
                    let round = input.certificate.round;
                    match spawn_bft_quorum_backend_task(Arc::clone(&backend), input).await {
                        Ok(Ok(output)) => {
                            let expected_image_id = backend.image_id();
                            if output.image_id != expected_image_id {
                                metrics.record_failed();
                                tracing::warn!(
                                    service = "governance-sidecar",
                                    proposal_id = %proposal_hex,
                                    round,
                                    "image_id divergente na prova RISC Zero 3.1.0 de quórum BFT"
                                );
                            } else {
                                metrics.record_proved();
                                tracing::info!(
                                    service = "governance-sidecar",
                                    proposal_id = %proposal_hex,
                                    round,
                                    journal_digest = %hex::encode(output.journal_digest),
                                    "Prova RISC Zero 3.1.0 de quórum BFT gerada com sucesso"
                                );
                            }
                        }
                        Ok(Err(err)) => {
                            metrics.record_failed();
                            tracing::warn!(
                                service = "governance-sidecar",
                                proposal_id = %proposal_hex,
                                round,
                                error = %err,
                                "Falha ao gerar prova RISC Zero 3.1.0 de quórum BFT"
                            );
                        }
                        Err(join_err) => {
                            metrics.record_failed();
                            tracing::warn!(
                                service = "governance-sidecar",
                                proposal_id = %proposal_hex,
                                round,
                                error = %join_err,
                                "Tarefa de prova RISC Zero 3.1.0 de quórum BFT abortada"
                            );
                        }
                    }
                }
            });
        }
        true
    }

    /// Enfileira um certificado de quórum BFT em tempo O(1) via `try_send`, sem bloquear o hot path.
    pub fn try_enqueue_quorum_certificate(
        &self,
        validator_set: &ValidatorSet,
        certificate: &QuorumCertificate,
    ) -> Result<(), ProverDispatchError> {
        let input = bft_quorum_from_openclaw(
            self.evm_chain_id,
            self.governance_contract,
            validator_set,
            certificate,
        )?;
        self.ensure_worker_started();
        match self.tx.try_send(input) {
            Ok(()) => {
                self.metrics.record_enqueued();
                tracing::debug!(
                    service = "governance-sidecar",
                    proposal_id = %certificate.proposal_id.to_hex(),
                    round = certificate.round,
                    queue_capacity = self.capacity,
                    "Certificado de quórum BFT enfileirado para prova RISC Zero"
                );
                Ok(())
            }
            Err(mpsc::error::TrySendError::Full(_)) => {
                self.metrics.record_dropped_backpressure();
                tracing::warn!(
                    service = "governance-sidecar",
                    proposal_id = %certificate.proposal_id.to_hex(),
                    round = certificate.round,
                    queue_capacity = self.capacity,
                    "Fila limitada do provador RISC Zero cheia; certificado BFT descartado por backpressure"
                );
                Err(ProverDispatchError::QueueFull {
                    capacity: self.capacity,
                })
            }
            Err(mpsc::error::TrySendError::Closed(_)) => Err(ProverDispatchError::ChannelClosed),
        }
    }

    /// Submete e aguarda a prova RISC Zero BN254 Groth16 do certificado de quórum BFT,
    /// validando fail-closed o selo canônico de 260 bytes e o `image_id`.
    pub async fn prove_quorum_certificate(
        &self,
        validator_set: &ValidatorSet,
        certificate: &QuorumCertificate,
    ) -> Result<ProofOutput, ProverError> {
        let input = bft_quorum_from_openclaw(
            self.evm_chain_id,
            self.governance_contract,
            validator_set,
            certificate,
        )?;
        let output = self.backend.prove_bft_quorum(input).await?;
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

    /// Inicia tarefa Tokio em segundo plano para provar um certificado de quórum BFT OpenCLAW.
    pub fn spawn_quorum_certificate_proof(
        &self,
        validator_set: &ValidatorSet,
        certificate: &QuorumCertificate,
    ) -> Result<JoinHandle<Result<ProofOutput, ProverError>>, ProverError> {
        let input = bft_quorum_from_openclaw(
            self.evm_chain_id,
            self.governance_contract,
            validator_set,
            certificate,
        )?;
        Ok(spawn_bft_quorum_backend_task(
            Arc::clone(&self.backend),
            input,
        ))
    }
}

/// Inicia tarefa Tokio em segundo plano para provar um `QuorumCertificate` via `EmbeddedZkvmProver`.
pub fn spawn_bft_quorum_proof_task(
    prover: EmbeddedZkvmProver,
    input: BftQuorumInput,
) -> JoinHandle<Result<ProofOutput, ProverError>> {
    spawn_bft_quorum_backend_task(Arc::new(prover), input)
}

/// Inicia tarefa Tokio em segundo plano para provar um [`BftQuorumInput`] por meio
/// de qualquer implementação de [`BftQuorumProofBackend`], validando fail-closed o selo de 260 bytes.
pub fn spawn_bft_quorum_backend_task(
    backend: Arc<dyn BftQuorumProofBackend>,
    input: BftQuorumInput,
) -> JoinHandle<Result<ProofOutput, ProverError>> {
    tokio::spawn(async move {
        let output = backend.prove_bft_quorum(input).await?;
        validate_canonical_risc0_seal(&output.proof_bytes)?;
        Ok(output)
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    use arkhe_ann_spec::{
        rsi_evidence::{RsiEvidenceBundle, RsiVerificationPolicy},
        ConvergenceBounds,
    };
    use arkhe_core::Digest32;
    use arkhe_openclaw::{
        AgentReputationTracker, BftVote, L4GovernancePipeline, ProposalScope,
        SelfImprovementProposal, DEFAULT_MIN_VALIDATOR_BOND, DEFAULT_MIN_VALIDATOR_REPUTATION_BPS,
    };
    use arkhe_zkvm_prover::{
        encode_canonical_risc0_seal, sha256_bytes, GuestError, GuestJournalHeader, GuestRequest,
        BFT_QUORUM_WORKLOAD_ID, PINNED_GUEST_IMAGE_ID, ZKVM_JOURNAL_ABI_VERSION,
    };
    use ed25519_dalek::SigningKey;

    const REAL_RSI_FIXTURE: &str =
        include_str!("../../../tests/fixtures/rsi_step_delta_v3_3_sharp.json");
    const TRUSTED_RSI_PUBKEY_BYTES: [u8; 32] = [
        0x4f, 0x35, 0x5b, 0xdc, 0xb7, 0xcc, 0x0a, 0xf7, 0x28, 0xef, 0x3c, 0xce, 0xb9, 0x61, 0x5d,
        0x90, 0x68, 0x4b, 0xb5, 0xb2, 0xca, 0x5f, 0x85, 0x9a, 0xb0, 0xf0, 0xb7, 0x04, 0x07, 0x58,
        0x71, 0xaa,
    ];

    struct PreflightBackedRisc0BftBackend {
        selector: [u8; 4],
        prover: EmbeddedZkvmProver,
    }

    impl PreflightBackedRisc0BftBackend {
        fn new(selector: [u8; 4]) -> Self {
            Self {
                selector,
                prover: EmbeddedZkvmProver::new(ProverConfig::local()).expect("prover"),
            }
        }
    }

    #[async_trait]
    impl BftQuorumProofBackend for PreflightBackedRisc0BftBackend {
        fn image_id(&self) -> [u8; 32] {
            PINNED_GUEST_IMAGE_ID
        }

        async fn prove_bft_quorum(
            &self,
            input: BftQuorumInput,
        ) -> Result<ProofOutput, ProverError> {
            let public_values = self.prover.preflight(&GuestRequest::BftQuorum(input))?;
            let raw_seal = vec![0x66u8; RISC0_RAW_GROTH16_PROOF_LEN];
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

    /// Constrói um `ValidatorSet` real com 4 chaves Ed25519, emite 3 votos via `BftVote::new_signed`
    /// e sela um `QuorumCertificate` real por meio do `arkhe-openclaw::L4GovernancePipeline`.
    fn seal_real_openclaw_bft_quorum() -> (ValidatorSet, QuorumCertificate) {
        let mut keys = Vec::new();
        let mut validators = Vec::new();
        for i in 1..=4u8 {
            let id = format!("validator-{i}");
            let sk = SigningKey::from_bytes(&[i * 19; 32]);
            validators.push((id.clone(), sk.verifying_key()));
            keys.push((id, sk));
        }
        let vs = ValidatorSet::new("arkhe-testnet-1", 1, validators, 1).expect("validator set");

        let mut reputation = AgentReputationTracker::new();
        for pubkey in vs.validators().values() {
            reputation
                .enroll_validator(*pubkey, DEFAULT_MIN_VALIDATOR_BOND, 0)
                .expect("enroll validator");
            if let Some(rep) = reputation.get_mut(pubkey) {
                rep.record_success();
            }
        }

        let bundle: RsiEvidenceBundle =
            serde_json::from_str(REAL_RSI_FIXTURE).expect("parse RSI fixture");
        let rsi_policy = RsiVerificationPolicy::new(
            vec![hex::encode(TRUSTED_RSI_PUBKEY_BYTES)],
            ConvergenceBounds::default(),
        );
        let human_key = SigningKey::from_bytes(&[0xA5u8; 32]);
        let mut human_signers = HashMap::new();
        human_signers.insert("human-op-1".to_string(), human_key.verifying_key());

        let mut pipeline = L4GovernancePipeline::new(
            vs.clone(),
            reputation,
            rsi_policy,
            DEFAULT_MIN_VALIDATOR_REPUTATION_BPS,
            human_signers,
            1,
        )
        .expect("pipeline");

        let bundle_digest =
            Digest32::from_hex(&bundle.final_accumulator_hash).expect("bundle digest");
        let proposal = SelfImprovementProposal::new(
            "governance-sidecar-zkvm-test".to_string(),
            "Ratificação BFT real para preflight zkVM".to_string(),
            "bafk2-zkvm-bft-test".to_string(),
            bundle_digest,
            1_750_000_000,
            ProposalScope::ProtectedWeights,
        );
        pipeline
            .admit_proposal(&proposal, &bundle)
            .expect("admit proposal");

        for (id, sk) in keys.iter().take(3) {
            let vote = BftVote::new_signed(&vs, id.clone(), proposal.proposal_id, true, 1, sk)
                .expect("signed vote");
            assert!(
                !vote.consensus_core_signature.is_empty(),
                "BftVote::new_signed deve popular consensus_core_signature"
            );
            pipeline.cast_vote(vote).expect("cast vote");
        }

        let cert = pipeline
            .quorum_certificate(&proposal.proposal_id, 1)
            .expect("QuorumCertificate real deve ser selado pelo arkhe-openclaw")
            .clone();
        cert.verify(&vs)
            .expect("QuorumCertificate selado deve verificar contra ValidatorSet");
        (vs, cert)
    }

    #[test]
    fn openclaw_sealed_qc_passes_zkvm_guest_preflight() {
        let (vs, cert) = seal_real_openclaw_bft_quorum();
        let input = bft_quorum_from_openclaw(31_337, [0x11u8; 20], &vs, &cert)
            .expect("conversão BftQuorumInput");
        let prover = EmbeddedZkvmProver::new(ProverConfig::local()).expect("prover");

        let journal = prover
            .preflight(&GuestRequest::BftQuorum(input.clone()))
            .expect(
                "QuorumCertificate real selado pelo arkhe-openclaw deve passar no preflight zkVM",
            );

        assert_eq!(journal.len(), 384);
        assert_eq!(
            GuestJournalHeader::abi_decode_prefix(&journal).expect("header"),
            GuestJournalHeader {
                workload_id: BFT_QUORUM_WORKLOAD_ID,
                abi_version: ZKVM_JOURNAL_ABI_VERSION,
            }
        );
        assert_eq!(
            &journal[352..384],
            cert.certificate_hash.as_bytes(),
            "journal ABI deve comprometer o certificate_hash real selado pelo arkhe-openclaw"
        );

        // Prova fail-closed (teste consumidor): descartar consensus_core_signature deve falhar
        // imediatamente com GuestError::CertificateHashMismatch.
        let mut stripped = input;
        for vote in &mut stripped.certificate.votes {
            vote.consensus_core_signature.clear();
        }
        let err = prover
            .preflight(&GuestRequest::BftQuorum(stripped))
            .expect_err("descartar consensus_core_signature deve falhar no preflight");
        assert!(
            matches!(
                err,
                ProverError::PreflightFailed(GuestError::CertificateHashMismatch)
            ),
            "esperado CertificateHashMismatch, obtido: {err:?}"
        );
    }

    #[tokio::test]
    async fn bft_quorum_dispatcher_emits_risc0_selector() {
        let backend: Arc<dyn BftQuorumProofBackend> =
            Arc::new(PreflightBackedRisc0BftBackend::new(RISC0_GROTH16_SELECTOR));
        let dispatcher =
            BftQuorumProofDispatcher::new(backend, 31_337, [0x11u8; 20]).expect("dispatcher");
        assert_eq!(dispatcher.image_id(), PINNED_GUEST_IMAGE_ID);

        let (vs, cert) = seal_real_openclaw_bft_quorum();
        let proof = dispatcher
            .spawn_quorum_certificate_proof(&vs, &cert)
            .expect("spawn")
            .await
            .expect("join")
            .expect("prova RISC Zero canônica de 260 bytes deve passar");

        assert_eq!(proof.proof_bytes.len(), RISC0_CANONICAL_SEAL_LEN);
        assert_eq!(&proof.proof_bytes[..4], &[0xe7, 0x1e, 0x66, 0x20]);
        assert_eq!(&proof.proof_bytes[..4], &RISC0_GROTH16_SELECTOR);
        assert_eq!(proof.image_id, PINNED_GUEST_IMAGE_ID);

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
        let (vs, cert) = seal_real_openclaw_bft_quorum();

        // Endereço de contrato zerado e chain_id zero devem ser rejeitados fail-closed.
        let valid_backend: Arc<dyn BftQuorumProofBackend> =
            Arc::new(PreflightBackedRisc0BftBackend::new(RISC0_GROTH16_SELECTOR));
        assert!(
            BftQuorumProofDispatcher::new(Arc::clone(&valid_backend), 31_337, [0u8; 20]).is_err()
        );
        assert!(BftQuorumProofDispatcher::new(valid_backend, 0, [0x11u8; 20]).is_err());

        // Parsing de alvo EVM de ambiente deve rejeitar endereço zerado e configuração parcial.
        assert_eq!(
            parse_governance_evm_target(None, None, false).expect("disabled"),
            None
        );
        assert!(parse_governance_evm_target(
            Some("1"),
            Some("0x0000000000000000000000000000000000000000"),
            false
        )
        .is_err());
        assert!(parse_governance_evm_target(None, None, true).is_err());
        assert_eq!(
            parse_governance_evm_target(
                Some("421614"),
                Some("0x1111111111111111111111111111111111111111"),
                true
            )
            .expect("valid target"),
            Some((421_614, [0x11u8; 20]))
        );

        // Seletor legado SP1 v5 (`0xa4594c59`) deve ser rejeitado fail-closed.
        let legacy_backend: Arc<dyn BftQuorumProofBackend> =
            Arc::new(PreflightBackedRisc0BftBackend::new([
                0xa4, 0x59, 0x4c, 0x59,
            ]));
        let dispatcher = BftQuorumProofDispatcher::new(legacy_backend, 31_337, [0x11u8; 20])
            .expect("dispatcher");
        let err = dispatcher
            .prove_quorum_certificate(&vs, &cert)
            .await
            .expect_err("seletor SP1 legado deve ser rejeitado");
        assert!(matches!(err, ProverError::ReceiptVerificationFailed(_)));

        // Selo todo zerado e selo truncado devem ser rejeitados fail-closed.
        let zero_seal = encode_canonical_risc0_seal(
            RISC0_GROTH16_SELECTOR,
            &[0u8; RISC0_RAW_GROTH16_PROOF_LEN],
        );
        assert!(validate_canonical_risc0_seal(&zero_seal).is_err());
        assert!(validate_canonical_risc0_seal(&[0x66u8; RISC0_RAW_GROTH16_PROOF_LEN]).is_err());
    }
}
