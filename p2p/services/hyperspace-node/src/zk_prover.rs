//! Geração de provas BN254 Groth16 RISC Zero 3.1.0 em segundo plano para liquidação no `hyperspace-node`.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use arkhe_hyperspace_sdk::payment::StreamingSettlement;
pub use arkhe_zkvm_prover::RISC0_GROTH16_SELECTOR;
use arkhe_zkvm_prover::{
    guest_image_id, hash_blake3, EmbeddedZkvmProver, ProofOutput, ProverConfig, ProverError,
    SettlementBatchInput, SettlementVoucher,
};
use async_trait::async_trait;
use opentelemetry::KeyValue;
use tokio::sync::mpsc;
use tokio::task::JoinHandle;

/// Capacidade padrão da fila limitada O(1) do despachante zkVM.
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

/// Contadores atômicos e OpenTelemetry do despachante zkVM.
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
        opentelemetry::global::meter("arkhe.hyperspace")
            .u64_counter("hyperspace.zkvm.settlement_proofs")
            .build()
            .add(1, &[KeyValue::new("outcome", "enqueued")]);
    }

    pub fn record_proved(&self) {
        self.proved.fetch_add(1, Ordering::Relaxed);
        opentelemetry::global::meter("arkhe.hyperspace")
            .u64_counter("hyperspace.zkvm.settlement_proofs")
            .build()
            .add(1, &[KeyValue::new("outcome", "proved")]);
    }

    pub fn record_dropped_backpressure(&self) {
        self.dropped_backpressure.fetch_add(1, Ordering::Relaxed);
        opentelemetry::global::meter("arkhe.hyperspace")
            .u64_counter("hyperspace.zkvm.settlement_proofs")
            .build()
            .add(1, &[KeyValue::new("outcome", "dropped_backpressure")]);
    }

    pub fn record_failed(&self) {
        self.failed.fetch_add(1, Ordering::Relaxed);
        opentelemetry::global::meter("arkhe.hyperspace")
            .u64_counter("hyperspace.zkvm.settlement_proofs")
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

/// Despachante assíncrono de provas RISC Zero 3.1.0 BN254 Groth16 para lotes de liquidação
/// no `hyperspace-node`, protegido por fila limitada `tokio::sync::mpsc` com `try_send` O(1).
#[derive(Clone)]
pub struct SettlementProofDispatcher {
    backend: Arc<dyn SettlementProofBackend>,
    tx: mpsc::Sender<SettlementBatchInput>,
    pending_rx: Arc<Mutex<Option<mpsc::Receiver<SettlementBatchInput>>>>,
    capacity: usize,
    metrics: Arc<ProverDispatchMetrics>,
}

impl SettlementProofDispatcher {
    /// Cria um despachante com capacidade padrão de fila (`DEFAULT_PROVER_QUEUE_CAPACITY`).
    pub fn new(backend: Arc<dyn SettlementProofBackend>) -> Result<Self, ProverError> {
        Self::with_capacity(backend, DEFAULT_PROVER_QUEUE_CAPACITY)
    }

    /// Cria um despachante validando fail-closed `capacity >= 1`.
    pub fn with_capacity(
        backend: Arc<dyn SettlementProofBackend>,
        capacity: usize,
    ) -> Result<Self, ProverError> {
        if capacity == 0 {
            return Err(ProverError::InvalidConfig(
                "capacidade da fila do SettlementProofDispatcher deve ser >= 1".into(),
            ));
        }
        let (tx, rx) = mpsc::channel(capacity);
        let dispatcher = Self {
            backend,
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
        capacity: usize,
    ) -> Result<Self, ProverError> {
        Self::with_capacity(Arc::new(prover), capacity)
    }

    /// Inicializa o despachante opcionalmente via variáveis de ambiente (`ARKHE_RISC0_*`).
    pub fn try_from_env() -> Result<Option<Self>, ProverError> {
        let enabled = parse_opt_in_bool_env("ARKHE_RISC0_SETTLEMENT_ENABLED")?;
        let queue_capacity_env = parse_optional_queue_capacity_env("ARKHE_RISC0_QUEUE_CAPACITY")?;
        let backend_configured = std::env::var_os("ARKHE_ZKVM_PROVER_BACKEND").is_some()
            || std::env::var_os("BONSAI_API_URL").is_some();

        if enabled == Some(false) {
            return Ok(None);
        }
        if enabled.is_none() && queue_capacity_env.is_none() && !backend_configured {
            return Ok(None);
        }

        let capacity = queue_capacity_env.unwrap_or(DEFAULT_PROVER_QUEUE_CAPACITY);
        let prover = prover_from_env()?;
        Ok(Some(Self::from_embedded_prover(prover, capacity)?))
    }

    /// Retorna o `image_id` determinístico do guest RISC Zero 3.1.0.
    pub fn image_id(&self) -> [u8; 32] {
        self.backend.image_id()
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
                while let Some(batch) = rx.recv().await {
                    let channel_id_hex = hex::encode(batch.channel_id);
                    let voucher_count = batch.vouchers.len();
                    match spawn_settlement_proof_backend_task(Arc::clone(&backend), batch).await {
                        Ok(Ok(output)) => {
                            metrics.record_proved();
                            tracing::info!(
                                service = "hyperspace-node",
                                channel_id = %channel_id_hex,
                                voucher_count,
                                journal_digest = %hex::encode(output.journal_digest),
                                "Prova RISC Zero 3.1.0 de liquidação gerada com sucesso"
                            );
                        }
                        Ok(Err(err)) => {
                            metrics.record_failed();
                            tracing::warn!(
                                service = "hyperspace-node",
                                channel_id = %channel_id_hex,
                                voucher_count,
                                error = %err,
                                "Falha ao gerar prova RISC Zero 3.1.0 de liquidação"
                            );
                        }
                        Err(join_err) => {
                            metrics.record_failed();
                            tracing::warn!(
                                service = "hyperspace-node",
                                channel_id = %channel_id_hex,
                                voucher_count,
                                error = %join_err,
                                "Tarefa de prova RISC Zero 3.1.0 de liquidação abortada"
                            );
                        }
                    }
                }
            });
        }
        true
    }

    /// Enfileira um [`SettlementBatchInput`] em tempo O(1) via `try_send`, sem bloquear o hot path.
    pub fn try_enqueue_settlement_batch(
        &self,
        batch: SettlementBatchInput,
    ) -> Result<(), ProverDispatchError> {
        if batch.vouchers.is_empty() {
            return Err(ProverDispatchError::InvalidInput(
                "lote de liquidação vazio não pode ser enfileirado".into(),
            ));
        }
        self.ensure_worker_started();
        match self.tx.try_send(batch) {
            Ok(()) => {
                self.metrics.record_enqueued();
                tracing::debug!(
                    service = "hyperspace-node",
                    queue_capacity = self.capacity,
                    "Lote de liquidação enfileirado para prova RISC Zero"
                );
                Ok(())
            }
            Err(mpsc::error::TrySendError::Full(_)) => {
                self.metrics.record_dropped_backpressure();
                tracing::warn!(
                    service = "hyperspace-node",
                    queue_capacity = self.capacity,
                    "Fila limitada do provador RISC Zero cheia; lote de liquidação descartado por backpressure"
                );
                Err(ProverDispatchError::QueueFull {
                    capacity: self.capacity,
                })
            }
            Err(mpsc::error::TrySendError::Closed(_)) => Err(ProverDispatchError::ChannelClosed),
        }
    }

    /// Converte vouchers `StreamingSettlement` do SDK e enfileira em O(1) via `try_send`.
    pub fn try_enqueue_sdk_vouchers(
        &self,
        max_deposit: u64,
        vouchers: &[StreamingSettlement],
    ) -> Result<(), ProverDispatchError> {
        let batch = settlement_batch_from_sdk(max_deposit, vouchers).ok_or_else(|| {
            ProverDispatchError::InvalidInput(
                "nenhum voucher StreamingSettlement fornecido para fechamento de lote".into(),
            )
        })?;
        self.try_enqueue_settlement_batch(batch)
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

/// Contrato unificado de backend de provas de liquidação para o `hyperspace-node`,
/// emitindo selos canônicos RISC Zero 3.1.0 de 260 bytes (`0xe71e6620 || proof[256]`).
#[async_trait]
pub trait SettlementProofBackend: Send + Sync {
    /// Retorna o `image_id` determinístico do guest RISC Zero 3.1.0 (`programVKey` em `ArkheZkVerifier.sol`).
    fn image_id(&self) -> [u8; 32];

    /// Gera a prova BN254 Groth16 para um lote de liquidação com selo canônico de 260 bytes.
    async fn prove_settlement_batch(
        &self,
        batch: SettlementBatchInput,
    ) -> Result<ProofOutput, ProverError>;
}

#[async_trait]
impl SettlementProofBackend for EmbeddedZkvmProver {
    fn image_id(&self) -> [u8; 32] {
        guest_image_id()
    }

    async fn prove_settlement_batch(
        &self,
        batch: SettlementBatchInput,
    ) -> Result<ProofOutput, ProverError> {
        let output = EmbeddedZkvmProver::prove_settlement_batch(self, batch).await?;
        validate_canonical_risc0_seal(&output.proof_bytes)?;
        Ok(output)
    }
}

/// Constrói um provador embutido RISC Zero configurado a partir de variáveis de ambiente.
pub fn prover_from_env() -> Result<EmbeddedZkvmProver, ProverError> {
    EmbeddedZkvmProver::new(ProverConfig::from_env()?)
}

/// Converte uma fatia de vouchers ML-DSA-65 `StreamingSettlement` do `arkhe-hyperspace-sdk`
/// em `SettlementBatchInput` para `arkhe-zkvm-prover`.
pub fn settlement_batch_from_sdk(
    max_deposit: u64,
    vouchers: &[StreamingSettlement],
) -> Option<SettlementBatchInput> {
    let first = vouchers.first()?;
    let sender_pubkey = first.sender_pubkey.key_bytes.clone();
    let expected_sender_pubkey_hash = hash_blake3(&sender_pubkey);
    let converted = vouchers
        .iter()
        .map(|s| SettlementVoucher {
            chain_id: s.chain_id,
            verifying_contract: s.verifying_contract,
            channel_id: *s.channel_id.as_bytes(),
            cumulative_amount: s.cumulative_amount,
            nonce: s.nonce,
            settlement_digest: *s.settlement_digest.as_bytes(),
            signature: s.signature.sig_bytes.clone(),
        })
        .collect();

    Some(SettlementBatchInput {
        chain_id: first.chain_id,
        verifying_contract: first.verifying_contract,
        channel_id: *first.channel_id.as_bytes(),
        sender_pubkey,
        expected_sender_pubkey_hash,
        max_deposit,
        vouchers: converted,
    })
}

/// Inicia tarefa Tokio em segundo plano para provar um `SettlementBatchInput` via `EmbeddedZkvmProver`.
pub fn spawn_settlement_proof_task(
    prover: EmbeddedZkvmProver,
    batch: SettlementBatchInput,
) -> JoinHandle<Result<ProofOutput, ProverError>> {
    spawn_settlement_proof_backend_task(Arc::new(prover), batch)
}

/// Inicia tarefa Tokio em segundo plano para provar um `SettlementBatchInput` por meio
/// de qualquer implementação de [`SettlementProofBackend`], validando fail-closed o selo de 260 bytes.
pub fn spawn_settlement_proof_backend_task(
    backend: Arc<dyn SettlementProofBackend>,
    batch: SettlementBatchInput,
) -> JoinHandle<Result<ProofOutput, ProverError>> {
    tokio::spawn(async move {
        let output = backend.prove_settlement_batch(batch).await?;
        validate_canonical_risc0_seal(&output.proof_bytes)?;
        Ok(output)
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use arkhe_crypto::MlDsa65KeyPair;
    use arkhe_hyperspace_sdk::PaymentChannel;
    use arkhe_zkvm_prover::{encode_canonical_risc0_seal, sha256_bytes, PINNED_GUEST_IMAGE_ID};

    struct StubRisc0Backend {
        selector: [u8; 4],
    }

    #[async_trait]
    impl SettlementProofBackend for StubRisc0Backend {
        fn image_id(&self) -> [u8; 32] {
            PINNED_GUEST_IMAGE_ID
        }

        async fn prove_settlement_batch(
            &self,
            _batch: SettlementBatchInput,
        ) -> Result<ProofOutput, ProverError> {
            let raw_seal = vec![0x55u8; RISC0_RAW_GROTH16_PROOF_LEN];
            let proof_bytes = encode_canonical_risc0_seal(self.selector, &raw_seal);
            let public_values = vec![0x11u8; 256];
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

    #[tokio::test]
    async fn dispatches_canonical_260_byte_risc0_settlement_proof() {
        let kp = MlDsa65KeyPair::generate();
        let mut chan = PaymentChannel::new_with_domain(
            "alice".into(),
            kp.public.clone(),
            "bob".into(),
            1_000,
            31_337,
            [0x42u8; 20],
        );
        let voucher = chan.stream_payment(250, &kp).expect("voucher");
        let batch = settlement_batch_from_sdk(1_000, &[voucher]).expect("batch");

        let backend: Arc<dyn SettlementProofBackend> = Arc::new(StubRisc0Backend {
            selector: RISC0_GROTH16_SELECTOR,
        });
        assert_eq!(backend.image_id(), PINNED_GUEST_IMAGE_ID);

        let proof = spawn_settlement_proof_backend_task(backend, batch)
            .await
            .expect("join")
            .expect("canonical 260-byte RISC Zero proof must succeed");
        assert_eq!(proof.proof_bytes.len(), RISC0_CANONICAL_SEAL_LEN);
        assert_eq!(&proof.proof_bytes[..4], &[0xe7, 0x1e, 0x66, 0x20]);
    }

    #[tokio::test]
    async fn rejects_legacy_sp1_selector_and_zero_seal_fail_closed() {
        let kp = MlDsa65KeyPair::generate();
        let mut chan = PaymentChannel::new_with_domain(
            "alice".into(),
            kp.public.clone(),
            "bob".into(),
            1_000,
            31_337,
            [0x42u8; 20],
        );
        let voucher = chan.stream_payment(250, &kp).expect("voucher");
        let batch = settlement_batch_from_sdk(1_000, &[voucher]).expect("batch");

        // Seletor legado SP1 v5 (`0xa4594c59`) deve ser rejeitado fail-closed.
        let legacy_backend: Arc<dyn SettlementProofBackend> = Arc::new(StubRisc0Backend {
            selector: [0xa4, 0x59, 0x4c, 0x59],
        });
        let err = spawn_settlement_proof_backend_task(legacy_backend, batch)
            .await
            .expect("join")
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
