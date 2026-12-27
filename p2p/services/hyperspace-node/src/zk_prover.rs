//! Geração de provas BN254 Groth16 RISC Zero 3.1.0 em segundo plano para liquidação no `hyperspace-node`.

use std::sync::Arc;

use arkhe_hyperspace_sdk::payment::StreamingSettlement;
pub use arkhe_zkvm_prover::RISC0_GROTH16_SELECTOR;
use arkhe_zkvm_prover::{
    guest_image_id, hash_blake3, EmbeddedZkvmProver, ProofOutput, ProverConfig, ProverError,
    SettlementBatchInput, SettlementVoucher,
};
use async_trait::async_trait;
use tokio::task::JoinHandle;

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
