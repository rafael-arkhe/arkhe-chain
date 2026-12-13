use std::sync::Arc;

use arkhe_hyperspace_sdk::StreamingSettlement;
use arkhe_sp1_prover::{
    settlement_batch_from_sdk, GuestRequest, Sp1Groth16Backend, Sp1Groth16Proof, Sp1ProofJobId,
    Sp1ProverConfig, Sp1ProverError, Sp1ProverHandle, Sp1ProverWorker, Sp1SdkProverBackend,
};
use tokio::sync::oneshot;
use tokio::task::JoinHandle;

/// Despachante assíncrono de provas SP1 BN254 Groth16 para lotes de liquidação
/// `StreamingSettlement` no serviço `hyperspace-node`.
#[derive(Clone)]
pub struct SettlementProofDispatcher {
    handle: Sp1ProverHandle,
}

impl SettlementProofDispatcher {
    pub fn new(handle: Sp1ProverHandle) -> Self {
        Self { handle }
    }

    /// Inicia um worker em segundo plano com o backend fornecido.
    pub fn spawn(
        backend: Arc<dyn Sp1Groth16Backend>,
        queue_capacity: usize,
    ) -> (Self, JoinHandle<()>) {
        let (handle, join_handle) = Sp1ProverWorker::spawn(backend, queue_capacity);
        (Self::new(handle), join_handle)
    }

    /// Tenta iniciar o worker SP1 de produção a partir das variáveis de ambiente
    /// (`ARKHE_ZKVM_GUEST_ELF_PATH` e `ARKHE_SP1_PROVER_MODE`).
    ///
    /// Retorna `Ok(None)` se `ARKHE_ZKVM_GUEST_ELF_PATH` não estiver configurado,
    /// e falha em modo fechado (`Err`) caso `SP1_PROVER=mock` seja detectado.
    pub fn try_spawn_from_env() -> Result<Option<(Self, JoinHandle<()>)>, Sp1ProverError> {
        let config = Sp1ProverConfig::from_env()?;
        if config.guest_elf_path.is_none() {
            return Ok(None);
        }
        let elf = config.load_guest_elf()?;
        let queue_capacity = config.queue_capacity;
        let backend = Arc::new(Sp1SdkProverBackend::new(config, elf)?);
        Ok(Some(Self::spawn(backend, queue_capacity)))
    }

    pub fn program_vkey(&self) -> [u8; 32] {
        self.handle.program_vkey()
    }

    /// Enfileira um lote de vouchers ML-DSA-65 para geração de prova Groth16 em segundo plano.
    pub fn submit_settlement_batch(
        &self,
        max_deposit: u64,
        vouchers: &[StreamingSettlement],
    ) -> Result<
        (
            Sp1ProofJobId,
            oneshot::Receiver<Result<Sp1Groth16Proof, Sp1ProverError>>,
        ),
        Sp1ProverError,
    > {
        let batch = settlement_batch_from_sdk(max_deposit, vouchers)?;
        self.handle
            .submit_background(GuestRequest::SettlementBatch(batch))
    }

    /// Submete e aguarda a geração da prova SP1 BN254 Groth16 para o lote de liquidação.
    pub async fn prove_settlement_batch(
        &self,
        max_deposit: u64,
        vouchers: &[StreamingSettlement],
    ) -> Result<Sp1Groth16Proof, Sp1ProverError> {
        let batch = settlement_batch_from_sdk(max_deposit, vouchers)?;
        self.handle
            .prove(GuestRequest::SettlementBatch(batch))
            .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use arkhe_crypto::MlDsa65KeyPair;
    use arkhe_hyperspace_sdk::PaymentChannel;
    use arkhe_sp1_prover::{strip_sp1_proof_prefix, GROTH16_PROOF_LEN};
    use async_trait::async_trait;

    struct StubSettlementBackend;

    #[async_trait]
    impl Sp1Groth16Backend for StubSettlementBackend {
        async fn prove_groth16(
            &self,
            request: GuestRequest,
        ) -> Result<Sp1Groth16Proof, Sp1ProverError> {
            assert_eq!(request.kind(), "settlement_batch");
            let mut raw = vec![0xa4, 0x59, 0x4c, 0x59];
            raw.extend_from_slice(&[0x55u8; GROTH16_PROOF_LEN]);
            let (proof_256, selector) = strip_sp1_proof_prefix(&raw)?;
            Ok(Sp1Groth16Proof {
                program_vkey: self.program_vkey(),
                public_values: vec![0u8; 192],
                proof_bytes: proof_256.to_vec(),
                sp1_verifier_selector: selector,
            })
        }

        fn program_vkey(&self) -> [u8; 32] {
            [0x11u8; 32]
        }
    }

    #[tokio::test]
    async fn dispatches_settlement_batch_in_background() {
        let (dispatcher, worker) =
            SettlementProofDispatcher::spawn(Arc::new(StubSettlementBackend), 4);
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
        let (job_id, rx) = dispatcher
            .submit_settlement_batch(1_000, &[voucher])
            .expect("enqueue");
        assert_eq!(job_id, Sp1ProofJobId(1));

        let proof = rx.await.expect("oneshot").expect("proof");
        assert_eq!(proof.proof_bytes.len(), 256);
        assert_eq!(proof.public_values.len(), 192);

        drop(dispatcher);
        worker.await.expect("worker exit");
    }
}
