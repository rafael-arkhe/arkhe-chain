use std::sync::Arc;

use arkhe_inference_router::RoutedInferenceEnvelope;
use arkhe_sp1_prover::{
    inference_claim_from_envelope, GuestRequest, Sp1Groth16Backend, Sp1Groth16Proof, Sp1ProofJobId,
    Sp1ProverConfig, Sp1ProverError, Sp1ProverHandle, Sp1ProverWorker, Sp1SdkProverBackend,
};
use tokio::sync::oneshot;
use tokio::task::JoinHandle;

/// Despachante assíncrono de provas SP1 BN254 Groth16 para atestações de inferência
/// (`AFiR`, Intel TDX e ZKML) no serviço `omninode`.
#[derive(Clone)]
pub struct InferenceProofDispatcher {
    handle: Sp1ProverHandle,
    chain_id: u64,
    verifying_contract: [u8; 20],
}

impl InferenceProofDispatcher {
    pub fn new(handle: Sp1ProverHandle, chain_id: u64, verifying_contract: [u8; 20]) -> Self {
        Self {
            handle,
            chain_id,
            verifying_contract,
        }
    }

    /// Inicia um worker em segundo plano com o backend fornecido.
    pub fn spawn(
        backend: Arc<dyn Sp1Groth16Backend>,
        queue_capacity: usize,
        chain_id: u64,
        verifying_contract: [u8; 20],
    ) -> (Self, JoinHandle<()>) {
        let (handle, join_handle) = Sp1ProverWorker::spawn(backend, queue_capacity);
        (Self::new(handle, chain_id, verifying_contract), join_handle)
    }

    /// Tenta iniciar o worker SP1 de produção a partir das variáveis de ambiente.
    pub fn try_spawn_from_env(
        chain_id: u64,
        verifying_contract: [u8; 20],
    ) -> Result<Option<(Self, JoinHandle<()>)>, Sp1ProverError> {
        let config = Sp1ProverConfig::from_env()?;
        if config.guest_elf_path.is_none() {
            return Ok(None);
        }
        let elf = config.load_guest_elf()?;
        let queue_capacity = config.queue_capacity;
        let backend = Arc::new(Sp1SdkProverBackend::new(config, elf)?);
        Ok(Some(Self::spawn(
            backend,
            queue_capacity,
            chain_id,
            verifying_contract,
        )))
    }

    pub fn program_vkey(&self) -> [u8; 32] {
        self.handle.program_vkey()
    }

    /// Enfileira uma atestação de inferência roteada para geração de prova Groth16 em segundo plano.
    pub fn submit_routed_inference(
        &self,
        envelope: &RoutedInferenceEnvelope,
        model_weights_cid: &str,
    ) -> Result<
        (
            Sp1ProofJobId,
            oneshot::Receiver<Result<Sp1Groth16Proof, Sp1ProverError>>,
        ),
        Sp1ProverError,
    > {
        let claim = inference_claim_from_envelope(
            self.chain_id,
            self.verifying_contract,
            envelope,
            model_weights_cid,
        )?;
        self.handle
            .submit_background(GuestRequest::InferenceClaim(claim))
    }

    /// Submete e aguarda a prova SP1 BN254 Groth16 da atestação de inferência.
    pub async fn prove_routed_inference(
        &self,
        envelope: &RoutedInferenceEnvelope,
        model_weights_cid: &str,
    ) -> Result<Sp1Groth16Proof, Sp1ProverError> {
        let claim = inference_claim_from_envelope(
            self.chain_id,
            self.verifying_contract,
            envelope,
            model_weights_cid,
        )?;
        self.handle.prove(GuestRequest::InferenceClaim(claim)).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use arkhe_afir::AfirSigner;
    use arkhe_crypto::MlDsa65KeyPair;
    use arkhe_inference_router::{ProvenanceRoute, VerifiedProofArtifact};
    use arkhe_sp1_prover::{strip_sp1_proof_prefix, GROTH16_PROOF_LEN};
    use async_trait::async_trait;

    struct StubInferenceBackend;

    #[async_trait]
    impl Sp1Groth16Backend for StubInferenceBackend {
        async fn prove_groth16(
            &self,
            request: GuestRequest,
        ) -> Result<Sp1Groth16Proof, Sp1ProverError> {
            assert_eq!(request.kind(), "inference_claim");
            let mut raw = vec![0xa4, 0x59, 0x4c, 0x59];
            raw.extend_from_slice(&[0x77u8; GROTH16_PROOF_LEN]);
            let (proof_256, selector) = strip_sp1_proof_prefix(&raw)?;
            Ok(Sp1Groth16Proof {
                program_vkey: self.program_vkey(),
                public_values: vec![0u8; 256],
                proof_bytes: proof_256.to_vec(),
                sp1_verifier_selector: selector,
            })
        }

        fn program_vkey(&self) -> [u8; 32] {
            [0x33u8; 32]
        }
    }

    #[tokio::test]
    async fn dispatches_inference_claim_in_background() {
        let (dispatcher, worker) = InferenceProofDispatcher::spawn(
            Arc::new(StubInferenceBackend),
            4,
            31_337,
            [0x77u8; 20],
        );
        let signer = AfirSigner::new(MlDsa65KeyPair::generate());
        let in_d = arkhe_core::hash_blake3(b"prompt");
        let out_d = arkhe_core::hash_blake3(b"completion");
        let root = arkhe_core::hash_blake3(b"root");
        let receipt = signer
            .issue_receipt(
                "sess-sp1",
                1,
                1_770_000_000,
                [0x44u8; 16],
                "bafk2-llama3",
                in_d,
                out_d,
                root,
            )
            .expect("receipt");

        let envelope = RoutedInferenceEnvelope {
            route: ProvenanceRoute::AfirDefault,
            session_id: "sess-sp1".to_string(),
            inference_root: root,
            proof: VerifiedProofArtifact::Afir(receipt),
        };

        let (job_id, rx) = dispatcher
            .submit_routed_inference(&envelope, "bafk2-llama3")
            .expect("enqueue");
        assert_eq!(job_id, Sp1ProofJobId(1));

        let proof = rx.await.expect("oneshot").expect("proof");
        assert_eq!(proof.proof_bytes.len(), 256);
        assert_eq!(proof.public_values.len(), 256);

        drop(dispatcher);
        worker.await.expect("worker exit");
    }
}
