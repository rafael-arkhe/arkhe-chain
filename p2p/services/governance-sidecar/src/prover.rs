use std::sync::Arc;

use arkhe_openclaw::{QuorumCertificate, ValidatorSet};
use arkhe_sp1_prover::{
    bft_quorum_from_openclaw, GuestRequest, Sp1Groth16Backend, Sp1Groth16Proof, Sp1ProofJobId,
    Sp1ProverConfig, Sp1ProverError, Sp1ProverHandle, Sp1ProverWorker, Sp1SdkProverBackend,
};
use tokio::sync::oneshot;
use tokio::task::JoinHandle;

/// Despachante assíncrono de provas SP1 BN254 Groth16 para ratificação de quórum
/// BFT OpenCLAW no serviço `governance-sidecar`.
#[derive(Clone)]
pub struct BftQuorumProofDispatcher {
    handle: Sp1ProverHandle,
    evm_chain_id: u64,
    governance_contract: [u8; 20],
}

impl BftQuorumProofDispatcher {
    pub fn new(handle: Sp1ProverHandle, evm_chain_id: u64, governance_contract: [u8; 20]) -> Self {
        Self {
            handle,
            evm_chain_id,
            governance_contract,
        }
    }

    /// Inicia um worker em segundo plano com o backend fornecido.
    pub fn spawn(
        backend: Arc<dyn Sp1Groth16Backend>,
        queue_capacity: usize,
        evm_chain_id: u64,
        governance_contract: [u8; 20],
    ) -> (Self, JoinHandle<()>) {
        let (handle, join_handle) = Sp1ProverWorker::spawn(backend, queue_capacity);
        (
            Self::new(handle, evm_chain_id, governance_contract),
            join_handle,
        )
    }

    /// Tenta iniciar o worker SP1 de produção a partir das variáveis de ambiente.
    pub fn try_spawn_from_env(
        evm_chain_id: u64,
        governance_contract: [u8; 20],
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
            evm_chain_id,
            governance_contract,
        )))
    }

    pub fn program_vkey(&self) -> [u8; 32] {
        self.handle.program_vkey()
    }

    /// Enfileira um certificado de quórum BFT OpenCLAW para geração de prova em segundo plano.
    pub fn submit_quorum_certificate(
        &self,
        validator_set: &ValidatorSet,
        certificate: &QuorumCertificate,
    ) -> Result<
        (
            Sp1ProofJobId,
            oneshot::Receiver<Result<Sp1Groth16Proof, Sp1ProverError>>,
        ),
        Sp1ProverError,
    > {
        let input = bft_quorum_from_openclaw(
            self.evm_chain_id,
            self.governance_contract,
            validator_set,
            certificate,
        );
        self.handle
            .submit_background(GuestRequest::BftQuorum(input))
    }

    /// Submete e aguarda a prova SP1 BN254 Groth16 do certificado de quórum BFT.
    pub async fn prove_quorum_certificate(
        &self,
        validator_set: &ValidatorSet,
        certificate: &QuorumCertificate,
    ) -> Result<Sp1Groth16Proof, Sp1ProverError> {
        let input = bft_quorum_from_openclaw(
            self.evm_chain_id,
            self.governance_contract,
            validator_set,
            certificate,
        );
        self.handle.prove(GuestRequest::BftQuorum(input)).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use arkhe_openclaw::BftVote;
    use arkhe_sp1_prover::{strip_sp1_proof_prefix, GROTH16_PROOF_LEN};
    use async_trait::async_trait;
    use ed25519_dalek::{Signer, SigningKey};

    struct StubBftBackend;

    #[async_trait]
    impl Sp1Groth16Backend for StubBftBackend {
        async fn prove_groth16(
            &self,
            request: GuestRequest,
        ) -> Result<Sp1Groth16Proof, Sp1ProverError> {
            assert_eq!(request.kind(), "bft_quorum");
            let mut raw = vec![0xa4, 0x59, 0x4c, 0x59];
            raw.extend_from_slice(&[0x66u8; GROTH16_PROOF_LEN]);
            let (proof_256, selector) = strip_sp1_proof_prefix(&raw)?;
            Ok(Sp1Groth16Proof {
                program_vkey: self.program_vkey(),
                public_values: vec![0u8; 320],
                proof_bytes: proof_256.to_vec(),
                sp1_verifier_selector: selector,
            })
        }

        fn program_vkey(&self) -> [u8; 32] {
            [0x22u8; 32]
        }
    }

    #[tokio::test]
    async fn dispatches_bft_quorum_in_background() {
        let (dispatcher, worker) =
            BftQuorumProofDispatcher::spawn(Arc::new(StubBftBackend), 4, 31_337, [0x11u8; 20]);

        let mut keys = Vec::new();
        let mut validators = Vec::new();
        for i in 1..=4u8 {
            let id = format!("validator-{i}");
            let sk = SigningKey::from_bytes(&[i * 19; 32]);
            validators.push((id.clone(), sk.verifying_key()));
            keys.push((id, sk));
        }
        let vs = ValidatorSet::new("arkhe-testnet-1", 1, validators, 1).expect("validator set");
        let proposal_id = arkhe_core::hash_blake3(b"proposal-sp1");

        let mut votes = Vec::new();
        for (id, sk) in keys.iter().take(3) {
            let mut vote = BftVote {
                chain_id: vs.chain_id().to_string(),
                epoch: vs.epoch(),
                validator_set_hash: vs.validator_set_hash(),
                voter_id: id.clone(),
                proposal_id,
                approve: true,
                round: 1,
                signature: Vec::new(),
            };
            let digest = vote.signing_digest().expect("digest");
            vote.signature = sk.sign(digest.as_bytes()).to_bytes().to_vec();
            votes.push(vote);
        }
        let cert = QuorumCertificate {
            chain_id: vs.chain_id().to_string(),
            epoch: vs.epoch(),
            validator_set_hash: vs.validator_set_hash(),
            proposal_id,
            round: 1,
            approve: true,
            votes,
            certificate_hash: arkhe_core::hash_blake3(b"qc-hash"),
        };

        let (job_id, rx) = dispatcher
            .submit_quorum_certificate(&vs, &cert)
            .expect("enqueue");
        assert_eq!(job_id, Sp1ProofJobId(1));

        let proof = rx.await.expect("oneshot").expect("proof");
        assert_eq!(proof.proof_bytes.len(), 256);
        assert_eq!(proof.public_values.len(), 320);

        drop(dispatcher);
        worker.await.expect("worker exit");
    }
}
