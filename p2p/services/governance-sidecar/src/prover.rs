use arkhe_openclaw::{QuorumCertificate, ValidatorSet};
use zkvm_prover::{
    BftQuorumInput, GuestBftVote, GuestQuorumCertificate, GuestRequest, GuestValidatorSet,
    ProofArtifact, ProverClientError, ZkvmProverClient,
};

/// Asynchronous bridge connecting `governance-sidecar` OpenCLAW BFT `QuorumCertificate`s
/// to the dedicated `zkvm-prover` service for on-chain `Governance.sol` ratification.
#[derive(Clone, Debug)]
pub struct BftQuorumProverBridge {
    client: ZkvmProverClient,
}

impl BftQuorumProverBridge {
    pub fn new(prover_base_url: impl Into<String>) -> Self {
        Self {
            client: ZkvmProverClient::new(prover_base_url),
        }
    }

    pub fn from_client(client: ZkvmProverClient) -> Self {
        Self { client }
    }

    /// Converts an OpenCLAW `ValidatorSet` and `QuorumCertificate` into a `BftQuorumInput`
    /// matching `arkhe-zkvm-guest`.
    pub fn build_bft_quorum_input(
        evm_chain_id: u64,
        governance_contract: [u8; 20],
        validator_set: &ValidatorSet,
        certificate: &QuorumCertificate,
    ) -> BftQuorumInput {
        let expected_validator_set_hash = *validator_set.validator_set_hash().as_bytes();
        let guest_vs = GuestValidatorSet {
            chain_id: validator_set.chain_id().to_string(),
            epoch: validator_set.epoch(),
            byzantine_nodes: validator_set.byzantine_nodes(),
            validators: validator_set.validators().clone(),
            validator_set_hash: expected_validator_set_hash,
        };
        let guest_votes = certificate
            .votes
            .iter()
            .map(|v| GuestBftVote {
                chain_id: v.chain_id.clone(),
                epoch: v.epoch,
                validator_set_hash: *v.validator_set_hash.as_bytes(),
                voter_id: v.voter_id.clone(),
                proposal_id: *v.proposal_id.as_bytes(),
                approve: v.approve,
                round: v.round,
                signature: v.signature.clone(),
            })
            .collect();
        let guest_cert = GuestQuorumCertificate {
            chain_id: certificate.chain_id.clone(),
            epoch: certificate.epoch,
            validator_set_hash: *certificate.validator_set_hash.as_bytes(),
            proposal_id: *certificate.proposal_id.as_bytes(),
            round: certificate.round,
            approve: certificate.approve,
            votes: guest_votes,
            certificate_hash: *certificate.certificate_hash.as_bytes(),
        };

        BftQuorumInput {
            evm_chain_id,
            governance_contract,
            expected_validator_set_hash,
            expected_epoch: validator_set.epoch(),
            validator_set: guest_vs,
            certificate: guest_cert,
        }
    }

    /// Non-blocking submission of a `BftQuorum` proving job; returns immediately with `job_id`.
    pub async fn enqueue_bft_quorum(
        &self,
        evm_chain_id: u64,
        governance_contract: [u8; 20],
        validator_set: &ValidatorSet,
        certificate: &QuorumCertificate,
    ) -> Result<String, ProverClientError> {
        let input = Self::build_bft_quorum_input(
            evm_chain_id,
            governance_contract,
            validator_set,
            certificate,
        );
        self.client
            .submit_request(&GuestRequest::BftQuorum(input))
            .await
    }

    /// Submits a `BftQuorum` job asynchronously and awaits `(program_vkey, public_values, proof_bytes)`.
    pub async fn prove_bft_quorum(
        &self,
        evm_chain_id: u64,
        governance_contract: [u8; 20],
        validator_set: &ValidatorSet,
        certificate: &QuorumCertificate,
    ) -> Result<ProofArtifact, ProverClientError> {
        let input = Self::build_bft_quorum_input(
            evm_chain_id,
            governance_contract,
            validator_set,
            certificate,
        );
        self.client.prove_bft_quorum(input).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use arkhe_openclaw::BftVote;
    use ed25519_dalek::SigningKey;
    use std::net::SocketAddr;
    use std::sync::Arc;
    use std::time::Duration;
    use zkvm_prover::{
        groth16_selector, guest_image_id, spawn_prover_server, BoundedProverQueue, ProverBackend,
        ProverError, ProverQueueConfig, GROTH16_SEAL_BYTES,
    };

    struct TestBftBackend;

    #[async_trait::async_trait]
    impl ProverBackend for TestBftBackend {
        async fn prove(&self, request: GuestRequest) -> Result<ProofArtifact, ProverError> {
            let GuestRequest::BftQuorum(_input) = request else {
                return Err(ProverError::ProvingFailed("expected BftQuorum".into()));
            };
            let selector = groth16_selector();
            let mut proof_bytes = Vec::with_capacity(GROTH16_SEAL_BYTES);
            proof_bytes.extend_from_slice(&selector);
            proof_bytes.extend_from_slice(&[0x22u8; 256]);
            Ok(ProofArtifact {
                program_vkey: guest_image_id(),
                public_values: vec![0u8; 320],
                proof_bytes,
                journal_digest: [0u8; 32],
                claim_digest: [0u8; 32],
                seal_selector: selector,
            })
        }
    }

    #[tokio::test]
    async fn governance_sidecar_bft_prover_bridge_submits_and_receives_proof_payload() {
        let queue =
            BoundedProverQueue::spawn(Arc::new(TestBftBackend), ProverQueueConfig::default());
        let addr: SocketAddr = "127.0.0.1:0".parse().unwrap();
        let (bound_addr, handle) = spawn_prover_server(addr, queue).await.unwrap();

        let mut keys = Vec::new();
        let mut validators = Vec::new();
        for i in 1..=4u8 {
            let sk = SigningKey::from_bytes(&[i * 19; 32]);
            let id = format!("validator-{i}");
            validators.push((id.clone(), sk.verifying_key()));
            keys.push((id, sk));
        }
        let vs = ValidatorSet::new("arkhe-testnet-1", 1, validators, 1).unwrap();
        let mut sim = arkhe_openclaw::BftConsensusSimulator::new(vs.clone()).unwrap();
        let proposal_id = arkhe_core::hash_blake3(b"ratify-epoch-2");
        let mut cert = None;
        for (id, sk) in keys.iter().take(3) {
            let vote = BftVote::new_signed(&vs, id.clone(), proposal_id, true, 1, sk).unwrap();
            let _ = sim.cast_vote(vote).unwrap();
            if let Some(qc) = sim.quorum_certificate(&proposal_id, 1) {
                cert = Some(qc.clone());
            }
        }
        let cert = cert.expect("3/4 votes must produce a QuorumCertificate");

        let client = ZkvmProverClient::with_timeouts(
            format!("http://{bound_addr}"),
            Duration::from_millis(10),
            Duration::from_secs(5),
        );
        let bridge = BftQuorumProverBridge::from_client(client);
        let artifact = bridge
            .prove_bft_quorum(31337, [0x11u8; 20], &vs, &cert)
            .await
            .unwrap();

        assert_eq!(artifact.program_vkey, guest_image_id());
        assert_eq!(artifact.public_values.len(), 320);
        assert_eq!(artifact.proof_bytes.len(), GROTH16_SEAL_BYTES);
        assert_eq!(&artifact.proof_bytes[..4], &groth16_selector());

        handle.abort();
    }
}
