use arkhe_core::Digest32;
use zkvm_prover::{
    GuestProvenanceRoute, GuestRequest, InferenceClaimInput, ProofArtifact, ProverClientError,
    ZkvmProverClient,
};

/// Asynchronous bridge connecting `omninode` AFiR / Intel TDX / ZKML inference claims
/// to the dedicated `zkvm-prover` service for on-chain `InferenceAttestation.sol` anchoring.
#[derive(Clone, Debug)]
pub struct InferenceProverBridge {
    client: ZkvmProverClient,
}

impl InferenceProverBridge {
    pub fn new(prover_base_url: impl Into<String>) -> Self {
        Self {
            client: ZkvmProverClient::new(prover_base_url),
        }
    }

    pub fn from_client(client: ZkvmProverClient) -> Self {
        Self { client }
    }

    /// Builds an `InferenceClaimInput` for AFiR, Intel TDX, or ZKML provenance routes.
    #[allow(clippy::too_many_arguments)]
    pub fn build_inference_claim_input(
        chain_id: u64,
        verifying_contract: [u8; 20],
        inference_root: Digest32,
        model_weights_cid_hash: Digest32,
        provenance_route: GuestProvenanceRoute,
        proof_digest: Digest32,
        measurement_digest: Digest32,
        prover_pubkey: Vec<u8>,
        signature_or_evidence: Vec<u8>,
    ) -> InferenceClaimInput {
        InferenceClaimInput {
            chain_id,
            verifying_contract,
            inference_root: *inference_root.as_bytes(),
            model_weights_cid_hash: *model_weights_cid_hash.as_bytes(),
            provenance_route,
            proof_digest: *proof_digest.as_bytes(),
            measurement_digest: *measurement_digest.as_bytes(),
            prover_pubkey,
            signature_or_evidence,
        }
    }

    /// Non-blocking submission of an `InferenceClaim` proving job; returns immediately with `job_id`.
    pub async fn enqueue_inference_claim(
        &self,
        input: InferenceClaimInput,
    ) -> Result<String, ProverClientError> {
        self.client
            .submit_request(&GuestRequest::InferenceClaim(input))
            .await
    }

    /// Submits an `InferenceClaim` job asynchronously and awaits `(program_vkey, public_values, proof_bytes)`.
    pub async fn prove_inference_claim(
        &self,
        input: InferenceClaimInput,
    ) -> Result<ProofArtifact, ProverClientError> {
        self.client.prove_inference_claim(input).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::SocketAddr;
    use std::sync::Arc;
    use std::time::Duration;
    use zkvm_prover::{
        groth16_selector, guest_image_id, spawn_prover_server, BoundedProverQueue, ProverBackend,
        ProverError, ProverQueueConfig, GROTH16_SEAL_BYTES,
    };

    struct TestInferenceBackend;

    #[async_trait::async_trait]
    impl ProverBackend for TestInferenceBackend {
        async fn prove(&self, request: GuestRequest) -> Result<ProofArtifact, ProverError> {
            let GuestRequest::InferenceClaim(_claim) = request else {
                return Err(ProverError::ProvingFailed("expected InferenceClaim".into()));
            };
            let selector = groth16_selector();
            let mut proof_bytes = Vec::with_capacity(GROTH16_SEAL_BYTES);
            proof_bytes.extend_from_slice(&selector);
            proof_bytes.extend_from_slice(&[0x33u8; 256]);
            Ok(ProofArtifact {
                program_vkey: guest_image_id(),
                public_values: vec![0u8; 256],
                proof_bytes,
                journal_digest: [0u8; 32],
                claim_digest: [0u8; 32],
                seal_selector: selector,
            })
        }
    }

    #[tokio::test]
    async fn omninode_inference_prover_bridge_submits_and_receives_proof_payload() {
        let queue =
            BoundedProverQueue::spawn(Arc::new(TestInferenceBackend), ProverQueueConfig::default());
        let addr: SocketAddr = "127.0.0.1:0".parse().unwrap();
        let (bound_addr, handle) = spawn_prover_server(addr, queue).await.unwrap();

        let quote = b"intel-tdx-dcap-quote-v4".to_vec();
        let claim = InferenceProverBridge::build_inference_claim_input(
            31337,
            [0x77u8; 20],
            arkhe_core::hash_blake3(b"inference-root-1"),
            arkhe_core::hash_blake3(b"bafk2-llama3-weights"),
            GuestProvenanceRoute::TeeAccelerated,
            arkhe_core::hash_blake3(&quote),
            arkhe_core::hash_blake3(b"tdx-mrtd"),
            b"tdx-enclave-pk".to_vec(),
            quote,
        );

        let client = ZkvmProverClient::with_timeouts(
            format!("http://{bound_addr}"),
            Duration::from_millis(10),
            Duration::from_secs(5),
        );
        let bridge = InferenceProverBridge::from_client(client);
        let artifact = bridge.prove_inference_claim(claim).await.unwrap();

        assert_eq!(artifact.program_vkey, guest_image_id());
        assert_eq!(artifact.public_values.len(), 256);
        assert_eq!(artifact.proof_bytes.len(), GROTH16_SEAL_BYTES);
        assert_eq!(&artifact.proof_bytes[..4], &groth16_selector());

        handle.abort();
    }
}
