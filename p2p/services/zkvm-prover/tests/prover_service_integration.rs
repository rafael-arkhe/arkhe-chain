use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use tokio::sync::Notify;
use zkvm_prover::{
    encode_guest_request_frame, groth16_selector, guest_image_id, pinned_guest_image_id,
    spawn_prover_server, BftQuorumInput, BoundedProverQueue, GuestBftVote, GuestProvenanceRoute,
    GuestQuorumCertificate, GuestRequest, GuestValidatorSet, InferenceClaimInput, ProofArtifact,
    ProverBackend, ProverError, ProverJobState, ProverQueueConfig, SettlementBatchInput,
    SettlementVoucher, ZkvmProverClient, GROTH16_SEAL_BYTES, MAX_GUEST_INPUT_BYTES,
};

struct DeterministicTestBackend {
    gate: Option<Arc<Notify>>,
}

#[async_trait::async_trait]
impl ProverBackend for DeterministicTestBackend {
    async fn prove(&self, request: GuestRequest) -> Result<ProofArtifact, ProverError> {
        if let Some(gate) = &self.gate {
            gate.notified().await;
        }
        let public_len = match request {
            GuestRequest::SettlementBatch(_) => 192,
            GuestRequest::BftQuorum(_) => 320,
            GuestRequest::InferenceClaim(_) => 256,
        };
        let selector = groth16_selector();
        let mut proof_bytes = Vec::with_capacity(GROTH16_SEAL_BYTES);
        proof_bytes.extend_from_slice(&selector);
        proof_bytes.extend_from_slice(&[0xABu8; 256]);
        Ok(ProofArtifact {
            program_vkey: guest_image_id(),
            public_values: vec![0x01u8; public_len],
            proof_bytes,
            journal_digest: [0x02u8; 32],
            claim_digest: [0x03u8; 32],
            seal_selector: selector,
        })
    }
}

fn sample_settlement_request() -> GuestRequest {
    GuestRequest::SettlementBatch(SettlementBatchInput {
        chain_id: 31337,
        verifying_contract: [0x42u8; 20],
        channel_id: [0x11u8; 32],
        sender_pubkey: vec![0xAAu8; 32],
        expected_sender_pubkey_hash: [0x22u8; 32],
        max_deposit: 1000,
        vouchers: vec![SettlementVoucher {
            chain_id: 31337,
            verifying_contract: [0x42u8; 20],
            channel_id: [0x11u8; 32],
            cumulative_amount: 100,
            nonce: 1,
            settlement_digest: [0x33u8; 32],
            signature: vec![0x44u8; 64],
        }],
    })
}

fn sample_bft_request() -> GuestRequest {
    GuestRequest::BftQuorum(BftQuorumInput {
        evm_chain_id: 31337,
        governance_contract: [0x11u8; 20],
        expected_validator_set_hash: [0x22u8; 32],
        expected_epoch: 1,
        validator_set: GuestValidatorSet {
            chain_id: "arkhe-testnet-1".into(),
            epoch: 1,
            byzantine_nodes: 0,
            validators: BTreeMap::from([("v1".into(), [0x55u8; 32])]),
            validator_set_hash: [0x22u8; 32],
        },
        certificate: GuestQuorumCertificate {
            chain_id: "arkhe-testnet-1".into(),
            epoch: 1,
            validator_set_hash: [0x22u8; 32],
            proposal_id: [0x66u8; 32],
            round: 1,
            approve: true,
            votes: vec![GuestBftVote {
                chain_id: "arkhe-testnet-1".into(),
                epoch: 1,
                validator_set_hash: [0x22u8; 32],
                voter_id: "v1".into(),
                proposal_id: [0x66u8; 32],
                approve: true,
                round: 1,
                signature: vec![0x77u8; 64],
            }],
            certificate_hash: [0x88u8; 32],
        },
    })
}

fn sample_inference_request() -> GuestRequest {
    GuestRequest::InferenceClaim(InferenceClaimInput {
        chain_id: 31337,
        verifying_contract: [0x77u8; 20],
        inference_root: [0x11u8; 32],
        model_weights_cid_hash: [0x22u8; 32],
        provenance_route: GuestProvenanceRoute::ZkmlCertified,
        proof_digest: [0x33u8; 32],
        measurement_digest: [0u8; 32],
        prover_pubkey: b"zkml-prover".to_vec(),
        signature_or_evidence: b"ezkl-proof".to_vec(),
    })
}

#[tokio::test]
async fn prover_http_service_handles_all_three_job_types_asynchronously() {
    assert_eq!(guest_image_id(), pinned_guest_image_id());

    let queue = BoundedProverQueue::spawn(
        Arc::new(DeterministicTestBackend { gate: None }),
        ProverQueueConfig {
            queue_capacity: 8,
            max_concurrent_jobs: 2,
        },
    );
    let addr: SocketAddr = "127.0.0.1:0".parse().unwrap();
    let (bound_addr, handle) = spawn_prover_server(addr, queue).await.unwrap();

    let client = ZkvmProverClient::with_timeouts(
        format!("http://{bound_addr}"),
        Duration::from_millis(10),
        Duration::from_secs(5),
    );

    let GuestRequest::SettlementBatch(s) = sample_settlement_request() else {
        unreachable!()
    };
    let GuestRequest::BftQuorum(b) = sample_bft_request() else {
        unreachable!()
    };
    let GuestRequest::InferenceClaim(i) = sample_inference_request() else {
        unreachable!()
    };

    let (a_s, a_b, a_i) = tokio::try_join!(
        client.prove_settlement_batch(s),
        client.prove_bft_quorum(b),
        client.prove_inference_claim(i),
    )
    .unwrap();

    assert_eq!(a_s.public_values.len(), 192);
    assert_eq!(a_b.public_values.len(), 320);
    assert_eq!(a_i.public_values.len(), 256);
    assert_eq!(a_s.proof_bytes.len(), GROTH16_SEAL_BYTES);
    assert_eq!(a_b.proof_bytes.len(), GROTH16_SEAL_BYTES);
    assert_eq!(a_i.proof_bytes.len(), GROTH16_SEAL_BYTES);

    handle.abort();
}

#[tokio::test]
async fn bounded_queue_enforces_backpressure_and_oversized_input_cap() {
    let gate = Arc::new(Notify::new());
    let queue = BoundedProverQueue::spawn(
        Arc::new(DeterministicTestBackend {
            gate: Some(Arc::clone(&gate)),
        }),
        ProverQueueConfig {
            queue_capacity: 1,
            max_concurrent_jobs: 1,
        },
    );

    // Oversized input frame must be rejected immediately before enqueuing.
    let oversized = GuestRequest::InferenceClaim(InferenceClaimInput {
        chain_id: 1,
        verifying_contract: [0u8; 20],
        inference_root: [1u8; 32],
        model_weights_cid_hash: [2u8; 32],
        provenance_route: GuestProvenanceRoute::ZkmlCertified,
        proof_digest: [3u8; 32],
        measurement_digest: [0u8; 32],
        prover_pubkey: vec![0u8; 32],
        signature_or_evidence: vec![0xFFu8; MAX_GUEST_INPUT_BYTES + 128],
    });
    assert!(matches!(
        encode_guest_request_frame(&oversized),
        Err(ProverError::InputFrameOutOfBounds { .. })
    ));
    assert!(matches!(
        queue.submit(oversized).await,
        Err(ProverError::InputFrameOutOfBounds { .. })
    ));

    // Submit jobs while worker is blocked on `gate` until backpressure triggers.
    let first_id = queue.submit(sample_settlement_request()).await.unwrap();
    tokio::time::sleep(Duration::from_millis(20)).await;
    let status = queue.status(&first_id).await.unwrap();
    assert_eq!(status.state, ProverJobState::Proving);

    gate.notify_waiters();
    tokio::time::sleep(Duration::from_millis(30)).await;
    let done = queue.status(&first_id).await.unwrap();
    assert_eq!(done.state, ProverJobState::Completed);
}
