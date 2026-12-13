use arkhe_ann_spec::rsi_evidence::RsiEvidenceBundle;
use arkhe_core::hash_blake3;
use arkhe_openclaw::{
    BftVote, GovernanceGateError, HumanQuorumAttestation, ProposalScope, ProposalVerdict,
    SelfImprovementProposal,
};
use ed25519_dalek::{SigningKey, VerifyingKey};
use governance_sidecar::{
    current_unix_timestamp, GateAction, GovernanceConfig, GovernanceEngine, GovernanceError,
    IpcRequest, IpcResponse, MetacognitiveProfile, SidecarIpcClient, SidecarServer,
    VerificationOutcome,
};
use std::collections::{BTreeMap, HashMap};

const REAL_RSI_FIXTURE: &str =
    include_str!("../../../tests/fixtures/rsi_step_delta_v3_3_sharp.json");
const TRUSTED_PUBKEY_BYTES: [u8; 32] = [
    0x4f, 0x35, 0x5b, 0xdc, 0xb7, 0xcc, 0x0a, 0xf7, 0x28, 0xef, 0x3c, 0xce, 0xb9, 0x61, 0x5d, 0x90,
    0x68, 0x4b, 0xb5, 0xb2, 0xca, 0x5f, 0x85, 0x9a, 0xb0, 0xf0, 0xb7, 0x04, 0x07, 0x58, 0x71, 0xaa,
];

fn deterministic_key(seed: u64) -> SigningKey {
    let mut bytes = [0u8; 32];
    bytes[..8].copy_from_slice(&seed.to_le_bytes());
    SigningKey::from_bytes(&bytes)
}

fn make_valid_evidence_bundle() -> RsiEvidenceBundle {
    serde_json::from_str(REAL_RSI_FIXTURE).expect("parse valid NIP-01 RSI fixture")
}

type KeyList = Vec<(String, SigningKey)>;

fn build_test_engine() -> (GovernanceEngine, KeyList, KeyList) {
    let sidecar_key = deterministic_key(1000);
    let mut validators = HashMap::new();
    let mut val_keys = Vec::new();
    for i in 0..4u64 {
        let sk = deterministic_key(10 + i);
        let id = format!("val_{i}");
        validators.insert(id.clone(), sk.verifying_key());
        val_keys.push((id, sk));
    }

    let mut human_ops: HashMap<String, VerifyingKey> = HashMap::new();
    let mut op_keys = Vec::new();
    for i in 0..3u64 {
        let sk = deterministic_key(200 + i);
        let id = format!("human_op_{i}");
        human_ops.insert(id.clone(), sk.verifying_key());
        op_keys.push((id, sk));
    }

    let engine = GovernanceEngine::new(GovernanceConfig {
        sidecar_signing_key: sidecar_key,
        validators,
        byzantine_nodes: 1,
        human_operators: human_ops,
        human_quorum_threshold: 2,
        lease_ttl_secs: 120,
        ledger_path: None,
        trusted_telemetry_pubkeys: vec![TRUSTED_PUBKEY_BYTES],
    })
    .unwrap();

    (engine, val_keys, op_keys)
}

#[test]
fn test_governance_engine_rejects_duplicate_human_verifying_key() {
    let sidecar_key = deterministic_key(1001);
    let mut validators = HashMap::new();
    for i in 0..4u64 {
        let sk = deterministic_key(30 + i);
        validators.insert(format!("val_{i}"), sk.verifying_key());
    }

    let dup_key = deterministic_key(300).verifying_key();
    let mut human_ops = HashMap::new();
    human_ops.insert("op_a".to_string(), dup_key);
    human_ops.insert("op_b".to_string(), dup_key);

    let err = match GovernanceEngine::new(GovernanceConfig {
        sidecar_signing_key: sidecar_key,
        validators,
        byzantine_nodes: 1,
        human_operators: human_ops,
        human_quorum_threshold: 2,
        lease_ttl_secs: 120,
        ledger_path: None,
        trusted_telemetry_pubkeys: vec![TRUSTED_PUBKEY_BYTES],
    }) {
        Ok(_) => panic!("Chave pública duplicada entre operadores humanos deve ser rejeitada"),
        Err(err) => err,
    };

    assert!(matches!(
        err,
        GovernanceError::Gate(GovernanceGateError::DuplicateVerifyingKey { .. })
    ));
}

#[test]
fn test_governance_engine_rejects_empty_trusted_telemetry_pubkeys() {
    let sidecar_key = deterministic_key(1002);
    let mut validators = HashMap::new();
    for i in 0..4u64 {
        let sk = deterministic_key(40 + i);
        validators.insert(format!("val_{i}"), sk.verifying_key());
    }
    let mut human_ops = HashMap::new();
    for i in 0..3u64 {
        let sk = deterministic_key(400 + i);
        human_ops.insert(format!("op_{i}"), sk.verifying_key());
    }

    let err = match GovernanceEngine::new(GovernanceConfig {
        sidecar_signing_key: sidecar_key,
        validators,
        byzantine_nodes: 1,
        human_operators: human_ops,
        human_quorum_threshold: 2,
        lease_ttl_secs: 120,
        ledger_path: None,
        trusted_telemetry_pubkeys: Vec::new(),
    }) {
        Ok(_) => panic!("Lista trusted_telemetry_pubkeys vazia deve ser rejeitada"),
        Err(err) => err,
    };

    assert!(matches!(err, GovernanceError::InvalidEvidence(_)));
}

#[test]
fn test_evaluate_gate_rejects_missing_evidence_bundle() {
    let (mut engine, _, _) = build_test_engine();
    let mut constraints = BTreeMap::new();
    constraints.insert("non_harm".to_string(), VerificationOutcome::Pass);
    let lease = engine
        .evaluate_gate(
            "quadratic-agi",
            "cp-missing-bundle",
            &MetacognitiveProfile {
                metacognitive_accuracy: VerificationOutcome::Pass,
                error_recovery: VerificationOutcome::Pass,
            },
            &constraints,
            None,
        )
        .unwrap();

    assert!(!lease.decision.allowed);
    assert_eq!(lease.decision.action, GateAction::Rollback);
    assert_eq!(
        lease.decision.error.as_deref(),
        Some("missing_evidence_bundle")
    );
}

#[tokio::test]
async fn test_sidecar_ipc_gate_evidence_and_human_quorum_flow() {
    let (engine, val_keys, op_keys) = build_test_engine();
    let verifier = engine.verifier();
    let validator_set = engine.validator_set().clone();
    let sock_path = std::env::temp_dir().join(format!(
        "arkhe_sidecar_integ_{}_{}.sock",
        std::process::id(),
        current_unix_timestamp()
    ));

    let server = SidecarServer::bind(&sock_path, engine).unwrap();
    let server_handle = tokio::spawn(async move {
        let _ = server.serve().await;
    });

    let client = SidecarIpcClient::new(&sock_path);

    // 1. Health check
    let health = client.send(&IpcRequest::Health).await.unwrap();
    match health {
        IpcResponse::Health {
            sidecar_pubkey_hex,
            validator_count,
            human_quorum_threshold,
            ..
        } => {
            assert_eq!(sidecar_pubkey_hex, verifier.sidecar_pubkey_hex());
            assert_eq!(validator_count, 4);
            assert_eq!(human_quorum_threshold, 2);
        }
        other => panic!("Expected Health response, got {other:?}"),
    }

    // 2. Valid gate evaluation with valid RsiEvidenceBundle -> signed lease
    let valid_bundle = make_valid_evidence_bundle();
    let mut constraints = BTreeMap::new();
    constraints.insert("non_harm".to_string(), VerificationOutcome::Pass);
    let gate_resp = client
        .send(&IpcRequest::EvaluateGate {
            runtime_id: "quadratic-agi".to_string(),
            checkpoint_digest: "cp-digest-1".to_string(),
            profile: MetacognitiveProfile {
                metacognitive_accuracy: VerificationOutcome::Pass,
                error_recovery: VerificationOutcome::Pass,
            },
            constraint_outcomes: constraints.clone(),
            evidence_bundle: Some(valid_bundle.clone()),
        })
        .await
        .unwrap();

    match gate_resp {
        IpcResponse::GateLease { lease } => {
            assert!(lease.decision.allowed);
            assert_eq!(lease.decision.action, GateAction::Continue);
            assert_eq!(lease.evidence_hash, valid_bundle.final_accumulator_hash);
            verifier
                .verify_lease(&lease, Some("cp-digest-1"), current_unix_timestamp())
                .unwrap();
        }
        other => panic!("Expected GateLease, got {other:?}"),
    }

    // 3. Tampered RsiEvidenceBundle -> denied with rollback & recorded in ledger
    let mut tampered_bundle = valid_bundle.clone();
    tampered_bundle.steps[0].payload.loss_e6 += 1;
    let bad_resp = client
        .send(&IpcRequest::EvaluateGate {
            runtime_id: "quadratic-agi".to_string(),
            checkpoint_digest: "cp-digest-2".to_string(),
            profile: MetacognitiveProfile {
                metacognitive_accuracy: VerificationOutcome::Pass,
                error_recovery: VerificationOutcome::Pass,
            },
            constraint_outcomes: constraints.clone(),
            evidence_bundle: Some(tampered_bundle),
        })
        .await
        .unwrap();

    match bad_resp {
        IpcResponse::GateLease { lease } => {
            assert!(!lease.decision.allowed);
            assert_eq!(lease.decision.action, GateAction::Rollback);
            assert!(verifier
                .verify_lease(&lease, Some("cp-digest-2"), current_unix_timestamp())
                .is_err());
        }
        other => panic!("Expected GateLease denial, got {other:?}"),
    }

    // 4. Protected SelfImprovementProposal: scope downgrade attempt fails closed via verify_id()
    let proposal = SelfImprovementProposal::new(
        "quadratic-agi".to_string(),
        "Update LoRA policy weights".to_string(),
        "bafk2-weights-v2".to_string(),
        acc_hash,
        current_unix_timestamp(),
        ProposalScope::ProtectedWeights,
    );

    let bft_votes: Vec<BftVote> = val_keys[0..3]
        .iter()
        .map(|(vid, sk)| {
            BftVote::new_signed(
                &validator_set,
                vid.clone(),
                proposal.proposal_id,
                true,
                1,
                sk,
            )
            .unwrap()
        })
        .collect();

    let mut downgraded = proposal.clone();
    downgraded.scope = ProposalScope::Standard;
    let rejected_downgrade = client
        .send(&IpcRequest::SubmitProposal {
            protocol_version: 2,
            runtime_id: "quadratic-agi".to_string(),
            proposal: downgraded,
            round: 1,
            evidence_bundle: Some(valid_bundle.clone()),
            bft_votes: bft_votes.clone(),
        })
        .await
        .unwrap();
    assert!(matches!(rejected_downgrade, IpcResponse::Error { .. }));

    // 5. Protected proposal without BFT QuorumCertificate cannot get a lease even with 2 human attestations
    let no_qc_proposal = SelfImprovementProposal::new(
        "quadratic-agi".to_string(),
        "Update LoRA policy weights without BFT quorum".to_string(),
        "bafk2-weights-no-qc".to_string(),
        hash_blake3(b"eval-verdict-no-qc"),
        current_unix_timestamp(),
        ProposalScope::ProtectedWeights,
    );
    let no_qc_resp = client
        .send(&IpcRequest::SubmitProposal {
            runtime_id: "quadratic-agi".to_string(),
            proposal: no_qc_proposal.clone(),
            round: 1,
            evidence_bundle: Some(valid_bundle.clone()),
            bft_votes: Vec::new(),
        })
        .await
        .unwrap();
    let no_qc_id = match no_qc_resp {
        IpcResponse::ProposalEvaluated { result } => {
            assert_eq!(result.verdict, ProposalVerdict::Pending);
            assert!(result.lease.is_none());
            assert!(result.execution_permit.is_none());
            result.proposal_id
        }
        other => panic!("Expected ProposalEvaluated, got {other:?}"),
    };

    let now = current_unix_timestamp();
    let no_qc_att0 = HumanQuorumAttestation::new_signed(
        validator_set.chain_id(),
        validator_set.epoch(),
        op_keys[0].0.clone(),
        &no_qc_proposal,
        true,
        now,
        &op_keys[0].1,
    )
    .unwrap();
    let no_qc_att1 = HumanQuorumAttestation::new_signed(
        validator_set.chain_id(),
        validator_set.epoch(),
        op_keys[1].0.clone(),
        &no_qc_proposal,
        true,
        now,
        &op_keys[1].1,
    )
    .unwrap();
    let no_qc_quorum_resp = client
        .send(&IpcRequest::SubmitHumanQuorumSignatures {
            runtime_id: "quadratic-agi".to_string(),
            proposal_id: no_qc_id,
            attestations: vec![no_qc_att0, no_qc_att1],
        })
        .await
        .unwrap();
    match no_qc_quorum_resp {
        IpcResponse::ProposalEvaluated { result } => {
            assert_eq!(result.human_signatures_collected, 2);
            assert!(
                result.lease.is_none(),
                "Proposta protegida sem QuorumCertificate BFT não pode receber lease"
            );
            assert!(result.execution_permit.is_none());
        }
        other => panic!("Expected ProposalEvaluated without lease, got {other:?}"),
    }

    // 6. Submit protected proposal with BFT QuorumCertificate -> RequiresHumanQuorum, no lease yet
    let prop_resp = client
        .send(&IpcRequest::SubmitProposal {
            protocol_version: 2,
            runtime_id: "quadratic-agi".to_string(),
            proposal: proposal.clone(),
            round: 1,
            evidence_bundle: Some(valid_bundle.clone()),
            bft_votes,
        })
        .await
        .unwrap();

    let prop_id_hex = match prop_resp {
        IpcResponse::ProposalEvaluated { result } => {
            assert_eq!(result.verdict, ProposalVerdict::RequiresHumanQuorum);
            assert!(result.human_quorum_certificate.is_none());
            assert!(result.execution_permit.is_none());
            assert!(result.lease.is_none());
            result.proposal_id
        }
        other => panic!("Expected ProposalEvaluated, got {other:?}"),
    };

    // 7. Cross-epoch attestation replay is rejected fail-closed
    let stale_epoch_att = HumanQuorumAttestation::new_signed(
        validator_set.chain_id(),
        validator_set.epoch() + 99,
        op_keys[0].0.clone(),
        &proposal,
        true,
        now,
        &op_keys[0].1,
    )
    .unwrap();
    let bad_epoch_resp = client
        .send(&IpcRequest::SubmitHumanQuorumSignatures {
            runtime_id: "quadratic-agi".to_string(),
            proposal_id: prop_id_hex.clone(),
            attestations: vec![stale_epoch_att],
        })
        .await
        .unwrap();
    assert!(matches!(bad_epoch_resp, IpcResponse::Error { .. }));

    // 8. Submit 2 valid fresh human operator Ed25519 attestations -> permit + certificate + signed lease
    let att0 = HumanQuorumAttestation::new_signed(
        validator_set.chain_id(),
        validator_set.epoch(),
        op_keys[0].0.clone(),
        &proposal,
        true,
        now,
        &op_keys[0].1,
    )
    .unwrap();
    let att1 = HumanQuorumAttestation::new_signed(
        validator_set.chain_id(),
        validator_set.epoch(),
        op_keys[1].0.clone(),
        &proposal,
        true,
        now,
        &op_keys[1].1,
    )
    .unwrap();

    let quorum_resp = client
        .send(&IpcRequest::SubmitHumanQuorumAttestations {
            runtime_id: "quadratic-agi".to_string(),
            proposal_id: prop_id_hex,
            attestations: vec![att0, att1],
        })
        .await
        .unwrap();

    let envelope = match quorum_resp {
        IpcResponse::ProposalEvaluated { result } => {
            assert_eq!(result.human_signatures_collected, 2);
            let permit = result
                .execution_permit
                .expect("GovernanceExecutionPermit issued");
            assert_eq!(permit.proposal_id, proposal.proposal_id);
            assert_eq!(permit.scope, ProposalScope::ProtectedWeights);
            assert_eq!(permit.verified_human_signers.len(), 2);
            let cert = result.human_quorum_certificate.expect("certificate issued");
            let lease = result.lease.expect("commit lease issued");
            verifier
                .verify_proposal_commit(
                    &proposal,
                    &ProposalVerdict::RequiresHumanQuorum,
                    &lease,
                    Some(&cert),
                    current_unix_timestamp(),
                )
                .unwrap();

            // Verify offline against pinned ValidatorSet and HumanQuorumRegistry
            let permit = GovernanceExecutionGate::verify_envelope(
                &env,
                &validator_set,
                &human_registry,
                now,
                DEFAULT_MAX_ATTESTATION_AGE_SECS,
            )
            .expect("offline SignedGovernanceEnvelope verification must pass");
            assert_eq!(permit.proposal_id, proposal.proposal_id);
            assert_eq!(permit.verdict, ProposalVerdict::RequiresHumanQuorum);
            assert_eq!(permit.verified_human_signers.len(), 2);
            env
        }
        other => panic!("Expected certified ProposalEvaluated, got {other:?}"),
    };

    // 6b. Verify the SignedGovernanceEnvelope via IPC VerifyGovernanceEnvelope
    let verify_resp = client
        .send(&IpcRequest::VerifyGovernanceEnvelope {
            runtime_id: "quadratic-agi".to_string(),
            envelope,
            now: Some(now),
        })
        .await
        .unwrap();
    match verify_resp {
        IpcResponse::EnvelopeVerified { permit } => {
            assert_eq!(permit.proposal_id, proposal.proposal_id);
            assert_eq!(permit.scope, ProposalScope::ProtectedWeights);
        }
        other => panic!("Expected EnvelopeVerified, got {other:?}"),
    }

    // 9. Verify hash-chained audit ledger
    let ledger_resp = client.send(&IpcRequest::GetAuditLedger).await.unwrap();
    match ledger_resp {
        IpcResponse::AuditLedger {
            chain_valid,
            entries,
            ..
        } => {
            assert!(chain_valid);
            assert!(entries.len() >= 10);
        }
        other => panic!("Expected AuditLedger, got {other:?}"),
    }

    server_handle.abort();
    let _ = std::fs::remove_file(&sock_path);
}
