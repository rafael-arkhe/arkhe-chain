use arkhe_ann_spec::rsi_evidence::RsiEvidenceBundle;
use arkhe_core::Digest32;
use arkhe_crypto::{GatewayTrustPolicy, GatewayTrustRoot, MlDsa65KeyPair, RsiAdmissionCertificate};
use arkhe_openclaw::{
    BftVote, GovernanceGateError, HumanQuorumAttestation, ProposalScope, ProposalVerdict,
    SelfImprovementProposal,
};
use ed25519_dalek::{SigningKey, VerifyingKey};
use governance_sidecar::{
    compute_weights_hash, current_unix_timestamp, AuditEventType, GateAction, GovernanceConfig,
    GovernanceEngine, GovernanceError, IpcRequest, IpcResponse, MetacognitiveProfile,
    SidecarIpcClient, SidecarServer, VerificationOutcome, WeightGatePolicy, WeightGateProposal,
    WeightPayload, MAX_WEIGHT_PAYLOAD_BYTES,
};
use std::collections::{BTreeMap, HashMap};
use std::path::PathBuf;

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

fn make_test_gateway() -> (MlDsa65KeyPair, SigningKey, GatewayTrustPolicy) {
    let gw_pqc = MlDsa65KeyPair::generate();
    let gw_ed = deterministic_key(900);
    let policy = GatewayTrustPolicy::single(GatewayTrustRoot {
        gateway_id: "gw-sidecar-test".to_string(),
        pqc_pubkey: gw_pqc.public.clone(),
        ed25519_pubkey: gw_ed.verifying_key().to_bytes(),
    });
    (gw_pqc, gw_ed, policy)
}

fn issue_test_cert(
    proposal: &SelfImprovementProposal,
    gw_pqc: &MlDsa65KeyPair,
    gw_ed: &SigningKey,
) -> RsiAdmissionCertificate {
    RsiAdmissionCertificate::issue(
        proposal.proposal_id,
        proposal.eval_verdict_hash,
        arkhe_core::hash_blake3(b"sidecar-delta-bundle"),
        arkhe_core::hash_blake3(b"sidecar-nostr-event"),
        proposal.scope,
        arkhe_core::hash_blake3(b"sidecar-weight-manifest"),
        current_unix_timestamp(),
        "gw-sidecar-test".to_string(),
        gw_pqc,
        gw_ed,
    )
    .expect("valid gateway admission certificate")
}

fn build_test_engine_with_journal(
    replay_journal_path: Option<PathBuf>,
) -> (GovernanceEngine, KeyList, KeyList, MlDsa65KeyPair, SigningKey) {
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

    let (gw_pqc, gw_ed, gateway_policy) = make_test_gateway();

    let engine = GovernanceEngine::new(GovernanceConfig {
        sidecar_signing_key: sidecar_key,
        validators,
        byzantine_nodes: 1,
        human_operators: human_ops,
        human_quorum_threshold: 2,
        lease_ttl_secs: 120,
        ledger_path: None,
        replay_journal_path,
        trusted_telemetry_pubkeys: vec![TRUSTED_PUBKEY_BYTES],
        gateway_policy,
    })
    .unwrap();

    (engine, val_keys, op_keys, gw_pqc, gw_ed)
}

fn build_test_engine() -> (GovernanceEngine, KeyList, KeyList, MlDsa65KeyPair, SigningKey) {
    build_test_engine_with_journal(None)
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

    let (_, _, gateway_policy) = make_test_gateway();

    let err = match GovernanceEngine::new(GovernanceConfig {
        sidecar_signing_key: sidecar_key,
        validators,
        byzantine_nodes: 1,
        human_operators: human_ops,
        human_quorum_threshold: 2,
        lease_ttl_secs: 120,
        ledger_path: None,
        replay_journal_path: None,
        trusted_telemetry_pubkeys: vec![TRUSTED_PUBKEY_BYTES],
        gateway_policy,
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
        replay_journal_path: None,
        trusted_telemetry_pubkeys: Vec::new(),
        gateway_policy: GatewayTrustPolicy::default(),
    }) {
        Ok(_) => panic!("Lista trusted_telemetry_pubkeys vazia deve ser rejeitada"),
        Err(err) => err,
    };

    assert!(matches!(err, GovernanceError::InvalidEvidence(_)));
}

#[test]
fn test_evaluate_gate_rejects_missing_evidence_bundle() {
    let (mut engine, _, _, _, _) = build_test_engine();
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
    let (engine, val_keys, op_keys, gw_pqc, gw_ed) = build_test_engine();
    let verifier = engine.verifier();
    let validator_set = engine.validator_set().clone();
    let _human_registry = engine.human_registry().clone();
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
            evaluation_receipt: None,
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
            evaluation_receipt: None,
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
    let acc_hash = Digest32::from_hex(&valid_bundle.final_accumulator_hash).unwrap();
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

    let prop_cert = issue_test_cert(&proposal, &gw_pqc, &gw_ed);
    let mut downgraded = proposal.clone();
    downgraded.scope = ProposalScope::Standard;
    let rejected_downgrade = client
        .send(&IpcRequest::SubmitProposal {
            protocol_version: 2,
            runtime_id: "quadratic-agi".to_string(),
            proposal: downgraded,
            admission_certificates: vec![prop_cert.clone()],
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
        acc_hash,
        current_unix_timestamp(),
        ProposalScope::ProtectedWeights,
    );
    let no_qc_cert = issue_test_cert(&no_qc_proposal, &gw_pqc, &gw_ed);
    let no_qc_resp = client
        .send(&IpcRequest::SubmitProposal {
            protocol_version: 2,
            runtime_id: "quadratic-agi".to_string(),
            proposal: no_qc_proposal.clone(),
            admission_certificates: vec![no_qc_cert],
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
            admission_certificates: vec![prop_cert],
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
        .send(&IpcRequest::SubmitHumanQuorumSignatures {
            runtime_id: "quadratic-agi".to_string(),
            proposal_id: prop_id_hex,
            attestations: vec![att0, att1],
        })
        .await
        .unwrap();

    match quorum_resp {
        IpcResponse::ProposalEvaluated { result } => {
            assert_eq!(result.human_signatures_collected, 2);
            let permit = result
                .execution_permit
                .expect("GovernanceExecutionPermit issued");
            assert_eq!(permit.proposal_id, proposal.proposal_id);
            assert_eq!(permit.scope, ProposalScope::ProtectedWeights);
            assert_eq!(permit.verified_human_signers.len(), 2);
            assert_ne!(permit.human_registry_hash, Digest32::ZERO);
            assert_ne!(permit.envelope_hash, Digest32::ZERO);
            let cert = result.human_quorum_certificate.expect("certificate issued");
            let lease = result.lease.expect("commit lease issued");
            let _env = result
                .governance_envelope
                .expect("SignedGovernanceEnvelope issued");
            verifier
                .verify_proposal_commit(
                    &proposal,
                    &ProposalVerdict::RequiresHumanQuorum,
                    &lease,
                    Some(&cert),
                    current_unix_timestamp(),
                )
                .unwrap();
        }
        other => panic!("Expected certified ProposalEvaluated, got {other:?}"),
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

#[tokio::test]
async fn test_sidecar_ipc_weight_gate_mg1_to_mg7_and_unified_ledger() {
    let (engine, _val_keys, _op_keys, _gw_pqc, _gw_ed) = build_test_engine();
    let sock_path = std::env::temp_dir().join(format!(
        "arkhe_sidecar_weight_gate_{}_{}.sock",
        std::process::id(),
        current_unix_timestamp()
    ));

    let server = SidecarServer::bind(&sock_path, engine).unwrap();
    let server_handle = tokio::spawn(async move {
        let _ = server.serve().await;
    });

    let client = SidecarIpcClient::new(&sock_path);

    let w0 = WeightPayload::Vector(vec![1.0, 0.0, 0.0, 0.0]);
    let h0 = compute_weights_hash(&w0).unwrap();

    // 1. Initialize isolated weight gate on sidecar
    let init_resp = client
        .send(&IpcRequest::InitWeightGate {
            runtime_id: "arkhe-runtime".to_string(),
            gate_id: "worker-alpha".to_string(),
            policy: WeightGatePolicy::default(),
            initial_weights: Some(w0.clone()),
            initial_model_hash: None,
        })
        .await
        .unwrap();
    match init_resp {
        IpcResponse::WeightGateInitialized { state } => {
            assert_eq!(state.gate_id, "worker-alpha");
            assert_eq!(state.active_model_hash.as_deref(), Some(h0.as_str()));
            assert_eq!(state.cumulative_delta_norm, 0.0);
        }
        other => panic!("Expected WeightGateInitialized, got {other:?}"),
    }

    // 2. MG-6 immutability: re-initializing the same gate_id must fail closed
    let reinit_resp = client
        .send(&IpcRequest::InitWeightGate {
            runtime_id: "arkhe-runtime".to_string(),
            gate_id: "worker-alpha".to_string(),
            policy: WeightGatePolicy::default(),
            initial_weights: Some(w0.clone()),
            initial_model_hash: None,
        })
        .await
        .unwrap();
    assert!(matches!(reinit_resp, IpcResponse::Error { .. }));

    // 3. Valid proposal -> approved, advances active_model_hash, logged in sidecar AuditLedger
    let w1 = WeightPayload::Vector(vec![1.5, 0.0, 0.0, 0.0]);
    let h1 = compute_weights_hash(&w1).unwrap();
    let valid_prop = WeightGateProposal {
        proposal_id: "w-prop-1".to_string(),
        target_scope: Some("lifelong_projector.encoder".to_string()),
        delta_norm: 0.5,
        budget_ratio: 0.2,
        forgetting_estimate: 0.01,
        weights_before: Some(w0.clone()),
        weights_after: Some(w1.clone()),
        model_hash_before: Some(h0.clone()),
    };
    let ok_resp = client
        .send(&IpcRequest::EvaluateWeightProposal {
            runtime_id: "arkhe-runtime".to_string(),
            gate_id: "worker-alpha".to_string(),
            proposal: valid_prop.clone(),
        })
        .await
        .unwrap();
    match ok_resp {
        IpcResponse::WeightGateDecision { result } => {
            assert!(result.decision.approved);
            assert_eq!(result.decision.status, "AUTHORIZED_FOR_INTEGRATION");
            assert_eq!(result.decision.proof_hash.len(), 64);
            assert_eq!(result.active_model_hash.as_deref(), Some(h1.as_str()));
            assert!((result.cumulative_delta_norm - 0.5).abs() < 1e-6);
        }
        other => panic!("Expected WeightGateDecision, got {other:?}"),
    }

    // 4. MG-5 replay of proposal_id -> rejected
    let replay_resp = client
        .send(&IpcRequest::EvaluateWeightProposal {
            runtime_id: "arkhe-runtime".to_string(),
            gate_id: "worker-alpha".to_string(),
            proposal: valid_prop,
        })
        .await
        .unwrap();
    match replay_resp {
        IpcResponse::WeightGateDecision { result } => {
            assert!(!result.decision.approved);
            assert_eq!(result.decision.status, "REJECTED_APPROVAL_REPLAY");
        }
        other => panic!("Expected WeightGateDecision replay rejection, got {other:?}"),
    }

    // 5. MG-1 falsified delta_norm -> rejected
    let w2 = WeightPayload::Vector(vec![2.5, 0.0, 0.0, 0.0]);
    let falsified_prop = WeightGateProposal {
        proposal_id: "w-prop-2".to_string(),
        target_scope: Some("lifelong_projector.encoder".to_string()),
        delta_norm: 0.01,
        budget_ratio: 0.2,
        forgetting_estimate: 0.01,
        weights_before: Some(w1.clone()),
        weights_after: Some(w2),
        model_hash_before: Some(h1.clone()),
    };
    let falsified_resp = client
        .send(&IpcRequest::EvaluateWeightProposal {
            runtime_id: "arkhe-runtime".to_string(),
            gate_id: "worker-alpha".to_string(),
            proposal: falsified_prop,
        })
        .await
        .unwrap();
    match falsified_resp {
        IpcResponse::WeightGateDecision { result } => {
            assert!(!result.decision.approved);
            assert_eq!(result.decision.status, "REJECTED_FALSIFIED_METRICS");
        }
        other => panic!("Expected WeightGateDecision falsified rejection, got {other:?}"),
    }

    // 6. Strict payload size limit prevents memory exhaustion
    let oversized_weights =
        WeightPayload::Vector(vec![0.123456789; MAX_WEIGHT_PAYLOAD_BYTES / 8]);
    let oversized_prop = WeightGateProposal {
        proposal_id: "w-prop-oversized".to_string(),
        target_scope: Some("lifelong_projector.encoder".to_string()),
        delta_norm: 0.0,
        budget_ratio: 0.1,
        forgetting_estimate: 0.0,
        weights_before: Some(oversized_weights.clone()),
        weights_after: Some(oversized_weights),
        model_hash_before: Some(h1.clone()),
    };
    let oversized_resp = client
        .send(&IpcRequest::EvaluateWeightProposal {
            runtime_id: "arkhe-runtime".to_string(),
            gate_id: "worker-alpha".to_string(),
            proposal: oversized_prop,
        })
        .await
        .unwrap();
    assert!(matches!(oversized_resp, IpcResponse::Error { .. }));

    // 7. L4 route remains independent and shares the single AuditLedger
    let mut constraints = BTreeMap::new();
    constraints.insert("safety".to_string(), VerificationOutcome::Pass);
    let l4_resp = client
        .send(&IpcRequest::EvaluateGate {
            runtime_id: "arkhe-runtime".to_string(),
            checkpoint_digest: "cp-unified-1".to_string(),
            profile: MetacognitiveProfile {
                metacognitive_accuracy: VerificationOutcome::Pass,
                error_recovery: VerificationOutcome::Pass,
            },
            constraint_outcomes: constraints,
            evidence_bundle: None,
            evaluation_receipt: None,
        })
        .await
        .unwrap();
    assert!(matches!(l4_resp, IpcResponse::GateLease { .. }));

    // 8. Unified AuditLedger contains both L4 and WeightGateDecision entries with valid chain
    let ledger_resp = client.send(&IpcRequest::GetAuditLedger).await.unwrap();
    match ledger_resp {
        IpcResponse::AuditLedger {
            chain_valid,
            entries,
            ..
        } => {
            assert!(chain_valid);
            let weight_entries = entries
                .iter()
                .filter(|e| e.event_type == AuditEventType::WeightGateDecision)
                .count();
            let l4_entries = entries
                .iter()
                .filter(|e| e.event_type == AuditEventType::GateDecision)
                .count();
            assert_eq!(weight_entries, 3);
            assert_eq!(l4_entries, 1);
        }
        other => panic!("Expected AuditLedger, got {other:?}"),
    }

    // 9. GetWeightGateState returns isolated state and ledger
    let state_resp = client
        .send(&IpcRequest::GetWeightGateState {
            gate_id: "worker-alpha".to_string(),
        })
        .await
        .unwrap();
    match state_resp {
        IpcResponse::WeightGateState { state } => {
            assert_eq!(state.active_model_hash.as_deref(), Some(h1.as_str()));
            assert_eq!(state.ledger.len(), 3);
        }
        other => panic!("Expected WeightGateState, got {other:?}"),
    }

    server_handle.abort();
    let _ = std::fs::remove_file(&sock_path);
}

fn build_persistent_test_engine(
    ledger_path: std::path::PathBuf,
    gateway_policy: GatewayTrustPolicy,
) -> (GovernanceEngine, KeyList, KeyList) {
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
        ledger_path: Some(ledger_path),
        replay_journal_path: None,
        trusted_telemetry_pubkeys: vec![TRUSTED_PUBKEY_BYTES],
        gateway_policy,
    })
    .unwrap();

    (engine, val_keys, op_keys)
}

#[test]
fn test_audit_ledger_replay_store_blocks_replay_in_process_and_across_restart() {
    let ledger_path = std::env::temp_dir().join(format!(
        "arkhe_sidecar_replay_ledger_{}_{}.jsonl",
        std::process::id(),
        current_unix_timestamp()
    ));
    let _ = std::fs::remove_file(&ledger_path);

    let valid_bundle = make_valid_evidence_bundle();
    let acc_hash = Digest32::from_hex(&valid_bundle.final_accumulator_hash)
        .expect("valid final_accumulator_hash hex");
    let now = current_unix_timestamp();

    let (gw_pqc, gw_ed, gateway_policy) = make_test_gateway();

    // 1. Proposta Standard autorizada e bloqueada em replay no mesmo processo
    let (mut engine, val_keys, op_keys) =
        build_persistent_test_engine(ledger_path.clone(), gateway_policy.clone());
    let validator_set = engine.validator_set().clone();

    let std_proposal = SelfImprovementProposal::new(
        "quadratic-agi".to_string(),
        "Ajuste padrão de hiperparâmetros".to_string(),
        "bafk2-standard-replay-v1".to_string(),
        acc_hash,
        now,
        ProposalScope::Standard,
    );
    let std_cert = issue_test_cert(&std_proposal, &gw_pqc, &gw_ed);
    let std_votes: Vec<BftVote> = val_keys[0..3]
        .iter()
        .map(|(vid, sk)| {
            BftVote::new_signed(
                &validator_set,
                vid.clone(),
                std_proposal.proposal_id,
                true,
                1,
                sk,
            )
            .unwrap()
        })
        .collect();

    let first_std = engine
        .submit_proposal(
            "quadratic-agi",
            std_proposal.clone(),
            vec![std_cert.clone()],
            1,
            Some(&valid_bundle),
            std_votes.clone(),
        )
        .expect("primeira submissão de proposta Standard deve ser autorizada");
    let std_permit = first_std
        .execution_permit
        .expect("permissão deve ser emitida na primeira autorização");
    assert_ne!(std_permit.human_registry_hash, Digest32::ZERO);
    assert_ne!(std_permit.envelope_hash, Digest32::ZERO);

    let in_proc_replay = engine.submit_proposal(
        "quadratic-agi",
        std_proposal.clone(),
        vec![std_cert.clone()],
        1,
        Some(&valid_bundle),
        std_votes.clone(),
    );
    assert!(
        matches!(
            in_proc_replay,
            Err(GovernanceError::Gate(
                GovernanceGateError::ProposalAlreadyConsumed { .. }
            ))
        ),
        "replay em memória de proposta Standard deve ser bloqueado, obtido: {in_proc_replay:?}"
    );

    // 2. Proposta ProtectedWeights autorizada com quórum humano
    let prot_proposal = SelfImprovementProposal::new(
        "quadratic-agi".to_string(),
        "Atualização de pesos protegidos com persistência".to_string(),
        "bafk2-protected-replay-v1".to_string(),
        acc_hash,
        now,
        ProposalScope::ProtectedWeights,
    );
    let prot_cert = issue_test_cert(&prot_proposal, &gw_pqc, &gw_ed);
    let prot_votes: Vec<BftVote> = val_keys[0..3]
        .iter()
        .map(|(vid, sk)| {
            BftVote::new_signed(
                &validator_set,
                vid.clone(),
                prot_proposal.proposal_id,
                true,
                1,
                sk,
            )
            .unwrap()
        })
        .collect();

    let prot_pending = engine
        .submit_proposal(
            "quadratic-agi",
            prot_proposal.clone(),
            vec![prot_cert.clone()],
            1,
            Some(&valid_bundle),
            prot_votes.clone(),
        )
        .expect("submissão inicial de proposta protegida deve aguardar quórum humano");
    assert_eq!(prot_pending.verdict, ProposalVerdict::RequiresHumanQuorum);
    assert!(prot_pending.execution_permit.is_none());

    let att0 = HumanQuorumAttestation::new_signed(
        validator_set.chain_id(),
        validator_set.epoch(),
        op_keys[0].0.clone(),
        &prot_proposal,
        true,
        now,
        &op_keys[0].1,
    )
    .unwrap();
    let att1 = HumanQuorumAttestation::new_signed(
        validator_set.chain_id(),
        validator_set.epoch(),
        op_keys[1].0.clone(),
        &prot_proposal,
        true,
        now,
        &op_keys[1].1,
    )
    .unwrap();

    let prot_authorized = engine
        .submit_human_quorum_signatures(
            "quadratic-agi",
            &prot_pending.proposal_id,
            vec![att0.clone(), att1.clone()],
        )
        .expect("quórum humano 2-de-3 deve autorizar proposta protegida");
    assert!(prot_authorized.execution_permit.is_some());

    // 3. Simula reinicialização do GovernanceEngine a partir do AuditLedger persistido
    drop(engine);
    let (mut restarted_engine, _, _) =
        build_persistent_test_engine(ledger_path.clone(), gateway_policy);

    let restart_std_replay = restarted_engine.submit_proposal(
        "quadratic-agi",
        std_proposal,
        vec![std_cert],
        1,
        Some(&valid_bundle),
        std_votes,
    );
    assert!(
        matches!(
            restart_std_replay,
            Err(GovernanceError::Gate(
                GovernanceGateError::ProposalAlreadyConsumed { .. }
            ))
        ),
        "replay de proposta Standard após reinício deve ser bloqueado pelo AuditLedgerReplayStore, obtido: {restart_std_replay:?}"
    );

    let restart_prot_pending = restarted_engine
        .submit_proposal(
            "quadratic-agi",
            prot_proposal,
            vec![prot_cert],
            1,
            Some(&valid_bundle),
            prot_votes,
        )
        .expect("re-submissão sem quórum humano ainda aguarda atestações");
    let restart_prot_replay = restarted_engine.submit_human_quorum_signatures(
        "quadratic-agi",
        &restart_prot_pending.proposal_id,
        vec![att0, att1],
    );
    assert!(
        matches!(
            restart_prot_replay,
            Err(GovernanceError::Gate(
                GovernanceGateError::ProposalAlreadyConsumed { .. }
            ))
        ),
        "replay de proposta protegida após reinício deve ser bloqueado pelo AuditLedgerReplayStore, obtido: {restart_prot_replay:?}"
    );

    let _ = std::fs::remove_file(&ledger_path);
}
