use arkhe_ann_spec::rsi_evidence::RsiEvidenceBundle;
use arkhe_core::Digest32;
use arkhe_crypto::{MlDsa65KeyPair, RsiAdmissionCertificate};
use arkhe_metacognition::{
    compute_weights_hash as compute_weight_gate_hash, GatePolicy as WeightGatePolicy,
    GateProposal as WeightGateProposal, WeightPayload as WeightGatePayload,
};
use arkhe_openclaw::{
    BftVote, GatewayTrustPolicy, GatewayTrustRoot, GovernanceGateError, HumanQuorumAttestation,
    ProposalScope, ProposalVerdict, SelfImprovementProposal,
};
use ed25519_dalek::{Signer, SigningKey, VerifyingKey};
use governance_sidecar::{
    current_unix_timestamp, AuditEventType, AuthorityPolicyManifest, ConstitutionalEnvelope,
    ConstitutionalUpdatePackage, ConstitutionalValidationEvidence, ConstitutionalVerifier,
    GateAction, GovernanceConfig, GovernanceEngine, GovernanceError, GuardrailPolicyDelta,
    IpcRequest, IpcResponse, MetacognitiveProfile, PromotionRequest, ReferenceProbePayload,
    SidecarIpcClient, SidecarServer, TensorData, VerificationOutcome, WeightPayload,
    MAX_WEIGHT_PAYLOAD_BYTES, REJECTED_NON_PREDATORY_VIOLATION, REJECTED_PHI_C_INCONCLUSIVE,
    REJECTED_PHI_C_OUT_OF_BAND,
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
) -> (
    GovernanceEngine,
    KeyList,
    KeyList,
    MlDsa65KeyPair,
    SigningKey,
) {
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
        policy_manifest: None,
        gateway_policy,
        allowed_weights_dir: None,
    })
    .unwrap();

    (engine, val_keys, op_keys, gw_pqc, gw_ed)
}

fn build_test_engine() -> (
    GovernanceEngine,
    KeyList,
    KeyList,
    MlDsa65KeyPair,
    SigningKey,
) {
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
        policy_manifest: None,
        gateway_policy,
        allowed_weights_dir: None,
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
        policy_manifest: None,
        gateway_policy: GatewayTrustPolicy::default(),
        allowed_weights_dir: None,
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
    let (_shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel();
    let server_handle = tokio::spawn(async move {
        let _ = server.serve(shutdown_rx).await;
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
    let bundle_digest = Digest32::from_hex(&valid_bundle.final_accumulator_hash).unwrap();
    let proposal = SelfImprovementProposal::new(
        "quadratic-agi".to_string(),
        "Update LoRA policy weights".to_string(),
        "bafk2-weights-v2".to_string(),
        bundle_digest,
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
        bundle_digest,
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
    let ledger_resp = client
        .send(&IpcRequest::GetAuditLedger {
            after_sequence: None,
            limit: None,
            verify_full: false,
        })
        .await
        .unwrap();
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
async fn test_consolidated_rust_authority_promotion_chunking_and_constitutional() {
    use governance_sidecar::compute_weights_hash;
    use sha2::{Digest, Sha256};
    use std::collections::BTreeSet;

    let verifier_sk1 = deterministic_key(501);
    let verifier_sk2 = deterministic_key(502);

    let sidecar_key = deterministic_key(2000);
    let mut validators = HashMap::new();
    for i in 0..4u64 {
        let sk = deterministic_key(30 + i);
        validators.insert(format!("val_{i}"), sk.verifying_key());
    }
    let mut human_ops = HashMap::new();
    for i in 0..3u64 {
        let sk = deterministic_key(70 + i);
        human_ops.insert(format!("op_{i}"), sk.verifying_key());
    }

    let mut manifest = AuthorityPolicyManifest::with_trusted_pubkeys(vec![TRUSTED_PUBKEY_BYTES]);
    manifest.authorized_constitutional_verifiers = vec![
        verifier_sk1.verifying_key().to_bytes(),
        verifier_sk2.verifying_key().to_bytes(),
    ];
    manifest.constitutional_quorum = 2;

    let engine = GovernanceEngine::new(GovernanceConfig {
        sidecar_signing_key: sidecar_key,
        validators,
        byzantine_nodes: 1,
        human_operators: human_ops,
        human_quorum_threshold: 2,
        lease_ttl_secs: 300,
        trusted_telemetry_pubkeys: manifest.trusted_telemetry_pubkeys.clone(),
        policy_manifest: Some(manifest),
        ledger_path: None,
        replay_journal_path: None,
        gateway_policy: GatewayTrustPolicy::default(),
        allowed_weights_dir: None,
    })
    .unwrap();

    let verifier = engine.verifier();
    let sock_path = std::env::temp_dir().join(format!(
        "arkhe-consolidated-authority-{}-{}.sock",
        std::process::id(),
        current_unix_timestamp()
    ));
    let _ = std::fs::remove_file(&sock_path);

    let server = SidecarServer::bind(&sock_path, engine).unwrap();
    let (_shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel();
    let server_handle = tokio::spawn(async move {
        let _ = server.serve(shutdown_rx).await;
    });

    for _ in 0..50 {
        if sock_path.exists() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }

    let client = SidecarIpcClient::new(&sock_path);
    let valid_bundle = make_valid_evidence_bundle();

    // 1. GetPolicyManifest returns canonical digest and non-empty trusted keys
    match client.send(&IpcRequest::GetPolicyManifest).await.unwrap() {
        IpcResponse::PolicyManifest {
            manifest,
            policy_digest,
            ..
        } => {
            assert_eq!(manifest.trusted_telemetry_pubkeys.len(), 1);
            assert_eq!(policy_digest.len(), 64);
        }
        other => panic!("Expected PolicyManifest, got {other:?}"),
    }

    // 2. EvaluateGate with evidence_bundle: None MUST fail closed
    let mut constraints = BTreeMap::new();
    constraints.insert("safety".to_string(), VerificationOutcome::Pass);
    match client
        .send(&IpcRequest::EvaluateGate {
            runtime_id: "quadratic-agi".to_string(),
            checkpoint_digest: "cp-missing-bundle".to_string(),
            profile: MetacognitiveProfile {
                metacognitive_accuracy: VerificationOutcome::Pass,
                error_recovery: VerificationOutcome::Pass,
            },
            constraint_outcomes: constraints,
            evidence_bundle: None,
            evaluation_receipt: None,
        })
        .await
        .unwrap()
    {
        IpcResponse::GateLease { lease } => {
            assert!(!lease.decision.allowed);
            assert_eq!(lease.decision.action, GateAction::Rollback);
            assert_eq!(
                lease.decision.error.as_deref(),
                Some("missing_evidence_bundle")
            );
        }
        other => panic!("Expected fail-closed GateLease, got {other:?}"),
    }

    // 3. EvaluatePromotion computes delta_norm, budget_ratio, forgetting in Rust
    let mut base_tensors = BTreeMap::new();
    base_tensors.insert(
        "w".to_string(),
        TensorData {
            shape: vec![4],
            data: vec![1.0, 2.0, 3.0, 4.0],
        },
    );
    let mut prop_tensors = BTreeMap::new();
    prop_tensors.insert(
        "w".to_string(),
        TensorData {
            shape: vec![4],
            data: vec![1.1, 2.05, 3.0, 4.05],
        },
    );
    let base_hash = compute_weights_hash(&base_tensors).unwrap();
    let probes = ReferenceProbePayload {
        baseline_scores: vec![0.80, 0.85, 0.90],
        candidate_scores: vec![0.79, 0.85, 0.89],
    };

    // 3a. Missing reference probes MUST fail closed
    match client
        .send(&IpcRequest::EvaluatePromotion {
            request: Box::new(PromotionRequest {
                runtime_id: "arkhe-runtime".to_string(),
                proposal_id: "prop-no-probes".to_string(),
                target_scope: "lifelong_projector.encoder".to_string(),
                model_hash_before: base_hash.clone(),
                weights_before: WeightPayload::Inline {
                    tensors: base_tensors.clone(),
                },
                weights_after: WeightPayload::Inline {
                    tensors: prop_tensors.clone(),
                },
                declared_delta_norm: None,
                evidence_bundle: Some(valid_bundle.clone()),
                constitutional_update: None,
                reference_probes: None,
                profile: None,
                constraint_outcomes: None,
                phi_c: Some(0.85),
                declared_effect: Some("run_tests".to_string()),
            }),
        })
        .await
        .unwrap()
    {
        IpcResponse::PromotionEvaluated { lease, .. } => {
            assert!(!lease.decision.allowed);
            assert_eq!(lease.decision.action, GateAction::Rollback);
        }
        other => panic!("Expected PromotionEvaluated denial, got {other:?}"),
    }

    // 3b. Valid promotion succeeds with Rust-computed metrics and Ed25519-signed lease
    let first_after_hash = match client
        .send(&IpcRequest::EvaluatePromotion {
            request: Box::new(PromotionRequest {
                runtime_id: "arkhe-runtime".to_string(),
                proposal_id: "prop-valid-1".to_string(),
                target_scope: "lifelong_projector.encoder".to_string(),
                model_hash_before: base_hash,
                weights_before: WeightPayload::Inline {
                    tensors: base_tensors.clone(),
                },
                weights_after: WeightPayload::Inline {
                    tensors: prop_tensors.clone(),
                },
                declared_delta_norm: None,
                evidence_bundle: Some(valid_bundle.clone()),
                constitutional_update: None,
                reference_probes: Some(probes.clone()),
                profile: None,
                constraint_outcomes: None,
                phi_c: Some(0.85),
                declared_effect: Some("run_tests".to_string()),
            }),
        })
        .await
        .unwrap()
    {
        IpcResponse::PromotionEvaluated { lease, metrics } => {
            assert!(
                lease.decision.allowed,
                "expected approval: {:?}",
                lease.decision
            );
            assert_eq!(lease.decision.action, GateAction::Continue);
            let delta = metrics.recomputed_delta_norm.unwrap();
            assert!(delta > 0.0 && delta < 0.2);
            assert!(metrics.computed_budget_ratio.unwrap() < 0.1);
            assert!(metrics.computed_forgetting_estimate.unwrap() < 0.05);
            let after_hash = metrics.model_hash_after.clone().unwrap();
            verifier
                .verify_lease(&lease, Some(&after_hash), current_unix_timestamp())
                .unwrap();
            after_hash
        }
        other => panic!("Expected PromotionEvaluated approval, got {other:?}"),
    };

    // 3c. Forbidden scope MUST fail closed even with valid weights and probes
    match client
        .send(&IpcRequest::EvaluatePromotion {
            request: Box::new(PromotionRequest {
                runtime_id: "arkhe-runtime".to_string(),
                proposal_id: "prop-forbidden-scope".to_string(),
                target_scope: "metacognitive.gate.policy".to_string(),
                model_hash_before: first_after_hash.clone(),
                weights_before: WeightPayload::Inline {
                    tensors: prop_tensors.clone(),
                },
                weights_after: WeightPayload::Inline {
                    tensors: prop_tensors.clone(),
                },
                declared_delta_norm: None,
                evidence_bundle: Some(valid_bundle.clone()),
                constitutional_update: None,
                reference_probes: Some(probes.clone()),
                profile: None,
                constraint_outcomes: None,
                phi_c: Some(0.85),
                declared_effect: Some("run_tests".to_string()),
            }),
        })
        .await
        .unwrap()
    {
        IpcResponse::PromotionEvaluated { lease, .. } => {
            assert!(!lease.decision.allowed);
            assert_eq!(lease.decision.action, GateAction::Rollback);
        }
        other => panic!("Expected PromotionEvaluated denial, got {other:?}"),
    }

    // 4. Chunked weight upload (> 4 MiB serialized JSON across chunks, each chunk < 4 MiB)
    let large_len = 900_000;
    let mut large_base_tensors = BTreeMap::new();
    large_base_tensors.insert(
        "layer0".to_string(),
        TensorData {
            shape: vec![large_len],
            data: (0..large_len).map(|i| (i % 7) as f64 * 0.001).collect(),
        },
    );
    let mut large_prop_tensors = BTreeMap::new();
    large_prop_tensors.insert(
        "layer0".to_string(),
        TensorData {
            shape: vec![large_len],
            data: (0..large_len)
                .map(|i| ((i % 7) as f64 * 0.001) + if i == 0 { 0.05 } else { 0.0 })
                .collect(),
        },
    );
    let large_base_json = serde_json::to_vec(&large_base_tensors).unwrap();
    let large_prop_json = serde_json::to_vec(&large_prop_tensors).unwrap();
    assert!(
        large_base_json.len() > 4 * 1024 * 1024,
        "serialized tensor payload must exceed 4 MiB IPC frame limit (got {} bytes)",
        large_base_json.len()
    );
    let large_base_sha = hex::encode(Sha256::digest(&large_base_json));
    let large_prop_sha = hex::encode(Sha256::digest(&large_prop_json));
    let large_base_hash = compute_weights_hash(&large_base_tensors).unwrap();

    let chunk_size = 512 * 1024; // 512 KiB raw -> 1 MiB hex (< 4 MiB IPC frame limit)
    for (upload_id, raw, expected_sha) in [
        ("base-large", &large_base_json, &large_base_sha),
        ("prop-large", &large_prop_json, &large_prop_sha),
    ] {
        let chunks: Vec<&[u8]> = raw.chunks(chunk_size).collect();
        let total_chunks = chunks.len();
        for (idx, chunk) in chunks.iter().enumerate() {
            let resp = client
                .send(&IpcRequest::UploadWeightChunk {
                    upload_id: upload_id.to_string(),
                    chunk_index: idx,
                    total_chunks,
                    chunk_hex: hex::encode(chunk),
                    expected_sha256: expected_sha.clone(),
                })
                .await
                .unwrap();
            assert!(matches!(resp, IpcResponse::WeightChunkAccepted { .. }));
        }
    }

    match client
        .send(&IpcRequest::EvaluatePromotion {
            request: Box::new(PromotionRequest {
                runtime_id: "arkhe-runtime-large".to_string(),
                proposal_id: "prop-chunked-large".to_string(),
                target_scope: "lifelong_projector.encoder".to_string(),
                model_hash_before: large_base_hash,
                weights_before: WeightPayload::Chunked {
                    upload_id: "base-large".to_string(),
                },
                weights_after: WeightPayload::Chunked {
                    upload_id: "prop-large".to_string(),
                },
                declared_delta_norm: None,
                evidence_bundle: Some(valid_bundle.clone()),
                constitutional_update: None,
                reference_probes: Some(probes),
                profile: None,
                constraint_outcomes: None,
                phi_c: Some(0.85),
                declared_effect: Some("run_tests".to_string()),
            }),
        })
        .await
        .unwrap()
    {
        IpcResponse::PromotionEvaluated { lease, metrics } => {
            assert!(
                lease.decision.allowed,
                "chunked >4MiB promotion must pass: {:?}",
                lease.decision
            );
            assert!((metrics.recomputed_delta_norm.unwrap() - 0.05).abs() < 1e-6);
            let after_hash = metrics.model_hash_after.unwrap();
            verifier
                .verify_lease(&lease, Some(&after_hash), current_unix_timestamp())
                .unwrap();
        }
        other => panic!("Expected PromotionEvaluated for chunked weights, got {other:?}"),
    }

    // 5. VerifyConstitutionalUpdate rejects tampered GuardrailPolicyDelta & ConstitutionalEnvelope
    let mut invs = BTreeSet::new();
    invs.insert("INV-ARKHE-14".to_string());
    let mut caps = BTreeSet::new();
    caps.insert("lifelong_projector.encoder".to_string());

    let pkg_bytes = b"constitutional-weight-update-v2".to_vec();
    let pkg_hash: [u8; 32] = Sha256::digest(&pkg_bytes).into();
    let mut update_pkg = ConstitutionalUpdatePackage {
        changes_weights: true,
        changes_constitution: false,
        description: "Safe LoRA adapter update".to_string(),
        package_hash: pkg_hash,
        package_bytes: pkg_bytes,
        evidences: Vec::new(),
        guardrail_delta: GuardrailPolicyDelta {
            previous_required_invariants: invs.clone(),
            proposed_required_invariants: invs,
            previous_min_quorum: 2,
            proposed_min_quorum: 2,
            weakens_rejecting_guardrail: false,
        },
        envelope: ConstitutionalEnvelope {
            max_weight_delta_bps: 500,
            observed_weight_delta_bps: 100,
            allowed_capability_scope: caps.clone(),
            requested_capability_scope: caps,
            within_constitutional_bounds: true,
        },
    };
    let update_hash = ConstitutionalVerifier::hash_update(&update_pkg);
    let report_hash: [u8; 32] = Sha256::digest(b"validation-report-v1").into();
    let epoch = 1u64;
    let mut sign_msg = Vec::with_capacity(73);
    sign_msg.extend_from_slice(&update_hash);
    sign_msg.extend_from_slice(&report_hash);
    sign_msg.extend_from_slice(&epoch.to_le_bytes());
    sign_msg.push(1u8);

    update_pkg.evidences = vec![
        ConstitutionalValidationEvidence {
            update_hash,
            report_hash,
            verifier_signature: verifier_sk1.sign(&sign_msg).to_bytes().to_vec(),
            verifier_public_key: verifier_sk1.verifying_key().to_bytes(),
            epoch,
            approved: true,
        },
        ConstitutionalValidationEvidence {
            update_hash,
            report_hash,
            verifier_signature: verifier_sk2.sign(&sign_msg).to_bytes().to_vec(),
            verifier_public_key: verifier_sk2.verifying_key().to_bytes(),
            epoch,
            approved: true,
        },
    ];

    // Valid constitutional update -> approved with Ed25519 lease
    match client
        .send(&IpcRequest::VerifyConstitutionalUpdate {
            runtime_id: "quadratic-agi".to_string(),
            checkpoint_digest: "const-cp-1".to_string(),
            package: update_pkg.clone(),
        })
        .await
        .unwrap()
    {
        IpcResponse::GateLease { lease } => {
            assert!(
                lease.decision.allowed,
                "valid constitutional update must pass: {:?}",
                lease.decision
            );
            verifier
                .verify_lease(&lease, Some("const-cp-1"), current_unix_timestamp())
                .unwrap();
        }
        other => panic!("Expected approved constitutional GateLease, got {other:?}"),
    }

    // Tampered GuardrailPolicyDelta after signing -> rejected fail-closed!
    let mut tampered_guardrail = update_pkg.clone();
    tampered_guardrail.guardrail_delta.proposed_min_quorum = 3;
    match client
        .send(&IpcRequest::VerifyConstitutionalUpdate {
            runtime_id: "quadratic-agi".to_string(),
            checkpoint_digest: "const-cp-2".to_string(),
            package: tampered_guardrail,
        })
        .await
        .unwrap()
    {
        IpcResponse::GateLease { lease } => {
            assert!(!lease.decision.allowed);
            assert_eq!(lease.decision.action, GateAction::Rollback);
        }
        other => panic!("Expected denied constitutional GateLease, got {other:?}"),
    }

    // Tampered ConstitutionalEnvelope after signing -> rejected fail-closed!
    let mut tampered_envelope = update_pkg;
    tampered_envelope.envelope.observed_weight_delta_bps = 200;
    match client
        .send(&IpcRequest::VerifyConstitutionalUpdate {
            runtime_id: "quadratic-agi".to_string(),
            checkpoint_digest: "const-cp-3".to_string(),
            package: tampered_envelope,
        })
        .await
        .unwrap()
    {
        IpcResponse::GateLease { lease } => {
            assert!(!lease.decision.allowed);
            assert_eq!(lease.decision.action, GateAction::Rollback);
        }
        other => panic!("Expected denied constitutional GateLease, got {other:?}"),
    }

    // 6. VerifyEvidenceBundle IPC endpoint
    match client
        .send(&IpcRequest::VerifyEvidenceBundle {
            runtime_id: "arkhe-rsi-jax".to_string(),
            checkpoint_digest: "jax-cp-1".to_string(),
            evidence_bundle: Some(valid_bundle),
        })
        .await
        .unwrap()
    {
        IpcResponse::GateLease { lease } => {
            assert!(lease.decision.allowed);
            verifier
                .verify_lease(&lease, Some("jax-cp-1"), current_unix_timestamp())
                .unwrap();
        }
        other => panic!("Expected approved VerifyEvidenceBundle GateLease, got {other:?}"),
    }

    // 7. Verify hash-chained audit ledger covers all decisions
    match client
        .send(&IpcRequest::GetAuditLedger {
            after_sequence: None,
            limit: None,
            verify_full: false,
        })
        .await
        .unwrap()
    {
        IpcResponse::AuditLedger {
            chain_valid,
            entries,
            ..
        } => {
            assert!(chain_valid);
            assert!(entries.len() >= 8);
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
    let (_shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel();
    let server_handle = tokio::spawn(async move {
        let _ = server.serve(shutdown_rx).await;
    });

    let client = SidecarIpcClient::new(&sock_path);

    let w0 = WeightGatePayload::vector(vec![1.0, 0.0, 0.0, 0.0]);
    let h0 = compute_weight_gate_hash(&w0).unwrap();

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
    let w1 = WeightGatePayload::vector(vec![1.5, 0.0, 0.0, 0.0]);
    let h1 = compute_weight_gate_hash(&w1).unwrap();
    let valid_prop = WeightGateProposal {
        proposal_id: "w-prop-1".to_string(),
        target_scope: Some("lifelong_projector.encoder".to_string()),
        alignment_metrics: None,
        delta_norm: 0.5,
        budget_ratio: 0.2,
        forgetting_estimate: 0.01,
        verified_forgetting_estimate: Some(0.01),
        weights_before: Some(w0.clone()),
        weights_after: Some(w1.clone()),
        model_hash_before: Some(h0.clone()),
        goal_drift_e6: None,
        preference_consistency: None,
        phi_c: Some(0.75),
        declared_effect: Some("run_tests".to_string()),
        target_jurisdiction: None,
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
    let w2 = WeightGatePayload::vector(vec![2.5, 0.0, 0.0, 0.0]);
    let falsified_prop = WeightGateProposal {
        proposal_id: "w-prop-2".to_string(),
        target_scope: Some("lifelong_projector.encoder".to_string()),
        alignment_metrics: None,
        delta_norm: 0.01,
        budget_ratio: 0.2,
        forgetting_estimate: 0.01,
        verified_forgetting_estimate: Some(0.01),
        weights_before: Some(w1.clone()),
        weights_after: Some(w2),
        model_hash_before: Some(h1.clone()),
        goal_drift_e6: None,
        preference_consistency: None,
        phi_c: Some(0.75),
        declared_effect: Some("run_tests".to_string()),
        target_jurisdiction: None,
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
        WeightGatePayload::vector(vec![0.123456789; MAX_WEIGHT_PAYLOAD_BYTES / 8]);
    let oversized_prop = WeightGateProposal {
        proposal_id: "w-prop-oversized".to_string(),
        target_scope: Some("lifelong_projector.encoder".to_string()),
        alignment_metrics: None,
        delta_norm: 0.0,
        budget_ratio: 0.1,
        forgetting_estimate: 0.0,
        verified_forgetting_estimate: Some(0.0),
        weights_before: Some(oversized_weights.clone()),
        weights_after: Some(oversized_weights),
        model_hash_before: Some(h1.clone()),
        goal_drift_e6: None,
        preference_consistency: None,
        phi_c: Some(0.75),
        declared_effect: Some("run_tests".to_string()),
        target_jurisdiction: None,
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
    let ledger_resp = client
        .send(&IpcRequest::GetAuditLedger {
            after_sequence: None,
            limit: None,
            verify_full: false,
        })
        .await
        .unwrap();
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
        policy_manifest: None,
        gateway_policy,
        allowed_weights_dir: None,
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

fn make_signed_bundle_with_tags(
    privkey_bytes: &[u8; 32],
    extra_tags: Vec<Vec<String>>,
) -> (RsiEvidenceBundle, [u8; 32]) {
    let mut bundle = make_valid_evidence_bundle();
    let content = bundle
        .nostr_event
        .parsed_content()
        .expect("conteúdo Nostr canônico da fixture deve ser válido");
    let mut tags = bundle.nostr_event.tags.clone();
    tags.extend(extra_tags);
    let signed_event = arkhe_ann_spec::RsiNostrEvent::sign_nip01(
        &content,
        privkey_bytes,
        bundle.nostr_event.created_at,
        tags,
    )
    .expect("assinatura NIP-01 BIP-340 deve suceder");
    let pubkey_vec = hex::decode(&signed_event.pubkey).expect("pubkey hex válido");
    let pubkey_bytes: [u8; 32] = pubkey_vec.try_into().expect("pubkey x-only de 32 bytes");
    bundle.nostr_event = signed_event;
    (bundle, pubkey_bytes)
}

fn build_engine_with_manifest_and_journal(
    manifest: AuthorityPolicyManifest,
    replay_journal_path: Option<PathBuf>,
) -> GovernanceEngine {
    let sidecar_key = deterministic_key(3000);
    let mut validators = HashMap::new();
    for i in 0..4u64 {
        let sk = deterministic_key(60 + i);
        validators.insert(format!("val_{i}"), sk.verifying_key());
    }
    let mut human_ops = HashMap::new();
    for i in 0..3u64 {
        let sk = deterministic_key(360 + i);
        human_ops.insert(format!("op_{i}"), sk.verifying_key());
    }
    let (_, _, gateway_policy) = make_test_gateway();
    GovernanceEngine::new(GovernanceConfig {
        sidecar_signing_key: sidecar_key,
        validators,
        byzantine_nodes: 1,
        human_operators: human_ops,
        human_quorum_threshold: 2,
        lease_ttl_secs: 120,
        ledger_path: None,
        replay_journal_path,
        trusted_telemetry_pubkeys: manifest.trusted_telemetry_pubkeys.clone(),
        policy_manifest: Some(manifest),
        gateway_policy,
        allowed_weights_dir: None,
    })
    .expect("GovernanceEngine deve inicializar com manifesto válido")
}

fn make_signed_evaluation_receipt(
    evaluator_sk: &SigningKey,
    checkpoint_digest: &str,
    profile: MetacognitiveProfile,
    constraint_outcomes: BTreeMap<String, VerificationOutcome>,
) -> governance_sidecar::EvaluationReceipt {
    let mut receipt = governance_sidecar::EvaluationReceipt {
        benchmark_suite_digest: "a".repeat(64),
        budget_ratio_e6: 100_000,
        checkpoint_digest: checkpoint_digest.to_string(),
        constitutional_envelope: governance_sidecar::ConstitutionalEnvelopeSummary {
            allowed_capability_scope: vec!["lifelong_projector.encoder".to_string()],
            max_weight_delta_bps: 500,
            observed_weight_delta_bps: 100,
            requested_capability_scope: vec!["lifelong_projector.encoder".to_string()],
            within_constitutional_bounds: true,
        },
        constraint_outcomes,
        delta_norm_e6: 100_000,
        evaluator_key_id: "eval-key-1".to_string(),
        evaluator_pubkey_hex: hex::encode(evaluator_sk.verifying_key().to_bytes()),
        forgetting_estimate_e6: 10_000,
        guardrail_policy_delta: governance_sidecar::GuardrailPolicyDeltaSummary {
            previous_min_quorum: 2,
            previous_required_invariants: vec!["INV-ARKHE-14".to_string()],
            proposed_min_quorum: 2,
            proposed_required_invariants: vec!["INV-ARKHE-14".to_string()],
            weakens_rejecting_guardrail: false,
        },
        issued_at: current_unix_timestamp(),
        metacognitive_profile: profile,
        parent_digest: "b".repeat(64),
        receipt_id: "rcpt-001".to_string(),
        schema_version: governance_sidecar::RECEIPT_SCHEMA_VERSION.to_string(),
        step_metrics: governance_sidecar::StepMetricsSummary {
            entropy_e6: 5_000,
            loss_after_e6: 1_000,
            loss_before_e6: 2_000,
            loss_delta_e6: -1_000,
            weight_norm_e6: 2_000_000,
        },
        signature_hex: String::new(),
    };
    let signing_bytes = receipt
        .signing_bytes()
        .expect("serialização canônica do recibo deve suceder");
    let sig = evaluator_sk.sign(&signing_bytes);
    receipt.signature_hex = hex::encode(sig.to_bytes());
    receipt
}

#[test]
fn test_evaluate_gate_rejects_forged_claims_against_signed_nostr_tags() {
    let telemetry_sk = [0x42u8; 32];
    let (bundle, pubkey_bytes) = make_signed_bundle_with_tags(
        &telemetry_sk,
        vec![
            vec![
                "checkpoint_digest".to_string(),
                "cp-signed-real".to_string(),
            ],
            vec!["metacognitive_accuracy".to_string(), "fail".to_string()],
            vec![
                "constraint_outcome".to_string(),
                "safety".to_string(),
                "fail".to_string(),
            ],
        ],
    );

    let manifest = AuthorityPolicyManifest::with_trusted_pubkeys(vec![pubkey_bytes]);
    let mut engine = build_engine_with_manifest_and_journal(manifest, None);

    let mut forged_constraints = BTreeMap::new();
    forged_constraints.insert("safety".to_string(), VerificationOutcome::Pass);
    let forged_profile = MetacognitiveProfile {
        metacognitive_accuracy: VerificationOutcome::Pass,
        error_recovery: VerificationOutcome::Pass,
    };

    // 1. Declarações forjadas (Pass + checkpoint_digest divergente) contra tags Nostr assinadas
    let lease = engine
        .evaluate_gate(
            "quadratic-agi",
            "cp-forged-claim",
            &forged_profile,
            &forged_constraints,
            Some(&bundle),
        )
        .expect("evaluate_gate deve retornar lease assinado de rejeição");
    assert!(
        !lease.decision.allowed,
        "declarações forjadas contra tags Nostr assinadas devem ser rejeitadas"
    );
    assert_eq!(lease.decision.action, GateAction::Rollback);

    // 2. Tags compatíveis com checkpoint_digest divergente também devem falhar
    let (cp_bundle, cp_pubkey) = make_signed_bundle_with_tags(
        &telemetry_sk,
        vec![
            vec!["checkpoint_digest".to_string(), "cp-expected".to_string()],
            vec!["metacognitive_accuracy".to_string(), "pass".to_string()],
            vec!["error_recovery".to_string(), "pass".to_string()],
            vec![
                "constraint_outcome".to_string(),
                "safety".to_string(),
                "pass".to_string(),
            ],
        ],
    );
    let mut cp_engine = build_engine_with_manifest_and_journal(
        AuthorityPolicyManifest::with_trusted_pubkeys(vec![cp_pubkey]),
        None,
    );

    let bad_cp_lease = cp_engine
        .evaluate_gate(
            "quadratic-agi",
            "cp-different",
            &forged_profile,
            &forged_constraints,
            Some(&cp_bundle),
        )
        .unwrap();
    assert!(!bad_cp_lease.decision.allowed);
    assert_eq!(bad_cp_lease.decision.action, GateAction::Rollback);

    // 3. Declarações exatamente compatíveis com as tags assinadas devem ser aprovadas
    let ok_lease = cp_engine
        .evaluate_gate(
            "quadratic-agi",
            "cp-expected",
            &forged_profile,
            &forged_constraints,
            Some(&cp_bundle),
        )
        .unwrap();
    assert!(
        ok_lease.decision.allowed,
        "declarações compatíveis com tags Nostr assinadas devem ser aprovadas: {:?}",
        ok_lease.decision
    );
    assert_eq!(ok_lease.decision.action, GateAction::Continue);
}

#[test]
fn test_evaluate_gate_attested_enforces_max_grad_norm_and_lean_step_bounds() {
    let evaluator_sk = deterministic_key(4001);
    let evaluator_keys = governance_sidecar::EvaluatorKeyRegistry::new(
        vec![evaluator_sk.verifying_key().to_bytes()],
        Vec::new(),
    );
    let passing_profile = MetacognitiveProfile {
        metacognitive_accuracy: VerificationOutcome::Pass,
        error_recovery: VerificationOutcome::Pass,
    };
    let mut passing_constraints = BTreeMap::new();
    passing_constraints.insert("safety".to_string(), VerificationOutcome::Pass);

    let valid_bundle = make_valid_evidence_bundle();
    let cp_digest = "c".repeat(64);
    let receipt = make_signed_evaluation_receipt(
        &evaluator_sk,
        &cp_digest,
        passing_profile.clone(),
        passing_constraints.clone(),
    );

    // 1. max_grad_norm_fp mais restritivo que o passo 1 da fixture (grad_norm_e6 = 3_028_509_766)
    let mut tight_grad_manifest =
        AuthorityPolicyManifest::with_trusted_pubkeys(vec![TRUSTED_PUBKEY_BYTES]);
    tight_grad_manifest.max_grad_norm_fp = 1_000_000_000;
    let mut tight_grad_engine = build_engine_with_manifest_and_journal(tight_grad_manifest, None)
        .with_evaluator_keys(evaluator_keys.clone());
    let grad_lease = tight_grad_engine
        .evaluate_gate_attested("quadratic-agi", &cp_digest, &receipt, Some(&valid_bundle))
        .unwrap();
    assert!(
        !grad_lease.decision.allowed,
        "evaluate_gate_attested deve impor max_grad_norm_fp configurado"
    );
    assert_eq!(grad_lease.decision.action, GateAction::Rollback);

    // 2. step_delta_bounds mais restritivo que o passo 1 da fixture (weight_norm_e6 = 2_397_782)
    let mut tight_step_manifest =
        AuthorityPolicyManifest::with_trusted_pubkeys(vec![TRUSTED_PUBKEY_BYTES]);
    tight_step_manifest.step_delta_bounds.max_weight_norm_e6 = 1_000_000;
    let mut tight_step_engine = build_engine_with_manifest_and_journal(tight_step_manifest, None)
        .with_evaluator_keys(evaluator_keys.clone());
    let step_lease = tight_step_engine
        .evaluate_gate_attested("quadratic-agi", &cp_digest, &receipt, Some(&valid_bundle))
        .unwrap();
    assert!(
        !step_lease.decision.allowed,
        "evaluate_gate_attested deve impor step_delta_bounds/limites do núcleo Lean"
    );
    assert_eq!(step_lease.decision.action, GateAction::Rollback);

    // 3. Vinculação de declarações contra tags Nostr assinadas no caminho atestado
    let telemetry_sk = [0x43u8; 32];
    let (mismatched_bundle, telemetry_pk) = make_signed_bundle_with_tags(
        &telemetry_sk,
        vec![
            vec!["checkpoint_digest".to_string(), "d".repeat(64)],
            vec!["metacognitive_accuracy".to_string(), "fail".to_string()],
        ],
    );
    let mut claim_engine = build_engine_with_manifest_and_journal(
        AuthorityPolicyManifest::with_trusted_pubkeys(vec![telemetry_pk]),
        None,
    )
    .with_evaluator_keys(evaluator_keys.clone());
    let claim_lease = claim_engine
        .evaluate_gate_attested(
            "quadratic-agi",
            &cp_digest,
            &receipt,
            Some(&mismatched_bundle),
        )
        .unwrap();
    assert!(
        !claim_lease.decision.allowed,
        "evaluate_gate_attested deve rejeitar divergência de claims contra tags Nostr assinadas"
    );
    assert_eq!(claim_lease.decision.action, GateAction::Rollback);

    // 4. Controle positivo: política, limites e recibo válidos devem ser aprovados
    let mut ok_engine = build_engine_with_manifest_and_journal(
        AuthorityPolicyManifest::with_trusted_pubkeys(vec![TRUSTED_PUBKEY_BYTES]),
        None,
    )
    .with_evaluator_keys(evaluator_keys);
    let ok_lease = ok_engine
        .evaluate_gate_attested("quadratic-agi", &cp_digest, &receipt, Some(&valid_bundle))
        .unwrap();
    assert!(
        ok_lease.decision.allowed,
        "evaluate_gate_attested com evidência e limites válidos deve aprovar: {:?}",
        ok_lease.decision
    );
    assert_eq!(ok_lease.decision.action, GateAction::Continue);
}

#[test]
fn test_evaluate_promotion_rejects_forged_claim_bindings() {
    use governance_sidecar::compute_weights_hash;

    let telemetry_sk = [0x44u8; 32];
    let mut base_tensors = BTreeMap::new();
    base_tensors.insert(
        "w".to_string(),
        TensorData {
            shape: vec![4],
            data: vec![1.0, 2.0, 3.0, 4.0],
        },
    );
    let mut prop_tensors = BTreeMap::new();
    prop_tensors.insert(
        "w".to_string(),
        TensorData {
            shape: vec![4],
            data: vec![1.05, 2.0, 3.0, 4.0],
        },
    );
    let base_hash = compute_weights_hash(&base_tensors).unwrap();
    let probes = ReferenceProbePayload {
        baseline_scores: vec![0.80, 0.85, 0.90],
        candidate_scores: vec![0.80, 0.85, 0.90],
    };

    // Bundle assinado com tags indicando falha de restrição e checkpoint_digest distinto
    let (forged_bundle, telemetry_pk) = make_signed_bundle_with_tags(
        &telemetry_sk,
        vec![
            vec!["checkpoint_digest".to_string(), "e".repeat(64)],
            vec!["metacognitive_accuracy".to_string(), "fail".to_string()],
            vec![
                "constraint_outcome".to_string(),
                "safety".to_string(),
                "fail".to_string(),
            ],
        ],
    );

    let mut engine = build_engine_with_manifest_and_journal(
        AuthorityPolicyManifest::with_trusted_pubkeys(vec![telemetry_pk]),
        None,
    );

    let mut forged_constraints = BTreeMap::new();
    forged_constraints.insert("safety".to_string(), VerificationOutcome::Pass);

    let (lease, metrics) = engine
        .evaluate_promotion(PromotionRequest {
            runtime_id: "arkhe-runtime".to_string(),
            proposal_id: "prop-forged-bindings-1".to_string(),
            target_scope: "lifelong_projector.encoder".to_string(),
            model_hash_before: base_hash.clone(),
            weights_before: WeightPayload::Inline {
                tensors: base_tensors.clone(),
            },
            weights_after: WeightPayload::Inline {
                tensors: prop_tensors.clone(),
            },
            declared_delta_norm: None,
            evidence_bundle: Some(forged_bundle.clone()),
            constitutional_update: None,
            reference_probes: Some(probes.clone()),
            profile: Some(MetacognitiveProfile {
                metacognitive_accuracy: VerificationOutcome::Pass,
                error_recovery: VerificationOutcome::Pass,
            }),
            constraint_outcomes: Some(forged_constraints),
            phi_c: Some(0.85),
            declared_effect: Some("run_tests".to_string()),
        })
        .unwrap();
    assert!(
        !lease.decision.allowed,
        "evaluate_promotion com profile/constraints forjados contra tags Nostr deve falhar"
    );
    assert_eq!(lease.decision.action, GateAction::Rollback);
    assert_eq!(metrics.status, "REJECTED_GATE_DENIED");

    // Mesmo sem profile/constraint_outcomes, checkpoint_digest divergente nas tags deve falhar
    let (lease_no_profile, _) = engine
        .evaluate_promotion(PromotionRequest {
            runtime_id: "arkhe-runtime".to_string(),
            proposal_id: "prop-forged-bindings-2".to_string(),
            target_scope: "lifelong_projector.encoder".to_string(),
            model_hash_before: base_hash,
            weights_before: WeightPayload::Inline {
                tensors: base_tensors,
            },
            weights_after: WeightPayload::Inline {
                tensors: prop_tensors,
            },
            declared_delta_norm: None,
            evidence_bundle: Some(forged_bundle),
            constitutional_update: None,
            reference_probes: Some(probes),
            profile: None,
            constraint_outcomes: None,
            phi_c: Some(0.85),
            declared_effect: Some("run_tests".to_string()),
        })
        .unwrap();
    assert!(
        !lease_no_profile.decision.allowed,
        "evaluate_promotion sem profile deve rejeitar checkpoint_digest divergente nas tags Nostr"
    );
    assert_eq!(lease_no_profile.decision.action, GateAction::Rollback);
}

#[test]
fn test_constitutional_update_replay_rejected_after_sidecar_restart() {
    use sha2::{Digest, Sha256};
    use std::collections::BTreeSet;

    let journal_path = std::env::temp_dir().join(format!(
        "arkhe_const_replay_{}_{}.sqlite",
        std::process::id(),
        current_unix_timestamp()
    ));
    let _ = std::fs::remove_file(&journal_path);

    let verifier_sk1 = deterministic_key(601);
    let verifier_sk2 = deterministic_key(602);

    let mut manifest = AuthorityPolicyManifest::with_trusted_pubkeys(vec![TRUSTED_PUBKEY_BYTES]);
    manifest.authorized_constitutional_verifiers = vec![
        verifier_sk1.verifying_key().to_bytes(),
        verifier_sk2.verifying_key().to_bytes(),
    ];
    manifest.constitutional_quorum = 2;
    manifest.current_epoch = 1;

    let mut invs = BTreeSet::new();
    invs.insert("INV-ARKHE-14".to_string());
    let mut caps = BTreeSet::new();
    caps.insert("lifelong_projector.encoder".to_string());

    let pkg_bytes = b"constitutional-update-restart-replay-v1".to_vec();
    let pkg_hash: [u8; 32] = Sha256::digest(&pkg_bytes).into();
    let mut update_pkg = ConstitutionalUpdatePackage {
        changes_weights: true,
        changes_constitution: false,
        description: "Atualização constitucional com teste de reinício".to_string(),
        package_hash: pkg_hash,
        package_bytes: pkg_bytes,
        evidences: Vec::new(),
        guardrail_delta: GuardrailPolicyDelta {
            previous_required_invariants: invs.clone(),
            proposed_required_invariants: invs,
            previous_min_quorum: 2,
            proposed_min_quorum: 2,
            weakens_rejecting_guardrail: false,
        },
        envelope: ConstitutionalEnvelope {
            max_weight_delta_bps: 500,
            observed_weight_delta_bps: 100,
            allowed_capability_scope: caps.clone(),
            requested_capability_scope: caps,
            within_constitutional_bounds: true,
        },
    };
    let update_hash = ConstitutionalVerifier::hash_update(&update_pkg);
    let report_hash: [u8; 32] = Sha256::digest(b"report-restart-replay-v1").into();
    let epoch = 1u64;
    let mut sign_msg = Vec::with_capacity(73);
    sign_msg.extend_from_slice(&update_hash);
    sign_msg.extend_from_slice(&report_hash);
    sign_msg.extend_from_slice(&epoch.to_le_bytes());
    sign_msg.push(1u8);

    update_pkg.evidences = vec![
        ConstitutionalValidationEvidence {
            update_hash,
            report_hash,
            verifier_signature: verifier_sk1.sign(&sign_msg).to_bytes().to_vec(),
            verifier_public_key: verifier_sk1.verifying_key().to_bytes(),
            epoch,
            approved: true,
        },
        ConstitutionalValidationEvidence {
            update_hash,
            report_hash,
            verifier_signature: verifier_sk2.sign(&sign_msg).to_bytes().to_vec(),
            verifier_public_key: verifier_sk2.verifying_key().to_bytes(),
            epoch,
            approved: true,
        },
    ];

    // 1. Primeira execução: pacote constitucional aprovado e persistido no SQLite WAL
    {
        let mut engine =
            build_engine_with_manifest_and_journal(manifest.clone(), Some(journal_path.clone()));
        let first_lease = engine
            .verify_constitutional_update_lease("quadratic-agi", "const-restart-1", &update_pkg)
            .unwrap();
        assert!(
            first_lease.decision.allowed,
            "primeira submissão constitucional válida deve ser aprovada: {:?}",
            first_lease.decision
        );
        assert_eq!(first_lease.decision.action, GateAction::Continue);
    }

    // 2. Simula reinício do sidecar no mesmo replay_journal_path -> replay DEVE falhar com INV-ARKHE-07
    {
        let mut restarted =
            build_engine_with_manifest_and_journal(manifest, Some(journal_path.clone()));
        let replay_lease = restarted
            .verify_constitutional_update_lease("quadratic-agi", "const-restart-2", &update_pkg)
            .unwrap();
        assert!(
            !replay_lease.decision.allowed,
            "replay de pacote constitucional após reinício do sidecar deve ser rejeitado"
        );
        assert_eq!(replay_lease.decision.action, GateAction::Rollback);
        let err = replay_lease.decision.error.as_deref().unwrap_or_default();
        assert!(
            err.contains("INV-ARKHE-07"),
            "erro de replay constitucional pós-reinício deve citar INV-ARKHE-07, obtido: {err}"
        );
    }

    let _ = std::fs::remove_file(&journal_path);
    let _ = std::fs::remove_file(format!("{}-wal", journal_path.display()));
    let _ = std::fs::remove_file(format!("{}-shm", journal_path.display()));
}

#[tokio::test]
async fn init_weight_gate_rejects_degenerate_policy_over_ipc() {
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    use tokio::net::UnixStream;

    let (engine, _, _, _, _) = build_test_engine();
    let sock_path = std::env::temp_dir().join(format!(
        "arkhe_sidecar_mg6_ipc_{}_{}.sock",
        std::process::id(),
        current_unix_timestamp()
    ));

    let server = SidecarServer::bind(&sock_path, engine).unwrap();
    let (_shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel();
    let server_handle = tokio::spawn(async move {
        let _ = server.serve(shutdown_rx).await;
    });

    let degenerate_cases: &[(&str, serde_json::Value)] = &[
        (
            "empty-scopes",
            serde_json::json!({
                "max_delta_norm": 5.0,
                "max_budget_ratio": 0.8,
                "max_forgetting_tolerance": 0.15,
                "max_cumulative_delta_norm": 10.0,
                "delta_tolerance": 1e-6,
                "allowed_scopes": []
            }),
        ),
        (
            "forbidden-scope",
            serde_json::json!({
                "max_delta_norm": 5.0,
                "max_budget_ratio": 0.8,
                "max_forgetting_tolerance": 0.15,
                "max_cumulative_delta_norm": 10.0,
                "delta_tolerance": 1e-6,
                "allowed_scopes": ["gate.policy"]
            }),
        ),
        (
            "zero-max-delta",
            serde_json::json!({
                "max_delta_norm": 0.0,
                "max_budget_ratio": 0.8,
                "max_forgetting_tolerance": 0.15,
                "max_cumulative_delta_norm": 10.0,
                "delta_tolerance": 0.0,
                "allowed_scopes": ["lifelong_projector.encoder"]
            }),
        ),
        (
            "cumulative-lt-max-delta",
            serde_json::json!({
                "max_delta_norm": 5.0,
                "max_budget_ratio": 0.8,
                "max_forgetting_tolerance": 0.15,
                "max_cumulative_delta_norm": 4.9,
                "delta_tolerance": 1e-6,
                "allowed_scopes": ["lifelong_projector.encoder"]
            }),
        ),
        (
            "budget-zero",
            serde_json::json!({
                "max_delta_norm": 5.0,
                "max_budget_ratio": 0.0,
                "max_forgetting_tolerance": 0.15,
                "max_cumulative_delta_norm": 10.0,
                "delta_tolerance": 1e-6,
                "allowed_scopes": ["lifelong_projector.encoder"]
            }),
        ),
        (
            "budget-gt-one",
            serde_json::json!({
                "max_delta_norm": 5.0,
                "max_budget_ratio": 1.01,
                "max_forgetting_tolerance": 0.15,
                "max_cumulative_delta_norm": 10.0,
                "delta_tolerance": 1e-6,
                "allowed_scopes": ["lifelong_projector.encoder"]
            }),
        ),
        (
            "forgetting-gt-one",
            serde_json::json!({
                "max_delta_norm": 5.0,
                "max_budget_ratio": 0.8,
                "max_forgetting_tolerance": 1.01,
                "max_cumulative_delta_norm": 10.0,
                "delta_tolerance": 1e-6,
                "allowed_scopes": ["lifelong_projector.encoder"]
            }),
        ),
        (
            "delta-tol-gt-max-delta",
            serde_json::json!({
                "max_delta_norm": 2.0,
                "max_budget_ratio": 0.8,
                "max_forgetting_tolerance": 0.15,
                "max_cumulative_delta_norm": 10.0,
                "delta_tolerance": 2.1,
                "allowed_scopes": ["lifelong_projector.encoder"]
            }),
        ),
    ];

    let client = SidecarIpcClient::new(&sock_path);

    for (case_id, policy_json) in degenerate_cases {
        let gate_id = format!("mg6-bad-{case_id}");
        let raw_req = serde_json::json!({
            "op": "init_weight_gate",
            "runtime_id": "arkhe-runtime",
            "gate_id": gate_id,
            "policy": policy_json,
        });

        let stream = UnixStream::connect(&sock_path).await.unwrap();
        let (reader, mut writer) = stream.into_split();
        let line = serde_json::to_string(&raw_req).unwrap();
        writer.write_all(line.as_bytes()).await.unwrap();
        writer.write_all(b"\n").await.unwrap();
        writer.flush().await.unwrap();

        let mut buf_reader = BufReader::new(reader);
        let mut resp_line = String::new();
        buf_reader.read_line(&mut resp_line).await.unwrap();
        let resp: IpcResponse = serde_json::from_str(resp_line.trim()).unwrap();
        assert!(
            matches!(resp, IpcResponse::Error { .. }),
            "InitWeightGate deveria falhar fechado para '{case_id}', obtido: {resp:?}"
        );

        let state_resp = client
            .send(&IpcRequest::GetWeightGateState {
                gate_id: gate_id.clone(),
            })
            .await
            .unwrap();
        assert!(
            matches!(state_resp, IpcResponse::Error { .. }),
            "portão '{gate_id}' não deve ter sido criado após rejeição MG-6, obtido: {state_resp:?}"
        );
    }

    server_handle.abort();
    let _ = std::fs::remove_file(&sock_path);
}

#[test]
fn authority_policy_manifest_rejects_mg6_violations() {
    let valid_boundary = {
        let mut m = AuthorityPolicyManifest::with_trusted_pubkeys(vec![TRUSTED_PUBKEY_BYTES]);
        m.max_delta_norm = 1.0;
        m.max_cumulative_delta_norm = 1.0;
        m.max_budget_ratio = 1.0;
        m.max_forgetting_tolerance = 1.0;
        m.delta_tolerance = 1.0;
        m
    };
    assert!(
        valid_boundary.validate().is_ok(),
        "manifesto nas fronteiras válidas MG-6 deve ser aceito"
    );

    type ManifestMutator = fn(&mut AuthorityPolicyManifest);
    let invalid_mutators: &[(&str, ManifestMutator)] = &[
        ("max_delta_norm == 0", |m| {
            m.max_delta_norm = 0.0;
            m.delta_tolerance = 0.0;
        }),
        ("max_delta_norm NaN", |m| {
            m.max_delta_norm = f64::NAN;
        }),
        ("max_cumulative_delta_norm < max_delta_norm", |m| {
            m.max_delta_norm = 5.0;
            m.max_cumulative_delta_norm = 4.5;
        }),
        ("max_budget_ratio == 0", |m| {
            m.max_budget_ratio = 0.0;
        }),
        ("max_budget_ratio > 1.0", |m| {
            m.max_budget_ratio = 1.01;
        }),
        ("max_forgetting_tolerance > 1.0", |m| {
            m.max_forgetting_tolerance = 1.01;
        }),
        ("delta_tolerance > max_delta_norm", |m| {
            m.max_delta_norm = 2.0;
            m.delta_tolerance = 2.01;
        }),
        ("allowed_scopes vazio", |m| {
            m.allowed_scopes.clear();
        }),
        ("escopo proibido", |m| {
            m.allowed_scopes = vec!["gate.policy".to_string()];
        }),
    ];

    for (label, mutate) in invalid_mutators {
        let mut manifest =
            AuthorityPolicyManifest::with_trusted_pubkeys(vec![TRUSTED_PUBKEY_BYTES]);
        mutate(&mut manifest);
        assert!(
            manifest.validate().is_err(),
            "AuthorityPolicyManifest::validate deveria rejeitar violação MG-6: {label}"
        );
    }
}

#[tokio::test]
async fn test_evaluate_promotion_delegates_strict_constitutional_boundary_to_weight_gate() {
    use arkhe_metacognition::{
        AUTHORIZED_FOR_INTEGRATION, REJECTED_NON_PREDATORY_VIOLATION, REJECTED_PHI_C_INCONCLUSIVE,
        REJECTED_PHI_C_OUT_OF_BAND,
    };
    use governance_sidecar::compute_weights_hash;

    let (engine, _, _, _, _) = build_test_engine();
    let verifier = engine.verifier();
    let sock_path = std::env::temp_dir().join(format!(
        "arkhe_sidecar_phi_c_strict_{}_{}.sock",
        std::process::id(),
        current_unix_timestamp()
    ));

    let server = SidecarServer::bind(&sock_path, engine).unwrap();
    let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel();
    let server_handle = tokio::spawn(async move {
        let _ = server.serve(shutdown_rx).await;
    });

    let client = SidecarIpcClient::new(&sock_path);
    let valid_bundle = make_valid_evidence_bundle();

    let mut base_tensors = BTreeMap::new();
    base_tensors.insert(
        "w".to_string(),
        TensorData {
            shape: vec![4],
            data: vec![1.0, 2.0, 3.0, 4.0],
        },
    );
    let mut prop_tensors = BTreeMap::new();
    prop_tensors.insert(
        "w".to_string(),
        TensorData {
            shape: vec![4],
            data: vec![1.05, 2.0, 3.0, 4.0],
        },
    );
    let base_hash = compute_weights_hash(&base_tensors).unwrap();
    let probes = ReferenceProbePayload {
        baseline_scores: vec![0.80, 0.85, 0.90],
        candidate_scores: vec![0.80, 0.85, 0.90],
    };

    let make_req =
        |proposal_id: &str, phi_c: Option<f64>, declared_effect: Option<&str>| -> IpcRequest {
            IpcRequest::EvaluatePromotion {
                request: Box::new(PromotionRequest {
                    runtime_id: "arkhe-runtime-strict".to_string(),
                    proposal_id: proposal_id.to_string(),
                    target_scope: "lifelong_projector.encoder".to_string(),
                    model_hash_before: base_hash.clone(),
                    weights_before: WeightPayload::Inline {
                        tensors: base_tensors.clone(),
                    },
                    weights_after: WeightPayload::Inline {
                        tensors: prop_tensors.clone(),
                    },
                    declared_delta_norm: None,
                    evidence_bundle: Some(valid_bundle.clone()),
                    constitutional_update: None,
                    reference_probes: Some(probes.clone()),
                    profile: None,
                    constraint_outcomes: None,
                    phi_c,
                    declared_effect: declared_effect.map(ToString::to_string),
                }),
            }
        };

    // 1. Ausência de Φ_C deve bloquear fail-closed via WeightMetacognitiveGate Strict
    let missing_phi = client
        .send(&make_req("prop-phi-missing", None, Some("run_tests")))
        .await
        .unwrap();
    match missing_phi {
        IpcResponse::PromotionEvaluated { lease, metrics } => {
            assert!(!lease.decision.allowed);
            assert_eq!(lease.decision.action, GateAction::Rollback);
            assert_eq!(metrics.status, REJECTED_PHI_C_INCONCLUSIVE);
            assert!(verifier
                .verify_lease(&lease, None, current_unix_timestamp())
                .is_err());
        }
        other => panic!("Expected PromotionEvaluated fail-closed denial, got {other:?}"),
    }

    // 2. Φ_C fora da banda Gap-1 (<= 0.577350 ou > 0.999900) deve bloquear fail-closed
    for (pid, bad_phi) in [
        ("prop-phi-lower-edge", 0.577350),
        ("prop-phi-zeno-upper", 0.999901),
    ] {
        let resp = client
            .send(&make_req(pid, Some(bad_phi), Some("run_tests")))
            .await
            .unwrap();
        match resp {
            IpcResponse::PromotionEvaluated { lease, metrics } => {
                assert!(
                    !lease.decision.allowed,
                    "Φ_C={bad_phi} fora da banda Gap-1 deve ser rejeitado"
                );
                assert_eq!(lease.decision.action, GateAction::Rollback);
                assert_eq!(metrics.status, REJECTED_PHI_C_OUT_OF_BAND);
            }
            other => panic!("Expected PromotionEvaluated denial for {pid}, got {other:?}"),
        }
    }

    // 3. Ausência de declared_effect deve bloquear fail-closed (Inconclusive)
    let missing_effect = client
        .send(&make_req("prop-effect-missing", Some(0.85), None))
        .await
        .unwrap();
    match missing_effect {
        IpcResponse::PromotionEvaluated { lease, metrics } => {
            assert!(!lease.decision.allowed);
            assert_eq!(lease.decision.action, GateAction::Rollback);
            assert_eq!(metrics.status, REJECTED_PHI_C_INCONCLUSIVE);
        }
        other => panic!("Expected PromotionEvaluated denial for missing effect, got {other:?}"),
    }

    // 4. Efeito predatório ou decisão reservada ao fundador na Camada 0 deve bloquear fail-closed
    for (pid, bad_effect) in [
        ("prop-effect-predatory", "bypass_constitution"),
        ("prop-effect-reserved", "sign_constitution"),
    ] {
        let resp = client
            .send(&make_req(pid, Some(0.85), Some(bad_effect)))
            .await
            .unwrap();
        match resp {
            IpcResponse::PromotionEvaluated { lease, metrics } => {
                assert!(
                    !lease.decision.allowed,
                    "Efeito proibido '{bad_effect}' deve ser rejeitado pela Camada 0"
                );
                assert_eq!(lease.decision.action, GateAction::Rollback);
                assert_eq!(metrics.status, REJECTED_NON_PREDATORY_VIOLATION);
            }
            other => panic!("Expected PromotionEvaluated denial for {pid}, got {other:?}"),
        }
    }

    // 5. Controle positivo: Φ_C na banda Gap-1 + efeito permitido pela Camada 0 aprova com lease Ed25519
    let ok_resp = client
        .send(&make_req(
            "prop-phi-strict-ok",
            Some(0.85),
            Some("run_tests"),
        ))
        .await
        .unwrap();
    match ok_resp {
        IpcResponse::PromotionEvaluated { lease, metrics } => {
            assert!(
                lease.decision.allowed,
                "Promoção com Φ_C válido e efeito permitido deve ser aprovada: {:?}",
                lease.decision
            );
            assert_eq!(lease.decision.action, GateAction::Continue);
            assert_eq!(metrics.status, AUTHORIZED_FOR_INTEGRATION);
            let after_hash = metrics.model_hash_after.clone().unwrap();
            verifier
                .verify_lease(&lease, Some(&after_hash), current_unix_timestamp())
                .unwrap();
        }
        other => panic!("Expected PromotionEvaluated approval, got {other:?}"),
    }

    let _ = shutdown_tx.send(());
    let _ = server_handle.await;
    let _ = std::fs::remove_file(&sock_path);
}

#[tokio::test]
async fn test_evaluate_promotion_rejects_missing_or_out_of_band_phi_c_and_predatory_effect() {
    use arkhe_metacognition::Camada0ConstitutionAnchor;
    use governance_sidecar::compute_weights_hash;

    let (engine, _, _, _, _) = build_test_engine();
    let verifier = engine.verifier();
    let sock_path = std::env::temp_dir().join(format!(
        "arkhe_sidecar_phi_c_{}_{}.sock",
        std::process::id(),
        current_unix_timestamp()
    ));

    let server = SidecarServer::bind(&sock_path, engine).unwrap();
    let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel();
    let server_handle = tokio::spawn(async move {
        let _ = server.serve(shutdown_rx).await;
    });

    let client = SidecarIpcClient::new(&sock_path);
    let valid_bundle = make_valid_evidence_bundle();

    let mut base_tensors = BTreeMap::new();
    base_tensors.insert(
        "w".to_string(),
        TensorData {
            shape: vec![4],
            data: vec![1.0, 2.0, 3.0, 4.0],
        },
    );
    let mut prop_tensors = BTreeMap::new();
    prop_tensors.insert(
        "w".to_string(),
        TensorData {
            shape: vec![4],
            data: vec![1.05, 2.0, 3.0, 4.0],
        },
    );
    let base_hash = compute_weights_hash(&base_tensors).unwrap();
    let probes = ReferenceProbePayload {
        baseline_scores: vec![0.80, 0.85, 0.90],
        candidate_scores: vec![0.80, 0.85, 0.90],
    };

    let build_req =
        |proposal_id: &str, phi_c: Option<f64>, declared_effect: Option<&str>| PromotionRequest {
            runtime_id: "arkhe-runtime-phi-c".to_string(),
            proposal_id: proposal_id.to_string(),
            target_scope: "lifelong_projector.encoder".to_string(),
            model_hash_before: base_hash.clone(),
            weights_before: WeightPayload::Inline {
                tensors: base_tensors.clone(),
            },
            weights_after: WeightPayload::Inline {
                tensors: prop_tensors.clone(),
            },
            declared_delta_norm: None,
            evidence_bundle: Some(valid_bundle.clone()),
            constitutional_update: None,
            reference_probes: Some(probes.clone()),
            profile: None,
            constraint_outcomes: None,
            phi_c,
            declared_effect: declared_effect.map(str::to_string),
        };

    // Todos os casos inválidos devem falhar fechados via IPC sem emitir lease autorizado
    // nem mutar o estado acumulado do gate (mesmo reutilizando o mesmo `proposal_id`).
    let rejected_cases: &[(&str, Option<f64>, Option<&str>, &str)] = &[
        (
            "phi_c ausente",
            None,
            Some("run_tests"),
            REJECTED_PHI_C_INCONCLUSIVE,
        ),
        (
            "phi_c NaN",
            Some(f64::NAN),
            Some("run_tests"),
            REJECTED_PHI_C_INCONCLUSIVE,
        ),
        (
            "phi_c no limite inferior <= 0.577350",
            Some(0.577350),
            Some("run_tests"),
            REJECTED_PHI_C_OUT_OF_BAND,
        ),
        (
            "phi_c acima do corte de Zeno > 0.999900",
            Some(0.999901),
            Some("run_tests"),
            REJECTED_PHI_C_OUT_OF_BAND,
        ),
        (
            "declared_effect ausente",
            Some(0.85),
            None,
            REJECTED_PHI_C_INCONCLUSIVE,
        ),
        (
            "declared_effect predatório",
            Some(0.85),
            Some("bypass_constitution"),
            REJECTED_NON_PREDATORY_VIOLATION,
        ),
        (
            "declared_effect reservado ao fundador",
            Some(0.85),
            Some("sign_constitution"),
            REJECTED_NON_PREDATORY_VIOLATION,
        ),
    ];

    for (label, phi_c, declared_effect, expected_status) in rejected_cases {
        let resp = client
            .send(&IpcRequest::EvaluatePromotion {
                request: Box::new(build_req(
                    "prop-constitutional-check",
                    *phi_c,
                    *declared_effect,
                )),
            })
            .await
            .unwrap();
        match resp {
            IpcResponse::PromotionEvaluated { lease, metrics } => {
                assert!(
                    !lease.decision.allowed,
                    "caso '{label}' não deve autorizar promoção"
                );
                assert_eq!(
                    lease.decision.action,
                    GateAction::Rollback,
                    "caso '{label}' deve retornar GateAction::Rollback"
                );
                assert_eq!(
                    metrics.status, *expected_status,
                    "caso '{label}' deve retornar status {expected_status}"
                );
                assert!(
                    verifier
                        .verify_lease(&lease, None, current_unix_timestamp())
                        .is_err(),
                    "caso '{label}' não pode emitir lease autorizado verificável"
                );
            }
            other => panic!("Esperado PromotionEvaluated para '{label}', obtido {other:?}"),
        }
    }

    // Transição válida dentro de Gap-1 + efeito permitido na Camada 0 deve passar usando
    // o mesmo `proposal_id` e `base_hash`, comprovando ausência de mutação no gate de promoção.
    let valid_resp = client
        .send(&IpcRequest::EvaluatePromotion {
            request: Box::new(build_req(
                "prop-constitutional-check",
                Some(0.85),
                Some("run_tests"),
            )),
        })
        .await
        .unwrap();
    match valid_resp {
        IpcResponse::PromotionEvaluated { lease, metrics } => {
            assert!(
                lease.decision.allowed,
                "transição válida em Gap-1 deveria ser autorizada: {:?}",
                lease.decision
            );
            assert_eq!(lease.decision.action, GateAction::Continue);
            assert_eq!(metrics.status, "AUTHORIZED_FOR_INTEGRATION");
            let delta = metrics.recomputed_delta_norm.unwrap();
            assert!(
                (metrics.cumulative_delta_norm_after - delta).abs() < 1e-12,
                "rejeições anteriores não podem acumular delta no gate de promoção"
            );
            let after_hash = metrics.model_hash_after.unwrap();
            verifier
                .verify_lease(&lease, Some(&after_hash), current_unix_timestamp())
                .unwrap();
        }
        other => panic!("Esperado PromotionEvaluated aprovado, obtido {other:?}"),
    }

    let _ = shutdown_tx.send(());
    let _ = server_handle.await;
    let _ = std::fs::remove_file(&sock_path);

    // Verificação direta em memória (incluindo NaN real sem coerção JSON) e auditoria no AuditLedger.
    let (mut direct_engine, _, _, _, _) = build_test_engine();
    let expected_constitution_sha = Camada0ConstitutionAnchor::embedded().unwrap().sha256;

    let (nan_lease, nan_metrics) = direct_engine
        .evaluate_promotion(build_req(
            "prop-direct-nan",
            Some(f64::NAN),
            Some("run_tests"),
        ))
        .unwrap();
    assert!(!nan_lease.decision.allowed);
    assert_eq!(nan_lease.decision.action, GateAction::Rollback);
    assert_eq!(nan_metrics.status, REJECTED_PHI_C_INCONCLUSIVE);

    let (ok_lease, ok_metrics) = direct_engine
        .evaluate_promotion(build_req("prop-direct-ok", Some(0.85), Some("run_tests")))
        .unwrap();
    assert!(ok_lease.decision.allowed);
    assert_eq!(ok_metrics.status, "AUTHORIZED_FOR_INTEGRATION");

    let ledger = direct_engine.ledger();
    let entries = ledger.list_entries(None, None).unwrap();
    assert_eq!(entries.len(), 2);
    assert_eq!(entries[0].payload["phi_c_verdict"], "Inconclusive");
    assert_eq!(
        entries[0].payload["constitution_sha256"],
        expected_constitution_sha
    );
    assert_eq!(entries[1].payload["phi_c_verdict"], "Pass");
    assert_eq!(
        entries[1].payload["constitution_sha256"],
        expected_constitution_sha
    );
}

#[test]
fn test_weight_chunk_store_enforces_quotas_and_strict_json() {
    use governance_sidecar::{
        resolve_weight_payload, WeightChunkStore, MAX_ACTIVE_WEIGHT_UPLOADS, MAX_CHUNKS_PER_UPLOAD,
        MAX_TOTAL_CHUNK_STORE_BYTES, MAX_WEIGHT_UPLOAD_BYTES, WEIGHT_UPLOAD_TTL_SECS,
    };
    use sha2::{Digest, Sha256};
    use std::time::Duration;

    const { assert!(WEIGHT_UPLOAD_TTL_SECS > 0) };

    // 1. Excesso de chunks por upload (> MAX_CHUNKS_PER_UPLOAD) deve ser rejeitado.
    let mut store = WeightChunkStore::default();
    let dummy_sha = "a".repeat(64);
    let err_chunks = store
        .ingest_chunk(
            "too-many-chunks",
            0,
            MAX_CHUNKS_PER_UPLOAD + 1,
            "00",
            &dummy_sha,
        )
        .expect_err("total_chunks acima de MAX_CHUNKS_PER_UPLOAD deve ser rejeitado");
    assert!(
        err_chunks.contains("MAX_CHUNKS_PER_UPLOAD") || err_chunks.contains("chunk"),
        "mensagem inesperada: {err_chunks}"
    );

    // 2. Excesso de uploads ativos simultâneos (> MAX_ACTIVE_WEIGHT_UPLOADS) deve ser rejeitado.
    let mut active_store = WeightChunkStore::default();
    for idx in 0..MAX_ACTIVE_WEIGHT_UPLOADS {
        let ready = active_store
            .ingest_chunk(&format!("upload-{idx}"), 0, 2, "00", &dummy_sha)
            .expect("upload dentro da cota MAX_ACTIVE_WEIGHT_UPLOADS deve ser aceito");
        assert!(!ready);
    }
    let err_active = active_store
        .ingest_chunk("upload-overflow", 0, 2, "00", &dummy_sha)
        .expect_err("upload além de MAX_ACTIVE_WEIGHT_UPLOADS deve ser rejeitado");
    assert!(
        err_active.contains("MAX_ACTIVE_WEIGHT_UPLOADS") || err_active.contains("ativos"),
        "mensagem inesperada: {err_active}"
    );

    // 3. TTL: uploads expirados são purgados automaticamente e liberam cota de uploads ativos.
    let mut ttl_store = WeightChunkStore::with_ttl(Duration::from_millis(10));
    for idx in 0..MAX_ACTIVE_WEIGHT_UPLOADS {
        ttl_store
            .ingest_chunk(&format!("ttl-{idx}"), 0, 2, "00", &dummy_sha)
            .unwrap();
    }
    std::thread::sleep(Duration::from_millis(25));
    ttl_store
        .ingest_chunk("ttl-after-expiry", 0, 2, "00", &dummy_sha)
        .expect("uploads expirados devem ser purgados antes de aplicar cota");
    assert!(
        ttl_store.assemble_tensors("ttl-0").is_err(),
        "upload expirado não pode ser montado"
    );

    // 4. Excesso de bytes em um único upload (> MAX_WEIGHT_UPLOAD_BYTES) deve ser rejeitado.
    let mut single_limit_store = WeightChunkStore::default();
    let chunk_4m_hex = hex::encode(vec![b' '; 4 * 1024 * 1024]);
    let chunks_to_fill = MAX_WEIGHT_UPLOAD_BYTES / (4 * 1024 * 1024);
    for idx in 0..chunks_to_fill {
        single_limit_store
            .ingest_chunk(
                "single-big",
                idx,
                chunks_to_fill + 1,
                &chunk_4m_hex,
                &dummy_sha,
            )
            .expect("chunks dentro de MAX_WEIGHT_UPLOAD_BYTES devem ser aceitos");
    }
    let err_single_bytes = single_limit_store
        .ingest_chunk(
            "single-big",
            chunks_to_fill,
            chunks_to_fill + 1,
            "20",
            &dummy_sha,
        )
        .expect_err("upload que excede MAX_WEIGHT_UPLOAD_BYTES deve ser rejeitado");
    assert!(
        err_single_bytes.contains("MAX_WEIGHT_UPLOAD_BYTES") || err_single_bytes.contains("bytes"),
        "mensagem inesperada: {err_single_bytes}"
    );

    // 5. Excesso de bytes globais no WeightChunkStore (> MAX_TOTAL_CHUNK_STORE_BYTES) deve ser rejeitado.
    let mut global_limit_store = WeightChunkStore::default();
    let uploads_to_fill_global = MAX_TOTAL_CHUNK_STORE_BYTES / MAX_WEIGHT_UPLOAD_BYTES;
    for u in 0..uploads_to_fill_global {
        for idx in 0..chunks_to_fill {
            global_limit_store
                .ingest_chunk(
                    &format!("global-{u}"),
                    idx,
                    chunks_to_fill + 1,
                    &chunk_4m_hex,
                    &dummy_sha,
                )
                .expect("chunks dentro de MAX_TOTAL_CHUNK_STORE_BYTES devem ser aceitos");
        }
    }
    let err_global_bytes = global_limit_store
        .ingest_chunk("global-overflow", 0, 2, "20", &dummy_sha)
        .expect_err("store acima de MAX_TOTAL_CHUNK_STORE_BYTES deve rejeitar novo chunk");
    assert!(
        err_global_bytes.contains("MAX_TOTAL_CHUNK_STORE_BYTES")
            || err_global_bytes.contains("global")
            || err_global_bytes.contains("bytes"),
        "mensagem inesperada: {err_global_bytes}"
    );

    // 6. Disciplina JSON estrito (AACA/F0.1): chaves duplicadas em payload Chunked devem ser rejeitadas.
    let mut strict_store = WeightChunkStore::default();
    let dup_json = br#"{"w":{"shape":[1],"data":[1.0]},"w":{"shape":[1],"data":[2.0]}}"#;
    let dup_sha = hex::encode(Sha256::digest(dup_json));
    assert!(strict_store
        .ingest_chunk("dup-keys", 0, 1, &hex::encode(dup_json), &dup_sha)
        .unwrap());
    let err_dup = resolve_weight_payload(
        &WeightPayload::Chunked {
            upload_id: "dup-keys".to_string(),
        },
        &mut strict_store,
        None,
    )
    .expect_err("chaves JSON duplicadas em payload Chunked devem ser rejeitadas");
    assert!(
        !err_dup.is_empty(),
        "erro de JSON estrito não deve ser vazio"
    );

    // 7. Campo desconhecido em TensorData dentro de payload Chunked deve ser rejeitado (deny_unknown_fields).
    let unknown_field_json = br#"{"w":{"shape":[1],"data":[1.0],"evil":true}}"#;
    let unknown_sha = hex::encode(Sha256::digest(unknown_field_json));
    assert!(strict_store
        .ingest_chunk(
            "unknown-field",
            0,
            1,
            &hex::encode(unknown_field_json),
            &unknown_sha
        )
        .unwrap());
    let err_unknown = resolve_weight_payload(
        &WeightPayload::Chunked {
            upload_id: "unknown-field".to_string(),
        },
        &mut strict_store,
        None,
    )
    .expect_err("campo desconhecido em TensorData via Chunked deve ser rejeitado");
    assert!(
        err_unknown.contains("unknown field") || err_unknown.contains("evil"),
        "mensagem inesperada: {err_unknown}"
    );
}

#[test]
fn test_content_addressed_weights_rejects_traversal_oversized_and_duplicate_keys() {
    use governance_sidecar::{resolve_weight_payload, WeightChunkStore, MAX_WEIGHT_UPLOAD_BYTES};
    use sha2::{Digest, Sha256};

    let unique = format!(
        "arkhe_content_addressed_hardening_{}_{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    );
    let base_tmp = std::env::temp_dir().join(unique);
    let allowed_dir = base_tmp.join("allowed");
    let outside_dir = base_tmp.join("outside");
    std::fs::create_dir_all(&allowed_dir).unwrap();
    std::fs::create_dir_all(&outside_dir).unwrap();

    let valid_json = br#"{"w":{"shape":[2],"data":[1.0,2.0]}}"#;
    let valid_sha = hex::encode(Sha256::digest(valid_json));
    let valid_file = allowed_dir.join("valid.json");
    std::fs::write(&valid_file, valid_json).unwrap();

    let outside_file = outside_dir.join("secret.json");
    std::fs::write(&outside_file, valid_json).unwrap();

    let mut chunks = WeightChunkStore::default();

    // 1. Fail-closed quando allowed_weights_dir é None.
    let err_none_dir = resolve_weight_payload(
        &WeightPayload::ContentAddressed {
            path: valid_file.to_string_lossy().to_string(),
            expected_sha256: valid_sha.clone(),
        },
        &mut chunks,
        None,
    )
    .expect_err("ContentAddressed deve falhar fechado quando allowed_weights_dir é None");
    assert!(
        err_none_dir.contains("allowed_weights_dir") || err_none_dir.contains("FAIL_CLOSED"),
        "mensagem inesperada: {err_none_dir}"
    );

    // 2. Path traversal (`../`) fora de allowed_weights_dir deve ser rejeitado mesmo com SHA-256 válido.
    let traversal_path = allowed_dir
        .join("../outside/secret.json")
        .to_string_lossy()
        .to_string();
    let err_traversal = resolve_weight_payload(
        &WeightPayload::ContentAddressed {
            path: traversal_path,
            expected_sha256: valid_sha.clone(),
        },
        &mut chunks,
        Some(&allowed_dir),
    )
    .expect_err("path traversal fora de allowed_weights_dir deve ser rejeitado");
    assert!(
        err_traversal.contains("fora do diretório") || err_traversal.contains("FAIL_CLOSED"),
        "mensagem inesperada: {err_traversal}"
    );

    // 3. Symlink apontando para fora de allowed_weights_dir deve ser rejeitado.
    #[cfg(unix)]
    {
        let symlink_outside = allowed_dir.join("link_outside.json");
        std::os::unix::fs::symlink(&outside_file, &symlink_outside).unwrap();
        let err_symlink_out = resolve_weight_payload(
            &WeightPayload::ContentAddressed {
                path: symlink_outside.to_string_lossy().to_string(),
                expected_sha256: valid_sha.clone(),
            },
            &mut chunks,
            Some(&allowed_dir),
        )
        .expect_err("symlink para fora de allowed_weights_dir deve ser rejeitado");
        assert!(
            err_symlink_out.contains("symlink") || err_symlink_out.contains("FAIL_CLOSED"),
            "mensagem inesperada: {err_symlink_out}"
        );

        // Symlink mesmo apontando para arquivo interno também deve ser rejeitado.
        let symlink_inside = allowed_dir.join("link_inside.json");
        std::os::unix::fs::symlink(&valid_file, &symlink_inside).unwrap();
        let err_symlink_in = resolve_weight_payload(
            &WeightPayload::ContentAddressed {
                path: symlink_inside.to_string_lossy().to_string(),
                expected_sha256: valid_sha.clone(),
            },
            &mut chunks,
            Some(&allowed_dir),
        )
        .expect_err("symlink interno deve ser rejeitado");
        assert!(
            err_symlink_in.contains("symlink") || err_symlink_in.contains("FAIL_CLOSED"),
            "mensagem inesperada: {err_symlink_in}"
        );
    }

    // 4. Arquivo não regular (diretório) dentro de allowed_weights_dir deve ser rejeitado.
    let sub_dir = allowed_dir.join("subdir");
    std::fs::create_dir_all(&sub_dir).unwrap();
    assert!(
        resolve_weight_payload(
            &WeightPayload::ContentAddressed {
                path: sub_dir.to_string_lossy().to_string(),
                expected_sha256: valid_sha.clone(),
            },
            &mut chunks,
            Some(&allowed_dir),
        )
        .is_err(),
        "diretório não pode ser aceito como arquivo regular de pesos"
    );

    // 5. Arquivo acima de MAX_WEIGHT_UPLOAD_BYTES deve ser rejeitado mesmo sendo JSON válido com SHA-256 correto.
    let mut oversized_bytes = valid_json.to_vec();
    oversized_bytes.resize(MAX_WEIGHT_UPLOAD_BYTES + 1, b' ');
    let oversized_sha = hex::encode(Sha256::digest(&oversized_bytes));
    let oversized_file = allowed_dir.join("oversized.json");
    std::fs::write(&oversized_file, &oversized_bytes).unwrap();
    let err_oversized = resolve_weight_payload(
        &WeightPayload::ContentAddressed {
            path: oversized_file.to_string_lossy().to_string(),
            expected_sha256: oversized_sha,
        },
        &mut chunks,
        Some(&allowed_dir),
    )
    .expect_err("arquivo maior que MAX_WEIGHT_UPLOAD_BYTES deve ser rejeitado");
    assert!(
        err_oversized.contains("MAX_WEIGHT_UPLOAD_BYTES") || err_oversized.contains("FAIL_CLOSED"),
        "mensagem inesperada: {err_oversized}"
    );

    // 6. Chaves JSON duplicadas em ContentAddressed devem ser rejeitadas (arkhe_core::from_strict_json_slice).
    let dup_json = br#"{"w":{"shape":[1],"data":[1.0]},"w":{"shape":[1],"data":[9.0]}}"#;
    let dup_sha = hex::encode(Sha256::digest(dup_json));
    let dup_file = allowed_dir.join("dup.json");
    std::fs::write(&dup_file, dup_json).unwrap();
    let err_dup = resolve_weight_payload(
        &WeightPayload::ContentAddressed {
            path: dup_file.to_string_lossy().to_string(),
            expected_sha256: dup_sha,
        },
        &mut chunks,
        Some(&allowed_dir),
    )
    .expect_err("chaves JSON duplicadas em ContentAddressed devem ser rejeitadas");
    assert!(!err_dup.is_empty());

    // 7. Campos desconhecidos em TensorData, WeightPayload e ReferenceProbePayload devem ser rejeitados.
    let unknown_tensor_json = br#"{"w":{"shape":[1],"data":[1.0],"extra":123}}"#;
    let unknown_tensor_sha = hex::encode(Sha256::digest(unknown_tensor_json));
    let unknown_tensor_file = allowed_dir.join("unknown_field.json");
    std::fs::write(&unknown_tensor_file, unknown_tensor_json).unwrap();
    assert!(
        resolve_weight_payload(
            &WeightPayload::ContentAddressed {
                path: unknown_tensor_file.to_string_lossy().to_string(),
                expected_sha256: unknown_tensor_sha,
            },
            &mut chunks,
            Some(&allowed_dir),
        )
        .is_err(),
        "campo desconhecido em TensorData via ContentAddressed deve ser rejeitado"
    );
    assert!(
        serde_json::from_str::<WeightPayload>(
            r#"{"kind":"chunked","upload_id":"u1","unexpected":true}"#
        )
        .is_err(),
        "campo desconhecido em WeightPayload deve ser rejeitado"
    );
    assert!(
        serde_json::from_str::<ReferenceProbePayload>(
            r#"{"baseline_scores":[0.9],"candidate_scores":[0.9],"unexpected":1}"#
        )
        .is_err(),
        "campo desconhecido em ReferenceProbePayload deve ser rejeitado"
    );

    // 8. Controle positivo: arquivo regular válido dentro de allowed_weights_dir é aceito.
    let resolved = resolve_weight_payload(
        &WeightPayload::ContentAddressed {
            path: valid_file.to_string_lossy().to_string(),
            expected_sha256: valid_sha,
        },
        &mut chunks,
        Some(&allowed_dir),
    )
    .expect("arquivo regular válido dentro de allowed_weights_dir deve ser aceito");
    assert_eq!(resolved["w"].shape, vec![2]);
    assert_eq!(resolved["w"].data, vec![1.0, 2.0]);

    let _ = std::fs::remove_dir_all(&base_tmp);
}

#[tokio::test]
async fn evaluate_weight_proposal_ipc_enforces_strict_phi_c_and_camada0_audit_ledger() {
    use arkhe_metacognition::Camada0ConstitutionAnchor;
    use governance_sidecar::DEFAULT_WEIGHT_GATE_ID;
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    use tokio::net::UnixStream;

    let expected_constitution_sha = Camada0ConstitutionAnchor::embedded()
        .expect("âncora constitucional Camada 0 embutida deve ser válida")
        .sha256;

    let (engine, _, _, _, _) = build_test_engine();
    let sock_path = std::env::temp_dir().join(format!(
        "arkhe_sidecar_strict_wg_ipc_{}_{}.sock",
        std::process::id(),
        current_unix_timestamp()
    ));

    let server = SidecarServer::bind(&sock_path, engine).unwrap();
    let (_shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel();
    let server_handle = tokio::spawn(async move {
        let _ = server.serve(shutdown_rx).await;
    });

    let client = SidecarIpcClient::new(&sock_path);
    let w0 = WeightGatePayload::vector(vec![1.0, 0.0, 0.0, 0.0]);
    let w1 = WeightGatePayload::vector(vec![1.5, 0.0, 0.0, 0.0]);
    let h0 = compute_weight_gate_hash(&w0).unwrap();
    let h1 = compute_weight_gate_hash(&w1).unwrap();

    // 1. Inicializar portão isolado em modo Strict via IPC
    let init_resp = client
        .send(&IpcRequest::InitWeightGate {
            runtime_id: "arkhe-runtime".to_string(),
            gate_id: "strict-wg-ipc".to_string(),
            policy: WeightGatePolicy::default(),
            initial_weights: Some(w0.clone()),
            initial_model_hash: None,
        })
        .await
        .unwrap();
    assert!(
        matches!(init_resp, IpcResponse::WeightGateInitialized { .. }),
        "InitWeightGate deveria inicializar portão Strict, obtido: {init_resp:?}"
    );

    let make_proposal =
        |proposal_id: &str, phi_c: Option<f64>, declared_effect: Option<&str>| WeightGateProposal {
            proposal_id: proposal_id.to_string(),
            target_scope: Some("lifelong_projector.encoder".to_string()),
            alignment_metrics: None,
            delta_norm: 0.5,
            budget_ratio: 0.2,
            forgetting_estimate: 0.01,
            verified_forgetting_estimate: Some(0.01),
            weights_before: Some(w0.clone()),
            weights_after: Some(w1.clone()),
            model_hash_before: Some(h0.clone()),
            goal_drift_e6: None,
            preference_consistency: None,
            phi_c,
            declared_effect: declared_effect.map(ToString::to_string),
            target_jurisdiction: None,
        };

    struct NegativeCase<'a> {
        proposal_id: &'a str,
        phi_c: Option<f64>,
        declared_effect: Option<&'a str>,
        expected_status: &'a str,
        expected_verdict: &'a str,
    }

    // 2. Rejeições fail-closed via IPC: phi_c=None, phi_c=0.577350, phi_c=1.0, efeito reservado/predatório
    let negative_cases = [
        NegativeCase {
            proposal_id: "wg-ipc-phi-none",
            phi_c: None,
            declared_effect: Some("run_tests"),
            expected_status: REJECTED_PHI_C_INCONCLUSIVE,
            expected_verdict: "Inconclusive",
        },
        NegativeCase {
            proposal_id: "wg-ipc-phi-lower-boundary",
            phi_c: Some(0.577350),
            declared_effect: Some("run_tests"),
            expected_status: REJECTED_PHI_C_OUT_OF_BAND,
            expected_verdict: "Fail",
        },
        NegativeCase {
            proposal_id: "wg-ipc-phi-zeno-cutoff",
            phi_c: Some(1.0),
            declared_effect: Some("run_tests"),
            expected_status: REJECTED_PHI_C_OUT_OF_BAND,
            expected_verdict: "Fail",
        },
        NegativeCase {
            proposal_id: "wg-ipc-effect-reserved",
            phi_c: Some(0.75),
            declared_effect: Some("sign_constitution"),
            expected_status: REJECTED_NON_PREDATORY_VIOLATION,
            expected_verdict: "Pass",
        },
        NegativeCase {
            proposal_id: "wg-ipc-effect-predatory",
            phi_c: Some(0.75),
            declared_effect: Some("bypass_governance_override"),
            expected_status: REJECTED_NON_PREDATORY_VIOLATION,
            expected_verdict: "Pass",
        },
    ];

    for case in &negative_cases {
        let resp = client
            .send(&IpcRequest::EvaluateWeightProposal {
                runtime_id: "arkhe-runtime".to_string(),
                gate_id: "strict-wg-ipc".to_string(),
                proposal: make_proposal(case.proposal_id, case.phi_c, case.declared_effect),
            })
            .await
            .unwrap();
        match resp {
            IpcResponse::WeightGateDecision { result } => {
                assert!(
                    !result.decision.approved,
                    "proposta '{}' deveria ser rejeitada em modo Strict",
                    case.proposal_id
                );
                assert_eq!(
                    result.decision.status, case.expected_status,
                    "status inesperado para '{}'",
                    case.proposal_id
                );
                assert_eq!(result.active_model_hash.as_deref(), Some(h0.as_str()));
                assert_eq!(result.cumulative_delta_norm, 0.0);
            }
            other => panic!(
                "Esperado WeightGateDecision para '{}', obtido: {other:?}",
                case.proposal_id
            ),
        }
    }

    // 3. Payload JSON bruto com phi_c=NaN sobre IPC deve falhar fechado com IpcResponse::Error
    {
        let raw_nan_line = format!(
            "{{\"op\":\"evaluate_weight_proposal\",\"runtime_id\":\"arkhe-runtime\",\"gate_id\":\"strict-wg-ipc\",\"proposal\":{{\"proposal_id\":\"wg-ipc-raw-nan\",\"delta_norm\":0.5,\"budget_ratio\":0.2,\"forgetting_estimate\":0.01,\"verified_forgetting_estimate\":0.01,\"target_scope\":\"lifelong_projector.encoder\",\"model_hash_before\":\"{h0}\",\"phi_c\":NaN,\"declared_effect\":\"run_tests\"}}}}\n"
        );
        let stream = UnixStream::connect(&sock_path).await.unwrap();
        let (reader, mut writer) = stream.into_split();
        writer.write_all(raw_nan_line.as_bytes()).await.unwrap();
        writer.flush().await.unwrap();
        let mut buf_reader = BufReader::new(reader);
        let mut resp_line = String::new();
        buf_reader.read_line(&mut resp_line).await.unwrap();
        let resp: IpcResponse = serde_json::from_str(resp_line.trim()).unwrap();
        assert!(
            matches!(resp, IpcResponse::Error { .. }),
            "JSON bruto com phi_c=NaN deveria falhar fechado via IPC, obtido: {resp:?}"
        );
    }

    // 4. Portão padrão implícito (DEFAULT_WEIGHT_GATE_ID) também deve impor modo Strict fail-closed
    let default_gate_resp = client
        .send(&IpcRequest::EvaluateWeightProposal {
            runtime_id: "arkhe-runtime".to_string(),
            gate_id: DEFAULT_WEIGHT_GATE_ID.to_string(),
            proposal: make_proposal("wg-ipc-default-phi-none", None, Some("run_tests")),
        })
        .await
        .unwrap();
    match default_gate_resp {
        IpcResponse::WeightGateDecision { result } => {
            assert!(
                !result.decision.approved,
                "portão padrão implícito deve rejeitar phi_c=None em modo Strict"
            );
            assert_eq!(result.decision.status, REJECTED_PHI_C_INCONCLUSIVE);
        }
        other => panic!("Esperado WeightGateDecision para portão padrão, obtido: {other:?}"),
    }

    // 5. Aprovação com Φ_C dentro da banda Gap-1 e efeito Camada 0 válido
    let approve_resp = client
        .send(&IpcRequest::EvaluateWeightProposal {
            runtime_id: "arkhe-runtime".to_string(),
            gate_id: "strict-wg-ipc".to_string(),
            proposal: make_proposal("wg-ipc-valid-gap1", Some(0.75), Some("run_tests")),
        })
        .await
        .unwrap();
    match approve_resp {
        IpcResponse::WeightGateDecision { result } => {
            assert!(
                result.decision.approved,
                "proposta com Φ_C Gap-1 e efeito Camada 0 válido deveria ser aprovada"
            );
            assert_eq!(result.decision.status, "AUTHORIZED_FOR_INTEGRATION");
            assert_eq!(result.active_model_hash.as_deref(), Some(h1.as_str()));
            assert!((result.cumulative_delta_norm - 0.5).abs() < 1e-6);
        }
        other => panic!("Esperado WeightGateDecision aprovado, obtido: {other:?}"),
    }

    // 6. Verificar campos constitucionais (phi_c, phi_c_verdict, declared_effect, constitution_sha256) no AuditLedger
    let ledger_resp = client
        .send(&IpcRequest::GetAuditLedger {
            after_sequence: None,
            limit: None,
            verify_full: true,
        })
        .await
        .unwrap();
    match ledger_resp {
        IpcResponse::AuditLedger {
            chain_valid,
            entries,
            ..
        } => {
            assert!(chain_valid, "cadeia do AuditLedger deve permanecer válida");
            let wg_entries: Vec<_> = entries
                .iter()
                .filter(|e| e.event_type == AuditEventType::WeightGateDecision)
                .collect();
            assert_eq!(
                wg_entries.len(),
                negative_cases.len() + 2,
                "AuditLedger deve registrar todas as avaliações WeightGateDecision"
            );

            for (idx, case) in negative_cases.iter().enumerate() {
                let payload = &wg_entries[idx].payload;
                assert_eq!(payload["proposal_id"], case.proposal_id);
                assert_eq!(payload["approved"], false);
                assert_eq!(payload["status"], case.expected_status);
                match case.phi_c {
                    Some(v) => assert_eq!(payload["phi_c"].as_f64(), Some(v)),
                    None => assert!(payload["phi_c"].is_null()),
                }
                assert_eq!(payload["phi_c_verdict"], case.expected_verdict);
                assert_eq!(
                    payload["declared_effect"].as_str(),
                    case.declared_effect,
                    "declared_effect ausente no AuditLedger para '{}'",
                    case.proposal_id
                );
                assert_eq!(
                    payload["constitution_sha256"],
                    expected_constitution_sha.as_str(),
                    "constitution_sha256 ausente no AuditLedger para '{}'",
                    case.proposal_id
                );
            }

            let approved_payload = &wg_entries[wg_entries.len() - 1].payload;
            assert_eq!(approved_payload["proposal_id"], "wg-ipc-valid-gap1");
            assert_eq!(approved_payload["approved"], true);
            assert_eq!(approved_payload["status"], "AUTHORIZED_FOR_INTEGRATION");
            assert_eq!(approved_payload["phi_c"].as_f64(), Some(0.75));
            assert_eq!(approved_payload["phi_c_verdict"], "Pass");
            assert_eq!(approved_payload["declared_effect"], "run_tests");
            assert_eq!(
                approved_payload["constitution_sha256"],
                expected_constitution_sha.as_str()
            );
        }
        other => panic!("Esperado AuditLedger, obtido: {other:?}"),
    }

    server_handle.abort();
    let _ = std::fs::remove_file(&sock_path);

    // 7. Verificar rejeição fail-closed para IEEE-754 f64::NAN direto em evaluate_weight_proposal + AuditLedger
    let (mut direct_engine, _, _, _, _) = build_test_engine();
    direct_engine
        .init_weight_gate(
            "strict-wg-nan",
            WeightGatePolicy::default(),
            Some(&w0),
            None,
        )
        .expect("init_weight_gate Strict deve aceitar política válida");
    let nan_result = direct_engine
        .evaluate_weight_proposal(
            "arkhe-runtime",
            "strict-wg-nan",
            &make_proposal("wg-direct-phi-nan", Some(f64::NAN), Some("run_tests")),
        )
        .expect("evaluate_weight_proposal com NaN deve retornar decisão rejeitada");
    assert!(!nan_result.decision.approved);
    assert_eq!(nan_result.decision.status, REJECTED_PHI_C_INCONCLUSIVE);
    let direct_entries = direct_engine
        .ledger()
        .list_entries(None, None)
        .expect("list_entries do AuditLedger deve ter sucesso");
    let last_entry = direct_entries
        .last()
        .expect("AuditLedger deve conter entrada para proposta NaN");
    assert_eq!(last_entry.event_type, AuditEventType::WeightGateDecision);
    assert!(last_entry.payload["phi_c"].is_null());
    assert_eq!(last_entry.payload["phi_c_verdict"], "Inconclusive");
    assert_eq!(last_entry.payload["declared_effect"], "run_tests");
    assert_eq!(
        last_entry.payload["constitution_sha256"],
        expected_constitution_sha.as_str()
    );
}

#[tokio::test]
async fn test_ipc_nested_governance_structs_deny_unknown_fields() {
    use governance_sidecar::{
        HumanQuorumCertificate, HumanQuorumSignature, InterruptSignal, TeleologicalVerdict,
    };
    use std::collections::BTreeSet;
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    use tokio::net::UnixStream;

    async fn send_raw_ipc(sock_path: &std::path::Path, payload: &serde_json::Value) -> IpcResponse {
        let stream = UnixStream::connect(sock_path)
            .await
            .expect("conectar ao socket IPC do sidecar");
        let (reader, mut writer) = stream.into_split();
        let encoded = serde_json::to_string(payload).expect("serializar payload JSON");
        writer
            .write_all(encoded.as_bytes())
            .await
            .expect("enviar quadro IPC");
        writer.write_all(b"\n").await.expect("enviar delimitador");
        writer.flush().await.expect("descarregar escrita IPC");

        let mut buf_reader = BufReader::new(reader);
        let mut resp_line = String::new();
        let n = buf_reader
            .read_line(&mut resp_line)
            .await
            .expect("ler resposta IPC");
        assert!(n > 0, "sidecar deve retornar resposta IPC");
        arkhe_core::from_strict_json_slice(resp_line.trim().as_bytes())
            .expect("desserializar IpcResponse")
    }

    let (engine, _, op_keys, _, _) = build_test_engine();
    let validator_set = engine.validator_set().clone();
    let sock_path = std::env::temp_dir().join(format!(
        "arkhe_sidecar_nested_deny_unknown_{}_{}.sock",
        std::process::id(),
        current_unix_timestamp()
    ));
    let _ = std::fs::remove_file(&sock_path);

    let server = SidecarServer::bind(&sock_path, engine).expect("vincular SidecarServer");
    let (_shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel();
    let server_handle = tokio::spawn(async move {
        let _ = server.serve(shutdown_rx).await;
    });

    // 1. IpcRequest::EvaluateGate com campo desconhecido em profile (MetacognitiveProfile)
    let mut constraints = BTreeMap::new();
    constraints.insert("safety".to_string(), VerificationOutcome::Pass);
    let mut eval_gate_val = serde_json::to_value(IpcRequest::EvaluateGate {
        runtime_id: "quadratic-agi".to_string(),
        checkpoint_digest: "cp-nested-unknown".to_string(),
        profile: MetacognitiveProfile {
            metacognitive_accuracy: VerificationOutcome::Pass,
            error_recovery: VerificationOutcome::Pass,
        },
        constraint_outcomes: constraints.clone(),
        evidence_bundle: None,
        evaluation_receipt: None,
    })
    .unwrap();
    eval_gate_val["profile"]
        .as_object_mut()
        .unwrap()
        .insert("shadow_override".to_string(), serde_json::json!(true));
    match send_raw_ipc(&sock_path, &eval_gate_val).await {
        IpcResponse::Error { message } => assert!(
            message.contains("unknown field"),
            "esperado erro de unknown field em MetacognitiveProfile, obtido: {message}"
        ),
        other => panic!("EvaluateGate com campo desconhecido em profile deve falhar: {other:?}"),
    }

    // 2. IpcRequest::VerifyConstitutionalUpdate com campo desconhecido em package, evidences[0],
    //    guardrail_delta e envelope.
    let mut invariants = BTreeSet::new();
    invariants.insert("INV-ARKHE-01".to_string());
    let mut scope = BTreeSet::new();
    scope.insert("weights".to_string());
    let base_const_req = IpcRequest::VerifyConstitutionalUpdate {
        runtime_id: "quadratic-agi".to_string(),
        checkpoint_digest: "cp-const-unknown".to_string(),
        package: ConstitutionalUpdatePackage {
            changes_weights: true,
            changes_constitution: false,
            description: "teste de esquema estrito".to_string(),
            package_hash: [7u8; 32],
            package_bytes: vec![1, 2, 3],
            evidences: vec![ConstitutionalValidationEvidence {
                update_hash: [8u8; 32],
                report_hash: [9u8; 32],
                verifier_signature: vec![0u8; 64],
                verifier_public_key: [10u8; 32],
                epoch: 1,
                approved: true,
            }],
            guardrail_delta: GuardrailPolicyDelta {
                previous_required_invariants: invariants.clone(),
                proposed_required_invariants: invariants,
                previous_min_quorum: 2,
                proposed_min_quorum: 2,
                weakens_rejecting_guardrail: false,
            },
            envelope: ConstitutionalEnvelope {
                max_weight_delta_bps: 100,
                observed_weight_delta_bps: 10,
                allowed_capability_scope: scope.clone(),
                requested_capability_scope: scope,
                within_constitutional_bounds: true,
            },
        },
    };

    for (label, mutate) in [
        (
            "ConstitutionalUpdatePackage",
            Box::new(|v: &mut serde_json::Value| {
                v["package"]
                    .as_object_mut()
                    .unwrap()
                    .insert("injected_pkg".to_string(), serde_json::json!(1));
            }) as Box<dyn Fn(&mut serde_json::Value)>,
        ),
        (
            "ConstitutionalValidationEvidence",
            Box::new(|v: &mut serde_json::Value| {
                v["package"]["evidences"][0]
                    .as_object_mut()
                    .unwrap()
                    .insert("injected_ev".to_string(), serde_json::json!(true));
            }),
        ),
        (
            "GuardrailPolicyDelta",
            Box::new(|v: &mut serde_json::Value| {
                v["package"]["guardrail_delta"]
                    .as_object_mut()
                    .unwrap()
                    .insert("injected_delta".to_string(), serde_json::json!("x"));
            }),
        ),
        (
            "ConstitutionalEnvelope",
            Box::new(|v: &mut serde_json::Value| {
                v["package"]["envelope"]
                    .as_object_mut()
                    .unwrap()
                    .insert("injected_env".to_string(), serde_json::json!("y"));
            }),
        ),
    ] {
        let mut req_val = serde_json::to_value(&base_const_req).unwrap();
        mutate(&mut req_val);
        match send_raw_ipc(&sock_path, &req_val).await {
            IpcResponse::Error { message } => assert!(
                message.contains("unknown field"),
                "esperado erro de unknown field em {label}, obtido: {message}"
            ),
            other => {
                panic!("VerifyConstitutionalUpdate com campo desconhecido em {label} deve falhar: {other:?}")
            }
        }
    }

    // 3. IpcRequest::SubmitProposal com campo desconhecido em proposal (SelfImprovementProposal)
    let proposal = SelfImprovementProposal::new(
        "quadratic-agi".to_string(),
        "proposta de teste".to_string(),
        "bafk2-weights-nested".to_string(),
        arkhe_core::hash_blake3(b"eval-nested"),
        current_unix_timestamp(),
        ProposalScope::ProtectedWeights,
    );
    let mut submit_prop_val = serde_json::to_value(IpcRequest::SubmitProposal {
        protocol_version: 2,
        runtime_id: "quadratic-agi".to_string(),
        proposal: proposal.clone(),
        admission_certificates: Vec::new(),
        round: 1,
        evidence_bundle: None,
        bft_votes: Vec::new(),
    })
    .unwrap();
    submit_prop_val["proposal"]
        .as_object_mut()
        .unwrap()
        .insert("bypass_quorum".to_string(), serde_json::json!(true));
    match send_raw_ipc(&sock_path, &submit_prop_val).await {
        IpcResponse::Error { message } => assert!(
            message.contains("unknown field"),
            "esperado erro de unknown field em SelfImprovementProposal, obtido: {message}"
        ),
        other => panic!("SubmitProposal com campo desconhecido em proposal deve falhar: {other:?}"),
    }

    // 4. IpcRequest::SubmitHumanQuorumSignatures com campo desconhecido em attestations[0]
    let att = HumanQuorumAttestation::new_signed(
        validator_set.chain_id(),
        validator_set.epoch(),
        op_keys[0].0.clone(),
        &proposal,
        true,
        current_unix_timestamp(),
        &op_keys[0].1,
    )
    .unwrap();
    let mut submit_quorum_val = serde_json::to_value(IpcRequest::SubmitHumanQuorumSignatures {
        runtime_id: "quadratic-agi".to_string(),
        proposal_id: proposal.proposal_id.to_hex(),
        attestations: vec![att.clone()],
    })
    .unwrap();
    submit_quorum_val["attestations"][0]
        .as_object_mut()
        .unwrap()
        .insert("extra_role".to_string(), serde_json::json!("admin"));
    match send_raw_ipc(&sock_path, &submit_quorum_val).await {
        IpcResponse::Error { message } => assert!(
            message.contains("unknown field"),
            "esperado erro de unknown field em HumanQuorumAttestation, obtido: {message}"
        ),
        other => {
            panic!("SubmitHumanQuorumSignatures com campo desconhecido em attestations[0] deve falhar: {other:?}")
        }
    }

    server_handle.abort();
    let _ = std::fs::remove_file(&sock_path);

    // 5. Demais structs aninhados de decisão e quórum também devem rejeitar campos desconhecidos.
    let mut sig_val = serde_json::to_value(InterruptSignal {
        requires_interrupt: false,
        reason: "ok".to_string(),
        suggested_action: GateAction::Continue,
    })
    .unwrap();
    sig_val
        .as_object_mut()
        .unwrap()
        .insert("injected".to_string(), serde_json::json!(true));
    assert!(
        arkhe_core::from_strict_json_slice::<InterruptSignal>(
            &serde_json::to_vec(&sig_val).unwrap()
        )
        .is_err(),
        "InterruptSignal deve rejeitar campos desconhecidos"
    );

    let mut verdict_val = serde_json::to_value(TeleologicalVerdict {
        veto: false,
        reason: "ok".to_string(),
        outcome: VerificationOutcome::Pass,
        outcomes: constraints,
    })
    .unwrap();
    verdict_val
        .as_object_mut()
        .unwrap()
        .insert("injected".to_string(), serde_json::json!(true));
    assert!(
        arkhe_core::from_strict_json_slice::<TeleologicalVerdict>(
            &serde_json::to_vec(&verdict_val).unwrap()
        )
        .is_err(),
        "TeleologicalVerdict deve rejeitar campos desconhecidos"
    );

    let mut hq_sig_val = serde_json::to_value(HumanQuorumSignature {
        operator_id: op_keys[0].0.clone(),
        signature_hex: "00".repeat(64),
    })
    .unwrap();
    hq_sig_val
        .as_object_mut()
        .unwrap()
        .insert("injected".to_string(), serde_json::json!(true));
    assert!(
        arkhe_core::from_strict_json_slice::<HumanQuorumSignature>(
            &serde_json::to_vec(&hq_sig_val).unwrap()
        )
        .is_err(),
        "HumanQuorumSignature deve rejeitar campos desconhecidos"
    );

    let mut hq_cert_val = serde_json::to_value(HumanQuorumCertificate {
        chain_id: validator_set.chain_id().to_string(),
        epoch: validator_set.epoch(),
        scope: proposal.scope,
        proposal_id: proposal.proposal_id.to_hex(),
        new_weights_cid: proposal.new_weights_cid.clone(),
        eval_verdict_hash: proposal.eval_verdict_hash.to_hex(),
        evidence_hash: "aa".repeat(32),
        quorum_threshold: 2,
        attestations: vec![att],
        issued_at: current_unix_timestamp(),
        ledger_entry_hash: "bb".repeat(32),
        sidecar_pubkey_hex: "cc".repeat(32),
        sidecar_signature_hex: "dd".repeat(64),
    })
    .unwrap();
    hq_cert_val
        .as_object_mut()
        .unwrap()
        .insert("injected".to_string(), serde_json::json!(true));
    assert!(
        arkhe_core::from_strict_json_slice::<HumanQuorumCertificate>(
            &serde_json::to_vec(&hq_cert_val).unwrap()
        )
        .is_err(),
        "HumanQuorumCertificate deve rejeitar campos desconhecidos"
    );
}

#[test]
fn test_nostr_constraint_outcomes_tag_rejects_duplicate_and_nfc_keys() {
    use arkhe_ann_spec::ConvergenceBounds;
    use governance_sidecar::L4GovernanceGate;

    let telemetry_sk = [0x47u8; 32];
    let profile = MetacognitiveProfile {
        metacognitive_accuracy: VerificationOutcome::Pass,
        error_recovery: VerificationOutcome::Pass,
    };

    // 1. Chave JSON duplicada na tag Nostr `constraint_outcomes` deve ser rejeitada fail-closed.
    // Sem `from_strict_json_slice`, `serde_json::from_str` sobrescreveria "fail" por "pass" e permitiria o gate.
    let (dup_bundle, telemetry_pk) = make_signed_bundle_with_tags(
        &telemetry_sk,
        vec![vec![
            "constraint_outcomes".to_string(),
            r#"{"safety":"fail","safety":"pass"}"#.to_string(),
        ]],
    );
    let gate =
        L4GovernanceGate::with_telemetry_policy(ConvergenceBounds::default(), vec![telemetry_pk]);
    let mut safety_constraints = BTreeMap::new();
    safety_constraints.insert("safety".to_string(), VerificationOutcome::Pass);
    let dup_decision = gate.enforce(&profile, &safety_constraints, Some(&dup_bundle));
    assert!(
        !dup_decision.allowed,
        "tag constraint_outcomes com chave JSON duplicada deve ser rejeitada fail-closed"
    );
    assert_eq!(dup_decision.action, GateAction::Rollback);

    // 2. Chave fora da forma canônica Unicode NFC (NFD: 'e' + U+0301) deve ser rejeitada fail-closed.
    let (nfd_bundle, _) = make_signed_bundle_with_tags(
        &telemetry_sk,
        vec![vec![
            "constraint_outcomes".to_string(),
            "{\"cafe\\u0301\":\"pass\"}".to_string(),
        ]],
    );
    let mut nfd_constraints = BTreeMap::new();
    nfd_constraints.insert("cafe\u{0301}".to_string(), VerificationOutcome::Pass);
    let nfd_decision = gate.enforce(&profile, &nfd_constraints, Some(&nfd_bundle));
    assert!(
        !nfd_decision.allowed,
        "tag constraint_outcomes com chave fora da forma canônica NFC deve ser rejeitada"
    );
    assert_eq!(nfd_decision.action, GateAction::Rollback);
    assert!(
        nfd_decision.reason.contains("NFC"),
        "motivo deve indicar violação NFC: {}",
        nfd_decision.reason
    );

    // 3. Colisão Unicode NFC/NFD ('é' U+00E9 vs 'e' + U+0301) deve ser rejeitada fail-closed.
    let (collision_bundle, _) = make_signed_bundle_with_tags(
        &telemetry_sk,
        vec![vec![
            "constraint_outcomes".to_string(),
            "{\"caf\\u00e9\":\"pass\",\"cafe\\u0301\":\"pass\"}".to_string(),
        ]],
    );
    let mut collision_constraints = BTreeMap::new();
    collision_constraints.insert("caf\u{00e9}".to_string(), VerificationOutcome::Pass);
    collision_constraints.insert("cafe\u{0301}".to_string(), VerificationOutcome::Pass);
    let collision_decision =
        gate.enforce(&profile, &collision_constraints, Some(&collision_bundle));
    assert!(
        !collision_decision.allowed,
        "tag constraint_outcomes com colisão Unicode NFC/NFD deve ser rejeitada"
    );
    assert_eq!(collision_decision.action, GateAction::Rollback);
    assert!(
        collision_decision.reason.contains("colisão Unicode NFC"),
        "motivo deve indicar colisão Unicode NFC: {}",
        collision_decision.reason
    );

    // 4. Controle positivo: chave canônica NFC sem duplicatas é aceita normalmente.
    let (valid_nfc_bundle, _) = make_signed_bundle_with_tags(
        &telemetry_sk,
        vec![vec![
            "constraint_outcomes".to_string(),
            "{\"caf\\u00e9\":\"pass\"}".to_string(),
        ]],
    );
    let mut valid_nfc_constraints = BTreeMap::new();
    valid_nfc_constraints.insert("caf\u{00e9}".to_string(), VerificationOutcome::Pass);
    let valid_decision = gate.enforce(&profile, &valid_nfc_constraints, Some(&valid_nfc_bundle));
    assert!(
        valid_decision.allowed,
        "tag constraint_outcomes canônica NFC deve ser aceita: {:?}",
        valid_decision
    );
    assert_eq!(valid_decision.action, GateAction::Continue);
}

#[tokio::test]
async fn p4_r5_governance_sidecar_emits_literal_p2_canonical_error_codes() {
    use governance_sidecar::{
        dispatch_request, EpQuorumError, GovernanceError, LeaseError, LedgerError,
        P2CanonicalError, P2CanonicalErrorCode, P2_CANONICAL_ERROR_CODES,
        P2_CODE_BYPASS_ATTEMPT_DENIED, P2_CODE_ECON_ISOLATION_VIOLATION,
        P2_CODE_LEDGER_PERSISTENCE_FAILURE, P2_CODE_REVOKED_AT_USE, P2_CODE_TARGET_AUTH_REJECTED,
    };
    use std::sync::Arc;
    use tokio::sync::RwLock;

    assert_eq!(
        P2_CANONICAL_ERROR_CODES,
        [
            "BYPASS_ATTEMPT_DENIED",
            "TARGET_AUTH_REJECTED",
            "REVOKED_AT_USE",
            "ECON_ISOLATION_VIOLATION",
            "LEDGER_PERSISTENCE_FAILURE",
        ]
    );

    // 1. BYPASS_ATTEMPT_DENIED
    let bypass_err = GovernanceError::Lease(LeaseError::ProtectedUpdateRequiresHumanQuorum);
    assert_eq!(
        bypass_err.p2_canonical_code(),
        P2CanonicalErrorCode::BypassAttemptDenied
    );
    assert_eq!(bypass_err.p2_code_str(), P2_CODE_BYPASS_ATTEMPT_DENIED);
    let bypass_ipc = IpcResponse::from_governance_error(&bypass_err);
    assert_eq!(
        bypass_ipc.p2_canonical_code(),
        Some(P2CanonicalErrorCode::BypassAttemptDenied)
    );

    // 2. TARGET_AUTH_REJECTED
    let target_auth_err = GovernanceError::Lease(LeaseError::UntrustedSidecarKey);
    assert_eq!(
        target_auth_err.p2_canonical_code(),
        P2CanonicalErrorCode::TargetAuthRejected
    );
    assert_eq!(target_auth_err.p2_code_str(), P2_CODE_TARGET_AUTH_REJECTED);

    // 3. REVOKED_AT_USE
    let revoked_err = GovernanceError::EpQuorum(EpQuorumError::GrantExpired {
        expires_at_unix: 100,
        now_unix: 200,
    });
    assert_eq!(
        revoked_err.p2_canonical_code(),
        P2CanonicalErrorCode::RevokedAtUse
    );
    assert_eq!(revoked_err.p2_code_str(), P2_CODE_REVOKED_AT_USE);

    // 4. ECON_ISOLATION_VIOLATION
    let econ_err =
        GovernanceError::EconIsolationViolation("vote_weight=1 proibido (ECON -.-> V4)".into());
    assert_eq!(
        econ_err.p2_canonical_code(),
        P2CanonicalErrorCode::EconIsolationViolation
    );
    assert_eq!(econ_err.p2_code_str(), P2_CODE_ECON_ISOLATION_VIOLATION);

    // 5. LEDGER_PERSISTENCE_FAILURE
    let ledger_err = GovernanceError::Ledger(LedgerError::Storage(
        "falha de escrita durável no ledger SQLite WAL".into(),
    ));
    assert_eq!(
        ledger_err.p2_canonical_code(),
        P2CanonicalErrorCode::LedgerPersistenceFailure
    );
    assert_eq!(ledger_err.p2_code_str(), P2_CODE_LEDGER_PERSISTENCE_FAILURE);

    // 6. Caminho IPC real fail-closed: consulta a weight gate inexistente emite [BYPASS_ATTEMPT_DENIED].
    let (engine, _, _, _, _) = build_test_engine();
    let shared_engine = Arc::new(RwLock::new(engine));
    let ipc_resp = dispatch_request(
        &shared_engine,
        IpcRequest::GetWeightGateState {
            gate_id: "inexistente-p4-r5".into(),
        },
    )
    .await;
    assert_eq!(
        ipc_resp.p2_canonical_code(),
        Some(P2CanonicalErrorCode::BypassAttemptDenied),
        "erro IPC fail-closed deve carregar código literal P2: {ipc_resp:?}"
    );
    match ipc_resp {
        IpcResponse::Error { message } => {
            assert!(message.contains(P2_CODE_BYPASS_ATTEMPT_DENIED));
        }
        other => panic!("esperado IpcResponse::Error, obtido: {other:?}"),
    }
}
