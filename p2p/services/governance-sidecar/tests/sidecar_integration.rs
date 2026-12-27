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

#[tokio::test]
async fn test_weight_chunk_store_enforces_quotas_and_rejects_content_addressed_and_duplicate_keys()
{
    use governance_sidecar::{compute_weights_hash, WeightChunkStore, WeightChunkStoreLimits};
    use sha2::{Digest, Sha256};
    use std::time::Duration;
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    use tokio::net::UnixStream;

    // 1. Rejeição da variante removida `WeightPayload::ContentAddressed` na desserialização estrita.
    let content_addressed_json = br#"{"kind":"content_addressed","path":"/etc/passwd","expected_sha256":"0000000000000000000000000000000000000000000000000000000000000000"}"#;
    assert!(
        arkhe_core::from_strict_json_slice::<WeightPayload>(content_addressed_json).is_err(),
        "WeightPayload::ContentAddressed deve ser rejeitado após remoção"
    );

    // 2. `#[serde(deny_unknown_fields)]` em TensorData, WeightPayload e ReferenceProbePayload.
    assert!(
        arkhe_core::from_strict_json_slice::<TensorData>(
            br#"{"shape":[2],"data":[1.0,2.0],"unknown_field":true}"#
        )
        .is_err(),
        "TensorData deve rejeitar campos desconhecidos"
    );
    assert!(
        arkhe_core::from_strict_json_slice::<WeightPayload>(
            br#"{"kind":"inline","tensors":{},"unknown_field":1}"#
        )
        .is_err(),
        "WeightPayload::Inline deve rejeitar campos desconhecidos"
    );
    assert!(
        arkhe_core::from_strict_json_slice::<WeightPayload>(
            br#"{"kind":"chunked","upload_id":"u1","unknown_field":1}"#
        )
        .is_err(),
        "WeightPayload::Chunked deve rejeitar campos desconhecidos"
    );
    assert!(
        arkhe_core::from_strict_json_slice::<ReferenceProbePayload>(
            br#"{"baseline_scores":[0.9],"candidate_scores":[0.9],"unknown_field":1}"#
        )
        .is_err(),
        "ReferenceProbePayload deve rejeitar campos desconhecidos"
    );

    // 3. Cotas em WeightChunkStore: max_chunks_per_upload, max_bytes_per_upload,
    //    max_concurrent_uploads e max_total_bytes.
    let mut store = WeightChunkStore::with_limits(WeightChunkStoreLimits {
        max_concurrent_uploads: 2,
        max_chunks_per_upload: 2,
        max_bytes_per_upload: 64,
        max_total_bytes: 96,
        upload_ttl: Duration::from_secs(60),
    });
    let sha_of = |raw: &[u8]| hex::encode(Sha256::digest(raw));

    // 3a. Excesso de total_chunks (> 2) deve ser rejeitado sem registrar upload.
    let small_payload = br#"{"w":{"shape":[1],"data":[1.0]}}"#;
    let err_chunks = store.ingest_chunk(
        "too-many-chunks",
        0,
        3,
        &hex::encode(small_payload),
        &sha_of(small_payload),
    );
    assert!(
        err_chunks.is_err(),
        "ingest_chunk deve rejeitar total_chunks acima de max_chunks_per_upload"
    );
    assert_eq!(store.active_uploads(), 0);
    assert_eq!(store.total_buffered_bytes(), 0);

    // 3b. Excesso de bytes por upload (> 64) deve ser rejeitado sem mutar contadores.
    let oversized_chunk = vec![b'a'; 65];
    let err_bytes = store.ingest_chunk(
        "too-large-single",
        0,
        1,
        &hex::encode(&oversized_chunk),
        &sha_of(&oversized_chunk),
    );
    assert!(
        err_bytes.is_err(),
        "ingest_chunk deve rejeitar upload acima de max_bytes_per_upload"
    );
    assert_eq!(store.active_uploads(), 0);
    assert_eq!(store.total_buffered_bytes(), 0);

    // 3c. Excesso de bytes globais (> 96) somando múltiplos uploads.
    let chunk_50 = vec![b'x'; 50];
    assert!(store
        .ingest_chunk(
            "u-global-1",
            0,
            2,
            &hex::encode(&chunk_50),
            &sha_of(&chunk_50)
        )
        .is_ok());
    assert_eq!(store.total_buffered_bytes(), 50);
    let err_total = store.ingest_chunk(
        "u-global-2",
        0,
        2,
        &hex::encode(&chunk_50),
        &sha_of(&chunk_50),
    );
    assert!(
        err_total.is_err(),
        "ingest_chunk deve rejeitar estouro de max_total_bytes"
    );
    assert_eq!(store.active_uploads(), 1);
    assert_eq!(store.total_buffered_bytes(), 50);

    // 3d. Excesso de uploads simultâneos (> 2).
    let chunk_10 = vec![b'y'; 10];
    assert!(store
        .ingest_chunk(
            "u-slot-2",
            0,
            2,
            &hex::encode(&chunk_10),
            &sha_of(&chunk_10)
        )
        .is_ok());
    assert_eq!(store.active_uploads(), 2);
    let err_concurrent = store.ingest_chunk(
        "u-slot-3",
        0,
        1,
        &hex::encode(&chunk_10),
        &sha_of(&chunk_10),
    );
    assert!(
        err_concurrent.is_err(),
        "ingest_chunk deve rejeitar uploads acima de max_concurrent_uploads"
    );
    assert_eq!(store.active_uploads(), 2);

    // 4. Expiração por TTL em assemble_tensors e liberação automática de slot em ingest_chunk.
    let mut ttl_store = WeightChunkStore::with_limits(WeightChunkStoreLimits {
        max_concurrent_uploads: 1,
        max_chunks_per_upload: 4,
        max_bytes_per_upload: 1024,
        max_total_bytes: 1024,
        upload_ttl: Duration::from_millis(30),
    });
    assert!(ttl_store
        .ingest_chunk(
            "u-expiring-assemble",
            0,
            1,
            &hex::encode(small_payload),
            &sha_of(small_payload),
        )
        .unwrap());
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert!(
        ttl_store.assemble_tensors("u-expiring-assemble").is_err(),
        "assemble_tensors deve rejeitar upload expirado pelo TTL"
    );
    assert_eq!(ttl_store.active_uploads(), 0);
    assert_eq!(ttl_store.total_buffered_bytes(), 0);

    assert!(ttl_store
        .ingest_chunk(
            "u-expiring-slot",
            0,
            2,
            &hex::encode(small_payload),
            &sha_of(small_payload),
        )
        .is_ok());
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert!(
        ttl_store
            .ingest_chunk(
                "u-fresh-after-ttl",
                0,
                1,
                &hex::encode(small_payload),
                &sha_of(small_payload),
            )
            .unwrap(),
        "upload expirado deve ser purgado automaticamente liberando slot em ingest_chunk"
    );
    let assembled_ok = ttl_store.assemble_tensors("u-fresh-after-ttl").unwrap();
    assert_eq!(assembled_ok["w"].data, vec![1.0]);
    assert_eq!(ttl_store.total_buffered_bytes(), 0);

    // 5. Rejeição de chaves JSON duplicadas e campos desconhecidos em `assemble_tensors`
    //    via `arkhe_core::from_strict_json_slice`.
    let mut strict_store = WeightChunkStore::default();
    let dup_key_json =
        br#"{"w":{"shape":[2],"data":[1.0,2.0]},"w":{"shape":[2],"data":[9.0,9.0]}}"#;
    assert!(strict_store
        .ingest_chunk(
            "u-dup-keys",
            0,
            1,
            &hex::encode(dup_key_json),
            &sha_of(dup_key_json),
        )
        .unwrap());
    assert!(
        strict_store.assemble_tensors("u-dup-keys").is_err(),
        "assemble_tensors deve rejeitar chaves JSON duplicadas via from_strict_json_slice"
    );

    let unknown_field_json = br#"{"w":{"shape":[2],"data":[1.0,2.0],"injected":true}}"#;
    assert!(strict_store
        .ingest_chunk(
            "u-unknown-field",
            0,
            1,
            &hex::encode(unknown_field_json),
            &sha_of(unknown_field_json),
        )
        .unwrap());
    assert!(
        strict_store.assemble_tensors("u-unknown-field").is_err(),
        "assemble_tensors deve rejeitar campos desconhecidos em TensorData"
    );

    // 6. Validação ponta-a-ponta via IPC real (SidecarServer + UnixStream/SidecarIpcClient):
    //    (a) quadro bruto com `content_addressed` é rejeitado;
    //    (b) upload fragmentado com chave JSON duplicada falha fechado em EvaluatePromotion.
    let (engine, _, _, _, _) = build_test_engine();
    let sock_path = std::env::temp_dir().join(format!(
        "arkhe_sidecar_chunk_quota_{}_{}.sock",
        std::process::id(),
        current_unix_timestamp()
    ));
    let server = SidecarServer::bind(&sock_path, engine).unwrap();
    let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel();
    let server_handle = tokio::spawn(async move {
        let _ = server.serve(shutdown_rx).await;
    });

    // 6a. Raw IPC request tentando usar `kind: "content_addressed"`.
    let mut stream = UnixStream::connect(&sock_path).await.unwrap();
    let raw_content_addressed_req = serde_json::json!({
        "type": "evaluate_promotion",
        "request": {
            "runtime_id": "arkhe-runtime-ipc",
            "proposal_id": "prop-content-addressed",
            "target_scope": "lifelong_projector.encoder",
            "model_hash_before": "0000000000000000000000000000000000000000000000000000000000000000",
            "weights_before": {
                "kind": "content_addressed",
                "path": "/etc/passwd",
                "expected_sha256": "0000000000000000000000000000000000000000000000000000000000000000"
            },
            "weights_after": {
                "kind": "inline",
                "tensors": { "w": { "shape": [2], "data": [1.0, 2.0] } }
            },
            "phi_c": 0.85,
            "declared_effect": "run_tests"
        }
    });
    let mut wire = serde_json::to_string(&raw_content_addressed_req).unwrap();
    wire.push('\n');
    stream.write_all(wire.as_bytes()).await.unwrap();
    stream.flush().await.unwrap();
    let mut reader = BufReader::new(stream);
    let mut resp_line = String::new();
    reader.read_line(&mut resp_line).await.unwrap();
    let raw_resp: IpcResponse =
        arkhe_core::from_strict_json_slice(resp_line.trim().as_bytes()).unwrap();
    assert!(
        matches!(raw_resp, IpcResponse::Error { .. }),
        "IPC deve rejeitar payload content_addressed com IpcResponse::Error, obtido {raw_resp:?}"
    );

    // 6b. Upload fragmentado com chaves JSON duplicadas deve ser rejeitado em EvaluatePromotion.
    let client = SidecarIpcClient::new(&sock_path);
    let valid_bundle = make_valid_evidence_bundle();
    let mut base_tensors = BTreeMap::new();
    base_tensors.insert(
        "w".to_string(),
        TensorData {
            shape: vec![2],
            data: vec![1.0, 2.0],
        },
    );
    let base_hash = compute_weights_hash(&base_tensors).unwrap();
    let upload_resp = client
        .send(&IpcRequest::UploadWeightChunk {
            upload_id: "ipc-dup-after".to_string(),
            chunk_index: 0,
            total_chunks: 1,
            chunk_hex: hex::encode(dup_key_json),
            expected_sha256: sha_of(dup_key_json),
        })
        .await
        .unwrap();
    assert!(matches!(
        upload_resp,
        IpcResponse::WeightChunkAccepted { complete: true, .. }
    ));

    let dup_eval_resp = client
        .send(&IpcRequest::EvaluatePromotion {
            request: Box::new(PromotionRequest {
                runtime_id: "arkhe-runtime-ipc".to_string(),
                proposal_id: "prop-dup-chunk".to_string(),
                target_scope: "lifelong_projector.encoder".to_string(),
                model_hash_before: base_hash,
                weights_before: WeightPayload::Inline {
                    tensors: base_tensors,
                },
                weights_after: WeightPayload::Chunked {
                    upload_id: "ipc-dup-after".to_string(),
                },
                declared_delta_norm: None,
                evidence_bundle: Some(valid_bundle),
                constitutional_update: None,
                reference_probes: Some(ReferenceProbePayload {
                    baseline_scores: vec![0.85],
                    candidate_scores: vec![0.85],
                }),
                profile: None,
                constraint_outcomes: None,
                phi_c: Some(0.85),
                declared_effect: Some("run_tests".to_string()),
            }),
        })
        .await
        .unwrap();
    match dup_eval_resp {
        IpcResponse::PromotionEvaluated { lease, .. } => {
            assert!(
                !lease.decision.allowed,
                "EvaluatePromotion não pode autorizar upload chunked com chaves JSON duplicadas"
            );
            assert_eq!(lease.decision.action, GateAction::Rollback);
        }
        IpcResponse::Error { .. } => {}
        other => panic!("Esperada rejeição fail-closed para chaves duplicadas, obtido {other:?}"),
    }

    let _ = shutdown_tx.send(());
    let _ = server_handle.await;
    let _ = std::fs::remove_file(&sock_path);
}
