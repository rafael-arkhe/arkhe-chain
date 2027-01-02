use std::collections::HashMap;

use arkhe_openclaw::arkhe_ann_spec::{
    compute_bundle_header_digest, compute_nostr_state_digest, compute_policy_digest,
    ConvergenceBounds, RsiEvidenceBundle, RsiEvidenceError, RsiNostrContent, RsiNostrEvent,
    RsiStepDeltaPayload, RsiStepDeltaRecord, RsiVerificationPolicy, StepMetrics,
    WindingAccumulatorState, NOSTR_KIND_RSI_EVIDENCE, RSI_STEP_DELTA_SCHEMA_VERSION,
};
use arkhe_openclaw::arkhe_crypto::{
    GatewayTrustPolicy, GatewayTrustRoot, MlDsa65KeyPair, RsiAdmissionCertificate,
};
use arkhe_openclaw::arkhe_p2p_core::{hash_blake3, Digest32};
use arkhe_openclaw::gate::{GovernanceGateError, HumanQuorumAttestation, ProposalScope};
use arkhe_openclaw::{
    AgentReputationTracker, BftError, BftRoundState, BftVote, EquivocationProof,
    L4GovernancePipeline, L4PipelineError, ProposalVerdict, ReputationError,
    SelfImprovementProposal, ValidatorSet, DEFAULT_MIN_VALIDATOR_BOND,
    DEFAULT_MIN_VALIDATOR_REPUTATION_BPS, DEFAULT_PROBATION_EPOCHS, MAX_REPUTATION_BPS,
};
use ed25519_dalek::SigningKey;
use k256::schnorr::{signature::hazmat::PrehashSigner, SigningKey as SchnorrSigningKey};
use sha2::{Digest, Sha256};

fn build_verified_rsi_bundle() -> (RsiEvidenceBundle, String, Digest32, Digest32, Digest32) {
    let bounds = ConvergenceBounds::default();
    let mut acc = WindingAccumulatorState::try_new(1000, 4, bounds).unwrap();
    let mut payload = RsiStepDeltaPayload {
        effective_rank_e6: 1_000_250,
        entropy_e6: 4_000,
        grad_norm_e6: 12_000,
        loss_delta_e6: 0,
        loss_e6: 500_000,
        metric_delta_hash: String::new(),
        mode: "sharp".into(),
        optimizer: "adam".into(),
        param_delta_hash: hash_blake3(b"arkhe-chain-integration-step-1").to_hex(),
        purity_e6: 999_750,
        schema_version: RSI_STEP_DELTA_SCHEMA_VERSION.into(),
        script_version: "RSI-v3.3".into(),
        step_index: 1,
        visibility_e6: 760_000,
        weight_norm_e6: 1_000_250,
    };
    payload.metric_delta_hash = payload.compute_metric_delta_hash().unwrap().to_hex();
    let delta = payload.to_canonical_json_bytes().unwrap();
    let delta_digest = hash_blake3(&delta);
    let prev = acc.accumulator_hash();
    let next = acc
        .wind_step(&delta, &StepMetrics::new(1_000_250, 0, 4_000))
        .unwrap();
    let final_hash = next.to_hex();
    let delta_bundle_digest = hash_blake3(delta_digest.as_bytes());

    let policy_digest = compute_policy_digest(&bounds).unwrap().to_hex();
    let nostr_sk = SchnorrSigningKey::from_bytes((&[9u8; 32]).into()).unwrap();
    let pubkey_hex = hex::encode(nostr_sk.verifying_key().to_bytes());
    let created_at = 1_765_423_038u64;
    let tags: Vec<Vec<String>> = Vec::new();

    let mut bundle = RsiEvidenceBundle {
        alignment_metrics: None,
        convergence_bounds: bounds,
        coupled_trajectory: None,
        dim: 16,
        final_accumulator_hash: final_hash.clone(),
        mode: "sharp".into(),
        n_samples: 8,
        nostr_event: RsiNostrEvent {
            content: String::new(),
            created_at,
            id: String::new(),
            kind: NOSTR_KIND_RSI_EVIDENCE,
            pubkey: pubkey_hex.clone(),
            sig: String::new(),
            tags: tags.clone(),
        },
        optimizer: "adam".into(),
        quasi_periodic_modulus: 1000,
        schema_version: RSI_STEP_DELTA_SCHEMA_VERSION.into(),
        script_version: "RSI-v3.3".into(),
        seed: 42,
        steps: vec![RsiStepDeltaRecord {
            accumulator_hash: next.to_hex(),
            delta_digest: delta_digest.to_hex(),
            payload,
            previous_accumulator_hash: prev.to_hex(),
            winding_index: 1,
        }],
    };

    let bundle_header_digest = compute_bundle_header_digest(&bundle).unwrap().to_hex();
    let mut content = RsiNostrContent {
        accumulator_hash: Some(final_hash),
        bundle_header_digest,
        delta_bundle_digest: Some(delta_bundle_digest.to_hex()),
        dim: 16,
        effective_rank: 1.00025,
        lambda_ratio: Some(0.92),
        mode: "sharp".into(),
        policy_digest: Some(policy_digest),
        purity: 0.99975,
        s_measure: 0.004,
        schema_version: Some(RSI_STEP_DELTA_SCHEMA_VERSION.into()),
        state_digest: None,
        timestamp: "2026-12-12T08:00:00Z".into(),
        version: "RSI-v3.3".into(),
        visibility: 0.76,
    };
    content.state_digest = Some(compute_nostr_state_digest(&content).unwrap().to_hex());
    let content_json = serde_json::to_string(&content).unwrap();

    let serialized_event = serde_json::to_string(&(
        0u8,
        &pubkey_hex,
        created_at,
        NOSTR_KIND_RSI_EVIDENCE,
        &tags,
        &content_json,
    ))
    .unwrap();
    let id_bytes: [u8; 32] = Sha256::digest(serialized_event.as_bytes()).into();
    let sig = nostr_sk.sign_prehash(&id_bytes).unwrap();

    bundle.nostr_event.content = content_json;
    bundle.nostr_event.id = hex::encode(id_bytes);
    bundle.nostr_event.sig = hex::encode(sig.to_bytes());
    (
        bundle,
        pubkey_hex,
        next,
        delta_bundle_digest,
        Digest32(id_bytes),
    )
}

#[test]
fn openclaw_rsi_admission_gate_receipt_and_bonded_reputation_contract() {
    let mut keys = Vec::new();
    let mut validators = Vec::new();
    for i in 0u8..5 {
        let sk = SigningKey::from_bytes(&[i + 1; 32]);
        let id = format!("validator_{i}");
        validators.push((id.clone(), sk.verifying_key()));
        keys.push((id, sk));
    }
    // 5 validators, f = 1 (3*1 < 5), quorum = 4
    let vset = ValidatorSet::new("arkhe-chain-integration", 1, validators, 1).unwrap();

    let (bundle, nostr_pubkey, final_acc_digest, delta_bundle_digest, nostr_event_id) =
        build_verified_rsi_bundle();
    let policy = RsiVerificationPolicy::new(vec![nostr_pubkey], ConvergenceBounds::default());

    let human_sk = SigningKey::from_bytes(&[88u8; 32]);
    let human_sk_2 = SigningKey::from_bytes(&[89u8; 32]);

    // Boundary 4a: Pipeline construction MUST reject duplicate human VerifyingKey bytes
    let mut dup_humans = HashMap::new();
    dup_humans.insert("human_a".to_string(), human_sk.verifying_key());
    dup_humans.insert("human_b".to_string(), human_sk.verifying_key());
    assert!(matches!(
        L4GovernancePipeline::new(
            vset.clone(),
            AgentReputationTracker::new(),
            policy.clone(),
            DEFAULT_MIN_VALIDATOR_REPUTATION_BPS,
            dup_humans,
            1,
        ),
        Err(L4PipelineError::Gate(
            GovernanceGateError::DuplicateVerifyingKey { .. }
        ))
    ));

    // Setup bonded reputation tracker:
    // - validators 0..4 enrolled at epoch 0 (eligible at epoch 1)
    // - validator 4 enrolled at epoch 1 (probationary at epoch 1, eligible at epoch 2)
    let mut tracker = AgentReputationTracker::new();
    let pk4 = keys[4].1.verifying_key().to_bytes();
    assert_eq!(tracker.reputation_bps_or_default(&pk4), 0);
    // Under-bonded enrollment must fail closed
    assert!(matches!(
        tracker.enroll_validator(pk4, DEFAULT_MIN_VALIDATOR_BOND - 1, 1),
        Err(ReputationError::InsufficientBond { .. })
    ));
    for (_, sk) in &keys[0..4] {
        let pk = sk.verifying_key().to_bytes();
        tracker
            .enroll_validator(pk, DEFAULT_MIN_VALIDATOR_BOND, 0)
            .unwrap();
        tracker.get_mut(&pk).unwrap().record_success();
    }
    tracker
        .enroll_validator(pk4, DEFAULT_MIN_VALIDATOR_BOND, 1)
        .unwrap();
    tracker.get_mut(&pk4).unwrap().record_success();
    assert_eq!(tracker.effective_reputation_bps(&pk4, 1), 0);
    assert_eq!(
        tracker.effective_reputation_bps(&pk4, 1 + DEFAULT_PROBATION_EPOCHS),
        MAX_REPUTATION_BPS
    );

    let gw_pqc = MlDsa65KeyPair::generate();
    let gw_ed = SigningKey::from_bytes(&[99u8; 32]);
    let gw_policy = GatewayTrustPolicy::single(GatewayTrustRoot {
        gateway_id: "gateway-0".into(),
        pqc_pubkey: gw_pqc.public.clone(),
        ed25519_pubkey: gw_ed.verifying_key().to_bytes(),
    });

    let mut humans = HashMap::new();
    humans.insert("human_0".to_string(), human_sk.verifying_key());
    humans.insert("human_1".to_string(), human_sk_2.verifying_key());

    let mut pipeline = L4GovernancePipeline::new(
        vset.clone(),
        tracker,
        policy.clone(),
        DEFAULT_MIN_VALIDATOR_REPUTATION_BPS,
        humans,
        1,
    )
    .unwrap()
    .with_gateway_policy(gw_policy);

    let proposal = SelfImprovementProposal::new(
        "agent-core".into(),
        "Atualização verificada de pesos protegidos".into(),
        "bafk2-verified-weights".into(),
        final_acc_digest,
        1_770_000_000,
        ProposalScope::ProtectedWeights,
    );
    assert!(proposal.verify_id());

    // Boundary 1a: Invalid RSI metrics (grad_norm_e6 exceeds policy) rejected via arkhe-ann-spec
    let mut bad_metrics_bundle = bundle.clone();
    bad_metrics_bundle.steps[0].payload.grad_norm_e6 = i64::MAX;
    assert!(matches!(
        pipeline.admit_proposal(&proposal, &bad_metrics_bundle),
        Err(L4PipelineError::Bft(BftError::InvalidRsiEvidence(_)))
    ));

    // Boundary 1b: Forged BIP-340 Nostr signature rejected via arkhe-ann-spec
    let mut forged_nostr_bundle = bundle.clone();
    forged_nostr_bundle.nostr_event.sig = "00".repeat(64);
    assert!(matches!(
        pipeline.admit_proposal(&proposal, &forged_nostr_bundle),
        Err(L4PipelineError::Bft(BftError::InvalidRsiEvidence(
            RsiEvidenceError::UnsignedOrUnboundTelemetry(_)
        )))
    ));

    // Boundary 1c: Scope downgrade / tampered proposal_id rejected before admission
    let mut downgraded_prop = proposal.clone();
    downgraded_prop.scope = ProposalScope::Standard;
    assert!(matches!(
        pipeline.admit_proposal(&downgraded_prop, &bundle),
        Err(L4PipelineError::Bft(BftError::ProposalIdMismatch))
    ));

    // Valid RSI proposal admission succeeds
    let acc = pipeline.admit_proposal(&proposal, &bundle).unwrap();

    // Boundary 2a: Probationary validator (validator_4, enrolled at epoch 1) rejected by cast_vote
    let prob_vote = BftVote::new_signed(
        pipeline.validator_set(),
        keys[4].0.clone(),
        proposal.proposal_id,
        true,
        1,
        &keys[4].1,
    )
    .unwrap();
    assert!(matches!(
        pipeline.cast_vote(prob_vote),
        Err(L4PipelineError::Bft(
            BftError::InsufficientReputation { .. }
        ))
    ));

    // Eligible validators 0..4 reach BFT supermajority quorum (4 of 5)
    for (voter_id, sk) in &keys[0..4] {
        let vote = BftVote::new_signed(
            pipeline.validator_set(),
            voter_id.clone(),
            proposal.proposal_id,
            true,
            1,
            sk,
        )
        .unwrap();
        pipeline.cast_vote(vote).unwrap();
    }
    assert_eq!(
        pipeline.evaluate_proposal(&proposal.proposal_id, 1),
        BftRoundState::FinalizedCommit
    );
    assert_eq!(
        pipeline.proposal_verdict(&proposal.proposal_id, 1).unwrap(),
        ProposalVerdict::RequiresHumanQuorum
    );

    // Boundary 2b: Sealed QuorumCertificate MUST verify directly via arkhe-consensus-core
    let qc = pipeline
        .quorum_certificate(&proposal.proposal_id, 1)
        .expect("certificado de quórum deve ser selado");
    let core_vs = pipeline.validator_set().to_consensus_core().unwrap();
    let core_qc = qc.to_consensus_core(pipeline.validator_set()).unwrap();
    core_qc.verify(&core_vs).unwrap();

    let manifest_digest = hash_blake3(b"arkhe-chain-integration-manifest");
    let cert = RsiAdmissionCertificate::issue(
        proposal.proposal_id,
        final_acc_digest,
        delta_bundle_digest,
        nostr_event_id,
        ProposalScope::ProtectedWeights,
        manifest_digest,
        1_770_000_005,
        "gateway-0".into(),
        &gw_pqc,
        &gw_ed,
    )
    .unwrap();

    // Boundary 4b: Human attestation replayed across chain_id, epoch, or scope is rejected
    let wrong_chain_att = HumanQuorumAttestation::new_signed(
        "wrong-chain-id",
        vset.epoch(),
        "human_0".to_string(),
        &proposal,
        true,
        1_770_000_010,
        &human_sk,
    )
    .unwrap();
    assert!(matches!(
        pipeline.authorize_execution(
            &proposal.proposal_id,
            1,
            std::slice::from_ref(&cert),
            &[wrong_chain_att],
            1_770_000_020,
        ),
        Err(L4PipelineError::Gate(
            GovernanceGateError::ChainIdMismatch { .. }
        ))
    ));

    let wrong_epoch_att = HumanQuorumAttestation::new_signed(
        vset.chain_id(),
        vset.epoch() + 99,
        "human_0".to_string(),
        &proposal,
        true,
        1_770_000_010,
        &human_sk,
    )
    .unwrap();
    assert!(matches!(
        pipeline.authorize_execution(
            &proposal.proposal_id,
            1,
            std::slice::from_ref(&cert),
            &[wrong_epoch_att],
            1_770_000_020,
        ),
        Err(L4PipelineError::Gate(
            GovernanceGateError::EpochMismatch { .. }
        ))
    ));

    let standard_prop = SelfImprovementProposal::new(
        proposal.proposer_id.clone(),
        proposal.description.clone(),
        proposal.new_weights_cid.clone(),
        proposal.eval_verdict_hash,
        proposal.submitted_at,
        ProposalScope::Standard,
    );
    let wrong_scope_att = HumanQuorumAttestation::new_signed(
        vset.chain_id(),
        vset.epoch(),
        "human_0".to_string(),
        &standard_prop,
        true,
        1_770_000_010,
        &human_sk,
    )
    .unwrap();
    assert!(matches!(
        pipeline.authorize_execution(
            &proposal.proposal_id,
            1,
            std::slice::from_ref(&cert),
            &[wrong_scope_att],
            1_770_000_020,
        ),
        Err(L4PipelineError::Gate(
            GovernanceGateError::ProposalIdMismatch { .. }
        ))
    ));

    let att = HumanQuorumAttestation::new_signed(
        vset.chain_id(),
        vset.epoch(),
        "human_0".to_string(),
        &proposal,
        true,
        1_770_000_010,
        &human_sk,
    )
    .unwrap();

    // Duplicate human signer in attestation list must be rejected
    assert!(matches!(
        pipeline.authorize_execution(
            &proposal.proposal_id,
            1,
            std::slice::from_ref(&cert),
            &[att.clone(), att.clone()],
            1_770_000_020,
        ),
        Err(L4PipelineError::Gate(
            GovernanceGateError::DuplicateHumanSigner(_)
        ))
    ));

    // Valid execution authorization emits GovernanceExecutionPermit from internal state
    let permit = pipeline
        .authorize_execution(
            &proposal.proposal_id,
            1,
            std::slice::from_ref(&cert),
            std::slice::from_ref(&att),
            1_770_000_020,
        )
        .unwrap();
    assert_eq!(permit.proposal_id, proposal.proposal_id);
    assert_eq!(permit.verdict, ProposalVerdict::RequiresHumanQuorum);

    // Replay of the same proposal must fail closed
    assert!(matches!(
        pipeline.authorize_execution(
            &proposal.proposal_id,
            1,
            std::slice::from_ref(&cert),
            &[att],
            1_770_000_021,
        ),
        Err(L4PipelineError::Gate(
            GovernanceGateError::ProposalAlreadyConsumed { .. }
        ))
    ));

    // Hybrid post-quantum approval receipt verification
    let pqc_key = MlDsa65KeyPair::generate();
    let receipt = pipeline
        .issue_approval_receipt(
            &proposal.proposal_id,
            1,
            Some(&permit),
            &pqc_key,
            &keys[0].1,
        )
        .unwrap();
    assert_eq!(receipt.final_accumulator_hash, acc.accumulator_hash());
    receipt
        .verify_against(
            pipeline.validator_set(),
            ProposalScope::ProtectedWeights,
            std::slice::from_ref(&pqc_key.public),
            &[keys[0].1.verifying_key().to_bytes()],
        )
        .unwrap();

    // Costura de contrato BFT -> Cognition (BftAdmissionGateInput):
    // garante que o digest de evidência `arkhe-ann-spec` e o `proposal_id`
    // admitidos pelo `arkhe-openclaw` são não-nulos e vinculados ao recibo.
    assert_ne!(receipt.final_accumulator_hash, Digest32::ZERO);
    assert_ne!(permit.proposal_id, Digest32::ZERO);
    assert_eq!(receipt.final_accumulator_hash, final_acc_digest);
    assert_eq!(permit.proposal_id, proposal.proposal_id);

    // Boundary 3: Slash validator_0 via equivocation and advance_epoch preserving reputation state
    let eq_prop = hash_blake3(b"equivocation-round-2");
    let eq_yes = BftVote::new_signed(
        pipeline.validator_set(),
        keys[0].0.clone(),
        eq_prop,
        true,
        2,
        &keys[0].1,
    )
    .unwrap();
    let eq_no = BftVote::new_signed(
        pipeline.validator_set(),
        keys[0].0.clone(),
        eq_prop,
        false,
        2,
        &keys[0].1,
    )
    .unwrap();
    let eq_proof = EquivocationProof::new(pipeline.validator_set(), eq_yes, eq_no).unwrap();
    pipeline.apply_equivocation_proof(eq_proof).unwrap();

    // Slashed/jailed validator_0 cannot vote
    let slashed_vote = BftVote::new_signed(
        pipeline.validator_set(),
        keys[0].0.clone(),
        proposal.proposal_id,
        true,
        2,
        &keys[0].1,
    )
    .unwrap();
    assert!(matches!(
        pipeline.cast_vote(slashed_vote),
        Err(L4PipelineError::Bft(BftError::ValidatorJailed { .. }))
    ));

    // Advance to epoch 2 (4 remaining validators -> f = 1)
    let next_vset = pipeline.advance_epoch(1).unwrap().clone();
    assert_eq!(next_vset.epoch(), 2);
    assert_eq!(pipeline.human_registry().epoch(), 2);
    assert!(!next_vset.contains_voter(&keys[0].0));
    assert!(next_vset.contains_voter(&keys[4].0));

    // Reputation tracker state MUST be preserved across epoch rotation
    let pk0 = keys[0].1.verifying_key().to_bytes();
    let rep0 = pipeline.reputation_tracker().get(&pk0).unwrap();
    assert_eq!(rep0.equivocation_slashes(), 1);
    assert_eq!(rep0.bonded_stake(), DEFAULT_MIN_VALIDATOR_BOND / 2);
    assert!(!pipeline.reputation_tracker().is_eligible_at_epoch(
        &pk0,
        2,
        DEFAULT_MIN_VALIDATOR_REPUTATION_BPS
    ));

    // advance_epoch limpa admitted_proposals da época anterior; re-admitir na época 2
    // permite validar que validator_4 concluiu a probatória e pode votar na nova época.
    assert!(!pipeline.is_proposal_admitted(&proposal.proposal_id));
    pipeline.admit_proposal(&proposal, &bundle).unwrap();
    let matured_vote = BftVote::new_signed(
        pipeline.validator_set(),
        keys[4].0.clone(),
        proposal.proposal_id,
        true,
        1,
        &keys[4].1,
    )
    .unwrap();
    pipeline.cast_vote(matured_vote).unwrap();
}

#[test]
fn openclaw_rsi_verifier_rejects_excessive_metrics_and_invalid_bip340_sig() {
    let (bundle, nostr_pubkey, final_acc_digest, _, _) = build_verified_rsi_bundle();
    let policy = RsiVerificationPolicy::new(vec![nostr_pubkey], ConvergenceBounds::default());

    let mut validators = Vec::new();
    for i in 0u8..4 {
        let sk = SigningKey::from_bytes(&[i + 21; 32]);
        validators.push((format!("validator_{i}"), sk.verifying_key()));
    }
    let vset = ValidatorSet::new("arkhe-rsi-negative", 1, validators, 1).unwrap();
    let human_sk = SigningKey::from_bytes(&[85u8; 32]);
    let mut humans = HashMap::new();
    humans.insert("human_0".to_string(), human_sk.verifying_key());
    let mut pipeline = L4GovernancePipeline::new(
        vset,
        AgentReputationTracker::new(),
        policy.clone(),
        DEFAULT_MIN_VALIDATOR_REPUTATION_BPS,
        humans,
        1,
    )
    .unwrap();
    let proposal = SelfImprovementProposal::new(
        "agent-core".into(),
        "Proposta com evidência RSI adulterada".into(),
        "bafk2-bad-rsi".into(),
        final_acc_digest,
        1_770_000_000,
        ProposalScope::ProtectedWeights,
    );

    // 1. weight_norm_e6 acima do limite
    let mut bad_weight = bundle.clone();
    bad_weight.steps[0].payload.weight_norm_e6 =
        i64::try_from(ConvergenceBounds::default().max_weight_norm_fp).unwrap() + 1;
    assert!(matches!(
        pipeline.admit_proposal(&proposal, &bad_weight),
        Err(L4PipelineError::Bft(BftError::InvalidRsiEvidence(_)))
    ));

    // 2. loss_delta_e6 acima do limite
    let mut bad_loss = bundle.clone();
    bad_loss.steps[0].payload.loss_delta_e6 = ConvergenceBounds::default().max_loss_delta_fp + 1;
    assert!(matches!(
        pipeline.admit_proposal(&proposal, &bad_loss),
        Err(L4PipelineError::Bft(BftError::InvalidRsiEvidence(_)))
    ));

    // 3. grad_norm_e6 acima do limite da política
    let mut bad_grad = bundle.clone();
    bad_grad.steps[0].payload.grad_norm_e6 = i64::try_from(policy.max_grad_norm_fp).unwrap() + 1;
    assert!(matches!(
        pipeline.admit_proposal(&proposal, &bad_grad),
        Err(L4PipelineError::Bft(BftError::InvalidRsiEvidence(_)))
    ));

    // 4. Assinatura BIP-340 Nostr inválida
    let mut bad_sig = bundle;
    bad_sig.nostr_event.sig = "11".repeat(64);
    assert!(matches!(
        pipeline.admit_proposal(&proposal, &bad_sig),
        Err(L4PipelineError::Bft(BftError::InvalidRsiEvidence(_)))
    ));
}

#[test]
fn openclaw_bft_enforces_probation_bond_slashing_and_advance_epoch_continuity() {
    let (bundle, nostr_pubkey, final_acc_digest, _, _) = build_verified_rsi_bundle();
    let policy = RsiVerificationPolicy::new(vec![nostr_pubkey], ConvergenceBounds::default());

    let mut keys = Vec::new();
    let mut validators = Vec::new();
    for i in 0u8..5 {
        let sk = SigningKey::from_bytes(&[i + 41; 32]);
        let id = format!("validator_{i}");
        validators.push((id.clone(), sk.verifying_key()));
        keys.push((id, sk));
    }
    let vset = ValidatorSet::new("arkhe-bft-continuity", 1, validators, 1).unwrap();
    let proposal = SelfImprovementProposal::new(
        "agent-core".into(),
        "Proposta de continuidade BFT".into(),
        "bafk2-bft-continuity".into(),
        final_acc_digest,
        1_770_000_000,
        ProposalScope::Standard,
    );
    let prop_id = proposal.proposal_id;

    let human_sk = SigningKey::from_bytes(&[86u8; 32]);
    let mut humans = HashMap::new();
    humans.insert("human_0".to_string(), human_sk.verifying_key());

    // 1. Validador abaixo de min_bond é rejeitado na inscrição; não inscrito falha em cast_vote
    let mut probation_pipeline = L4GovernancePipeline::new(
        vset.clone(),
        AgentReputationTracker::new(),
        policy.clone(),
        DEFAULT_MIN_VALIDATOR_REPUTATION_BPS,
        humans.clone(),
        1,
    )
    .unwrap();
    probation_pipeline
        .admit_proposal(&proposal, &bundle)
        .unwrap();
    let pk0 = keys[0].1.verifying_key().to_bytes();
    assert!(probation_pipeline
        .enroll_validator(pk0, DEFAULT_MIN_VALIDATOR_BOND - 1, 0)
        .is_err());

    let unbonded_vote =
        BftVote::new_signed(&vset, keys[0].0.clone(), prop_id, true, 1, &keys[0].1).unwrap();
    assert!(matches!(
        probation_pipeline.cast_vote(unbonded_vote),
        Err(L4PipelineError::Bft(
            BftError::InsufficientReputation { .. }
        ))
    ));

    // 2. Validador em período probatório (inscrito na época 1, probation=1) falha em cast_vote na época 1
    probation_pipeline
        .enroll_validator(pk0, DEFAULT_MIN_VALIDATOR_BOND, 1)
        .unwrap();
    let probation_vote =
        BftVote::new_signed(&vset, keys[0].0.clone(), prop_id, true, 1, &keys[0].1).unwrap();
    assert!(matches!(
        probation_pipeline.cast_vote(probation_vote),
        Err(L4PipelineError::Bft(
            BftError::InsufficientReputation { .. }
        ))
    ));

    // 3. Slashing por equivocação e preservação de histórico + bonds em advance_epoch
    let mut tracker = AgentReputationTracker::new();
    for (idx, (_, sk)) in keys.iter().enumerate() {
        let pk = sk.verifying_key().to_bytes();
        tracker
            .enroll_validator(pk, DEFAULT_MIN_VALIDATOR_BOND * (idx as u64 + 2), 0)
            .unwrap();
        tracker.get_mut(&pk).unwrap().record_successes(10);
    }
    let mut pipeline = L4GovernancePipeline::new(
        vset.clone(),
        tracker,
        policy,
        DEFAULT_MIN_VALIDATOR_REPUTATION_BPS,
        humans,
        1,
    )
    .unwrap();

    let pk1 = keys[1].1.verifying_key().to_bytes();
    let bond1_before = pipeline
        .reputation_tracker()
        .get(&pk1)
        .unwrap()
        .bonded_stake();
    let v_yes =
        BftVote::new_signed(&vset, keys[0].0.clone(), prop_id, true, 1, &keys[0].1).unwrap();
    let v_no =
        BftVote::new_signed(&vset, keys[0].0.clone(), prop_id, false, 1, &keys[0].1).unwrap();
    let proof = EquivocationProof::new(&vset, v_yes, v_no).unwrap();
    pipeline.apply_equivocation_proof(proof).unwrap();

    let slashed_bond = pipeline
        .reputation_tracker()
        .get(&pk0)
        .unwrap()
        .bonded_stake();
    assert_eq!(
        pipeline
            .reputation_tracker()
            .get(&pk0)
            .unwrap()
            .equivocation_slashes(),
        1
    );

    let next_vset = pipeline.advance_epoch(1).unwrap().clone();
    assert_eq!(next_vset.epoch(), 2);
    assert!(!next_vset.contains_voter("validator_0"));
    assert_eq!(
        pipeline
            .reputation_tracker()
            .get(&pk0)
            .unwrap()
            .equivocation_slashes(),
        1
    );
    assert_eq!(
        pipeline
            .reputation_tracker()
            .get(&pk0)
            .unwrap()
            .bonded_stake(),
        slashed_bond
    );
    assert_eq!(
        pipeline
            .reputation_tracker()
            .get(&pk1)
            .unwrap()
            .bonded_stake(),
        bond1_before
    );
}

#[test]
fn openclaw_gate_rejects_cross_scope_attestation_replay() {
    let (bundle, nostr_pubkey, final_acc_digest, delta_bundle_digest, nostr_event_id) =
        build_verified_rsi_bundle();
    let policy = RsiVerificationPolicy::new(vec![nostr_pubkey], ConvergenceBounds::default());

    let mut keys = Vec::new();
    let mut validators = Vec::new();
    for i in 0u8..4 {
        let sk = SigningKey::from_bytes(&[i + 61; 32]);
        let id = format!("validator_{i}");
        validators.push((id.clone(), sk.verifying_key()));
        keys.push((id, sk));
    }
    let vset = ValidatorSet::new("arkhe-scope-replay", 1, validators, 1).unwrap();
    let mut tracker = AgentReputationTracker::new();
    for (_, sk) in &keys {
        let pk = sk.verifying_key().to_bytes();
        tracker
            .enroll_validator(pk, DEFAULT_MIN_VALIDATOR_BOND, 0)
            .unwrap();
        tracker.get_mut(&pk).unwrap().record_success();
    }

    let human_sk = SigningKey::from_bytes(&[89u8; 32]);
    let mut humans = HashMap::new();
    humans.insert("human_0".to_string(), human_sk.verifying_key());

    let gw_pqc = MlDsa65KeyPair::generate();
    let gw_ed = SigningKey::from_bytes(&[97u8; 32]);
    let gw_policy = GatewayTrustPolicy::single(GatewayTrustRoot {
        gateway_id: "gateway-0".into(),
        pqc_pubkey: gw_pqc.public.clone(),
        ed25519_pubkey: gw_ed.verifying_key().to_bytes(),
    });

    let mut pipeline = L4GovernancePipeline::new(
        vset.clone(),
        tracker,
        policy,
        DEFAULT_MIN_VALIDATOR_REPUTATION_BPS,
        humans,
        1,
    )
    .unwrap()
    .with_gateway_policy(gw_policy);

    let protected_proposal = SelfImprovementProposal::new(
        "agent-core".into(),
        "Atualização protegida".into(),
        "bafk2-protected".into(),
        final_acc_digest,
        1_770_000_000,
        ProposalScope::ProtectedWeights,
    );
    pipeline
        .admit_proposal(&protected_proposal, &bundle)
        .unwrap();
    for (voter_id, sk) in &keys[0..3] {
        let vote = BftVote::new_signed(
            &vset,
            voter_id.clone(),
            protected_proposal.proposal_id,
            true,
            1,
            sk,
        )
        .unwrap();
        pipeline.cast_vote(vote).unwrap();
    }

    let cert = RsiAdmissionCertificate::issue(
        protected_proposal.proposal_id,
        final_acc_digest,
        delta_bundle_digest,
        nostr_event_id,
        ProposalScope::ProtectedWeights,
        hash_blake3(b"manifest-scope-replay"),
        1_770_000_005,
        "gateway-0".into(),
        &gw_pqc,
        &gw_ed,
    )
    .unwrap();

    // Atestado assinado para uma proposta ProtectedWeights com escopo adulterado para Standard
    let mut cross_scope_att = HumanQuorumAttestation::new_signed(
        vset.chain_id(),
        vset.epoch(),
        "human_0".to_string(),
        &protected_proposal,
        true,
        1_770_000_010,
        &human_sk,
    )
    .unwrap();
    cross_scope_att.scope = ProposalScope::Standard;
    assert!(matches!(
        pipeline.authorize_execution(
            &protected_proposal.proposal_id,
            1,
            std::slice::from_ref(&cert),
            &[cross_scope_att],
            1_770_000_020,
        ),
        Err(L4PipelineError::Gate(
            GovernanceGateError::ScopeMismatch { .. }
        ))
    ));
}
