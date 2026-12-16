use std::collections::{HashMap, HashSet};

use arkhe_openclaw::arkhe_ann_spec::{
    compute_bundle_header_digest, compute_nostr_state_digest, compute_policy_digest,
    ConvergenceBounds, RsiEvidenceBundle, RsiNostrContent, RsiNostrEvent, RsiStepDeltaPayload,
    RsiStepDeltaRecord, RsiVerificationPolicy, StepMetrics, WindingAccumulatorState,
    NOSTR_KIND_RSI_EVIDENCE, RSI_STEP_DELTA_SCHEMA_VERSION,
};
use arkhe_openclaw::arkhe_crypto::{
    GatewayTrustPolicy, GatewayTrustRoot, MlDsa65KeyPair, RsiAdmissionCertificate,
};
use arkhe_openclaw::arkhe_p2p_core::{hash_blake3, Digest32};
use arkhe_openclaw::gate::{
    GovernanceExecutionGate, GovernanceGateError, GovernanceVerificationContext,
    HumanQuorumAttestation, ProposalScope,
};
use arkhe_openclaw::{
    AgentReputationTracker, BftConsensusSimulator, BftRoundState, BftVote, ProposalVerdict,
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
        convergence_bounds: bounds,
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
    for i in 0u8..4 {
        let sk = SigningKey::from_bytes(&[i + 1; 32]);
        let id = format!("validator_{i}");
        validators.push((id.clone(), sk.verifying_key()));
        keys.push((id, sk));
    }
    let vset = ValidatorSet::new("arkhe-chain-integration", 1, validators, 1).unwrap();

    // 1. Bonded Ed25519 reputation tracker defaults unknown keys to 0 bps and enforces probation
    let mut tracker = AgentReputationTracker::new();
    let pk0 = keys[0].1.verifying_key().to_bytes();
    assert_eq!(tracker.reputation_bps_or_default(&pk0), 0);
    tracker
        .enroll_validator(pk0, DEFAULT_MIN_VALIDATOR_BOND, 1)
        .unwrap();
    tracker.get_mut(&pk0).unwrap().record_success();
    assert_eq!(tracker.effective_reputation_bps(&pk0, 1), 0);
    assert_eq!(
        tracker.effective_reputation_bps(&pk0, 1 + DEFAULT_PROBATION_EPOCHS),
        MAX_REPUTATION_BPS
    );
    let snap = tracker.snapshot(1 + DEFAULT_PROBATION_EPOCHS).unwrap();
    assert_eq!(snap.epoch, 1 + DEFAULT_PROBATION_EPOCHS);
    // Enroll remaining validators for gate reputation verification
    let mut gate_tracker = AgentReputationTracker::new();
    for (_, sk) in &keys {
        let pk = sk.verifying_key().to_bytes();
        gate_tracker
            .enroll_validator(pk, DEFAULT_MIN_VALIDATOR_BOND, 0)
            .unwrap();
        gate_tracker.get_mut(&pk).unwrap().record_success();
    }

    // 2. RSI admission + BFT quorum + execution permit + post-quantum hybrid approval receipt
    let (bundle, nostr_pubkey, final_acc_digest, delta_bundle_digest, nostr_event_id) =
        build_verified_rsi_bundle();
    let policy = RsiVerificationPolicy::new(vec![nostr_pubkey], ConvergenceBounds::default());
    let mut sim =
        BftConsensusSimulator::new_with_rsi_governance(vset.clone(), policy.clone()).unwrap();
    for (_, sk) in &keys {
        let pk = sk.verifying_key().to_bytes();
        sim.reputation_tracker_mut()
            .enroll_validator(pk, DEFAULT_MIN_VALIDATOR_BOND, 0)
            .unwrap();
        sim.reputation_tracker_mut()
            .get_mut(&pk)
            .unwrap()
            .record_success();
    }

    let proposal = SelfImprovementProposal::new(
        "agent-core".into(),
        "Atualização verificada de pesos protegidos".into(),
        "bafk2-verified-weights".into(),
        final_acc_digest,
        1_770_000_000,
        ProposalScope::ProtectedWeights,
    );
    assert!(proposal.verify_id());

    let acc = sim.admit_proposal(&proposal, &bundle).unwrap();
    for (voter_id, sk) in &keys[0..3] {
        let vote = BftVote::new_signed(&vset, voter_id.clone(), proposal.proposal_id, true, 1, sk)
            .unwrap();
        sim.cast_vote(vote).unwrap();
    }
    assert_eq!(
        sim.evaluate_proposal(&proposal.proposal_id, 1),
        BftRoundState::FinalizedCommit
    );
    let qc = sim
        .quorum_certificate(&proposal.proposal_id, 1)
        .unwrap()
        .clone();

    // 3. GovernanceExecutionGate enforces proposal.verify_id() and binds admission + human quorum
    let human_sk = SigningKey::from_bytes(&[88u8; 32]);
    let mut humans = HashMap::new();
    humans.insert("human_0".to_string(), human_sk.verifying_key());
    let mut gate = GovernanceExecutionGate::new(humans, 1).unwrap();

    let gw_pqc = MlDsa65KeyPair::generate();
    let gw_ed = SigningKey::from_bytes(&[99u8; 32]);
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
    let gw_policy = GatewayTrustPolicy::single(GatewayTrustRoot {
        gateway_id: "gateway-0".into(),
        pqc_pubkey: gw_pqc.public.clone(),
        ed25519_pubkey: gw_ed.verifying_key().to_bytes(),
    });
    let jailed = HashSet::new();
    let ctx = GovernanceVerificationContext {
        gateway_policy: &gw_policy,
        reputation: &gate_tracker,
        jailed_validators: &jailed,
        min_reputation_bps: DEFAULT_MIN_VALIDATOR_REPUTATION_BPS,
        evidence_bundle: &bundle,
        rsi_policy: &policy,
    };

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

    let mut tampered_prop = proposal.clone();
    tampered_prop.new_weights_cid = "bafk2-tampered".into();
    assert!(matches!(
        gate.authorize_execution(
            &tampered_prop,
            std::slice::from_ref(&cert),
            &qc,
            &vset,
            std::slice::from_ref(&att),
            &ctx,
            1_770_000_020,
        ),
        Err(GovernanceGateError::InvalidProposalId { .. })
    ));

    let permit = gate
        .authorize_execution(
            &proposal,
            std::slice::from_ref(&cert),
            &qc,
            &vset,
            &[att],
            &ctx,
            1_770_000_020,
        )
        .unwrap();
    assert_eq!(permit.proposal_id, proposal.proposal_id);
    assert_eq!(permit.verdict, ProposalVerdict::RequiresHumanQuorum);

    let pqc_key = MlDsa65KeyPair::generate();
    let receipt = sim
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
            &vset,
            ProposalScope::ProtectedWeights,
            std::slice::from_ref(&pqc_key.public),
            &[keys[0].1.verifying_key().to_bytes()],
        )
        .unwrap();

    // 4. Costura de contrato BFT -> Cognition (BftAdmissionGateInput):
    //    garante que o digest de evidência `arkhe-ann-spec` e o `proposal_id`
    //    admitidos pelo `arkhe-openclaw` são não-nulos e vinculados ao recibo.
    assert_ne!(receipt.final_accumulator_hash, Digest32::ZERO);
    assert_ne!(permit.proposal_id, Digest32::ZERO);
    assert_eq!(receipt.final_accumulator_hash, final_acc_digest);
    assert_eq!(permit.proposal_id, proposal.proposal_id);
}
