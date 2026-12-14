use std::collections::HashMap;

use arkhe_openclaw::arkhe_ann_spec::{
    compute_bundle_header_digest, compute_nostr_state_digest, compute_policy_digest,
    ConvergenceBounds, RsiEvidenceBundle, RsiNostrContent, RsiNostrEvent, RsiStepDeltaPayload,
    RsiStepDeltaRecord, RsiTrustRoots, SignedRsiEvidenceEnvelope, StepMetrics,
    WindingAccumulatorState, NOSTR_KIND_RSI_EVIDENCE, RSI_STEP_DELTA_SCHEMA_VERSION,
};
use arkhe_openclaw::arkhe_crypto::MlDsa65KeyPair;
use arkhe_openclaw::arkhe_p2p_core::hash_blake3;
use arkhe_openclaw::gate::{
    GovernanceExecutionGate, GovernanceGateError, HumanQuorumAttestation, ProposalScope,
};
use arkhe_openclaw::{
    AgentReputationTracker, BftConsensusSimulator, BftRoundState, BftVote, ProposalVerdict,
    SelfImprovementProposal, ValidatorSet, DEFAULT_MIN_VALIDATOR_BOND, DEFAULT_PROBATION_EPOCHS,
    MAX_REPUTATION_BPS,
};
use ed25519_dalek::SigningKey;
use k256::schnorr::{signature::hazmat::PrehashSigner, SigningKey as SchnorrSigningKey};
use sha2::{Digest, Sha256};

fn build_verified_rsi_bundle() -> RsiEvidenceBundle {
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
    let delta_bundle_digest = hash_blake3(delta_digest.as_bytes()).to_hex();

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
        delta_bundle_digest: Some(delta_bundle_digest),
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
    bundle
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
    assert_eq!(tracker.effective_reputation_bps(&pk0, 1), 0);
    assert_eq!(
        tracker.effective_reputation_bps(&pk0, 1 + DEFAULT_PROBATION_EPOCHS),
        MAX_REPUTATION_BPS
    );
    let snap = tracker.snapshot(1 + DEFAULT_PROBATION_EPOCHS).unwrap();
    snap.verify_digest().unwrap();

    // 2. RSI admission + BFT quorum + post-quantum hybrid approval receipt
    let producer_key = SigningKey::from_bytes(&[77u8; 32]);
    let roots = RsiTrustRoots::ed25519_only(vec![producer_key.verifying_key().to_bytes()]);
    let mut sim = BftConsensusSimulator::new_with_rsi_governance(
        vset.clone(),
        roots,
        ConvergenceBounds::default(),
    )
    .unwrap();

    let env = SignedRsiEvidenceEnvelope::sign_ed25519(build_verified_rsi_bundle(), &producer_key)
        .unwrap();
    let proposal = SelfImprovementProposal::from_rsi_envelope(
        "agent-core".into(),
        "Atualização verificada de pesos protegidos".into(),
        "bafk2-verified-weights".into(),
        1_770_000_000,
        env,
    )
    .unwrap();
    assert!(proposal.verify_id());

    let acc = sim.admit_proposal(&proposal).unwrap();
    for (voter_id, sk) in &keys[0..3] {
        let vote = BftVote::new_signed(&vset, voter_id.clone(), proposal.proposal_id, true, 1, sk)
            .unwrap();
        sim.cast_vote(vote).unwrap();
    }
    assert_eq!(
        sim.evaluate_proposal(&proposal.proposal_id, 1),
        BftRoundState::FinalizedCommit
    );

    let pqc_key = MlDsa65KeyPair::generate();
    let receipt = sim
        .issue_approval_receipt(&proposal.proposal_id, 1, &pqc_key, &keys[0].1)
        .unwrap();
    assert_eq!(receipt.final_accumulator_hash, acc.accumulator_hash());
    receipt
        .verify_against(
            std::slice::from_ref(&pqc_key.public),
            &[keys[0].1.verifying_key().to_bytes()],
        )
        .unwrap();

    // 3. GovernanceExecutionGate enforces proposal.verify_id() and binds new_weights_cid/description
    let human_sk = SigningKey::from_bytes(&[88u8; 32]);
    let mut humans = HashMap::new();
    humans.insert("human_0".to_string(), human_sk.verifying_key());
    let gate = GovernanceExecutionGate::new(humans, 1).unwrap();

    let mut tampered_prop = proposal.clone();
    tampered_prop.new_weights_cid = "bafk2-tampered".into();
    assert_eq!(
        gate.authorize_with_verdict(
            &tampered_prop,
            ProposalVerdict::ApprovedByBft,
            ProposalScope::Standard,
            &[],
        )
        .unwrap_err(),
        GovernanceGateError::InvalidProposalId
    );

    let att = HumanQuorumAttestation::new_signed(
        "human_0".into(),
        &proposal,
        true,
        1_770_000_010,
        &human_sk,
    )
    .unwrap();
    let permit = gate
        .authorize_execution(
            &proposal,
            &BftRoundState::FinalizedCommit,
            ProposalScope::ProtectedWeights,
            &[att],
        )
        .unwrap();
    assert_eq!(permit.proposal_id, proposal.proposal_id);
    assert_eq!(permit.verdict, ProposalVerdict::RequiresHumanQuorum);
}
