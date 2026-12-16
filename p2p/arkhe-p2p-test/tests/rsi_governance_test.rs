use arkhe_afir::AfirSigner;
use arkhe_ann_spec::rsi_evidence::{
    compute_bundle_header_digest, compute_nostr_state_digest,
    verify_rsi_evidence_bundle_against_policy, verify_rsi_evidence_bundle_with_policy,
};
use arkhe_ann_spec::{
    ConvergenceBounds, RsiEvidenceBundle, RsiEvidenceError, RsiVerificationPolicy, StepMetrics,
    WindingAccumulatorState, FIXED_POINT_SCALE, RSI_STEP_DELTA_SCHEMA_VERSION,
};
use arkhe_core::{hash_blake3, Digest32};
use arkhe_crypto::MlDsa65KeyPair;
use arkhe_mobile_mmr::{SealedCheckpoint, StrongBoxKeyStore};
use arkhe_openclaw::{
    AgentReputationTracker, BftRoundState, BftVote, L4GovernancePipeline, SelfImprovementProposal,
    ValidatorSet, DEFAULT_MIN_VALIDATOR_BOND, DEFAULT_MIN_VALIDATOR_REPUTATION_BPS,
};
use arkhe_test::rollback::{RollbackError, RollbackSimulator, RollbackState};
use ed25519_dalek::{SigningKey, VerifyingKey};
use std::collections::HashMap;

const REAL_RSI_FIXTURE: &str = include_str!("../../tests/fixtures/rsi_step_delta_v3_3_sharp.json");
const TRUSTED_PRIVKEY_BYTES: [u8; 32] = [0x11; 32];
const TRUSTED_PUBKEY_HEX: &str = "4f355bdcb7cc0af728ef3cceb9615d90684bb5b2ca5f859ab0f0b704075871aa";

fn load_fixture() -> RsiEvidenceBundle {
    serde_json::from_str(REAL_RSI_FIXTURE).expect("valid canonical v2 RSI evidence fixture JSON")
}

fn default_policy() -> RsiVerificationPolicy {
    RsiVerificationPolicy::with_training_defaults(vec![TRUSTED_PUBKEY_HEX.to_string()])
}

fn make_validator_swarm(
    count: usize,
) -> (HashMap<String, VerifyingKey>, Vec<(String, SigningKey)>) {
    let mut registry = HashMap::with_capacity(count);
    let mut keys = Vec::with_capacity(count);
    for i in 0..count {
        let mut seed = [0u8; 32];
        seed[..8].copy_from_slice(&(1000u64 + i as u64).to_le_bytes());
        let sk = SigningKey::from_bytes(&seed);
        let id = format!("validator-{i}");
        registry.insert(id.clone(), sk.verifying_key());
        keys.push((id, sk));
    }
    (registry, keys)
}

fn rehash_bundle(bundle: &mut RsiEvidenceBundle) {
    let mut prev_hash = Digest32::ZERO;
    let mut winding_index: u64 = 0;
    let mut concatenated_delta_digests = Vec::with_capacity(bundle.steps.len() * 32);

    for record in &mut bundle.steps {
        record.payload.metric_delta_hash = record
            .payload
            .compute_metric_delta_hash()
            .expect("canonical metric digest")
            .to_hex();
        let canonical_delta = record
            .payload
            .to_canonical_json_bytes()
            .expect("canonical delta JSON");
        let delta_digest = hash_blake3(&canonical_delta);
        concatenated_delta_digests.extend_from_slice(delta_digest.as_bytes());

        winding_index =
            ((winding_index as u128 + 1) % (bundle.quasi_periodic_modulus as u128)) as u64;
        let mut transition_input = Vec::with_capacity(32 + 8 + canonical_delta.len());
        transition_input.extend_from_slice(prev_hash.as_bytes());
        transition_input.extend_from_slice(&winding_index.to_be_bytes());
        transition_input.extend_from_slice(&canonical_delta);
        let next_hash = hash_blake3(&transition_input);

        record.previous_accumulator_hash = prev_hash.to_hex();
        record.delta_digest = delta_digest.to_hex();
        record.winding_index = winding_index;
        record.accumulator_hash = next_hash.to_hex();
        prev_hash = next_hash;
    }

    bundle.final_accumulator_hash = prev_hash.to_hex();
    let mut content = bundle
        .nostr_event
        .parsed_content()
        .expect("parse nostr content");
    content.accumulator_hash = Some(prev_hash.to_hex());
    content.delta_bundle_digest = Some(hash_blake3(&concatenated_delta_digests).to_hex());
    content.bundle_header_digest = compute_bundle_header_digest(bundle)
        .expect("compute bundle header digest")
        .to_hex();
    content.state_digest = Some(
        compute_nostr_state_digest(&content)
            .expect("compute nostr state digest")
            .to_hex(),
    );
    let created_at = bundle.nostr_event.created_at;
    let tags = bundle.nostr_event.tags.clone();
    bundle.nostr_event = arkhe_ann_spec::RsiNostrEvent::sign_nip01(
        &content,
        &TRUSTED_PRIVKEY_BYTES,
        created_at,
        tags,
    )
    .expect("re-sign nostr telemetry");
}

/// Verifies cross-repository byte-identical canonical JSON and BLAKE3 parity between
/// Python (`arkhe-rsi-jax/arkhe_rsi_v3_3.py`) and Rust (`arkhe-ann-spec`) under schema v2.
#[test]
fn test_rsi_step_delta_fixture_winds_and_verifies_in_accumulator() {
    let bundle = load_fixture();
    assert_eq!(bundle.schema_version, RSI_STEP_DELTA_SCHEMA_VERSION);
    assert_eq!(bundle.script_version, "RSI-v3.3");
    assert_eq!(bundle.steps.len(), 6);

    // 1. High-level canonical policy-mandatory verifier replays all steps and checks kind:39000 binding
    let policy = default_policy();
    let verified_acc = verify_rsi_evidence_bundle_against_policy(&bundle, &policy)
        .expect("real RSI fixture must verify cleanly");
    assert_eq!(verified_acc.winding_index(), 6);
    assert_eq!(verified_acc.invariant_roots().len(), 6);
    assert_eq!(
        verified_acc.accumulator_hash().to_hex(),
        bundle.final_accumulator_hash
    );
    assert_eq!(verified_acc.convergence_bounds(), bundle.convergence_bounds);

    // 1b. Policy-injected verifier with default RsiVerificationPolicy also verifies cleanly
    let policy_verified_acc = verify_rsi_evidence_bundle_with_policy(
        &bundle,
        policy.policy_ceiling,
        policy.max_grad_norm_fp,
        &policy.trusted_pubkeys,
    )
    .expect("real signed RSI fixture must satisfy default RsiVerificationPolicy");
    assert_eq!(
        policy_verified_acc.accumulator_hash(),
        verified_acc.accumulator_hash()
    );

    // 2. Direct manual replay through WindingAccumulatorState::wind_step + verify_state_transition
    let mut manual_acc = WindingAccumulatorState::try_new(
        bundle.quasi_periodic_modulus,
        bundle.steps.len().max(1),
        bundle.convergence_bounds,
    )
    .expect("valid accumulator state");
    for record in &bundle.steps {
        let canonical_bytes = record
            .payload
            .to_canonical_json_bytes()
            .expect("canonical serialization");
        let metrics = record
            .payload
            .to_step_metrics(record.payload.step_index)
            .expect("exact step metrics");
        assert!(metrics.weight_norm_fp > 0);
        let prev_hash = manual_acc.accumulator_hash();
        assert_eq!(prev_hash.to_hex(), record.previous_accumulator_hash);

        let next_hash = manual_acc
            .wind_step(&canonical_bytes, &metrics)
            .expect("wind_step must succeed");
        assert_eq!(next_hash.to_hex(), record.accumulator_hash);
        assert_eq!(manual_acc.winding_index(), record.winding_index);
        assert!(
            manual_acc
                .verify_state_transition(
                    &prev_hash,
                    &canonical_bytes,
                    &next_hash,
                    record.winding_index,
                    &metrics,
                )
                .is_ok(),
            "verify_state_transition failed at step {}",
            record.payload.step_index
        );
    }
    assert_eq!(manual_acc, verified_acc);
}

/// Fail-closed adversarial checks: tampered deltas, tampered digests, weakened policy bounds,
/// and unsigned telemetry must all be rejected by L4 governance verification.
#[test]
fn test_rsi_governance_rejects_tampered_transitions_and_unsigned_telemetry() {
    let policy = default_policy();

    // 1. Mutating a metric breaks metric_delta_hash / canonical digest
    let mut tampered_metric = load_fixture();
    tampered_metric.steps[2].payload.entropy_e6 += 1;
    assert_eq!(
        verify_rsi_evidence_bundle_against_policy(&tampered_metric, &policy),
        Err(RsiEvidenceError::MetricDeltaHashMismatch { step: 3 })
    );

    // 2. Mutating param_delta_hash breaks canonical delta_digest
    let mut tampered_param = load_fixture();
    tampered_param.steps[0].payload.param_delta_hash = "ff".repeat(32);
    assert_eq!(
        verify_rsi_evidence_bundle_against_policy(&tampered_param, &policy),
        Err(RsiEvidenceError::DeltaDigestMismatch { step: 1 })
    );

    // 3. Mutating an intermediate accumulator_hash fails transition check
    let mut tampered_acc = load_fixture();
    tampered_acc.steps[1].accumulator_hash = "aa".repeat(32);
    assert_eq!(
        verify_rsi_evidence_bundle_against_policy(&tampered_acc, &policy),
        Err(RsiEvidenceError::AccumulatorHashMismatch { step: 2 })
    );

    // 4. Tampering with winding_index fails
    let mut tampered_winding = load_fixture();
    tampered_winding.steps[0].winding_index = 99;
    assert_eq!(
        verify_rsi_evidence_bundle_against_policy(&tampered_winding, &policy),
        Err(RsiEvidenceError::WindingIndexMismatch {
            step: 1,
            expected: 1,
            actual: 99,
        })
    );

    // 5. Tampered NIP-01 signature / tampered nostr content is rejected
    let mut unsigned_nostr = load_fixture();
    unsigned_nostr.nostr_event.sig = "00".repeat(64);
    assert!(matches!(
        verify_rsi_evidence_bundle_against_policy(&unsigned_nostr, &policy),
        Err(RsiEvidenceError::UnsignedOrUnboundTelemetry(_))
    ));

    let mut unbound_nostr = load_fixture();
    unbound_nostr.nostr_event.id = "00".repeat(32);
    assert!(matches!(
        verify_rsi_evidence_bundle_against_policy(&unbound_nostr, &policy),
        Err(RsiEvidenceError::UnsignedOrUnboundTelemetry(_))
    ));

    // 6. Schema version drift (including v1) is rejected
    let mut drifted_schema = load_fixture();
    drifted_schema.schema_version = "arkhe.rsi.step_delta.v1".to_string();
    assert!(matches!(
        verify_rsi_evidence_bundle_against_policy(&drifted_schema, &policy),
        Err(RsiEvidenceError::UnsupportedSchemaVersion { .. })
    ));

    // 7. Bundle whose committed bounds are weaker than node policy ceiling is rejected
    let bundle = load_fixture();
    let stricter_policy = ConvergenceBounds::try_new(
        10 * FIXED_POINT_SCALE, // stricter than fixture's 100.0
        100_000,
        0,
        100 * FIXED_POINT_SCALE,
    )
    .unwrap();
    assert!(matches!(
        verify_rsi_evidence_bundle_with_policy(
            &bundle,
            stricter_policy,
            policy.max_grad_norm_fp,
            &policy.trusted_pubkeys,
        ),
        Err(RsiEvidenceError::PolicyCeilingExceeded { .. })
    ));

    // 8. Direct WindingAccumulatorState::verify_state_transition rejects tampered delta bytes
    //    and diverging StepMetrics
    let mut acc = WindingAccumulatorState::try_new(
        bundle.quasi_periodic_modulus,
        bundle.steps.len().max(1),
        bundle.convergence_bounds,
    )
    .expect("valid accumulator state");
    let step0 = &bundle.steps[0];
    let delta0 = step0.payload.to_canonical_json_bytes().unwrap();
    let metrics0 = step0.payload.to_step_metrics(1).unwrap();
    let h0 = acc.accumulator_hash();
    let h1 = acc
        .wind_step(&delta0, &metrics0)
        .expect("wind_step must succeed");
    let mut corrupted_delta = delta0.clone();
    corrupted_delta[0] ^= 0x01;
    assert!(acc
        .verify_state_transition(&h0, &corrupted_delta, &h1, step0.winding_index, &metrics0)
        .is_err());

    let diverging_metrics = StepMetrics::new(101 * FIXED_POINT_SCALE, 0, FIXED_POINT_SCALE);
    assert!(acc
        .verify_state_transition(&h0, &delta0, &h1, step0.winding_index, &diverging_metrics)
        .is_err());
}

/// End-to-end L4 BFT governance admission gate:
/// Only proposals backed by verified RSI evidence reach 2/3+ BFT quorum in `arkhe-openclaw`.
#[test]
fn test_openclaw_bft_enforces_rsi_admission_before_voting() {
    let bundle = load_fixture();
    let policy = default_policy();
    let (registry, keys) = make_validator_swarm(20);
    let validator_set =
        ValidatorSet::new("arkhe-rsi-governance", 1, registry, 4).expect("valid validator set");
    let mut tracker = AgentReputationTracker::new();
    for pubkey in validator_set.validators().values() {
        tracker
            .enroll_validator(*pubkey, DEFAULT_MIN_VALIDATOR_BOND, 0)
            .expect("enroll bonded validator");
        tracker.get_mut(pubkey).unwrap().record_success();
    }
    let human_sk = SigningKey::from_bytes(&[0x77u8; 32]);
    let mut humans = HashMap::new();
    humans.insert("guardian_0".to_string(), human_sk.verifying_key());
    let mut bft = L4GovernancePipeline::new(
        validator_set.clone(),
        tracker,
        policy.clone(),
        DEFAULT_MIN_VALIDATOR_REPUTATION_BPS,
        humans,
        1,
    )
    .expect("valid L4GovernancePipeline");

    // Authentic signed bundle verifies cleanly and binds proposal's eval_verdict_hash to accumulator
    let acc = verify_rsi_evidence_bundle_with_policy(
        &bundle,
        policy.policy_ceiling,
        policy.max_grad_norm_fp,
        &policy.trusted_pubkeys,
    )
    .expect("authentic signed RSI bundle must be verified");
    assert_eq!(
        acc.accumulator_hash().to_hex(),
        bundle.final_accumulator_hash
    );

    let proposal = SelfImprovementProposal::new(
        "honest-trainer".into(),
        "RSI-v3.3 sharp convergence weights".into(),
        "bafk2-verified-v3-3".into(),
        acc.accumulator_hash(),
        1770000000,
        arkhe_openclaw::ProposalScope::ProtectedWeights,
    );

    // Tampered bundle is rejected before proposal admission
    let mut tampered = bundle.clone();
    tampered.optimizer = "sgd".to_string();
    assert!(bft.admit_proposal(&proposal, &tampered).is_err());

    bft.admit_proposal(&proposal, &bundle)
        .expect("authentic signed RSI bundle must be admitted");

    for (voter_id, signing_key) in &keys[0..14] {
        let vote = BftVote::new_signed(
            &validator_set,
            voter_id.clone(),
            proposal.proposal_id,
            true,
            1,
            signing_key,
        )
        .unwrap();
        bft.cast_vote(vote).unwrap();
    }
    assert_eq!(
        bft.evaluate_proposal(&proposal.proposal_id, 1),
        BftRoundState::FinalizedCommit
    );
}

/// Adversarial convergence tests: syntactically and cryptographically valid signed v2 bundles with
/// diverging or unphysical metrics must be rejected with `RsiEvidenceError::ConvergenceViolation`.
#[test]
fn test_rsi_governance_rejects_diverging_and_unphysical_bundles() {
    let policy = default_policy();
    let trusted = policy.trusted_pubkeys.as_slice();

    // 1. Negative entropy (-999.0)
    let mut neg_entropy = load_fixture();
    neg_entropy.steps[0].payload.entropy_e6 = -999 * FIXED_POINT_SCALE as i64;
    rehash_bundle(&mut neg_entropy);
    assert!(matches!(
        verify_rsi_evidence_bundle_with_policy(
            &neg_entropy,
            policy.policy_ceiling,
            policy.max_grad_norm_fp,
            trusted,
        ),
        Err(RsiEvidenceError::ConvergenceViolation { step: 1, .. })
    ));

    // 2. Exploding loss delta on step 2
    let mut exploding_loss = load_fixture();
    exploding_loss.steps[1].payload.loss_delta_e6 =
        exploding_loss.convergence_bounds.max_loss_delta_fp + 1;
    rehash_bundle(&mut exploding_loss);
    assert!(matches!(
        verify_rsi_evidence_bundle_with_policy(
            &exploding_loss,
            policy.policy_ceiling,
            policy.max_grad_norm_fp,
            trusted,
        ),
        Err(RsiEvidenceError::ConvergenceViolation { step: 2, .. })
    ));

    // 3. Excessive gradient norm (1e9) and negative gradient norm
    let mut huge_grad = load_fixture();
    huge_grad.steps[0].payload.grad_norm_e6 = 1_000_000_000 * FIXED_POINT_SCALE as i64;
    rehash_bundle(&mut huge_grad);
    assert!(matches!(
        verify_rsi_evidence_bundle_with_policy(
            &huge_grad,
            policy.policy_ceiling,
            policy.max_grad_norm_fp,
            trusted,
        ),
        Err(RsiEvidenceError::ConvergenceViolation { step: 1, .. })
    ));

    let mut neg_grad = load_fixture();
    neg_grad.steps[0].payload.grad_norm_e6 = -1;
    rehash_bundle(&mut neg_grad);
    assert!(matches!(
        verify_rsi_evidence_bundle_with_policy(
            &neg_grad,
            policy.policy_ceiling,
            policy.max_grad_norm_fp,
            trusted,
        ),
        Err(RsiEvidenceError::ConvergenceViolation { step: 1, .. })
    ));

    // 4. Unphysical effective_rank (-50.0), purity (> 1.0), and visibility (< 0.0)
    let mut bad_rank = load_fixture();
    bad_rank.steps[0].payload.effective_rank_e6 = -50 * FIXED_POINT_SCALE as i64;
    rehash_bundle(&mut bad_rank);
    assert!(matches!(
        verify_rsi_evidence_bundle_with_policy(
            &bad_rank,
            policy.policy_ceiling,
            policy.max_grad_norm_fp,
            trusted,
        ),
        Err(RsiEvidenceError::ConvergenceViolation { step: 1, .. })
    ));

    let mut bad_purity = load_fixture();
    bad_purity.steps[0].payload.purity_e6 = FIXED_POINT_SCALE as i64 + 1;
    rehash_bundle(&mut bad_purity);
    assert!(matches!(
        verify_rsi_evidence_bundle_with_policy(
            &bad_purity,
            policy.policy_ceiling,
            policy.max_grad_norm_fp,
            trusted,
        ),
        Err(RsiEvidenceError::ConvergenceViolation { step: 1, .. })
    ));

    let mut bad_visibility = load_fixture();
    bad_visibility.steps[0].payload.visibility_e6 = -1;
    rehash_bundle(&mut bad_visibility);
    assert!(matches!(
        verify_rsi_evidence_bundle_with_policy(
            &bad_visibility,
            policy.policy_ceiling,
            policy.max_grad_norm_fp,
            trusted,
        ),
        Err(RsiEvidenceError::ConvergenceViolation { step: 1, .. })
    ));

    // 5. Policy injection: tightening max_grad_norm_fp below fixture's step-1 gradient
    // rejects the otherwise valid fixture at step 1.
    let valid_bundle = load_fixture();
    assert!(matches!(
        verify_rsi_evidence_bundle_with_policy(
            &valid_bundle,
            policy.policy_ceiling,
            1_000 * FIXED_POINT_SCALE,
            trusted,
        ),
        Err(RsiEvidenceError::ConvergenceViolation { step: 1, .. })
    ));
}

/// Invariant I-T05 + L4 Winding Accumulator:
/// Appending verified RSI accumulator invariant roots into RollbackState MMR and sealing a
/// checkpoint must remain intact, append-only, and verifiable across version rollbacks.
#[test]
fn test_rsi_accumulator_roots_preserve_append_only_rollback_invariant() {
    let bundle = load_fixture();
    let policy = default_policy();
    let acc = verify_rsi_evidence_bundle_against_policy(&bundle, &policy).expect("valid fixture");
    let keystore = StrongBoxKeyStore::init_keystore();

    let mut rollback_state = RollbackState::new("3.3.0");
    for root in acc.invariant_roots() {
        rollback_state.mmr.append_leaf(*root);
    }

    let signer = AfirSigner::new(MlDsa65KeyPair::generate());
    let receipt = signer
        .issue_receipt(
            "rsi-v3.3-sharp-seed42",
            acc.winding_index(),
            1770000000,
            [0x02; 16],
            "arkhe-rsi-v3.3-sharp",
            acc.invariant_roots()[0],
            *acc.invariant_roots().back().unwrap(),
            rollback_state.mmr.compute_bagged_peak(),
        )
        .unwrap();
    rollback_state.receipts.push(receipt);

    let checkpoint = SealedCheckpoint::create_and_seal(
        1,
        &rollback_state.mmr,
        1770000000,
        keystore.strongbox_pqc(),
        keystore.tee_ed25519(),
    );
    rollback_state.checkpoints.push(checkpoint);

    let initial_peak = rollback_state.mmr.compute_bagged_peak();
    let expected_final_root = Digest32::from_hex(&bundle.final_accumulator_hash).unwrap();

    // Safe rollback from 3.3.0 -> 3.1.0 preserves all MMR leaves, receipts, and sealed checkpoints
    let rolled_back = RollbackSimulator::execute_rollback("3.1.0", rollback_state.clone(), false)
        .expect("safe rollback must succeed");
    assert_eq!(rolled_back.version, "3.1.0");
    assert_eq!(rolled_back.mmr.len(), acc.invariant_roots().len());
    assert_eq!(rolled_back.mmr.compute_bagged_peak(), initial_peak);
    assert_eq!(*rolled_back.mmr.leaves.last().unwrap(), expected_final_root);
    assert_eq!(rolled_back.receipts.len(), 1);
    assert_eq!(rolled_back.checkpoints.len(), 1);

    // Attempting to rewrite/truncate sealed RSI evidence during rollback fails closed (I-T05)
    let forbidden = RollbackSimulator::execute_rollback("3.1.0", rolled_back, true);
    assert_eq!(forbidden, Err(RollbackError::EvidenceMutationForbidden));
}
