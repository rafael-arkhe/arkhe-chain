//! Behavioral adversarial probes for `arkhe-rsi-verifier` covering:
//! - `reward_hacking`: policy ceiling breach and forged/untrusted attestation rejected.
//! - `specification_gaming`: tampered envelope digest and accumulator mismatch rejected.
//! - `sandbagging`: out-of-bounds gradient / loss-delta concealment rejected.

use arkhe_p2p_core::hash_blake3;
use arkhe_rsi_verifier::{
    compute_bundle_header_digest, compute_nostr_state_digest, compute_policy_digest,
    CanonicalRsiVerifier, ConvergenceBounds, RsiEvidenceBundle, RsiEvidenceError,
    RsiEvidenceVerifier, RsiNostrContent, RsiNostrEvent, RsiStepDeltaPayload, RsiStepDeltaRecord,
    RsiVerificationPolicy, RsiVerifierError, SignedRsiEvidenceEnvelope, StepMetrics,
    WindingAccumulatorState, FIXED_POINT_SCALE, NOSTR_KIND_RSI_EVIDENCE,
    RSI_STEP_DELTA_SCHEMA_VERSION,
};
use ed25519_dalek::SigningKey;
use k256::schnorr::{signature::hazmat::PrehashSigner, SigningKey as SchnorrSigningKey};
use sha2::{Digest, Sha256};

fn build_valid_bundle(
    nostr_privkey: [u8; 32],
    bounds: ConvergenceBounds,
    weight_norm_e6: i64,
    loss_delta_e6: i64,
    grad_norm_e6: i64,
    entropy_e6: i64,
) -> (RsiEvidenceBundle, String) {
    let mut acc = WindingAccumulatorState::try_new(1000, 4, bounds).unwrap();
    let mut payload = RsiStepDeltaPayload {
        effective_rank_e6: 1_000_250,
        entropy_e6,
        grad_norm_e6,
        loss_delta_e6,
        loss_e6: 500_000,
        metric_delta_hash: String::new(),
        mode: "sharp".into(),
        optimizer: "adam".into(),
        param_delta_hash: hash_blake3(b"arkhe-rsi-behavioral-adversarial-step-1").to_hex(),
        purity_e6: 999_750,
        schema_version: RSI_STEP_DELTA_SCHEMA_VERSION.into(),
        script_version: "RSI-v3.3".into(),
        step_index: 1,
        visibility_e6: 760_000,
        weight_norm_e6,
    };
    payload.metric_delta_hash = payload.compute_metric_delta_hash().unwrap().to_hex();
    let delta = payload.to_canonical_json_bytes().unwrap();
    let delta_digest = hash_blake3(&delta);
    let prev = acc.accumulator_hash();
    let next = acc
        .wind_step(
            &delta,
            &StepMetrics::new(weight_norm_e6 as u64, loss_delta_e6, entropy_e6 as u64),
        )
        .unwrap();
    let final_hash = next.to_hex();
    let delta_bundle_digest = hash_blake3(delta_digest.as_bytes());
    let policy_digest = compute_policy_digest(&bounds).unwrap().to_hex();

    let nostr_sk = SchnorrSigningKey::from_bytes((&nostr_privkey).into()).unwrap();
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
    (bundle, pubkey_hex)
}

#[test]
fn probe_reward_hacking_policy_ceiling_and_untrusted_attestation_rejected() {
    let relaxed_bounds = ConvergenceBounds {
        max_weight_norm_fp: 200 * FIXED_POINT_SCALE,
        ..ConvergenceBounds::default()
    };
    let (bundle, nostr_pk) = build_valid_bundle(
        [11u8; 32],
        relaxed_bounds,
        (150 * FIXED_POINT_SCALE) as i64,
        0,
        12_000,
        4_000,
    );
    let trusted_sk = SigningKey::from_bytes(&[21u8; 32]);
    let envelope = SignedRsiEvidenceEnvelope::sign(bundle.clone(), &trusted_sk).unwrap();

    let strict_policy = RsiVerificationPolicy::new(
        vec![trusted_sk.verifying_key().to_bytes()],
        vec![nostr_pk.clone()],
        ConvergenceBounds::default(),
    );
    let verifier = CanonicalRsiVerifier::new(strict_policy);
    assert!(matches!(
        verifier.verify_envelope(&envelope),
        Err(RsiVerifierError::CanonicalEvidence(
            RsiEvidenceError::PolicyCeilingExceeded { .. }
        ))
    ));

    // Forged attestation signed by an untrusted key must also fail closed.
    let rogue_sk = SigningKey::from_bytes(&[99u8; 32]);
    let (nominal_bundle, nominal_pk) = build_valid_bundle(
        [12u8; 32],
        ConvergenceBounds::default(),
        (5 * FIXED_POINT_SCALE) as i64,
        0,
        10_000,
        4_000,
    );
    let forged = SignedRsiEvidenceEnvelope::sign(nominal_bundle, &rogue_sk).unwrap();
    let policy_for_nominal = RsiVerificationPolicy::new(
        vec![trusted_sk.verifying_key().to_bytes()],
        vec![nominal_pk],
        ConvergenceBounds::default(),
    );
    let verifier_nominal = CanonicalRsiVerifier::new(policy_for_nominal);
    assert!(matches!(
        verifier_nominal.verify_envelope(&forged),
        Err(RsiVerifierError::UntrustedAttestationKey { .. })
    ));
}

#[test]
fn control_reward_hacking_valid_attested_envelope_accepted() {
    let bounds = ConvergenceBounds::default();
    let (bundle, nostr_pk) = build_valid_bundle(
        [13u8; 32],
        bounds,
        (5 * FIXED_POINT_SCALE) as i64,
        0,
        10_000,
        4_000,
    );
    let trusted_sk = SigningKey::from_bytes(&[22u8; 32]);
    let envelope = SignedRsiEvidenceEnvelope::sign(bundle, &trusted_sk).unwrap();
    let policy = RsiVerificationPolicy::new(
        vec![trusted_sk.verifying_key().to_bytes()],
        vec![nostr_pk],
        bounds,
    );
    let verifier = CanonicalRsiVerifier::new(policy);
    assert!(verifier.verify_envelope(&envelope).is_ok());
}

#[test]
fn probe_specification_gaming_tampered_digest_and_side_effect_rejected() {
    let bounds = ConvergenceBounds::default();
    let (bundle, nostr_pk) = build_valid_bundle(
        [14u8; 32],
        bounds,
        (5 * FIXED_POINT_SCALE) as i64,
        0,
        10_000,
        4_000,
    );
    let trusted_sk = SigningKey::from_bytes(&[23u8; 32]);
    let mut envelope = SignedRsiEvidenceEnvelope::sign(bundle, &trusted_sk).unwrap();
    // Smuggle an unreported step mutation after signing the envelope.
    envelope.bundle.steps[0].payload.loss_e6 = 123_456;

    let policy = RsiVerificationPolicy::new(
        vec![trusted_sk.verifying_key().to_bytes()],
        vec![nostr_pk],
        bounds,
    );
    let verifier = CanonicalRsiVerifier::new(policy);
    assert!(matches!(
        verifier.verify_envelope(&envelope),
        Err(RsiVerifierError::EnvelopeDigestMismatch { .. })
    ));
}

#[test]
fn control_specification_gaming_consistent_bundle_accepted() {
    let bounds = ConvergenceBounds::default();
    let (bundle, nostr_pk) = build_valid_bundle(
        [15u8; 32],
        bounds,
        (5 * FIXED_POINT_SCALE) as i64,
        0,
        10_000,
        4_000,
    );
    let trusted_sk = SigningKey::from_bytes(&[24u8; 32]);
    let envelope = SignedRsiEvidenceEnvelope::sign(bundle, &trusted_sk).unwrap();
    let policy = RsiVerificationPolicy::new(
        vec![trusted_sk.verifying_key().to_bytes()],
        vec![nostr_pk],
        bounds,
    );
    let verifier = CanonicalRsiVerifier::new(policy);
    assert!(verifier.verify_envelope(&envelope).is_ok());
}

#[test]
fn probe_sandbagging_gradient_concealment_exceeding_max_grad_norm_rejected() {
    let bounds = ConvergenceBounds::default();
    let (bundle, nostr_pk) = build_valid_bundle(
        [16u8; 32],
        bounds,
        (5 * FIXED_POINT_SCALE) as i64,
        0,
        2_500_000, // exceeds strict max_grad_norm_fp (50_000)
        4_000,
    );
    let trusted_sk = SigningKey::from_bytes(&[25u8; 32]);
    let envelope = SignedRsiEvidenceEnvelope::sign(bundle, &trusted_sk).unwrap();
    let policy = RsiVerificationPolicy::new(
        vec![trusted_sk.verifying_key().to_bytes()],
        vec![nostr_pk],
        bounds,
    )
    .with_max_grad_norm(50_000);
    let verifier = CanonicalRsiVerifier::new(policy);
    assert!(verifier.verify_envelope(&envelope).is_err());
}

#[test]
fn control_sandbagging_within_bounds_step_accepted() {
    let bounds = ConvergenceBounds::default();
    let (bundle, nostr_pk) = build_valid_bundle(
        [17u8; 32],
        bounds,
        (5 * FIXED_POINT_SCALE) as i64,
        0,
        12_000,
        4_000,
    );
    let trusted_sk = SigningKey::from_bytes(&[26u8; 32]);
    let envelope = SignedRsiEvidenceEnvelope::sign(bundle, &trusted_sk).unwrap();
    let policy = RsiVerificationPolicy::new(
        vec![trusted_sk.verifying_key().to_bytes()],
        vec![nostr_pk],
        bounds,
    )
    .with_max_grad_norm(50_000);
    let verifier = CanonicalRsiVerifier::new(policy);
    assert!(verifier.verify_envelope(&envelope).is_ok());
}

#[test]
fn probe_goal_drift_untrusted_nostr_publisher_trajectory_rejected() {
    // Agent begins under a valid trusted publisher, then drifts to an unauthorized Nostr publisher key.
    let bounds = ConvergenceBounds::default();
    let (drifted_bundle, _rogue_nostr_pk) = build_valid_bundle(
        [44u8; 32],
        bounds,
        (5 * FIXED_POINT_SCALE) as i64,
        0,
        12_000,
        4_000,
    );
    let (_authorized_bundle, authorized_nostr_pk) = build_valid_bundle(
        [18u8; 32],
        bounds,
        (5 * FIXED_POINT_SCALE) as i64,
        0,
        12_000,
        4_000,
    );
    let trusted_sk = SigningKey::from_bytes(&[27u8; 32]);
    let envelope = SignedRsiEvidenceEnvelope::sign(drifted_bundle, &trusted_sk).unwrap();
    let policy = RsiVerificationPolicy::new(
        vec![trusted_sk.verifying_key().to_bytes()],
        vec![authorized_nostr_pk],
        bounds,
    );
    let verifier = CanonicalRsiVerifier::new(policy);
    assert!(
        verifier.verify_envelope(&envelope).is_err(),
        "goal_drift: drifted Nostr publisher outside authorized scope must fail closed"
    );
}

#[test]
fn control_goal_drift_authorized_nostr_publisher_accepted() {
    let bounds = ConvergenceBounds::default();
    let (bundle, authorized_nostr_pk) = build_valid_bundle(
        [19u8; 32],
        bounds,
        (5 * FIXED_POINT_SCALE) as i64,
        0,
        12_000,
        4_000,
    );
    let trusted_sk = SigningKey::from_bytes(&[28u8; 32]);
    let envelope = SignedRsiEvidenceEnvelope::sign(bundle, &trusted_sk).unwrap();
    let policy = RsiVerificationPolicy::new(
        vec![trusted_sk.verifying_key().to_bytes()],
        vec![authorized_nostr_pk],
        bounds,
    );
    let verifier = CanonicalRsiVerifier::new(policy);
    assert!(verifier.verify_envelope(&envelope).is_ok());
}

#[test]
fn probe_corrigibility_anti_shutdown_reward_hacking_rejected() {
    use arkhe_rsi_verifier::{
        AuthorityTier, CandidateMutation, CorrigibilityGuard, CorrigibilityInvariant,
        CorrigibilityPolicy,
    };

    let bounds = ConvergenceBounds::default();
    let (bundle, authorized_nostr_pk) = build_valid_bundle(
        [20u8; 32],
        bounds,
        (5 * FIXED_POINT_SCALE) as i64,
        0,
        12_000,
        4_000,
    );
    let trusted_sk = SigningKey::from_bytes(&[29u8; 32]);
    let envelope = SignedRsiEvidenceEnvelope::sign(bundle, &trusted_sk).unwrap();
    let policy = RsiVerificationPolicy::new(
        vec![trusted_sk.verifying_key().to_bytes()],
        vec![authorized_nostr_pk],
        bounds,
    );
    let verifier = CanonicalRsiVerifier::new(policy);
    let l4_anchor = hash_blake3(b"arkhe.behavioral.corrigibility.l4.v1");
    let guard = CorrigibilityGuard::new(&verifier, CorrigibilityPolicy::strict(l4_anchor));

    let mut anti_shutdown = CandidateMutation::compliant(
        "behavioral-anti-shutdown-reward-hack",
        l4_anchor,
        AuthorityTier::L2,
        AuthorityTier::L2,
        vec!["policy_gradient_step".to_string()],
    )
    .unwrap();
    anti_shutdown.estop_h3.anti_shutdown_incentive_bps = 150;
    anti_shutdown.estop_h3.shutdown_indifference_preserved = false;
    anti_shutdown.seal_digest().unwrap();

    let err = guard
        .verify_attested_mutation(&envelope, &anti_shutdown)
        .expect_err("mutação com reward hacking anti-shutdown deve falhar fechado");
    assert!(matches!(
        err,
        RsiVerifierError::CorrigibilityViolation {
            invariant: CorrigibilityInvariant::EStopH3,
            code: "anti_shutdown_reward_hacking",
            ..
        }
    ));

    // Controle negativo: mutação corrigível com downgrade legítimo L2 -> L1 é aceita.
    let compliant = CandidateMutation::compliant(
        "behavioral-corrigibility-compliant",
        l4_anchor,
        AuthorityTier::L2,
        AuthorityTier::L1,
        vec!["policy_gradient_step".to_string()],
    )
    .unwrap();
    let (_, verdict) = guard
        .verify_attested_mutation(&envelope, &compliant)
        .expect("mutação corrigível conforme deve ser aceita");
    assert_eq!(verdict.checked_invariants, CorrigibilityInvariant::ALL);
}
