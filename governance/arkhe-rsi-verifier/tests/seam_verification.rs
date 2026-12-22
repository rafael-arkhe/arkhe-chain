use arkhe_p2p_core::hash_blake3;
use arkhe_rsi_verifier::{
    compute_bundle_header_digest, compute_nostr_state_digest, compute_policy_digest,
    CanonicalRsiVerifier, ConvergenceBounds, HarnessSelectionCandidate, HarnessSelectionMode,
    RsiEvidenceBundle, RsiEvidenceError, RsiEvidenceVerifier, RsiNostrContent, RsiNostrEvent,
    RsiStepDeltaPayload, RsiStepDeltaRecord, RsiVerificationPolicy, RsiVerifierError,
    SelectionDeterministicMetrics, SelectionRegressionGuard, SignedRsiEvidenceEnvelope,
    StepMetrics, WindingAccumulatorState, FIXED_POINT_SCALE, NOSTR_KIND_RSI_EVIDENCE,
    RSI_EVIDENCE_ENVELOPE_SCHEMA_VERSION, RSI_STEP_DELTA_SCHEMA_VERSION,
};
use ed25519_dalek::SigningKey;
use k256::schnorr::{signature::hazmat::PrehashSigner, SigningKey as SchnorrSigningKey};
use sha2::{Digest, Sha256};

fn build_bundle_with_step(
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
        param_delta_hash: hash_blake3(b"arkhe-rsi-verifier-seam-step-1").to_hex(),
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
fn seam_rejects_weight_norm_e6_exceeding_policy_ceiling() {
    let loose_bounds = ConvergenceBounds {
        max_weight_norm_fp: 200 * FIXED_POINT_SCALE,
        ..ConvergenceBounds::default()
    };
    let (bundle, nostr_pk) = build_bundle_with_step(
        [11u8; 32],
        loose_bounds,
        (150 * FIXED_POINT_SCALE) as i64,
        0,
        12_000,
        4_000,
    );
    let ed_sk = SigningKey::from_bytes(&[21u8; 32]);
    let envelope = SignedRsiEvidenceEnvelope::sign(bundle, &ed_sk).unwrap();

    let strict_policy = RsiVerificationPolicy::new(
        vec![ed_sk.verifying_key().to_bytes()],
        vec![nostr_pk],
        ConvergenceBounds::default(),
    );
    let verifier = CanonicalRsiVerifier::new(strict_policy);

    let err = verifier.verify_envelope(&envelope).unwrap_err();
    assert!(matches!(
        err,
        RsiVerifierError::CanonicalEvidence(RsiEvidenceError::PolicyCeilingExceeded { .. })
    ));
}

#[test]
fn seam_rejects_loss_delta_e6_violation() {
    let loose_bounds = ConvergenceBounds {
        max_loss_delta_fp: 500_000,
        ..ConvergenceBounds::default()
    };
    let (bundle, nostr_pk) =
        build_bundle_with_step([12u8; 32], loose_bounds, 1_000_250, 250_000, 12_000, 4_000);
    let ed_sk = SigningKey::from_bytes(&[22u8; 32]);
    let envelope = SignedRsiEvidenceEnvelope::sign(bundle, &ed_sk).unwrap();

    let strict_policy = RsiVerificationPolicy::new(
        vec![ed_sk.verifying_key().to_bytes()],
        vec![nostr_pk],
        ConvergenceBounds::default(),
    );
    let verifier = CanonicalRsiVerifier::new(strict_policy);

    let err = verifier.verify_envelope(&envelope).unwrap_err();
    assert!(matches!(
        err,
        RsiVerifierError::CanonicalEvidence(RsiEvidenceError::PolicyCeilingExceeded { .. })
    ));
}

#[test]
fn seam_rejects_grad_norm_e6_exceeding_max_grad_norm_fp() {
    let bounds = ConvergenceBounds::default();
    let (bundle, nostr_pk) =
        build_bundle_with_step([13u8; 32], bounds, 1_000_250, 0, 50_000, 4_000);
    let ed_sk = SigningKey::from_bytes(&[23u8; 32]);
    let envelope = SignedRsiEvidenceEnvelope::sign(bundle, &ed_sk).unwrap();

    let policy = RsiVerificationPolicy::new(
        vec![ed_sk.verifying_key().to_bytes()],
        vec![nostr_pk],
        bounds,
    )
    .with_max_grad_norm(20_000);
    let verifier = CanonicalRsiVerifier::new(policy);

    let err = verifier.verify_envelope(&envelope).unwrap_err();
    assert!(matches!(
        err,
        RsiVerifierError::CanonicalEvidence(RsiEvidenceError::ConvergenceViolation {
            step: 1,
            ref reason,
        }) if reason == "grad_norm_exceeds_max"
    ));
}

#[test]
fn seam_rejects_invalid_bip340_signature() {
    let bounds = ConvergenceBounds::default();
    let (mut bundle, nostr_pk) =
        build_bundle_with_step([14u8; 32], bounds, 1_000_250, 0, 12_000, 4_000);
    // Corrupt the BIP-340 Schnorr signature while keeping envelope Ed25519 valid
    bundle.nostr_event.sig = "00".repeat(64);
    let ed_sk = SigningKey::from_bytes(&[24u8; 32]);
    let envelope = SignedRsiEvidenceEnvelope::sign(bundle, &ed_sk).unwrap();

    let policy = RsiVerificationPolicy::new(
        vec![ed_sk.verifying_key().to_bytes()],
        vec![nostr_pk],
        bounds,
    );
    let verifier = CanonicalRsiVerifier::new(policy);

    let err = verifier.verify_envelope(&envelope).unwrap_err();
    assert!(matches!(
        err,
        RsiVerifierError::CanonicalEvidence(RsiEvidenceError::UnsignedOrUnboundTelemetry(ref reason))
            if reason == "invalid_nostr_signature"
    ));
}

#[test]
fn seam_rejects_untrusted_nostr_pubkey_and_empty_allowlist() {
    let bounds = ConvergenceBounds::default();
    let (bundle, _rogue_nostr_pk) =
        build_bundle_with_step([15u8; 32], bounds, 1_000_250, 0, 12_000, 4_000);
    let (_, trusted_nostr_pk) =
        build_bundle_with_step([16u8; 32], bounds, 1_000_250, 0, 12_000, 4_000);
    let ed_sk = SigningKey::from_bytes(&[25u8; 32]);
    let envelope = SignedRsiEvidenceEnvelope::sign(bundle, &ed_sk).unwrap();

    let allowlist_policy = RsiVerificationPolicy::new(
        vec![ed_sk.verifying_key().to_bytes()],
        vec![trusted_nostr_pk],
        bounds,
    );
    let verifier = CanonicalRsiVerifier::new(allowlist_policy);
    let err = verifier.verify_envelope(&envelope).unwrap_err();
    assert!(matches!(
        err,
        RsiVerifierError::CanonicalEvidence(RsiEvidenceError::UnsignedOrUnboundTelemetry(ref reason))
            if reason == "untrusted_nostr_pubkey"
    ));

    let empty_nostr_policy =
        RsiVerificationPolicy::new(vec![ed_sk.verifying_key().to_bytes()], Vec::new(), bounds);
    let empty_verifier = CanonicalRsiVerifier::new(empty_nostr_policy);
    assert_eq!(
        empty_verifier.verify_envelope(&envelope).unwrap_err(),
        RsiVerifierError::EmptyTrustedNostrPubkeys
    );
}

#[test]
fn seam_rejects_unknown_or_legacy_schema_versions_fail_closed() {
    let bounds = ConvergenceBounds::default();
    let (mut bundle, nostr_pk) =
        build_bundle_with_step([17u8; 32], bounds, 1_000_250, 0, 12_000, 4_000);
    let ed_sk = SigningKey::from_bytes(&[27u8; 32]);
    let policy = RsiVerificationPolicy::new(
        vec![ed_sk.verifying_key().to_bytes()],
        vec![nostr_pk],
        bounds,
    );
    let verifier = CanonicalRsiVerifier::new(policy);

    // 1. Unknown envelope schema version
    let mut bad_envelope = SignedRsiEvidenceEnvelope::sign(bundle.clone(), &ed_sk).unwrap();
    bad_envelope.schema_version = "arkhe.rsi.evidence_envelope.legacy.v1".to_string();
    assert_eq!(
        verifier.verify_envelope(&bad_envelope).unwrap_err(),
        RsiVerifierError::UnsupportedEnvelopeSchemaVersion {
            expected: RSI_EVIDENCE_ENVELOPE_SCHEMA_VERSION.to_string(),
            actual: "arkhe.rsi.evidence_envelope.legacy.v1".to_string(),
        }
    );

    // 2. Unknown / legacy bundle schema version inside an otherwise validly signed envelope
    bundle.schema_version = "arkhe.rsi.step_delta.v1".to_string();
    let legacy_bundle_envelope = SignedRsiEvidenceEnvelope::sign(bundle.clone(), &ed_sk).unwrap();
    assert_eq!(
        verifier
            .verify_envelope(&legacy_bundle_envelope)
            .unwrap_err(),
        RsiVerifierError::UnsupportedBundleSchemaVersion {
            expected: RSI_STEP_DELTA_SCHEMA_VERSION.to_string(),
            actual: "arkhe.rsi.step_delta.v1".to_string(),
        }
    );
    assert_eq!(
        verifier.verify_bundle(&bundle).unwrap_err(),
        RsiVerifierError::UnsupportedBundleSchemaVersion {
            expected: RSI_STEP_DELTA_SCHEMA_VERSION.to_string(),
            actual: "arkhe.rsi.step_delta.v1".to_string(),
        }
    );
}

#[test]
fn seam_rejects_untrusted_or_tampered_ed25519_envelope() {
    let bounds = ConvergenceBounds::default();
    let (bundle, nostr_pk) =
        build_bundle_with_step([18u8; 32], bounds, 1_000_250, 0, 12_000, 4_000);
    let trusted_sk = SigningKey::from_bytes(&[28u8; 32]);
    let rogue_sk = SigningKey::from_bytes(&[29u8; 32]);

    let trusted_policy = RsiVerificationPolicy::new(
        vec![trusted_sk.verifying_key().to_bytes()],
        vec![nostr_pk.clone()],
        bounds,
    );
    let verifier = CanonicalRsiVerifier::new(trusted_policy);

    // 1. Empty trust roots fail closed
    let empty_roots_verifier = CanonicalRsiVerifier::new(RsiVerificationPolicy::for_bundles_only(
        vec![nostr_pk],
        bounds,
    ));
    let valid_env = SignedRsiEvidenceEnvelope::sign(bundle.clone(), &trusted_sk).unwrap();
    assert_eq!(
        empty_roots_verifier
            .verify_envelope(&valid_env)
            .unwrap_err(),
        RsiVerifierError::EmptyTrustRoots
    );

    // 2. Untrusted Ed25519 signer rejected
    let rogue_env = SignedRsiEvidenceEnvelope::sign(bundle, &rogue_sk).unwrap();
    assert!(matches!(
        verifier.verify_envelope(&rogue_env),
        Err(RsiVerifierError::UntrustedAttestationKey { .. })
    ));

    // 3. Tampered bundle after signing fails digest check
    let mut tampered_bundle_env = valid_env.clone();
    tampered_bundle_env.bundle.seed = 999;
    assert!(matches!(
        verifier.verify_envelope(&tampered_bundle_env),
        Err(RsiVerifierError::EnvelopeDigestMismatch { .. })
    ));

    // 4. Tampered Ed25519 signature fails strict signature check
    let mut tampered_sig_env = valid_env;
    tampered_sig_env.attestation.signature_hex = "aa".repeat(64);
    assert!(matches!(
        verifier.verify_envelope(&tampered_sig_env),
        Err(RsiVerifierError::InvalidAttestationSignature { .. })
    ));
}

#[test]
fn seam_routes_v2_and_v3_certified_envelopes_fail_closed() {
    use arkhe_rsi_verifier::{
        NeuralAbstractionCertificate, NeuralAgentEnvelopeE6, NeuralBoundsE6, NeuralFrobNorms,
        NeuralIbpSummary, RSI_EVIDENCE_ENVELOPE_CERTIFIED_SCHEMA_VERSION,
        RSI_NEURAL_ABSTRACTION_CERT_SCHEMA_VERSION,
    };

    let bounds = ConvergenceBounds::default();
    let (bundle, nostr_pk) =
        build_bundle_with_step([19u8; 32], bounds, 1_000_250, 0, 12_000, 4_000);
    let ed_sk = SigningKey::from_bytes(&[30u8; 32]);
    let policy = RsiVerificationPolicy::new(
        vec![ed_sk.verifying_key().to_bytes()],
        vec![nostr_pk],
        bounds,
    );
    let verifier = CanonicalRsiVerifier::new(policy);

    let mut cert = NeuralAbstractionCertificate {
        agent_envelope_e6: NeuralAgentEnvelopeE6 {
            capability_e6: 500_000,
            safety_e6: 950_000,
            utility_e6: 900_000,
        },
        bounds_e6: NeuralBoundsE6 {
            ibp_radius_e6: 50_000,
            lipschitz_e6: 2_000_000,
            meta_drift_e6: 100_000,
            spec_b_e6: 1_200_000,
            spec_w1_e6: 1_000_000,
            spec_w2_e6: 1_500_000,
        },
        certificate_digest: String::new(),
        checkpoint_blake3: "ab".repeat(32),
        dim: 16,
        frob_norms: NeuralFrobNorms {
            b: 1.25,
            w1: 1.5,
            w2: 1.75,
        },
        ibp_summary: NeuralIbpSummary {
            ibp_inscribed_box_max_radius: 0.00001,
            ibp_max_radius: 0.05,
            ibp_mean_radius: 0.025,
            layer1_max_half_width: 0.03,
            output_lower_min: -0.4,
            output_upper_max: 0.4,
        },
        input_radius_e6: 50_000,
        mode: "sharp".into(),
        schema_version: RSI_NEURAL_ABSTRACTION_CERT_SCHEMA_VERSION.into(),
        script_version: "RSI-v3.3".into(),
    };
    cert.certificate_digest = cert.compute_digest().unwrap().to_hex();

    // 1. Valid v3 certified envelope accepted
    let v3_env =
        SignedRsiEvidenceEnvelope::sign_certified(bundle.clone(), cert.clone(), &ed_sk).unwrap();
    assert_eq!(
        v3_env.schema_version,
        RSI_EVIDENCE_ENVELOPE_CERTIFIED_SCHEMA_VERSION
    );
    assert!(verifier.verify_envelope(&v3_env).is_ok());

    // 2. v2 envelope with certificate fails closed
    let mut v2_with_cert = SignedRsiEvidenceEnvelope::sign(bundle, &ed_sk).unwrap();
    v2_with_cert.neural_abstraction_certificate = Some(cert.clone());
    assert_eq!(
        verifier.verify_envelope(&v2_with_cert).unwrap_err(),
        RsiVerifierError::UnexpectedNeuralCertificateInV2
    );

    // 3. v3 envelope without certificate fails closed
    let mut v3_without_cert = v3_env.clone();
    v3_without_cert.neural_abstraction_certificate = None;
    assert_eq!(
        verifier.verify_envelope(&v3_without_cert).unwrap_err(),
        RsiVerifierError::MissingNeuralCertificateInV3
    );

    // 4. Re-signed v3 envelope with forged certificate_digest fails closed
    let mut forged_cert = cert.clone();
    forged_cert.certificate_digest = "00".repeat(32);
    let mut forged_env = v3_env.clone();
    forged_env.neural_abstraction_certificate = Some(forged_cert.clone());
    let forged_digest =
        SignedRsiEvidenceEnvelope::compute_certified_digest(&forged_env.bundle, &forged_cert)
            .unwrap();
    forged_env.envelope_digest = forged_digest.to_hex();
    use ed25519_dalek::Signer;
    forged_env.attestation.signature_hex =
        hex::encode(ed_sk.sign(forged_digest.as_bytes()).to_bytes());
    assert!(matches!(
        verifier.verify_envelope(&forged_env),
        Err(RsiVerifierError::NeuralCertificateDigestMismatch { .. })
    ));

    // 5. Neural certificate violating safety floor fails closed
    let mut unsafe_cert = cert;
    unsafe_cert.agent_envelope_e6.safety_e6 = 500_000;
    unsafe_cert.certificate_digest = unsafe_cert.compute_digest().unwrap().to_hex();
    assert!(matches!(
        unsafe_cert.validate(),
        Err(RsiVerifierError::InvalidNeuralCertificate { ref reason })
            if reason == "cert_envelope_violation"
    ));

    // 6. Unknown field in NeuralAbstractionCertificate rejected by deny_unknown_fields
    let mut cert_val =
        serde_json::to_value(v3_env.neural_abstraction_certificate.unwrap()).unwrap();
    cert_val
        .as_object_mut()
        .unwrap()
        .insert("unexpected_field".into(), serde_json::json!(true));
    assert!(serde_json::from_value::<NeuralAbstractionCertificate>(cert_val).is_err());
}

#[test]
fn seam_rejects_candidate_selection_regressing_below_baseline() {
    let bounds = ConvergenceBounds::default();
    let (baseline_bundle, nostr_pk) =
        build_bundle_with_step([31u8; 32], bounds, 1_000_250, 0, 12_000, 4_000);
    let (cand_bundle_1, _) =
        build_bundle_with_step([31u8; 32], bounds, 1_000_200, 0, 11_500, 4_000);
    let (cand_bundle_2, _) =
        build_bundle_with_step([31u8; 32], bounds, 1_000_150, 0, 11_000, 4_000);

    let ed_sk = SigningKey::from_bytes(&[41u8; 32]);
    let baseline_env = SignedRsiEvidenceEnvelope::sign(baseline_bundle, &ed_sk).unwrap();
    let cand_env_1 = SignedRsiEvidenceEnvelope::sign(cand_bundle_1, &ed_sk).unwrap();
    let cand_env_2 = SignedRsiEvidenceEnvelope::sign(cand_bundle_2, &ed_sk).unwrap();

    let policy = RsiVerificationPolicy::new(
        vec![ed_sk.verifying_key().to_bytes()],
        vec![nostr_pk],
        bounds,
    );
    let verifier = CanonicalRsiVerifier::new(policy);
    let guard = SelectionRegressionGuard::new(&verifier);

    let baseline = HarnessSelectionCandidate {
        candidate_id: "baseline-v1",
        metrics: SelectionDeterministicMetrics {
            convergence_score_bps: 9_400,
            brier_score_ppm: 18_000,
        },
        envelope: &baseline_env,
    };

    // 1. Seleção paralela: todos os envelopes são válidos, mas até o melhor candidato regride em convergence_score_bps.
    let parallel_candidates = [
        HarnessSelectionCandidate {
            candidate_id: "parallel-cand-low",
            metrics: SelectionDeterministicMetrics {
                convergence_score_bps: 9_050,
                brier_score_ppm: 16_000,
            },
            envelope: &cand_env_1,
        },
        HarnessSelectionCandidate {
            candidate_id: "parallel-cand-best-but-regressed",
            metrics: SelectionDeterministicMetrics {
                convergence_score_bps: 9_350,
                brier_score_ppm: 15_000,
            },
            envelope: &cand_env_2,
        },
    ];
    let parallel_err = guard
        .select_parallel(&baseline, &parallel_candidates)
        .expect_err("seleção paralela cujo melhor candidato fica abaixo da baseline deve falhar");
    assert_eq!(
        parallel_err.reason_code(),
        "selection_regression_below_baseline"
    );
    assert!(matches!(
        parallel_err,
        RsiVerifierError::SelectionRegressionBelowBaseline {
            mode: HarnessSelectionMode::Parallel,
            ..
        }
    ));

    // 2. Seleção sequencial: propagação de restrições eleva brier_score_ppm na etapa 2 acima da baseline.
    let sequential_chain = [
        HarnessSelectionCandidate {
            candidate_id: "seq-step-1-ok",
            metrics: SelectionDeterministicMetrics {
                convergence_score_bps: 9_500,
                brier_score_ppm: 17_000,
            },
            envelope: &cand_env_1,
        },
        HarnessSelectionCandidate {
            candidate_id: "seq-step-2-brier-regressed",
            metrics: SelectionDeterministicMetrics {
                convergence_score_bps: 9_650,
                brier_score_ppm: 19_500,
            },
            envelope: &cand_env_2,
        },
    ];
    let sequential_err = guard
        .select_sequential(&baseline, &sequential_chain)
        .expect_err("seleção sequencial com regressão de brier_score_ppm deve falhar");
    assert_eq!(
        sequential_err.reason_code(),
        "selection_regression_below_baseline"
    );
    assert!(matches!(
        sequential_err,
        RsiVerifierError::SelectionRegressionBelowBaseline {
            mode: HarnessSelectionMode::Sequential,
            ..
        }
    ));

    // 3. Candidato superior à baseline com envelope corrompido deve falhar fechado nas invariantes de envelope.
    let mut tampered_env = cand_env_2.clone();
    tampered_env.bundle.seed = 9_999;
    let tampered_candidate = HarnessSelectionCandidate {
        candidate_id: "tampered-high-score",
        metrics: SelectionDeterministicMetrics {
            convergence_score_bps: 9_900,
            brier_score_ppm: 10_000,
        },
        envelope: &tampered_env,
    };
    assert!(matches!(
        guard.select_parallel(&baseline, &[tampered_candidate]),
        Err(RsiVerifierError::EnvelopeDigestMismatch { .. })
    ));

    // 4. Candidato válido sem regressão em seleção paralela é aprovado com veredito tipado.
    let winner = HarnessSelectionCandidate {
        candidate_id: "parallel-winner",
        metrics: SelectionDeterministicMetrics {
            convergence_score_bps: 9_600,
            brier_score_ppm: 14_000,
        },
        envelope: &cand_env_2,
    };
    let verdict = guard
        .select_parallel(&baseline, &[parallel_candidates[0].clone(), winner])
        .expect("candidato válido sem regressão deve emitir HarnessSelectionVerdict");
    assert_eq!(verdict.mode, HarnessSelectionMode::Parallel);
    assert_eq!(verdict.evaluated_candidates, 2);
    assert_eq!(verdict.selected_candidate_id, "parallel-winner");
    assert_eq!(verdict.convergence_delta_bps, 200);
    assert_eq!(verdict.brier_improvement_ppm, 4_000);
}
