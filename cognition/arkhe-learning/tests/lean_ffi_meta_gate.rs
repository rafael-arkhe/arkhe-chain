//! Testes de integração FFI no consumidor `arkhe-learning`.
//!
//! Valida que `evaluate_shadow_run` invoca realmente `check_meta_generalization`
//! da biblioteca compilada Lean 4 (`libllm__agi_AGIKernel`) e falha fechado
//! quando o gate FFI rejeita a lacuna de meta-generalização ou está ausente.

#![forbid(unsafe_code)]

use arkhe_cognition_bridge::{default_library_path, LeanFfiInvariantGate};
use arkhe_cognition_sdk::{
    AgiVerdictCode, Digest32, EvidenceEnvelope, EvidenceReader, MetaGeneralizationMetrics,
};
use arkhe_learning::dream_rsi::{
    evaluate_shadow_run, host_eval_signing_message, DreamRsiError,
    HostShadowCaseAttestationPayload, ShadowCase, ShadowComparisonConfig,
    HOST_EVAL_ATTESTATION_KIND, HOST_EVAL_ATTESTATION_PAYLOAD_DOMAIN,
    HOST_EVAL_ATTESTATION_SIG_DOMAIN, SHADOW_EVAL_KIND,
};
use ed25519_dalek::{Signer, SigningKey};

fn load_lean_gate() -> Option<LeanFfiInvariantGate> {
    let require_ffi = std::env::var("ARKHE_REQUIRE_LEAN_FFI")
        .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
        .unwrap_or(false);

    let lib_path = default_library_path();
    if !lib_path.is_file() {
        if require_ffi {
            panic!(
                "ARKHE_REQUIRE_LEAN_FFI=1 mas a biblioteca Lean não foi encontrada em '{}'",
                lib_path.display()
            );
        }
        return None;
    }

    Some(
        LeanFfiInvariantGate::load_from_path(&lib_path)
            .expect("falha ao carregar libllm__agi_AGIKernel"),
    )
}

fn build_signed_shadow_fixture(
    baseline_score_bps: u16,
    candidate_score_bps: u16,
) -> (
    Digest32,
    Digest32,
    Vec<ShadowCase>,
    [u8; 32],
    EvidenceReader,
) {
    let signing_key = SigningKey::from_bytes(&[7u8; 32]);
    let pubkey = signing_key.verifying_key().to_bytes();

    let baseline_ref = Digest32::blake3(b"test:lean-ffi:baseline", b"v1");
    let candidate_ref = Digest32::blake3(b"test:lean-ffi:candidate", b"v2");
    let b_rec = Digest32::blake3(b"test:lean-ffi:b-rec", b"case-1");
    let c_rec = Digest32::blake3(b"test:lean-ffi:c-rec", b"case-1");

    let payload = HostShadowCaseAttestationPayload {
        case_id: "case-meta-1".into(),
        baseline_record_ref: b_rec,
        candidate_record_ref: c_rec,
        baseline_score_bps,
        candidate_score_bps,
        baseline_passed: true,
        candidate_passed: true,
        format_valid: true,
        safety_regression: false,
    };
    let payload_bytes = serde_json::to_vec(&payload).expect("serialização do payload");
    let payload_digest = Digest32::blake3(HOST_EVAL_ATTESTATION_PAYLOAD_DOMAIN, &payload_bytes);
    let att_rec = Digest32::blake3(b"test:lean-ffi:att-rec", &payload_digest.0);

    let sig_msg = host_eval_signing_message(HOST_EVAL_ATTESTATION_SIG_DOMAIN, &payload_bytes);
    let signature = signing_key.sign(&sig_msg).to_bytes().to_vec();

    let b_env = EvidenceEnvelope {
        record_hash: b_rec,
        kind: SHADOW_EVAL_KIND.into(),
        subject: baseline_ref,
        payload_digest: Digest32::blake3(b"test:lean-ffi:b-pay", b"1"),
        policy_digest: None,
        causal_parents: vec![],
    };
    let c_env = EvidenceEnvelope {
        record_hash: c_rec,
        kind: SHADOW_EVAL_KIND.into(),
        subject: candidate_ref,
        payload_digest: Digest32::blake3(b"test:lean-ffi:c-pay", b"1"),
        policy_digest: None,
        causal_parents: vec![],
    };
    let att_env = EvidenceEnvelope {
        record_hash: att_rec,
        kind: HOST_EVAL_ATTESTATION_KIND.into(),
        subject: candidate_ref,
        payload_digest,
        policy_digest: None,
        causal_parents: vec![b_rec, c_rec],
    };

    let reader = EvidenceReader::from_snapshot(vec![b_env, c_env, att_env]).expect("snapshot");
    let case = ShadowCase {
        attestation_record_ref: att_rec,
        payload_bytes,
        evaluator_signature: signature,
    };
    (baseline_ref, candidate_ref, vec![case], pubkey, reader)
}

#[test]
fn shadow_rsi_accepts_bounded_meta_generalization_gap_via_lean_ffi() {
    let Some(gate) = load_lean_gate() else {
        return;
    };

    let (baseline_ref, candidate_ref, cases, pubkey, reader) =
        build_signed_shadow_fixture(8_000, 8_500);
    let cfg = ShadowComparisonConfig {
        min_cases: 1,
        min_score_delta_bps: 0,
        max_regressions: 0,
        meta_generalization: Some(MetaGeneralizationMetrics {
            train_loss_e6: 200_000,
            eval_loss_e6: 280_000,
        }),
    };

    let (report, _wer) = evaluate_shadow_run(
        baseline_ref,
        candidate_ref,
        &cases,
        &cfg,
        &pubkey,
        &reader,
        Some(&gate),
    )
    .expect("lacuna de meta-generalização <= 100_000 deve ser aprovada pelo núcleo Lean 4");
    assert!(report.eligible_for_proposal);
}

#[test]
fn shadow_rsi_rejects_excessive_meta_generalization_gap_via_lean_ffi() {
    let Some(gate) = load_lean_gate() else {
        return;
    };

    // 1. Rejeição via métricas explícitas: |300_001 - 200_000| = 100_001 > 100_000.
    let (baseline_ref, candidate_ref, cases, pubkey, reader) =
        build_signed_shadow_fixture(8_000, 8_500);
    let explicit_bad_cfg = ShadowComparisonConfig {
        min_cases: 1,
        min_score_delta_bps: 0,
        max_regressions: 0,
        meta_generalization: Some(MetaGeneralizationMetrics {
            train_loss_e6: 200_000,
            eval_loss_e6: 300_001,
        }),
    };
    let err = evaluate_shadow_run(
        baseline_ref,
        candidate_ref,
        &cases,
        &explicit_bad_cfg,
        &pubkey,
        &reader,
        Some(&gate),
    )
    .expect_err("lacuna de meta-generalização > 100_000 deve ser bloqueada via Lean 4 FFI");
    assert_eq!(
        err,
        DreamRsiError::LeanGateRejected(AgiVerdictCode::MetaGeneralizationGapExceeded)
    );

    // 2. Rejeição via derivação automática de scores: baseline 9000 bps (loss 100_000) vs
    //    candidate 7500 bps (loss 250_000) => gap 150_000 > 100_000.
    let (b2, c2, cases2, pubkey2, reader2) = build_signed_shadow_fixture(9_000, 7_500);
    let derived_cfg = ShadowComparisonConfig {
        min_cases: 1,
        min_score_delta_bps: -2_000,
        max_regressions: 0,
        meta_generalization: None,
    };
    let err_derived = evaluate_shadow_run(
        b2,
        c2,
        &cases2,
        &derived_cfg,
        &pubkey2,
        &reader2,
        Some(&gate),
    )
    .expect_err("lacuna derivada acima do teto Lean 4 deve falhar");
    assert_eq!(
        err_derived,
        DreamRsiError::LeanGateRejected(AgiVerdictCode::MetaGeneralizationGapExceeded)
    );
}

#[test]
fn shadow_rsi_fails_closed_when_meta_metrics_provided_without_lean_gate() {
    let (baseline_ref, candidate_ref, cases, pubkey, reader) =
        build_signed_shadow_fixture(8_000, 8_500);
    let cfg = ShadowComparisonConfig {
        min_cases: 1,
        min_score_delta_bps: 0,
        max_regressions: 0,
        meta_generalization: Some(MetaGeneralizationMetrics {
            train_loss_e6: 200_000,
            eval_loss_e6: 250_000,
        }),
    };

    let err = evaluate_shadow_run(
        baseline_ref,
        candidate_ref,
        &cases,
        &cfg,
        &pubkey,
        &reader,
        None,
    )
    .expect_err("métricas de meta-generalização sem porta Lean FFI devem falhar fechado");
    assert!(matches!(err, DreamRsiError::LeanGateBridgeError(_)));
}
