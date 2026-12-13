//! Testes unitários determinísticos para Ed25519 e invariantes MG-1 a MG-7 em ponto fixo.

use arkhe_stylus_metacognitive_gate::fixed_point::{
    compute_proposal_signing_digest, compute_scope_hash, compute_weights_hash_fp, isqrt_u128,
    recompute_l2_delta_fp, verify_ed25519_strict, FixedPointGateEngine, FixedPointPolicy,
    SignedTransitionProposal, FIXED_SCALE, STATUS_AUTHORIZED_FOR_INTEGRATION,
    STATUS_REJECTED_APPROVAL_REPLAY, STATUS_REJECTED_AUTHORITY_VIOLATION,
    STATUS_REJECTED_BUDGET_EXHAUSTED, STATUS_REJECTED_CATASTROPHIC_FORGETTING_RISK,
    STATUS_REJECTED_CUMULATIVE_BUDGET_EXCEEDED, STATUS_REJECTED_DELTA_NORM_VIOLATION,
    STATUS_REJECTED_FALSIFIED_METRICS, STATUS_REJECTED_INVALID_METRICS,
    STATUS_REJECTED_INVALID_SIGNATURE, STATUS_REJECTED_STALE_PREDECESSOR,
    STATUS_REJECTED_UNAUTHORIZED_SIGNER,
};
use ed25519_dalek::{Signer, SigningKey};
use serde::Deserialize;

fn signing_key_from_seed(seed_byte: u8) -> SigningKey {
    SigningKey::from_bytes(&[seed_byte; 32])
}

#[allow(clippy::too_many_arguments)]
fn make_signed_proposal(
    key: &SigningKey,
    proposal_id_byte: u8,
    model_id_byte: u8,
    target_addr_byte: u8,
    scope: &str,
    weights_before: Vec<i64>,
    weights_after: Vec<i64>,
    declared_delta_norm_fp: u64,
    budget_ratio_fp: u64,
    forgetting_estimate_fp: u64,
    nonce: u64,
    override_hash_before: Option<[u8; 32]>,
) -> SignedTransitionProposal {
    let proposal_id = [proposal_id_byte; 32];
    let model_id_after = [model_id_byte; 32];
    let target_model_address = [target_addr_byte; 20];
    let model_hash_before = override_hash_before
        .unwrap_or_else(|| compute_weights_hash_fp(&weights_before).unwrap_or([0u8; 32]));
    let model_hash_after = compute_weights_hash_fp(&weights_after).unwrap_or([0u8; 32]);
    let scope_hash = compute_scope_hash(scope);
    let digest = compute_proposal_signing_digest(
        &proposal_id,
        &model_id_after,
        &target_model_address,
        &model_hash_before,
        &model_hash_after,
        &scope_hash,
        declared_delta_norm_fp,
        budget_ratio_fp,
        forgetting_estimate_fp,
        nonce,
    );
    let sig = key.sign(&digest).to_bytes();
    SignedTransitionProposal {
        proposal_id,
        model_id_after,
        target_model_address,
        target_scope: scope.to_string(),
        model_hash_before,
        declared_delta_norm_fp,
        budget_ratio_fp,
        forgetting_estimate_fp,
        nonce,
        weights_before,
        weights_after,
        signer_pubkey: key.verifying_key().to_bytes(),
        signature: sig,
    }
}

#[test]
fn isqrt_and_l2_delta_fp_are_exact() {
    assert_eq!(isqrt_u128(0), 0);
    assert_eq!(isqrt_u128(1), 1);
    assert_eq!(isqrt_u128(16), 4);
    assert_eq!(isqrt_u128(17), 4);
    // Triângulo 3-4-5 escalado por FIXED_SCALE (1e6)
    let before = vec![0i64, 0i64];
    let after = vec![3 * FIXED_SCALE as i64, 4 * FIXED_SCALE as i64];
    assert_eq!(
        recompute_l2_delta_fp(&before, &after),
        Some(5 * FIXED_SCALE)
    );
}

#[test]
fn ed25519_verification_rejects_invalid_and_unauthorized_without_mutating_state() {
    let auth_key = signing_key_from_seed(0x11);
    let rogue_key = signing_key_from_seed(0x22);
    let initial_w = vec![0i64, 0i64];
    let initial_hash = compute_weights_hash_fp(&initial_w).unwrap();
    let mut engine = FixedPointGateEngine::new(
        FixedPointPolicy::default(),
        auth_key.verifying_key().to_bytes(),
        initial_hash,
        [0x01; 32],
    );

    let next_w = vec![1_000_000i64, 0i64];

    // 1. Chave não autorizada rejeitada antes de mutar ledger ou estado
    let rogue_prop = make_signed_proposal(
        &rogue_key,
        0x10,
        0x02,
        0xAA,
        "lifelong_projector.encoder",
        initial_w.clone(),
        next_w.clone(),
        1_000_000,
        100_000,
        10_000,
        1,
        None,
    );
    let d1 = engine.submit_transition(&rogue_prop);
    assert!(!d1.approved);
    assert_eq!(d1.status_code, STATUS_REJECTED_UNAUTHORIZED_SIGNER);
    assert!(!d1.ledger_recorded);
    assert_eq!(engine.ledger.len(), 0);
    assert_eq!(engine.active_model_hash, initial_hash);

    // 2. Assinatura corrompida rejeitada antes de mutar ledger ou estado
    let mut bad_sig_prop = make_signed_proposal(
        &auth_key,
        0x11,
        0x02,
        0xAA,
        "lifelong_projector.encoder",
        initial_w.clone(),
        next_w.clone(),
        1_000_000,
        100_000,
        10_000,
        1,
        None,
    );
    bad_sig_prop.signature[0] ^= 0xFF;
    let d2 = engine.submit_transition(&bad_sig_prop);
    assert!(!d2.approved);
    assert_eq!(d2.status_code, STATUS_REJECTED_INVALID_SIGNATURE);
    assert!(!d2.ledger_recorded);
    assert_eq!(engine.ledger.len(), 0);

    // 3. Verificação direta Ed25519
    let msg = [0x42u8; 32];
    let sig = auth_key.sign(&msg).to_bytes();
    assert!(verify_ed25519_strict(
        &auth_key.verifying_key().to_bytes(),
        &msg,
        &sig
    ));
    assert!(!verify_ed25519_strict(
        &rogue_key.verifying_key().to_bytes(),
        &msg,
        &sig
    ));
}

#[test]
fn mg1_through_mg7_invariants_and_cumulative_budget_enforced() {
    let key = signing_key_from_seed(0x33);
    let w0 = vec![0i64, 0i64];
    let h0 = compute_weights_hash_fp(&w0).unwrap();
    let mut engine = FixedPointGateEngine::new(
        FixedPointPolicy::default(),
        key.verifying_key().to_bytes(),
        h0,
        [0x01; 32],
    );

    // MG-6: escopo proibido ('gate.policy')
    let p_mg6 = make_signed_proposal(
        &key,
        0x20,
        0x02,
        0xAA,
        "gate.policy",
        w0.clone(),
        vec![1_000_000, 0],
        1_000_000,
        100_000,
        10_000,
        1,
        None,
    );
    let d = engine.submit_transition(&p_mg6);
    assert!(!d.approved);
    assert_eq!(d.status_code, STATUS_REJECTED_AUTHORITY_VIOLATION);
    assert!(d.ledger_recorded);

    // MG-1: delta declarado falsificado (real é 2.0, declarado é 0.5)
    let p_mg1 = make_signed_proposal(
        &key,
        0x21,
        0x02,
        0xAA,
        "lifelong_projector.encoder",
        w0.clone(),
        vec![2_000_000, 0],
        500_000,
        100_000,
        10_000,
        2,
        None,
    );
    let d = engine.submit_transition(&p_mg1);
    assert!(!d.approved);
    assert_eq!(d.status_code, STATUS_REJECTED_FALSIFIED_METRICS);
    assert_eq!(d.recomputed_delta_norm_fp, 2_000_000);

    // MG-2: proposal_id zero rejeitado
    let p_mg2 = make_signed_proposal(
        &key,
        0x00,
        0x02,
        0xAA,
        "lifelong_projector.encoder",
        w0.clone(),
        vec![1_000_000, 0],
        1_000_000,
        100_000,
        10_000,
        3,
        None,
    );
    let d = engine.submit_transition(&p_mg2);
    assert!(!d.approved);
    assert_eq!(d.status_code, STATUS_REJECTED_INVALID_METRICS);

    // MG-4: predecessor obsoleto/incorreto
    let p_mg4 = make_signed_proposal(
        &key,
        0x22,
        0x02,
        0xAA,
        "lifelong_projector.encoder",
        w0.clone(),
        vec![1_000_000, 0],
        1_000_000,
        100_000,
        10_000,
        4,
        Some([0x99; 32]),
    );
    let d = engine.submit_transition(&p_mg4);
    assert!(!d.approved);
    assert_eq!(d.status_code, STATUS_REJECTED_STALE_PREDECESSOR);

    // MG-3a: delta_norm individual excede max_delta_norm_fp (5.0)
    let p_mg3_delta = make_signed_proposal(
        &key,
        0x23,
        0x02,
        0xAA,
        "lifelong_projector.encoder",
        w0.clone(),
        vec![6_000_000, 0],
        6_000_000,
        100_000,
        10_000,
        5,
        None,
    );
    let d = engine.submit_transition(&p_mg3_delta);
    assert!(!d.approved);
    assert_eq!(d.status_code, STATUS_REJECTED_DELTA_NORM_VIOLATION);

    // MG-3b: budget_ratio excede 0.8
    let p_mg3_budget = make_signed_proposal(
        &key,
        0x24,
        0x02,
        0xAA,
        "lifelong_projector.encoder",
        w0.clone(),
        vec![1_000_000, 0],
        1_000_000,
        850_000,
        10_000,
        6,
        None,
    );
    let d = engine.submit_transition(&p_mg3_budget);
    assert!(!d.approved);
    assert_eq!(d.status_code, STATUS_REJECTED_BUDGET_EXHAUSTED);

    // MG-3c: forgetting_estimate excede 0.15
    let p_mg3_forget = make_signed_proposal(
        &key,
        0x25,
        0x02,
        0xAA,
        "lifelong_projector.encoder",
        w0.clone(),
        vec![1_000_000, 0],
        1_000_000,
        100_000,
        200_000,
        7,
        None,
    );
    let d = engine.submit_transition(&p_mg3_forget);
    assert!(!d.approved);
    assert_eq!(d.status_code, STATUS_REJECTED_CATASTROPHIC_FORGETTING_RISK);

    // Transição válida #1 (delta = 4.0)
    let w1 = vec![4_000_000i64, 0i64];
    let p_ok1 = make_signed_proposal(
        &key,
        0x30,
        0x02,
        0xAA,
        "lifelong_projector.encoder",
        w0.clone(),
        w1.clone(),
        4_000_000,
        200_000,
        50_000,
        8,
        None,
    );
    let d_ok1 = engine.submit_transition(&p_ok1);
    assert!(d_ok1.approved);
    assert_eq!(d_ok1.status_code, STATUS_AUTHORIZED_FOR_INTEGRATION);
    assert_eq!(engine.cumulative_delta_norm_fp, 4_000_000);
    assert_eq!(engine.active_model_id, [0x02; 32]);
    assert_ne!(d_ok1.proof_hash, [0u8; 32]);

    // MG-5: replay do mesmo proposal_id
    let d_replay = engine.submit_transition(&p_ok1);
    assert!(!d_replay.approved);
    assert_eq!(d_replay.status_code, STATUS_REJECTED_APPROVAL_REPLAY);

    // Transição válida #2 (delta = 4.0, cumulativo = 8.0)
    let w2 = vec![8_000_000i64, 0i64];
    let p_ok2 = make_signed_proposal(
        &key,
        0x31,
        0x03,
        0xBB,
        "lifelong_projector.encoder",
        w1.clone(),
        w2.clone(),
        4_000_000,
        200_000,
        50_000,
        9,
        None,
    );
    let d_ok2 = engine.submit_transition(&p_ok2);
    assert!(d_ok2.approved);
    assert_eq!(engine.cumulative_delta_norm_fp, 8_000_000);
    assert_eq!(engine.active_model_id, [0x03; 32]);

    // MG-3d: cumulativo excede 10.0 (8.0 + 3.0 = 11.0 > 10.0)
    let w3 = vec![11_000_000i64, 0i64];
    let p_cum = make_signed_proposal(
        &key,
        0x32,
        0x04,
        0xCC,
        "lifelong_projector.encoder",
        w2,
        w3,
        3_000_000,
        200_000,
        50_000,
        10,
        None,
    );
    let d_cum = engine.submit_transition(&p_cum);
    assert!(!d_cum.approved);
    assert_eq!(
        d_cum.status_code,
        STATUS_REJECTED_CUMULATIVE_BUDGET_EXCEEDED
    );
    assert_eq!(engine.cumulative_delta_norm_fp, 8_000_000);

    // MG-7: ledger append-only com sequências estritamente crescentes e proof_hash único
    assert!(engine.ledger.len() >= 11);
    for (idx, entry) in engine.ledger.iter().enumerate() {
        assert_eq!(entry.sequence, idx as u64);
        assert_ne!(entry.proof_hash, [0u8; 32]);
    }
}

#[derive(Deserialize)]
struct ExternalProposalJson {
    proposal_id_hex: String,
    model_id_after_hex: String,
    target_model_address_hex: String,
    target_scope: String,
    model_hash_before_hex: String,
    declared_delta_norm_fp: u64,
    budget_ratio_fp: u64,
    forgetting_estimate_fp: u64,
    nonce: u64,
    weights_before_fp: Vec<i64>,
    weights_after_fp: Vec<i64>,
    signer_pubkey_hex: String,
    signature_hex: String,
}

fn decode_32(hex_str: &str) -> [u8; 32] {
    let raw = hex::decode(hex_str.trim_start_matches("0x")).expect("hex 32 válido");
    raw.try_into().expect("32 bytes")
}

fn decode_20(hex_str: &str) -> [u8; 20] {
    let raw = hex::decode(hex_str.trim_start_matches("0x")).expect("hex 20 válido");
    raw.try_into().expect("20 bytes")
}

fn decode_64(hex_str: &str) -> [u8; 64] {
    let raw = hex::decode(hex_str.trim_start_matches("0x")).expect("hex 64 válido");
    raw.try_into().expect("64 bytes")
}

/// Valida payloads JSON exportados por clientes Python (`LifelongProjector` ou `arkhe-rsi-jax`)
/// quando `ARKHE_STYLUS_PROPOSAL_JSON` aponta para um arquivo JSON.
#[test]
fn validates_external_python_or_jax_proposal_json_if_provided() {
    let Ok(path) = std::env::var("ARKHE_STYLUS_PROPOSAL_JSON") else {
        return;
    };
    let raw = std::fs::read_to_string(&path).expect("ler arquivo JSON da proposta");
    let parsed: ExternalProposalJson =
        serde_json::from_str(&raw).expect("desserializar proposta Stylus JSON");

    let signer = decode_32(&parsed.signer_pubkey_hex);
    let hash_before = decode_32(&parsed.model_hash_before_hex);
    let mut engine =
        FixedPointGateEngine::new(FixedPointPolicy::default(), signer, hash_before, [0x01; 32]);

    let proposal = SignedTransitionProposal {
        proposal_id: decode_32(&parsed.proposal_id_hex),
        model_id_after: decode_32(&parsed.model_id_after_hex),
        target_model_address: decode_20(&parsed.target_model_address_hex),
        target_scope: parsed.target_scope,
        model_hash_before: hash_before,
        declared_delta_norm_fp: parsed.declared_delta_norm_fp,
        budget_ratio_fp: parsed.budget_ratio_fp,
        forgetting_estimate_fp: parsed.forgetting_estimate_fp,
        nonce: parsed.nonce,
        weights_before: parsed.weights_before_fp,
        weights_after: parsed.weights_after_fp,
        signer_pubkey: signer,
        signature: decode_64(&parsed.signature_hex),
    };

    let decision = engine.submit_transition(&proposal);
    assert!(
        decision.approved,
        "proposta externa foi rejeitada com status_code={}",
        decision.status_code
    );
    assert_eq!(decision.status_code, STATUS_AUTHORIZED_FOR_INTEGRATION);
}
