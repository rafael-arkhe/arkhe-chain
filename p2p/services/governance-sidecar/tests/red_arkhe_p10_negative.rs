//! Suíte de testes negativos fail-first **P10 `EP-QUORUM`** (`T-R-04`, `T-R-05`, `T-R-06`,
//! `T-R-22`, `T-R-23`, `T-R-24`) e integração com `GovernanceEngine` (`quorum.rs`) e consumidor
//! `Warden W1` / `CapabilityBroker`.

use arkhe_crypto::{GatewayTrustPolicy, GatewayTrustRoot, MlDsa65KeyPair};
use ed25519_dalek::{Signer, SigningKey};
use governance_sidecar::{
    canonical_payload_bytes, sign_ep_quorum_approval, verify_canonical_jcs_wire_bytes,
    ApprovalWindow, AuditEventType, CanonicalEpQuorumVerifier, DeviceBoundSigner, EpQuorumApproval,
    EpQuorumError, EpQuorumGrant, EpQuorumPayload, EpQuorumVerifier, FullChainLeashHop,
    FullChainLeashProof, GovernanceConfig, GovernanceEngine, GovernanceError, LeashFullChainProof,
    OffensiveTier, OrderedApprovalPolicy, RiskTier, WardenW1CapabilityBrokerGate,
    ZombieBoundMetadata, ZombieBoundParams, EP_QUORUM_DOMAIN, LEASH_GENESIS_PREV_DIGEST_HEX,
    MAX_GRANT_DURATION_SECS, MAX_ZOMBIE_BOUND_TTL_SECS, MAX_ZOMBIE_PROCESSES_CAP,
    MIN_GRANT_DURATION_SECS,
};
use serde_json::json;
use std::collections::HashMap;

const BASE_NOW: u64 = 1_800_000_000;

fn signing_key(seed: u64) -> SigningKey {
    let mut bytes = [0u8; 32];
    bytes[..8].copy_from_slice(&seed.to_le_bytes());
    SigningKey::from_bytes(&bytes)
}

fn make_signer(
    signer_id: &str,
    role: &str,
    key: &SigningKey,
    device_attestation_id: &str,
    device_bound: bool,
) -> DeviceBoundSigner {
    DeviceBoundSigner {
        signer_id: signer_id.to_string(),
        role: role.to_string(),
        public_key: hex::encode(key.verifying_key().to_bytes()),
        device_attestation_id: device_attestation_id.to_string(),
        device_bound,
    }
}

fn make_payload(
    risk_tier: RiskTier,
    expires_at_unix: Option<u64>,
    approval_window: ApprovalWindow,
    ordered_policy: OrderedApprovalPolicy,
) -> EpQuorumPayload {
    EpQuorumPayload {
        grant_id: "grant-p10-001".to_string(),
        action_id: "capability.warden_w1.rotate_keys".to_string(),
        target_resource: "cluster/prod/warden-w1".to_string(),
        risk_tier,
        issued_at_unix: BASE_NOW,
        expires_at_unix,
        approval_window,
        ordered_policy,
        leash_full_chain: None,
        zombie_bound: None,
        metadata: json!({
            "zeta": 2,
            "alpha": "ok",
            "nested": { "b": true, "a": 1 }
        }),
    }
}

fn build_verifier_with_three_signers() -> (
    CanonicalEpQuorumVerifier,
    [(DeviceBoundSigner, SigningKey); 3],
) {
    let k1 = signing_key(101);
    let k2 = signing_key(102);
    let k3 = signing_key(103);

    let s1 = make_signer("signer-w1", "warden_w1", &k1, "hw-att-001", true);
    let s2 = make_signer("signer-sec", "security_officer", &k2, "hw-att-002", true);
    let s3 = make_signer("signer-cust", "human_custodian", &k3, "hw-att-003", true);

    let mut verifier = CanonicalEpQuorumVerifier::empty();
    verifier
        .register_signer(s1.clone())
        .expect("registro s1 deve suceder");
    verifier
        .register_signer(s2.clone())
        .expect("registro s2 deve suceder");
    verifier
        .register_signer(s3.clone())
        .expect("registro s3 deve suceder");

    (verifier, [(s1, k1), (s2, k2), (s3, k3)])
}

fn build_test_engine(verifier: CanonicalEpQuorumVerifier) -> GovernanceEngine {
    let mut validators = HashMap::new();
    for i in 0..4u64 {
        validators.insert(format!("val_{i}"), signing_key(10 + i).verifying_key());
    }
    let mut human_operators = HashMap::new();
    for i in 0..2u64 {
        human_operators.insert(format!("op_{i}"), signing_key(200 + i).verifying_key());
    }
    let gw_pqc = MlDsa65KeyPair::generate();
    let gw_ed = signing_key(500);
    let gateway_policy = GatewayTrustPolicy::single(GatewayTrustRoot {
        gateway_id: "gw-p10-test".to_string(),
        pqc_pubkey: gw_pqc.public,
        ed25519_pubkey: gw_ed.verifying_key().to_bytes(),
    });
    GovernanceEngine::new(GovernanceConfig {
        sidecar_signing_key: signing_key(999),
        validators,
        byzantine_nodes: 1,
        human_operators,
        human_quorum_threshold: 2,
        lease_ttl_secs: 300,
        ledger_path: None,
        replay_journal_path: None,
        trusted_telemetry_pubkeys: vec![[0x55u8; 32]],
        gateway_policy,
        policy_manifest: None,
        allowed_weights_dir: None,
    })
    .expect("GovernanceEngine de teste deve inicializar")
    .with_ep_quorum_verifier(verifier)
}

#[test]
fn t_r_04_one_byte_mutation_and_non_canonical_reordering_invalidate_signature() {
    let (verifier, [(s1, k1), (s2, k2), _]) = build_verifier_with_three_signers();
    let window = ApprovalWindow {
        opens_at_unix: BASE_NOW - 600,
        closes_at_unix: BASE_NOW + 600,
    };
    let payload = make_payload(
        RiskTier::High,
        Some(BASE_NOW + MIN_GRANT_DURATION_SECS),
        window,
        OrderedApprovalPolicy::unordered(),
    );

    let a1 = sign_ep_quorum_approval(&payload, s1.clone(), BASE_NOW - 10, 1, &k1)
        .expect("assinatura s1");
    let a2 =
        sign_ep_quorum_approval(&payload, s2.clone(), BASE_NOW - 5, 2, &k2).expect("assinatura s2");

    // Baseline válido deve passar.
    let valid_grant = EpQuorumGrant {
        payload: payload.clone(),
        approvals: vec![a1.clone(), a2.clone()],
    };
    let verified = verifier
        .verify_grant(&valid_grant, BASE_NOW)
        .expect("grant válido deve ser aceito");
    assert_eq!(verified.risk_tier, RiskTier::High);

    // 1. Mutação de 1 byte no payload após assinatura invalida a assinatura.
    let mut mutated_grant = valid_grant.clone();
    mutated_grant.payload.target_resource = "cluster/prod/warden-w2".to_string();
    let err = verifier
        .verify_grant(&mutated_grant, BASE_NOW)
        .expect_err("mutação de 1 byte no payload deve invalidar assinatura (T-R-04)");
    assert!(
        matches!(err, EpQuorumError::InvalidSignature { .. }),
        "esperado InvalidSignature, obtido: {err:?}"
    );

    // 2. Mutação de 1 byte na assinatura invalida verificação.
    let mut mutated_sig_grant = valid_grant.clone();
    let mut sig_bytes = hex::decode(&mutated_sig_grant.approvals[0].signature_hex).unwrap();
    sig_bytes[0] ^= 0x01;
    mutated_sig_grant.approvals[0].signature_hex = hex::encode(sig_bytes);
    let err = verifier
        .verify_grant(&mutated_sig_grant, BASE_NOW)
        .expect_err("mutação de 1 byte na assinatura deve ser rejeitada (T-R-04)");
    assert!(
        matches!(err, EpQuorumError::InvalidSignature { .. }),
        "esperado InvalidSignature, obtido: {err:?}"
    );

    // 3. Reordenação não-canônica de JSON (chaves fora da ordem RFC 8785 ou espaços extras)
    //    produz bytes diferentes e invalida assinatura quando verificada contra RFC 8785 JCS.
    let canonical = canonical_payload_bytes(&payload).expect("bytes canônicos JCS");
    verify_canonical_jcs_wire_bytes(&canonical).expect("bytes canônicos devem passar");

    let non_canonical_reordered = br#"{"zeta":2,"alpha":"ok","nested":{"b":true,"a":1}}"#;
    let err_wire = verify_canonical_jcs_wire_bytes(non_canonical_reordered)
        .expect_err("reordenação não-canônica deve ser rejeitada em wire check (T-R-04)");
    assert!(matches!(err_wire, EpQuorumError::NonCanonicalPayload(_)));

    // Simula signatário assinando JSON com chaves reordenadas fora da forma canônica RFC 8785.
    let mut non_canonical_msg = Vec::from(EP_QUORUM_DOMAIN.as_bytes());
    non_canonical_msg.extend_from_slice(
        format!(
            "{{\"payload\":{},\"approval\":{{\"signer_id\":\"{}\",\"sequence\":1}}}}",
            String::from_utf8_lossy(&canonical),
            s1.signer_id
        )
        .as_bytes(),
    );
    let bad_sig = k1.sign(&non_canonical_msg);
    let mut non_canonical_grant = valid_grant;
    non_canonical_grant.approvals[0].signature_hex = hex::encode(bad_sig.to_bytes());
    let err = verifier
        .verify_grant(&non_canonical_grant, BASE_NOW)
        .expect_err("assinatura sobre bytes não-canônicos deve falhar (T-R-04)");
    assert!(
        matches!(err, EpQuorumError::InvalidSignature { .. }),
        "esperado InvalidSignature, obtido: {err:?}"
    );
}

#[test]
fn t_r_05_sub_quorum_high_and_critical_rejected() {
    let (verifier, [(s1, k1), (s2, k2), _]) = build_verifier_with_three_signers();
    let window = ApprovalWindow {
        opens_at_unix: BASE_NOW - 600,
        closes_at_unix: BASE_NOW + 600,
    };

    // 1/2 para HIGH deve falhar (R-I05).
    let high_payload = make_payload(
        RiskTier::High,
        Some(BASE_NOW + MIN_GRANT_DURATION_SECS),
        window,
        OrderedApprovalPolicy::unordered(),
    );
    let a1 = sign_ep_quorum_approval(&high_payload, s1.clone(), BASE_NOW - 10, 1, &k1).unwrap();
    let high_sub_quorum = EpQuorumGrant {
        payload: high_payload,
        approvals: vec![a1],
    };
    let err = verifier
        .verify_grant(&high_sub_quorum, BASE_NOW)
        .expect_err("sub-quórum 1/2 HIGH deve ser rejeitado (T-R-05)");
    assert_eq!(
        err,
        EpQuorumError::InsufficientQuorum {
            risk_tier: RiskTier::High,
            required: 2,
            actual: 1,
        }
    );

    // 2/3 para CRITICAL deve falhar (R-I05).
    let crit_payload = make_payload(
        RiskTier::Critical,
        Some(BASE_NOW + MIN_GRANT_DURATION_SECS),
        window,
        OrderedApprovalPolicy::unordered(),
    );
    let c1 = sign_ep_quorum_approval(&crit_payload, s1, BASE_NOW - 20, 1, &k1).unwrap();
    let c2 = sign_ep_quorum_approval(&crit_payload, s2, BASE_NOW - 10, 2, &k2).unwrap();
    let crit_sub_quorum = EpQuorumGrant {
        payload: crit_payload,
        approvals: vec![c1, c2],
    };
    let err = verifier
        .verify_grant(&crit_sub_quorum, BASE_NOW)
        .expect_err("sub-quórum 2/3 CRITICAL deve ser rejeitado (T-R-05)");
    assert_eq!(
        err,
        EpQuorumError::InsufficientQuorum {
            risk_tier: RiskTier::Critical,
            required: 3,
            actual: 2,
        }
    );
}

#[test]
fn t_r_06_duration_below_24h_above_72h_or_unbounded_rejected() {
    let (verifier, [(s1, k1), (s2, k2), _]) = build_verifier_with_three_signers();
    let window = ApprovalWindow {
        opens_at_unix: BASE_NOW - 600,
        closes_at_unix: BASE_NOW + 600,
    };

    // 1. Duração < 24h (24h - 1s) rejeitada.
    let short_payload = make_payload(
        RiskTier::High,
        Some(BASE_NOW + MIN_GRANT_DURATION_SECS - 1),
        window,
        OrderedApprovalPolicy::unordered(),
    );
    let short_grant = EpQuorumGrant {
        approvals: vec![
            sign_ep_quorum_approval(&short_payload, s1.clone(), BASE_NOW - 10, 1, &k1).unwrap(),
            sign_ep_quorum_approval(&short_payload, s2.clone(), BASE_NOW - 5, 2, &k2).unwrap(),
        ],
        payload: short_payload,
    };
    let err = verifier
        .verify_grant(&short_grant, BASE_NOW)
        .expect_err("validade < 24h deve ser rejeitada (T-R-06)");
    assert!(
        matches!(err, EpQuorumError::InvalidGrantDuration { .. }),
        "esperado InvalidGrantDuration, obtido: {err:?}"
    );

    // 2. Duração > 72h (72h + 1s) rejeitada.
    let long_payload = make_payload(
        RiskTier::High,
        Some(BASE_NOW + MAX_GRANT_DURATION_SECS + 1),
        window,
        OrderedApprovalPolicy::unordered(),
    );
    let long_grant = EpQuorumGrant {
        approvals: vec![
            sign_ep_quorum_approval(&long_payload, s1.clone(), BASE_NOW - 10, 1, &k1).unwrap(),
            sign_ep_quorum_approval(&long_payload, s2.clone(), BASE_NOW - 5, 2, &k2).unwrap(),
        ],
        payload: long_payload,
    };
    let err = verifier
        .verify_grant(&long_grant, BASE_NOW)
        .expect_err("validade > 72h deve ser rejeitada (T-R-06)");
    assert!(
        matches!(err, EpQuorumError::InvalidGrantDuration { .. }),
        "esperado InvalidGrantDuration, obtido: {err:?}"
    );

    // 3. Validade ilimitada (expires_at_unix = None) rejeitada.
    let unbounded_payload = make_payload(
        RiskTier::High,
        None,
        window,
        OrderedApprovalPolicy::unordered(),
    );
    let unbounded_grant = EpQuorumGrant {
        approvals: vec![
            sign_ep_quorum_approval(&unbounded_payload, s1.clone(), BASE_NOW - 10, 1, &k1).unwrap(),
            sign_ep_quorum_approval(&unbounded_payload, s2.clone(), BASE_NOW - 5, 2, &k2).unwrap(),
        ],
        payload: unbounded_payload,
    };
    let err = verifier
        .verify_grant(&unbounded_grant, BASE_NOW)
        .expect_err("validade ilimitada deve ser rejeitada (T-R-06)");
    assert_eq!(err, EpQuorumError::UnboundedGrantValidity);

    // 4. Fronteira superior exata (72h) aceita.
    let exact_72h_payload = make_payload(
        RiskTier::High,
        Some(BASE_NOW + MAX_GRANT_DURATION_SECS),
        window,
        OrderedApprovalPolicy::unordered(),
    );
    let exact_72h_grant = EpQuorumGrant {
        approvals: vec![
            sign_ep_quorum_approval(&exact_72h_payload, s1, BASE_NOW - 10, 1, &k1).unwrap(),
            sign_ep_quorum_approval(&exact_72h_payload, s2, BASE_NOW - 5, 2, &k2).unwrap(),
        ],
        payload: exact_72h_payload,
    };
    verifier
        .verify_grant(&exact_72h_grant, BASE_NOW)
        .expect("duração exata de 72h deve ser aceita");
}

#[test]
fn t_r_22_duplicate_signer_key_or_device_and_non_device_bound_rejected() {
    let (mut verifier, [(s1, k1), (s2, k2), _]) = build_verifier_with_three_signers();
    let window = ApprovalWindow {
        opens_at_unix: BASE_NOW - 600,
        closes_at_unix: BASE_NOW + 600,
    };
    let payload = make_payload(
        RiskTier::High,
        Some(BASE_NOW + MIN_GRANT_DURATION_SECS),
        window,
        OrderedApprovalPolicy::unordered(),
    );

    // 1. signer_id duplicado rejeitado.
    let a1 = sign_ep_quorum_approval(&payload, s1.clone(), BASE_NOW - 20, 1, &k1).unwrap();
    let a1_dup = sign_ep_quorum_approval(&payload, s1.clone(), BASE_NOW - 10, 2, &k1).unwrap();
    let dup_signer_grant = EpQuorumGrant {
        payload: payload.clone(),
        approvals: vec![a1.clone(), a1_dup],
    };
    let err = verifier
        .verify_grant(&dup_signer_grant, BASE_NOW)
        .expect_err("signer_id duplicado deve ser rejeitado (T-R-22)");
    assert_eq!(err, EpQuorumError::DuplicateSignerId(s1.signer_id.clone()));

    // 2. public_key duplicada sob signer_id diferente rejeitada.
    let s_same_pk = make_signer(
        "signer-alias-pk",
        "security_officer",
        &k1,
        "hw-att-unique-pk",
        true,
    );
    verifier
        .register_signer(s_same_pk.clone())
        .expect("registro auxiliar");
    let a_same_pk =
        sign_ep_quorum_approval(&payload, s_same_pk.clone(), BASE_NOW - 5, 2, &k1).unwrap();
    let dup_pk_grant = EpQuorumGrant {
        payload: payload.clone(),
        approvals: vec![a1.clone(), a_same_pk],
    };
    let err = verifier
        .verify_grant(&dup_pk_grant, BASE_NOW)
        .expect_err("public_key duplicada deve ser rejeitada (T-R-22)");
    assert_eq!(err, EpQuorumError::DuplicatePublicKey(s_same_pk.public_key));

    // 3. device_attestation_id duplicado sob signer_id e public_key diferentes rejeitado.
    let k_dev = signing_key(104);
    let s_same_dev = make_signer(
        "signer-same-dev",
        "security_officer",
        &k_dev,
        &s1.device_attestation_id,
        true,
    );
    verifier
        .register_signer(s_same_dev.clone())
        .expect("registro auxiliar");
    let a_same_dev =
        sign_ep_quorum_approval(&payload, s_same_dev, BASE_NOW - 5, 2, &k_dev).unwrap();
    let dup_dev_grant = EpQuorumGrant {
        payload: payload.clone(),
        approvals: vec![a1.clone(), a_same_dev],
    };
    let err = verifier
        .verify_grant(&dup_dev_grant, BASE_NOW)
        .expect_err("device_attestation_id duplicado deve ser rejeitado (T-R-22)");
    assert_eq!(
        err,
        EpQuorumError::DuplicateDeviceAttestationId(s1.device_attestation_id.clone())
    );

    // 4. Signatário com device_bound = false rejeitado.
    let mut s2_unbound = s2.clone();
    s2_unbound.device_bound = false;
    let a2_unbound =
        sign_ep_quorum_approval(&payload, s2_unbound.clone(), BASE_NOW - 5, 2, &k2).unwrap();
    let unbound_grant = EpQuorumGrant {
        payload,
        approvals: vec![a1, a2_unbound],
    };
    let err = verifier
        .verify_grant(&unbound_grant, BASE_NOW)
        .expect_err("chave não device-bound deve ser rejeitada (T-R-22)");
    assert_eq!(
        err,
        EpQuorumError::NonDeviceBoundSigner {
            signer_id: s2.signer_id,
        }
    );
}

#[test]
fn t_r_23_signature_outside_approval_window_rejected() {
    let (verifier, [(s1, k1), (s2, k2), _]) = build_verifier_with_three_signers();
    let window = ApprovalWindow {
        opens_at_unix: BASE_NOW - 300,
        closes_at_unix: BASE_NOW + 300,
    };
    let payload = make_payload(
        RiskTier::High,
        Some(BASE_NOW + MIN_GRANT_DURATION_SECS),
        window,
        OrderedApprovalPolicy::unordered(),
    );

    // 1. Assinatura antes da abertura da janela rejeitada.
    let a1_before =
        sign_ep_quorum_approval(&payload, s1.clone(), window.opens_at_unix - 1, 1, &k1).unwrap();
    let a2_ok = sign_ep_quorum_approval(&payload, s2.clone(), BASE_NOW, 2, &k2).unwrap();
    let before_grant = EpQuorumGrant {
        payload: payload.clone(),
        approvals: vec![a1_before, a2_ok.clone()],
    };
    let err = verifier
        .verify_grant(&before_grant, BASE_NOW)
        .expect_err("assinatura anterior à approval_window deve ser rejeitada (T-R-23)");
    assert_eq!(
        err,
        EpQuorumError::SignatureOutsideApprovalWindow {
            signer_id: s1.signer_id.clone(),
            signed_at_unix: window.opens_at_unix - 1,
            opens_at_unix: window.opens_at_unix,
            closes_at_unix: window.closes_at_unix,
        }
    );

    // 2. Assinatura após o fechamento da janela rejeitada.
    let a1_ok = sign_ep_quorum_approval(&payload, s1.clone(), BASE_NOW, 1, &k1).unwrap();
    let a2_after =
        sign_ep_quorum_approval(&payload, s2.clone(), window.closes_at_unix + 1, 2, &k2).unwrap();
    let after_grant = EpQuorumGrant {
        payload,
        approvals: vec![a1_ok, a2_after],
    };
    let err = verifier
        .verify_grant(&after_grant, BASE_NOW)
        .expect_err("assinatura posterior à approval_window deve ser rejeitada (T-R-23)");
    assert_eq!(
        err,
        EpQuorumError::SignatureOutsideApprovalWindow {
            signer_id: s2.signer_id,
            signed_at_unix: window.closes_at_unix + 1,
            opens_at_unix: window.opens_at_unix,
            closes_at_unix: window.closes_at_unix,
        }
    );
}

#[test]
fn t_r_24_order_inversion_when_requires_order_true_rejected() {
    let (verifier, [(s1, k1), (s2, k2), (s3, k3)]) = build_verifier_with_three_signers();
    let window = ApprovalWindow {
        opens_at_unix: BASE_NOW - 600,
        closes_at_unix: BASE_NOW + 600,
    };
    let ordered_policy = OrderedApprovalPolicy::ordered(vec![
        "warden_w1".to_string(),
        "security_officer".to_string(),
        "human_custodian".to_string(),
    ]);
    let payload = make_payload(
        RiskTier::Critical,
        Some(BASE_NOW + MIN_GRANT_DURATION_SECS),
        window,
        ordered_policy,
    );

    // 1. Inversão de papéis (security_officer antes de warden_w1) rejeitada.
    let inverted_roles = EpQuorumGrant {
        payload: payload.clone(),
        approvals: vec![
            sign_ep_quorum_approval(&payload, s2.clone(), BASE_NOW - 30, 1, &k2).unwrap(),
            sign_ep_quorum_approval(&payload, s1.clone(), BASE_NOW - 20, 2, &k1).unwrap(),
            sign_ep_quorum_approval(&payload, s3.clone(), BASE_NOW - 10, 3, &k3).unwrap(),
        ],
    };
    let err = verifier
        .verify_grant(&inverted_roles, BASE_NOW)
        .expect_err("inversão de papéis com requires_order=true deve ser rejeitada (T-R-24)");
    assert!(matches!(err, EpQuorumError::ApprovalOrderViolation { .. }));

    // 2. Inversão de timestamps (t2 < t1) mesmo com papéis na ordem declarada rejeitada.
    let inverted_timestamps = EpQuorumGrant {
        payload: payload.clone(),
        approvals: vec![
            sign_ep_quorum_approval(&payload, s1.clone(), BASE_NOW - 10, 1, &k1).unwrap(),
            sign_ep_quorum_approval(&payload, s2.clone(), BASE_NOW - 20, 2, &k2).unwrap(),
            sign_ep_quorum_approval(&payload, s3.clone(), BASE_NOW - 5, 3, &k3).unwrap(),
        ],
    };
    let err = verifier
        .verify_grant(&inverted_timestamps, BASE_NOW)
        .expect_err("inversão de timestamps com requires_order=true deve ser rejeitada (T-R-24)");
    assert!(matches!(err, EpQuorumError::ApprovalOrderViolation { .. }));

    // 3. Sequência não-monotônica (seq 2 antes de seq 1) rejeitada.
    let inverted_sequence = EpQuorumGrant {
        payload: payload.clone(),
        approvals: vec![
            sign_ep_quorum_approval(&payload, s1.clone(), BASE_NOW - 30, 2, &k1).unwrap(),
            sign_ep_quorum_approval(&payload, s2.clone(), BASE_NOW - 20, 1, &k2).unwrap(),
            sign_ep_quorum_approval(&payload, s3.clone(), BASE_NOW - 10, 3, &k3).unwrap(),
        ],
    };
    let err = verifier
        .verify_grant(&inverted_sequence, BASE_NOW)
        .expect_err("sequência invertida com requires_order=true deve ser rejeitada (T-R-24)");
    assert!(matches!(err, EpQuorumError::ApprovalOrderViolation { .. }));

    // 4. Ordem declarada + sequências crescentes + timestamps monotônicos -> aceito.
    let valid_ordered = EpQuorumGrant {
        payload: payload.clone(),
        approvals: vec![
            sign_ep_quorum_approval(&payload, s1, BASE_NOW - 30, 1, &k1).unwrap(),
            sign_ep_quorum_approval(&payload, s2, BASE_NOW - 20, 2, &k2).unwrap(),
            sign_ep_quorum_approval(&payload, s3, BASE_NOW - 10, 3, &k3).unwrap(),
        ],
    };
    let verified = verifier
        .verify_grant(&valid_ordered, BASE_NOW)
        .expect("grant ordenado válido deve ser aceito");
    assert_eq!(verified.verified_signer_ids.len(), 3);
}

#[test]
fn governance_engine_and_warden_w1_capability_broker_enforce_ep_quorum_end_to_end() {
    let (verifier, [(s1, k1), (s2, k2), (s3, k3)]) = build_verifier_with_three_signers();
    let window = ApprovalWindow {
        opens_at_unix: BASE_NOW - 600,
        closes_at_unix: BASE_NOW + 600,
    };
    let payload = make_payload(
        RiskTier::Critical,
        Some(BASE_NOW + 48 * 3600),
        window,
        OrderedApprovalPolicy::ordered(vec![
            "warden_w1".to_string(),
            "security_officer".to_string(),
            "human_custodian".to_string(),
        ]),
    );
    let approvals: Vec<EpQuorumApproval> = vec![
        sign_ep_quorum_approval(&payload, s1, BASE_NOW - 30, 1, &k1).unwrap(),
        sign_ep_quorum_approval(&payload, s2, BASE_NOW - 20, 2, &k2).unwrap(),
        sign_ep_quorum_approval(&payload, s3, BASE_NOW - 10, 3, &k3).unwrap(),
    ];
    let grant = EpQuorumGrant {
        payload: payload.clone(),
        approvals,
    };

    // Consumidor direto WardenW1CapabilityBrokerGate rejeita ausência de grant e divergência de escopo.
    let consumer = WardenW1CapabilityBrokerGate::new(verifier.clone());
    assert_eq!(
        consumer.authorize_dispatch(
            &payload.action_id,
            &payload.target_resource,
            RiskTier::Critical,
            None,
            BASE_NOW,
        ),
        Err(EpQuorumError::MissingGrant)
    );
    assert!(matches!(
        consumer.authorize_dispatch(
            "capability.other",
            &payload.target_resource,
            RiskTier::Critical,
            Some(&grant),
            BASE_NOW,
        ),
        Err(EpQuorumError::ConsumerScopeMismatch { .. })
    ));

    // Fluxo integrado em GovernanceEngine (`quorum.rs`): autoriza, emite lease verificável e audita.
    let mut engine = build_test_engine(verifier);
    let (verified, lease) = engine
        .authorize_warden_w1_capability_dispatch(
            "rt-warden-w1",
            &payload.action_id,
            &payload.target_resource,
            RiskTier::Critical,
            Some(&grant),
            BASE_NOW,
        )
        .expect("despacho Warden W1 / CapabilityBroker com grant CRITICAL válido deve passar");
    assert_eq!(verified.grant_id, payload.grant_id);
    assert!(lease.decision.allowed);
    engine
        .verifier()
        .verify_lease(&lease, Some(&verified.canonical_digest_hex), BASE_NOW)
        .expect("lease emitido pelo GovernanceEngine deve verificar contra SidecarVerifier");

    // Tentativa sem grant no GovernanceEngine falha fechada e registra rejeição no AuditLedger.
    let err = engine
        .authorize_warden_w1_capability_dispatch(
            "rt-warden-w1",
            &payload.action_id,
            &payload.target_resource,
            RiskTier::Critical,
            None,
            BASE_NOW,
        )
        .expect_err("despacho sem grant deve falhar fechado no GovernanceEngine");
    assert!(matches!(
        err,
        GovernanceError::EpQuorum(EpQuorumError::MissingGrant)
    ));

    let entries = engine
        .ledger()
        .list_entries(None, None)
        .expect("ledger de auditoria deve listar entradas");
    let ep_entries: Vec<_> = entries
        .iter()
        .filter(|e| e.event_type == AuditEventType::EpQuorumAuthorization)
        .collect();
    assert_eq!(ep_entries.len(), 2);
    assert_eq!(ep_entries[0].payload["allowed"], json!(true));
    assert_eq!(ep_entries[1].payload["allowed"], json!(false));
}

fn valid_leash_full_chain() -> LeashFullChainProof {
    LeashFullChainProof {
        root_beacon_hash: "11".repeat(32),
        tip_beacon_hash: "22".repeat(32),
        chain_commitment_hash: "33".repeat(32),
        chain_depth: 4,
        leash_epoch: 7,
        attested_at_unix: BASE_NOW - 10,
        expires_at_unix: BASE_NOW + 3600,
        full_chain_verified: true,
    }
}

fn valid_zombie_bound() -> ZombieBoundMetadata {
    ZombieBoundMetadata {
        max_zombie_ttl_secs: 30,
        observed_zombie_count: 0,
        max_zombie_processes: 4,
        bound_commitment_hash: "44".repeat(32),
        fail_closed_reaper_armed: true,
    }
}

#[test]
fn t_r_36_critical_rejects_missing_or_invalid_leash_full_chain() {
    let (base_verifier, [(s1, k1), (s2, k2), (s3, k3)]) = build_verifier_with_three_signers();
    let verifier = base_verifier.with_critical_leash_and_zombie_enforcement(true);
    let window = ApprovalWindow {
        opens_at_unix: BASE_NOW - 600,
        closes_at_unix: BASE_NOW + 600,
    };

    // 1. CRITICAL sem prova LEASH full-chain deve falhar fechado (R-I36).
    let mut missing_leash = make_payload(
        RiskTier::Critical,
        Some(BASE_NOW + MIN_GRANT_DURATION_SECS),
        window,
        OrderedApprovalPolicy::unordered(),
    );
    missing_leash.zombie_bound = Some(valid_zombie_bound());
    let grant_missing = EpQuorumGrant {
        approvals: vec![
            sign_ep_quorum_approval(&missing_leash, s1.clone(), BASE_NOW - 30, 1, &k1).unwrap(),
            sign_ep_quorum_approval(&missing_leash, s2.clone(), BASE_NOW - 20, 2, &k2).unwrap(),
            sign_ep_quorum_approval(&missing_leash, s3.clone(), BASE_NOW - 10, 3, &k3).unwrap(),
        ],
        payload: missing_leash,
    };
    let err = verifier
        .verify_grant(&grant_missing, BASE_NOW)
        .expect_err("CRITICAL sem LEASH full-chain deve ser rejeitado (R-I36)");
    assert_eq!(err, EpQuorumError::MissingLeashFullChainProof);

    // 2. Prova parcial (full_chain_verified = false) deve falhar fechado.
    let mut partial_payload = make_payload(
        RiskTier::Critical,
        Some(BASE_NOW + MIN_GRANT_DURATION_SECS),
        window,
        OrderedApprovalPolicy::unordered(),
    );
    let mut partial_leash = valid_leash_full_chain();
    partial_leash.full_chain_verified = false;
    partial_payload.leash_full_chain = Some(partial_leash);
    partial_payload.zombie_bound = Some(valid_zombie_bound());
    let grant_partial = EpQuorumGrant {
        approvals: vec![
            sign_ep_quorum_approval(&partial_payload, s1.clone(), BASE_NOW - 30, 1, &k1).unwrap(),
            sign_ep_quorum_approval(&partial_payload, s2.clone(), BASE_NOW - 20, 2, &k2).unwrap(),
            sign_ep_quorum_approval(&partial_payload, s3.clone(), BASE_NOW - 10, 3, &k3).unwrap(),
        ],
        payload: partial_payload,
    };
    let err = verifier
        .verify_grant(&grant_partial, BASE_NOW)
        .expect_err("prova LEASH parcial deve ser rejeitada (R-I36)");
    assert!(matches!(
        err,
        EpQuorumError::InvalidLeashFullChainProof { .. }
    ));

    // 3. Prova LEASH expirada deve falhar fechado.
    let mut expired_payload = make_payload(
        RiskTier::Critical,
        Some(BASE_NOW + MIN_GRANT_DURATION_SECS),
        window,
        OrderedApprovalPolicy::unordered(),
    );
    let mut expired_leash = valid_leash_full_chain();
    expired_leash.expires_at_unix = BASE_NOW - 1;
    expired_payload.leash_full_chain = Some(expired_leash);
    expired_payload.zombie_bound = Some(valid_zombie_bound());
    let grant_expired = EpQuorumGrant {
        approvals: vec![
            sign_ep_quorum_approval(&expired_payload, s1.clone(), BASE_NOW - 30, 1, &k1).unwrap(),
            sign_ep_quorum_approval(&expired_payload, s2.clone(), BASE_NOW - 20, 2, &k2).unwrap(),
            sign_ep_quorum_approval(&expired_payload, s3.clone(), BASE_NOW - 10, 3, &k3).unwrap(),
        ],
        payload: expired_payload,
    };
    let err = verifier
        .verify_grant(&grant_expired, BASE_NOW)
        .expect_err("prova LEASH expirada deve ser rejeitada (R-I36)");
    assert!(matches!(err, EpQuorumError::LeashProofExpired { .. }));

    // 4. Prova LEASH full-chain + Zombie bound válidos são aceitos e assinados canonicamente.
    let mut valid_payload = make_payload(
        RiskTier::Critical,
        Some(BASE_NOW + MIN_GRANT_DURATION_SECS),
        window,
        OrderedApprovalPolicy::unordered(),
    );
    valid_payload.leash_full_chain = Some(valid_leash_full_chain());
    valid_payload.zombie_bound = Some(valid_zombie_bound());
    let valid_grant = EpQuorumGrant {
        approvals: vec![
            sign_ep_quorum_approval(&valid_payload, s1, BASE_NOW - 30, 1, &k1).unwrap(),
            sign_ep_quorum_approval(&valid_payload, s2, BASE_NOW - 20, 2, &k2).unwrap(),
            sign_ep_quorum_approval(&valid_payload, s3, BASE_NOW - 10, 3, &k3).unwrap(),
        ],
        payload: valid_payload,
    };
    let verified = verifier
        .verify_grant(&valid_grant, BASE_NOW)
        .expect("CRITICAL com LEASH full-chain e Zombie bound válidos deve ser aceito");
    assert_eq!(
        verified.leash_chain_commitment_hash.as_deref(),
        Some(valid_leash_full_chain().chain_commitment_hash.as_str())
    );
    assert_eq!(
        verified.zombie_bound_commitment_hash.as_deref(),
        Some(valid_zombie_bound().bound_commitment_hash.as_str())
    );
}

#[test]
fn t_r_37_critical_rejects_missing_or_invalid_zombie_bound() {
    let (base_verifier, [(s1, k1), (s2, k2), (s3, k3)]) = build_verifier_with_three_signers();
    let verifier = base_verifier.with_critical_leash_and_zombie_enforcement(true);
    let window = ApprovalWindow {
        opens_at_unix: BASE_NOW - 600,
        closes_at_unix: BASE_NOW + 600,
    };

    // 1. CRITICAL sem metadados Zombie bound deve falhar fechado (R-I37).
    let mut missing_zombie = make_payload(
        RiskTier::Critical,
        Some(BASE_NOW + MIN_GRANT_DURATION_SECS),
        window,
        OrderedApprovalPolicy::unordered(),
    );
    missing_zombie.leash_full_chain = Some(valid_leash_full_chain());
    let grant_missing = EpQuorumGrant {
        approvals: vec![
            sign_ep_quorum_approval(&missing_zombie, s1.clone(), BASE_NOW - 30, 1, &k1).unwrap(),
            sign_ep_quorum_approval(&missing_zombie, s2.clone(), BASE_NOW - 20, 2, &k2).unwrap(),
            sign_ep_quorum_approval(&missing_zombie, s3.clone(), BASE_NOW - 10, 3, &k3).unwrap(),
        ],
        payload: missing_zombie,
    };
    let err = verifier
        .verify_grant(&grant_missing, BASE_NOW)
        .expect_err("CRITICAL sem metadados Zombie bound deve ser rejeitado (R-I37)");
    assert_eq!(err, EpQuorumError::MissingZombieBoundMetadata);

    // 2. TTL acima do limite MAX_ZOMBIE_BOUND_TTL_SECS rejeitado.
    let mut bad_ttl = make_payload(
        RiskTier::Critical,
        Some(BASE_NOW + MIN_GRANT_DURATION_SECS),
        window,
        OrderedApprovalPolicy::unordered(),
    );
    bad_ttl.leash_full_chain = Some(valid_leash_full_chain());
    let mut zombie_ttl = valid_zombie_bound();
    zombie_ttl.max_zombie_ttl_secs = MAX_ZOMBIE_BOUND_TTL_SECS + 1;
    bad_ttl.zombie_bound = Some(zombie_ttl);
    let grant_bad_ttl = EpQuorumGrant {
        approvals: vec![
            sign_ep_quorum_approval(&bad_ttl, s1.clone(), BASE_NOW - 30, 1, &k1).unwrap(),
            sign_ep_quorum_approval(&bad_ttl, s2.clone(), BASE_NOW - 20, 2, &k2).unwrap(),
            sign_ep_quorum_approval(&bad_ttl, s3.clone(), BASE_NOW - 10, 3, &k3).unwrap(),
        ],
        payload: bad_ttl,
    };
    let err = verifier
        .verify_grant(&grant_bad_ttl, BASE_NOW)
        .expect_err("TTL Zombie acima do teto deve ser rejeitado (R-I37)");
    assert!(matches!(
        err,
        EpQuorumError::InvalidZombieBoundMetadata { .. }
    ));

    // 3. Reaper desarmado ou contagem acima do teto rejeitados.
    let mut bad_reaper = make_payload(
        RiskTier::Critical,
        Some(BASE_NOW + MIN_GRANT_DURATION_SECS),
        window,
        OrderedApprovalPolicy::unordered(),
    );
    bad_reaper.leash_full_chain = Some(valid_leash_full_chain());
    let mut zombie_reaper = valid_zombie_bound();
    zombie_reaper.max_zombie_processes = MAX_ZOMBIE_PROCESSES_CAP;
    zombie_reaper.fail_closed_reaper_armed = false;
    bad_reaper.zombie_bound = Some(zombie_reaper);
    let grant_bad_reaper = EpQuorumGrant {
        approvals: vec![
            sign_ep_quorum_approval(&bad_reaper, s1, BASE_NOW - 30, 1, &k1).unwrap(),
            sign_ep_quorum_approval(&bad_reaper, s2, BASE_NOW - 20, 2, &k2).unwrap(),
            sign_ep_quorum_approval(&bad_reaper, s3, BASE_NOW - 10, 3, &k3).unwrap(),
        ],
        payload: bad_reaper,
    };
    let err = verifier
        .verify_grant(&grant_bad_reaper, BASE_NOW)
        .expect_err("reaper fail-closed desarmado deve ser rejeitado (R-I37)");
    assert!(matches!(
        err,
        EpQuorumError::InvalidZombieBoundMetadata { .. }
    ));
}

fn build_valid_full_chain_leash_proof(
    root_sk: &SigningKey,
    hop1_sk: &SigningKey,
    leaf_sk: &SigningKey,
    grant_digest_hex: &str,
    root_emitted_at_ms: u64,
) -> FullChainLeashProof {
    let worker_id_hash_hex = hex::encode(blake3::hash(b"worker-offensive-critical-01").as_bytes());
    let hop0 = FullChainLeashHop::sign(
        0,
        10,
        root_emitted_at_ms,
        worker_id_hash_hex.clone(),
        LEASH_GENESIS_PREV_DIGEST_HEX.to_string(),
        Some(hex::encode(hop1_sk.verifying_key().to_bytes())),
        None,
        root_sk,
    );
    let hop1 = FullChainLeashHop::sign(
        1,
        11,
        root_emitted_at_ms + 40,
        worker_id_hash_hex.clone(),
        hop0.canonical_digest_hex(),
        Some(hex::encode(leaf_sk.verifying_key().to_bytes())),
        None,
        hop1_sk,
    );
    let hop2 = FullChainLeashHop::sign(
        2,
        12,
        root_emitted_at_ms + 80,
        worker_id_hash_hex,
        hop1.canonical_digest_hex(),
        None,
        Some(grant_digest_hex.to_string()),
        leaf_sk,
    );
    FullChainLeashProof {
        hops: vec![hop0, hop1, hop2],
        relayer_headers: HashMap::new(),
    }
}

/// `T-R-33` (`R-I36` + `R-I37`): autorização `OFFENSIVE_CRITICAL` exige prova criptográfica
/// `LEASH full-chain` ponta a ponta sem confiar em relayers intermediários e valida o bound
/// `max_age(Zombie) <= Wmax + Δh + ϵ` com semântica fail-closed (`FREEZE = NOT_AUTHORIZED`).
#[test]
fn test_tr33_offensive_critical_requires_full_chain_leash_and_zombie_bound() {
    let (base_verifier, [(s1, k1), (s2, k2), (s3, k3)]) = build_verifier_with_three_signers();
    let root_sk = signing_key(701);
    let hop1_sk = signing_key(702);
    let leaf_sk = signing_key(703);
    let rogue_relayer_sk = signing_key(9999);

    let zombie_bound = ZombieBoundParams {
        w_max_ms: 1_000,
        delta_h_ms: 250,
        epsilon_ms: 50,
    };
    let max_allowed_age_ms = 1_300u64;

    let verifier = base_verifier
        .with_trusted_leash_root_key(root_sk.verifying_key())
        .with_zombie_bound_params(zombie_bound);

    let window = ApprovalWindow {
        opens_at_unix: BASE_NOW - 600,
        closes_at_unix: BASE_NOW + 600,
    };
    let payload = make_payload(
        RiskTier::Critical,
        Some(BASE_NOW + 48 * 3600),
        window,
        OrderedApprovalPolicy::ordered(vec![
            "warden_w1".to_string(),
            "security_officer".to_string(),
            "human_custodian".to_string(),
        ]),
    );
    let grant = EpQuorumGrant {
        payload: payload.clone(),
        approvals: vec![
            sign_ep_quorum_approval(&payload, s1, BASE_NOW - 30, 1, &k1).unwrap(),
            sign_ep_quorum_approval(&payload, s2, BASE_NOW - 20, 2, &k2).unwrap(),
            sign_ep_quorum_approval(&payload, s3, BASE_NOW - 10, 3, &k3).unwrap(),
        ],
    };
    let canonical_bytes = canonical_payload_bytes(&payload).unwrap();
    let grant_digest_hex = hex::encode(blake3::hash(&canonical_bytes).as_bytes());
    let now_ms = BASE_NOW * 1_000;

    let consumer = WardenW1CapabilityBrokerGate::new(verifier.clone());

    // 1. Ausência de FullChainLeashProof em OFFENSIVE_CRITICAL deve falhar fechado (R-I36).
    let err = consumer
        .authorize_offensive_dispatch(
            &payload.action_id,
            &payload.target_resource,
            RiskTier::Critical,
            OffensiveTier::Critical,
            Some(&grant),
            None,
            BASE_NOW,
            now_ms,
        )
        .expect_err("OFFENSIVE_CRITICAL sem prova LEASH full-chain deve falhar fechado (T-R-33)");
    assert!(
        matches!(err, EpQuorumError::MissingOrInvalidFullChainLeash { .. }),
        "esperado MissingOrInvalidFullChainLeash, obtido: {err:?}"
    );

    // 2. Cabeçalhos de relayer intermediário alegando verificação/frescor NUNCA dispensam cadeia válida.
    let mut forged_relayer_only = FullChainLeashProof {
        hops: Vec::new(),
        relayer_headers: HashMap::from([
            ("x-leash-verified".to_string(), "true".to_string()),
            ("x-zombie-age-ms".to_string(), "0".to_string()),
        ]),
    };
    let err = consumer
        .authorize_offensive_dispatch(
            &payload.action_id,
            &payload.target_resource,
            RiskTier::Critical,
            OffensiveTier::Critical,
            Some(&grant),
            Some(&forged_relayer_only),
            BASE_NOW,
            now_ms,
        )
        .expect_err("cadeia vazia com cabeçalho de relayer deve falhar fechado (T-R-33)");
    assert!(
        matches!(err, EpQuorumError::MissingOrInvalidFullChainLeash { .. }),
        "esperado MissingOrInvalidFullChainLeash, obtido: {err:?}"
    );

    // 3. Relayer malicioso substituindo elo intermediário por chave não delegada deve ser rejeitado.
    let valid_proof = build_valid_full_chain_leash_proof(
        &root_sk,
        &hop1_sk,
        &leaf_sk,
        &grant_digest_hex,
        now_ms - 500,
    );
    let mut spliced_proof = valid_proof.clone();
    spliced_proof.hops[1] = FullChainLeashHop::sign(
        1,
        11,
        now_ms - 460,
        spliced_proof.hops[0].worker_id_hash_hex.clone(),
        spliced_proof.hops[0].canonical_digest_hex(),
        Some(hex::encode(leaf_sk.verifying_key().to_bytes())),
        None,
        &rogue_relayer_sk,
    );
    spliced_proof
        .relayer_headers
        .insert("x-leash-verified".to_string(), "true".to_string());
    let err = consumer
        .authorize_offensive_dispatch(
            &payload.action_id,
            &payload.target_resource,
            RiskTier::Critical,
            OffensiveTier::Critical,
            Some(&grant),
            Some(&spliced_proof),
            BASE_NOW,
            now_ms,
        )
        .expect_err("cadeia adulterada por relayer intermediário deve ser rejeitada (T-R-33)");
    assert!(
        matches!(err, EpQuorumError::MissingOrInvalidFullChainLeash { .. }),
        "esperado MissingOrInvalidFullChainLeash, obtido: {err:?}"
    );

    // 4. Prova vinculada a outro grant_digest_hex não pode ser reutilizada.
    let wrong_grant_proof = build_valid_full_chain_leash_proof(
        &root_sk,
        &hop1_sk,
        &leaf_sk,
        &"ab".repeat(32),
        now_ms - 500,
    );
    let err = consumer
        .authorize_offensive_dispatch(
            &payload.action_id,
            &payload.target_resource,
            RiskTier::Critical,
            OffensiveTier::Critical,
            Some(&grant),
            Some(&wrong_grant_proof),
            BASE_NOW,
            now_ms,
        )
        .expect_err("prova LEASH de outro grant deve ser rejeitada (T-R-33)");
    assert!(
        matches!(err, EpQuorumError::MissingOrInvalidFullChainLeash { .. }),
        "esperado MissingOrInvalidFullChainLeash, obtido: {err:?}"
    );

    // 5. Violação do bound Zombie (observed_age_ms = Wmax + Δh + ϵ + 1) falha fechado (R-I37),
    //    mesmo quando relayer mente idade 0 nos cabeçalhos.
    let mut expired_zombie_proof = build_valid_full_chain_leash_proof(
        &root_sk,
        &hop1_sk,
        &leaf_sk,
        &grant_digest_hex,
        now_ms - (max_allowed_age_ms + 1),
    );
    expired_zombie_proof
        .relayer_headers
        .insert("x-zombie-age-ms".to_string(), "0".to_string());
    let err = consumer
        .authorize_offensive_dispatch(
            &payload.action_id,
            &payload.target_resource,
            RiskTier::Critical,
            OffensiveTier::Critical,
            Some(&grant),
            Some(&expired_zombie_proof),
            BASE_NOW,
            now_ms,
        )
        .expect_err("idade acima de Wmax + Δh + ϵ deve falhar fechado (T-R-33 / R-I37)");
    assert!(
        matches!(
            err,
            EpQuorumError::ZombieBoundViolation {
                observed_age_ms: 1_301,
                max_allowed_ms: 1_300,
                ..
            }
        ),
        "esperado ZombieBoundViolation(1301 > 1300), obtido: {err:?}"
    );

    // 6. Timestamp futuro no beacon raiz para fraudar idade negativa deve ser rejeitado.
    let future_proof = build_valid_full_chain_leash_proof(
        &root_sk,
        &hop1_sk,
        &leaf_sk,
        &grant_digest_hex,
        now_ms + 1,
    );
    let err = consumer
        .authorize_offensive_dispatch(
            &payload.action_id,
            &payload.target_resource,
            RiskTier::Critical,
            OffensiveTier::Critical,
            Some(&grant),
            Some(&future_proof),
            BASE_NOW,
            now_ms,
        )
        .expect_err("timestamp futuro no beacon LEASH deve falhar fechado (T-R-33)");
    assert!(
        matches!(err, EpQuorumError::MissingOrInvalidFullChainLeash { .. }),
        "esperado MissingOrInvalidFullChainLeash, obtido: {err:?}"
    );

    // 7. Fronteira exata do bound Zombie (observed_age_ms == Wmax + Δh + ϵ) com cadeia válida passa
    //    tanto no WardenW1CapabilityBrokerGate quanto no GovernanceEngine.
    let exact_boundary_proof = build_valid_full_chain_leash_proof(
        &root_sk,
        &hop1_sk,
        &leaf_sk,
        &grant_digest_hex,
        now_ms - max_allowed_age_ms,
    );
    let verified = consumer
        .authorize_offensive_dispatch(
            &payload.action_id,
            &payload.target_resource,
            RiskTier::Critical,
            OffensiveTier::Critical,
            Some(&grant),
            Some(&exact_boundary_proof),
            BASE_NOW,
            now_ms,
        )
        .expect("cadeia LEASH full-chain válida exatamente na fronteira Wmax + Δh + ϵ deve passar");
    assert_eq!(verified.grant_id, payload.grant_id);

    let mut engine = build_test_engine(verifier);
    let (_, lease) = engine
        .authorize_warden_w1_offensive_dispatch(
            "rt-warden-w1-offensive",
            &payload.action_id,
            &payload.target_resource,
            RiskTier::Critical,
            OffensiveTier::Critical,
            Some(&grant),
            Some(&exact_boundary_proof),
            BASE_NOW,
            now_ms,
        )
        .expect("GovernanceEngine deve autorizar despacho OFFENSIVE_CRITICAL com prova válida");
    assert!(lease.decision.allowed);

    // Tentativa bloqueada no GovernanceEngine registra rejeição fail-closed no AuditLedger.
    forged_relayer_only.hops.clear();
    let engine_err = engine
        .authorize_warden_w1_offensive_dispatch(
            "rt-warden-w1-offensive",
            &payload.action_id,
            &payload.target_resource,
            RiskTier::Critical,
            OffensiveTier::Critical,
            Some(&grant),
            Some(&forged_relayer_only),
            BASE_NOW,
            now_ms,
        )
        .expect_err("GovernanceEngine deve rejeitar despacho OFFENSIVE_CRITICAL sem cadeia válida");
    assert!(matches!(
        engine_err,
        GovernanceError::EpQuorum(EpQuorumError::MissingOrInvalidFullChainLeash { .. })
    ));

    // 8. OffensiveTier::Standard sem prova LEASH continua permitido para grants válidos.
    let standard_verified = consumer
        .authorize_offensive_dispatch(
            &payload.action_id,
            &payload.target_resource,
            RiskTier::Critical,
            OffensiveTier::Standard,
            Some(&grant),
            None,
            BASE_NOW,
            now_ms,
        )
        .expect("OffensiveTier::Standard não exige FullChainLeashProof");
    assert_eq!(standard_verified.grant_id, payload.grant_id);
}
