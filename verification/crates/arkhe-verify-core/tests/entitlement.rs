use arkhe_verify_core::entitlement::{self, Entitlement, Token, PROFILE};
use ed25519_dalek::SigningKey;

fn issuer() -> (SigningKey, [u8; 32]) {
    let k = SigningKey::from_bytes(&[91; 32]);
    let p = k.verifying_key().to_bytes();
    (k, p)
}
fn sample(k: &SigningKey, mode: &str) -> Entitlement {
    Entitlement {
        profile: PROFILE.into(),
        product: "p1".into(),
        tier: "team".into(),
        mode: mode.into(),
        license_id: "lic_123".into(),
        instance_id: "ins_456".into(),
        issued_at: 1_000,
        expires_at: Some(2_000),
        key_id: hex::encode(k.verifying_key().to_bytes()),
    }
}
fn raw(t: &Token) -> Vec<u8> {
    serde_json::to_vec(t).unwrap()
}

#[test]
fn signed_token_round_trips_offline() {
    let (k, p) = issuer();
    let t = entitlement::sign(&sample(&k, "prod"), &k).unwrap();
    assert_eq!(
        entitlement::verify(&raw(&t), &[p], 1_500, false).unwrap(),
        sample(&k, "prod")
    );
}

#[test]
fn tampering_untrusted_keys_and_time_fail_closed() {
    let (k, p) = issuer();
    let t = entitlement::sign(&sample(&k, "prod"), &k).unwrap();
    let mut upgraded = t.clone();
    upgraded.payload = upgraded.payload.replace("\"team\"", "\"commercial\"");
    assert!(entitlement::verify(&raw(&upgraded), &[p], 1_500, false).is_err());
    let mut sig = t.clone();
    sig.signature.replace_range(0..2, "00");
    assert!(entitlement::verify(&raw(&sig), &[p], 1_500, false).is_err());
    let other = SigningKey::from_bytes(&[92; 32]).verifying_key().to_bytes();
    assert!(entitlement::verify(&raw(&t), &[other], 1_500, false).is_err());
    assert!(entitlement::verify(&raw(&t), &[p], 2_000, false).is_err());
    assert!(entitlement::verify(&raw(&t), &[p], 0, false).is_err());
    assert!(entitlement::verify(b"{}", &[p], 1_500, false).is_err());
    assert!(entitlement::verify(&vec![b' '; 9000], &[p], 1_500, false).is_err());
}

#[test]
fn self_signed_payload_with_foreign_key_id_is_rejected() {
    let (_, p) = issuer();
    let rogue = SigningKey::from_bytes(&[93; 32]);
    let t = entitlement::sign(&sample(&rogue, "prod"), &rogue).unwrap();
    assert!(entitlement::verify(&raw(&t), &[p], 1_500, false).is_err());
}

#[test]
fn test_mode_requires_opt_in_and_profile_is_enforced() {
    let (k, p) = issuer();
    let t = entitlement::sign(&sample(&k, "test"), &k).unwrap();
    assert!(entitlement::verify(&raw(&t), &[p], 1_500, false).is_err());
    assert!(entitlement::verify(&raw(&t), &[p], 1_500, true).is_ok());
    let mut bad = sample(&k, "prod");
    bad.tier = "enterprise".into();
    assert!(entitlement::sign(&bad, &k).is_err());
    let mut wrong_key = sample(&k, "prod");
    wrong_key.key_id = hex::encode([0u8; 32]);
    assert!(entitlement::sign(&wrong_key, &k).is_err());
}

#[test]
fn pqc_strict_accepts_hybrid_and_mldsa65_and_rejects_isolated_ed25519() {
    use arkhe_core::pqc_auth::{keygen_ml_dsa_65_from_seed, PqcAuthProfile};
    use arkhe_verify_core::entitlement::TrustedEntitlementKey;

    let (ed_sk, ed_pk) = issuer();
    let (pqc_pk, pqc_sk) = keygen_ml_dsa_65_from_seed(&[0x77u8; 32]);
    let strict = PqcAuthProfile::pqc_strict();

    let trusted = vec![
        TrustedEntitlementKey::HybridEd25519MlDsa65 {
            ed25519: ed_pk,
            ml_dsa_65: pqc_pk.clone(),
        },
        TrustedEntitlementKey::MlDsa65(pqc_pk.clone()),
    ];

    let ent_hybrid = sample(&ed_sk, "prod");
    let tok_hybrid = entitlement::sign_hybrid(&ent_hybrid, &ed_sk, &pqc_sk).unwrap();
    assert_eq!(
        entitlement::verify_with_profile(&raw(&tok_hybrid), &trusted, &strict, 1_500, false)
            .unwrap(),
        ent_hybrid
    );

    let mut ent_pqc = sample(&ed_sk, "prod");
    ent_pqc.key_id = entitlement::ml_dsa_65_key_id_hex(&pqc_pk);
    let tok_pqc = entitlement::sign_ml_dsa_65(&ent_pqc, &pqc_pk, &pqc_sk).unwrap();
    assert_eq!(
        entitlement::verify_with_profile(&raw(&tok_pqc), &trusted, &strict, 1_500, false).unwrap(),
        ent_pqc
    );

    // Ed25519 isolado deve ser rejeitado fail-closed sob pqc_strict.
    let tok_legacy = entitlement::sign(&sample(&ed_sk, "prod"), &ed_sk).unwrap();
    let err = entitlement::verify_with_profile(&raw(&tok_legacy), &trusted, &strict, 1_500, false)
        .expect_err("Ed25519 isolado deve falhar fechado sob pqc_strict");
    assert!(err.contains("pqc_strict"));
}

#[test]
fn rejects_duplicate_json_keys_and_trailing_data_f01() {
    use ed25519_dalek::Signer as _;

    let (k, p) = issuer();
    let tok = entitlement::sign(&sample(&k, "prod"), &k).unwrap();

    // 1. Chave duplicada no envelope externo Token JSON (AACA-F0.1).
    let dup_outer = format!(
        r#"{{"payload":{},"signature":"{}","signature":"{}"}}"#,
        serde_json::to_string(&tok.payload).unwrap(),
        tok.signature,
        tok.signature
    );
    assert_eq!(
        entitlement::verify(dup_outer.as_bytes(), &[p], 1_500, false),
        Err("malformed entitlement token")
    );

    // 2. Dados remanescentes (trailing data) após o JSON raiz do Token.
    let mut trailing_outer = raw(&tok);
    trailing_outer.extend_from_slice(b"{}");
    assert_eq!(
        entitlement::verify(&trailing_outer, &[p], 1_500, false),
        Err("malformed entitlement token")
    );

    // 3. Chave duplicada no payload interno Entitlement (mesmo com assinatura válida).
    let key_id = hex::encode(p);
    let dup_payload = format!(
        r#"{{"profile":"{}","product":"p1","tier":"personal","tier":"commercial","mode":"prod","license_id":"lic_123","instance_id":"ins_456","issued_at":1000,"expires_at":2000,"key_id":"{}"}}"#,
        PROFILE, key_id
    );
    let sig = hex::encode(
        k.sign(&entitlement::digest(dup_payload.as_bytes()).0)
            .to_bytes(),
    );
    let dup_inner_tok = Token {
        payload: dup_payload,
        signature: sig,
        alg: None,
    };
    assert_eq!(
        entitlement::verify(&raw(&dup_inner_tok), &[p], 1_500, false),
        Err("malformed entitlement payload")
    );
}

#[test]
fn rejects_malleable_hex_in_signature_and_key_id() {
    use ed25519_dalek::Signer as _;

    let (k, p) = issuer();
    let tok = entitlement::sign(&sample(&k, "prod"), &k).unwrap();

    // 1. Assinatura em hex maiúsculo, com prefixo 0x ou com whitespace deve ser rejeitada.
    for bad_sig in [
        tok.signature.to_uppercase(),
        format!("0x{}", tok.signature),
        format!(" {} ", tok.signature),
    ] {
        let mut mutated = tok.clone();
        mutated.signature = bad_sig;
        assert_eq!(
            entitlement::verify(&raw(&mutated), &[p], 1_500, false),
            Err("invalid entitlement signature encoding")
        );
    }

    // 2. key_id em hex maiúsculo ou com whitespace (mesmo com assinatura válida) deve ser rejeitado.
    let mut upper_ent = sample(&k, "prod");
    upper_ent.key_id = upper_ent.key_id.to_uppercase();
    let upper_payload = serde_json::to_string(&upper_ent).unwrap();
    let upper_key_tok = Token {
        signature: hex::encode(
            k.sign(&entitlement::digest(upper_payload.as_bytes()).0)
                .to_bytes(),
        ),
        payload: upper_payload,
        alg: None,
    };
    assert_eq!(
        entitlement::verify(&raw(&upper_key_tok), &[p], 1_500, false),
        Err("entitlement payload violates profile")
    );

    let mut ws_ent = sample(&k, "prod");
    ws_ent.key_id = format!(" {} ", &ws_ent.key_id[..62]);
    let ws_payload = serde_json::to_string(&ws_ent).unwrap();
    let ws_key_tok = Token {
        signature: hex::encode(
            k.sign(&entitlement::digest(ws_payload.as_bytes()).0)
                .to_bytes(),
        ),
        payload: ws_payload,
        alg: None,
    };
    assert_eq!(
        entitlement::verify(&raw(&ws_key_tok), &[p], 1_500, false),
        Err("entitlement payload violates profile")
    );
}
