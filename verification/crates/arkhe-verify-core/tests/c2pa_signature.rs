use arkhe_verify_core::c2pa::signature::{
    signing_payload, verify, Envelope, SignatureVerification, TrustRoot, TrustRoots, PROFILE,
};
use ed25519_dalek::{Signer, SigningKey};
use serde_json::{json, Value};

fn key() -> SigningKey {
    SigningKey::from_bytes(&[7u8; 32])
}

fn claim() -> Value {
    json!({
        "instanceID": "urn:arkhe:test",
        "claim_generator_info": [],
        "signature": "sha256",
        "created_assertions": []
    })
}

fn envelope(claim: &Value, kid: &str, issuer: &str, alg: &str, signature_hex: &str) -> String {
    serde_json::to_string(&json!({
        "schema": 1,
        "profile": PROFILE,
        "claim": claim.clone(),
        "signer": {"kid": kid, "issuer": issuer, "alg": alg},
        "signature_hex": signature_hex,
    }))
    .unwrap()
}

fn roots(root: TrustRoot) -> String {
    serde_json::to_string(&TrustRoots {
        schema: 1,
        profile: PROFILE.into(),
        roots: vec![root],
    })
    .unwrap()
}

fn active_root() -> TrustRoot {
    TrustRoot {
        kid: "signer-1".into(),
        issuer: "arkhe.test".into(),
        public_key_hex: hex::encode(key().verifying_key().to_bytes()),
        status: "active".into(),
    }
}

fn signed(claim: &Value, kid: &str, issuer: &str, alg: &str) -> String {
    let payload = signing_payload(claim, kid, issuer, alg).unwrap();
    hex::encode(key().sign(&payload).to_bytes())
}

fn assert_status(result: SignatureVerification, status: &str, verified: bool) {
    assert_eq!(result.status, status);
    assert_eq!(result.signature_verified, verified);
    assert_equal_scope(&result);
}

fn assert_equal_scope(result: &SignatureVerification) {
    assert_eq!(result.profile, PROFILE);
    assert_eq!(result.provenance_verification, "NOT_PERFORMED");
    assert_eq!(result.c2pa_standard_validation, "NOT_PERFORMED");
    assert!(!result.authority);
}

#[test]
fn minimal_vector_signing_payload_is_pinned() {
    let document: Value =
        serde_json::from_str(include_str!("../../../vectors/c2pa/valid-minimal.json")).unwrap();
    let payload = signing_payload(
        &document["input"]["claim_v2"],
        "signer-1",
        "arkhe.test",
        "Ed25519",
    )
    .unwrap();
    assert!(payload.starts_with(b"AKG:C2PA-CLAIM-SIG:v1\0"));
    assert_eq!(
        hex::encode(&payload),
        "414b473a433250412d434c41494d2d5349473a763100a563616c676745643235353139636b6964687369676e65722d31666973737565726a61726b68652e746573746770726f66696c65781d61726b68652d633270612d636c61696d2d7369676e61747572652d76316c636c61696d5f736861323536784063313233613764323433353436313931303830373366383965313534613331666363383733373762393039333163653763306562386362383637373733646434"
    );
}

#[test]
fn valid_signature_over_pinned_ed25519_root() {
    let claim = claim();
    let signature = signed(&claim, "signer-1", "arkhe.test", "Ed25519");
    let result = verify(
        &envelope(&claim, "signer-1", "arkhe.test", "Ed25519", &signature),
        &roots(active_root()),
    )
    .unwrap();
    assert_status(result.clone(), "SIGNATURE_VALID", true);
    assert_eq!(result.signer_kid.as_deref(), Some("signer-1"));
    assert_eq!(result.signer_issuer.as_deref(), Some("arkhe.test"));
    assert_eq!(result.trust_root_status, "ACTIVE");
    assert_eq!(result.claim_canonical_sha256.as_ref().unwrap().len(), 64);
    assert_eq!(result.signed_payload_sha256.as_ref().unwrap().len(), 64);
}

#[test]
fn tampered_claim_reuses_signature_and_fails() {
    let original = claim();
    let signature = signed(&original, "signer-1", "arkhe.test", "Ed25519");
    let mut tampered = original.clone();
    tampered["instanceID"] = json!("urn:arkhe:tampered");
    let result = verify(
        &envelope(&tampered, "signer-1", "arkhe.test", "Ed25519", &signature),
        &roots(active_root()),
    )
    .unwrap();
    assert_status(result, "SIGNATURE_INVALID", false);
}

#[test]
fn identity_binding_includes_kid_and_issuer() {
    let claim = claim();
    let signature = signed(&claim, "signer-1", "arkhe.test", "Ed25519");
    for (kid, issuer) in [("signer-2", "arkhe.test"), ("signer-1", "evil.test")] {
        let mut root = active_root();
        root.kid = kid.into();
        root.issuer = issuer.into();
        let result = verify(
            &envelope(&claim, kid, issuer, "Ed25519", &signature),
            &roots(root),
        )
        .unwrap();
        assert_status(result, "SIGNATURE_INVALID", false);
    }
}

#[test]
fn missing_and_revoked_roots_are_rejected() {
    let claim = claim();
    let signature = signed(&claim, "signer-1", "arkhe.test", "Ed25519");
    let signed_envelope = envelope(&claim, "signer-1", "arkhe.test", "Ed25519", &signature);

    let missing = verify(
        &signed_envelope,
        &roots(TrustRoot {
            kid: "other".into(),
            ..active_root()
        }),
    )
    .unwrap();
    assert_status(missing.clone(), "TRUST_ROOT_REJECTED", false);
    assert_eq!(missing.trust_root_status, "MISSING");

    let mut revoked_root = active_root();
    revoked_root.status = "revoked".into();
    let revoked = verify(&signed_envelope, &roots(revoked_root)).unwrap();
    assert_status(revoked.clone(), "TRUST_ROOT_REJECTED", false);
    assert_eq!(revoked.trust_root_status, "REVOKED");
}

#[test]
fn matching_identity_with_rogue_key_fails_signature() {
    let claim = claim();
    let signature = signed(&claim, "signer-1", "arkhe.test", "Ed25519");
    let rogue = SigningKey::from_bytes(&[9u8; 32]);
    let result = verify(
        &envelope(&claim, "signer-1", "arkhe.test", "Ed25519", &signature),
        &roots(TrustRoot {
            public_key_hex: hex::encode(rogue.verifying_key().to_bytes()),
            ..active_root()
        }),
    )
    .unwrap();
    assert_status(result, "SIGNATURE_INVALID", false);
}

#[test]
fn unsupported_algorithm_never_reports_verification() {
    let claim = claim();
    let signature = signed(&claim, "signer-1", "arkhe.test", "ML-DSA-65");
    let result = verify(
        &envelope(&claim, "signer-1", "arkhe.test", "ML-DSA-65", &signature),
        &roots(active_root()),
    )
    .unwrap();
    assert_status(result, "SIGNATURE_UNSUPPORTED", false);
}

#[test]
fn malformed_profiles_duplicates_and_fields_are_errors() {
    let claim = claim();
    let signature = signed(&claim, "signer-1", "arkhe.test", "Ed25519");
    let signed_envelope = envelope(&claim, "signer-1", "arkhe.test", "Ed25519", &signature);

    let mut wrong_profile: TrustRoots = serde_json::from_str(&roots(active_root())).expect("roots");
    wrong_profile.profile = "other".into();
    assert!(verify(
        &signed_envelope,
        &serde_json::to_string(&wrong_profile).unwrap()
    )
    .is_err());

    let duplicate = serde_json::to_string(&json!({
        "schema": 1,
        "profile": PROFILE,
        "roots": [active_root_json(), active_root_json()]
    }))
    .unwrap();
    assert!(verify(&signed_envelope, &duplicate).is_err());

    let unknown = serde_json::to_string(&json!({
        "schema": 1,
        "profile": PROFILE,
        "claim": claim.clone(),
        "signer": {"kid": "signer-1", "issuer": "arkhe.test", "alg": "Ed25519"},
        "signature_hex": signature,
        "extra": true
    }))
    .unwrap();
    assert!(verify(&unknown, &roots(active_root())).is_err());

    let short_signature = envelope(&claim, "signer-1", "arkhe.test", "Ed25519", "00");
    assert!(verify(&short_signature, &roots(active_root())).is_err());
}

fn active_root_json() -> Value {
    json!({
        "kid": "signer-1",
        "issuer": "arkhe.test",
        "public_key_hex": hex::encode(key().verifying_key().to_bytes()),
        "status": "active"
    })
}

#[test]
fn signing_payload_is_deterministic_and_domain_separated() {
    let first = signing_payload(&claim(), "signer-1", "arkhe.test", "Ed25519").unwrap();
    let second = signing_payload(&claim(), "signer-1", "arkhe.test", "Ed25519").unwrap();
    assert_eq!(first, second);
    assert!(first.starts_with(arkhe_verify_core::c2pa::signature::DOMAIN));
    let changed = signing_payload(&claim(), "signer-1", "arkhe.test", "RSA").unwrap();
    assert_ne!(first, changed);
}

#[test]
fn envelope_deserialization_rejects_unknown_fields() {
    let raw = r#"{"schema":1,"profile":"arkhe-c2pa-claim-signature-v1","claim":{},"signer":{"kid":"a","issuer":"b","alg":"Ed25519"},"signature_hex":"","unexpected":1}"#;
    let parsed: Result<Envelope, _> = serde_json::from_str(raw);
    assert!(parsed.is_err());
}

fn build_es256_fixture(
    claim_value: &Value,
    not_before: u64,
    not_after: u64,
    ca_flag: bool,
) -> (String, String, String) {
    use arkhe_verify_core::c2pa::claim::canonicalize_claim_v2;
    use arkhe_verify_core::c2pa::cose::{
        build_p256_cert_der, cose_sig_structure, encode_cose_protected_header, encode_cose_sign1,
        COSE_ALG_ES256,
    };
    use arkhe_verify_core::c2pa::signature::STANDARD_PROFILE;
    use p256::ecdsa::{signature::Signer as _, Signature as P256Signature, SigningKey as P256Key};

    let ca_key = P256Key::from_slice(&[0x11u8; 32]).unwrap();
    let leaf_key = P256Key::from_slice(&[0x22u8; 32]).unwrap();
    let ca_der = build_p256_cert_der(
        1,
        "Arkhe C2PA Test Root CA",
        "Arkhe C2PA Test Root CA",
        not_before,
        not_after,
        ca_key.verifying_key(),
        &ca_key,
        ca_flag,
    )
    .unwrap();
    let leaf_der = build_p256_cert_der(
        2,
        "Arkhe C2PA Signer",
        "Arkhe C2PA Test Root CA",
        not_before,
        not_after,
        leaf_key.verifying_key(),
        &ca_key,
        false,
    )
    .unwrap();

    let canonical = canonicalize_claim_v2(claim_value).unwrap();
    let protected = encode_cose_protected_header(COSE_ALG_ES256, std::slice::from_ref(&leaf_der));
    let sig_structure = cose_sig_structure(&protected, &canonical);
    let sig: P256Signature = leaf_key.sign(&sig_structure);
    let cose_bytes = encode_cose_sign1(
        COSE_ALG_ES256,
        std::slice::from_ref(&leaf_der),
        &sig.to_bytes()[..],
    );

    let env_json = serde_json::to_string(&json!({
        "schema": 1,
        "profile": STANDARD_PROFILE,
        "claim": claim_value,
        "cose_sign1_hex": hex::encode(&cose_bytes),
    }))
    .unwrap();
    let roots_json = serde_json::to_string(&json!({
        "schema": 1,
        "profile": STANDARD_PROFILE,
        "evaluation_time_unix": 1770000000u64,
        "anchors": [{
            "anchor_id": "arkhe-c2pa-root-1",
            "issuer_label": "Arkhe C2PA Test Root CA",
            "cert_der_hex": hex::encode(&ca_der),
            "status": "active",
        }],
    }))
    .unwrap();
    (env_json, roots_json, hex::encode(&cose_bytes))
}

#[test]
fn standard_cose_es256_x509_chain_verifies_offline() {
    use arkhe_verify_core::c2pa::signature::{verify_standard, STANDARD_PROFILE};

    let document: Value =
        serde_json::from_str(include_str!("../../../vectors/c2pa/valid-minimal.json")).unwrap();
    let (env_json, roots_json, _) =
        build_es256_fixture(&document["input"]["claim_v2"], 1700000000, 1900000000, true);

    let via_standard = verify_standard(&env_json, &roots_json).unwrap();
    let via_dispatch = verify(&env_json, &roots_json).unwrap();
    for res in [via_standard, via_dispatch] {
        assert_eq!(res.profile, STANDARD_PROFILE);
        assert_eq!(res.status, "SIGNATURE_VALID");
        assert!(res.signature_verified);
        assert_eq!(res.trust_root_status, "ACTIVE");
        assert_eq!(res.c2pa_standard_validation, "COSE_SIGN1_X509_VERIFIED");
        assert_eq!(res.provenance_verification, "OFFLINE_X509_CHAIN_VERIFIED");
        assert!(!res.authority);
        assert_eq!(res.signer_kid.as_deref(), Some("Arkhe C2PA Signer"));
        assert_eq!(
            res.signer_issuer.as_deref(),
            Some("Arkhe C2PA Test Root CA")
        );
    }
}

#[test]
fn standard_cose_eddsa_three_cert_chain_with_intermediate_verifies() {
    use arkhe_verify_core::c2pa::claim::canonicalize_claim_v2;
    use arkhe_verify_core::c2pa::cose::{
        build_ed25519_cert_der, cose_sig_structure, encode_cose_protected_header,
        encode_cose_sign1, COSE_ALG_EDDSA,
    };
    use arkhe_verify_core::c2pa::signature::{verify_standard, STANDARD_PROFILE};

    let root_key = SigningKey::from_bytes(&[0x31u8; 32]);
    let inter_key = SigningKey::from_bytes(&[0x32u8; 32]);
    let leaf_key = SigningKey::from_bytes(&[0x33u8; 32]);

    let root_der = build_ed25519_cert_der(
        1,
        "Arkhe Ed25519 Root CA",
        "Arkhe Ed25519 Root CA",
        1700000000,
        1900000000,
        &root_key.verifying_key(),
        &root_key,
        true,
    )
    .unwrap();
    let inter_der = build_ed25519_cert_der(
        2,
        "Arkhe Ed25519 Intermediate CA",
        "Arkhe Ed25519 Root CA",
        1700000000,
        1900000000,
        &inter_key.verifying_key(),
        &root_key,
        true,
    )
    .unwrap();
    let leaf_der = build_ed25519_cert_der(
        3,
        "Arkhe Ed25519 Leaf Signer",
        "Arkhe Ed25519 Intermediate CA",
        1700000000,
        1900000000,
        &leaf_key.verifying_key(),
        &inter_key,
        false,
    )
    .unwrap();

    let claim_val = claim();
    let canonical = canonicalize_claim_v2(&claim_val).unwrap();
    let chain = vec![leaf_der, inter_der];
    let protected = encode_cose_protected_header(COSE_ALG_EDDSA, &chain);
    let sig_structure = cose_sig_structure(&protected, &canonical);
    let sig = leaf_key.sign(&sig_structure);
    let cose_bytes = encode_cose_sign1(COSE_ALG_EDDSA, &chain, &sig.to_bytes());

    let env_json = serde_json::to_string(&json!({
        "schema": 1,
        "profile": STANDARD_PROFILE,
        "claim": claim_val,
        "cose_sign1_hex": hex::encode(&cose_bytes),
    }))
    .unwrap();
    let roots_json = serde_json::to_string(&json!({
        "schema": 1,
        "profile": STANDARD_PROFILE,
        "evaluation_time_unix": 1770000000u64,
        "anchors": [{
            "anchor_id": "arkhe-ed25519-root",
            "issuer_label": "Arkhe Ed25519 Root CA",
            "cert_der_hex": hex::encode(&root_der),
            "status": "active",
        }],
    }))
    .unwrap();

    let res = verify_standard(&env_json, &roots_json).unwrap();
    assert_eq!(res.status, "SIGNATURE_VALID");
    assert!(res.signature_verified);
    assert_eq!(res.c2pa_standard_validation, "COSE_SIGN1_X509_VERIFIED");
    assert_eq!(res.provenance_verification, "OFFLINE_X509_CHAIN_VERIFIED");
    assert!(!res.authority);
}

#[test]
fn standard_cose_rejects_tampered_claim_and_tampered_signature() {
    use arkhe_verify_core::c2pa::signature::verify_standard;

    let orig_claim = claim();
    let (env_json, roots_json, cose_hex) =
        build_es256_fixture(&orig_claim, 1700000000, 1900000000, true);

    // Tampered claim
    let mut env_val: Value = serde_json::from_str(&env_json).unwrap();
    env_val["claim"]["instanceID"] = json!("urn:arkhe:tampered");
    let res = verify_standard(&env_val.to_string(), &roots_json).unwrap();
    assert_eq!(res.status, "SIGNATURE_INVALID");
    assert!(!res.signature_verified);
    assert_eq!(res.c2pa_standard_validation, "FAILED");
    assert!(!res.authority);

    // Tampered signature byte (flip last byte of COSE_Sign1)
    let mut cose_bytes = hex::decode(&cose_hex).unwrap();
    let last = cose_bytes.len() - 1;
    cose_bytes[last] ^= 0xff;
    let mut env_sig: Value = serde_json::from_str(&env_json).unwrap();
    env_sig["cose_sign1_hex"] = json!(hex::encode(&cose_bytes));
    let res2 = verify_standard(&env_sig.to_string(), &roots_json).unwrap();
    assert_eq!(res2.status, "SIGNATURE_INVALID");
    assert!(!res2.signature_verified);
    assert_eq!(res2.c2pa_standard_validation, "FAILED");
    assert!(!res2.authority);
}

#[test]
fn standard_cose_rejects_expired_revoked_untrusted_and_non_ca_chains() {
    use arkhe_verify_core::c2pa::signature::verify_standard;

    let orig_claim = claim();
    let (env_json, roots_json, _) = build_es256_fixture(&orig_claim, 1700000000, 1800000000, true);

    // Expired at evaluation_time_unix
    let mut expired_roots: Value = serde_json::from_str(&roots_json).unwrap();
    expired_roots["evaluation_time_unix"] = json!(1850000000u64);
    let res_exp = verify_standard(&env_json, &expired_roots.to_string()).unwrap();
    assert_eq!(res_exp.status, "CERTIFICATE_INVALID");
    assert!(!res_exp.signature_verified);
    assert_eq!(res_exp.c2pa_standard_validation, "FAILED");

    // Revoked anchor
    let mut revoked_roots: Value = serde_json::from_str(&roots_json).unwrap();
    revoked_roots["anchors"][0]["status"] = json!("revoked");
    let res_rev = verify_standard(&env_json, &revoked_roots.to_string()).unwrap();
    assert_eq!(res_rev.status, "TRUST_ROOT_REJECTED");
    assert_eq!(res_rev.trust_root_status, "REVOKED");
    assert!(!res_rev.signature_verified);

    // Non-CA anchor rejected
    let (non_ca_env, non_ca_roots, _) =
        build_es256_fixture(&orig_claim, 1700000000, 1900000000, false);
    let res_non_ca = verify_standard(&non_ca_env, &non_ca_roots).unwrap();
    assert_eq!(res_non_ca.status, "TRUST_ROOT_REJECTED");
    assert!(!res_non_ca.signature_verified);
}

#[test]
fn standard_cose_rejects_oversize_input_and_unsupported_alg() {
    use arkhe_verify_core::c2pa::cose::{build_p256_cert_der, encode_cose_sign1};
    use arkhe_verify_core::c2pa::signature::{
        verify_standard, MAX_STANDARD_INPUT_BYTES, STANDARD_PROFILE,
    };
    use p256::ecdsa::SigningKey as P256Key;

    let huge = " ".repeat(MAX_STANDARD_INPUT_BYTES + 1);
    assert!(verify_standard(&huge, "{}").is_err());

    let ca_key = P256Key::from_slice(&[0x11u8; 32]).unwrap();
    let ca_der = build_p256_cert_der(
        1,
        "Arkhe Root",
        "Arkhe Root",
        1700000000,
        1900000000,
        ca_key.verifying_key(),
        &ca_key,
        true,
    )
    .unwrap();
    // Unsupported COSE alg -257 (RS256, prohibited by C2PA 2.x)
    let cose_bytes = encode_cose_sign1(-257, std::slice::from_ref(&ca_der), &[0u8; 64]);
    let env_json = serde_json::to_string(&json!({
        "schema": 1,
        "profile": STANDARD_PROFILE,
        "claim": claim(),
        "cose_sign1_hex": hex::encode(&cose_bytes),
    }))
    .unwrap();
    let roots_json = serde_json::to_string(&json!({
        "schema": 1,
        "profile": STANDARD_PROFILE,
        "evaluation_time_unix": 1770000000u64,
        "anchors": [{
            "anchor_id": "root-1",
            "issuer_label": "Arkhe Root",
            "cert_der_hex": hex::encode(&ca_der),
            "status": "active",
        }],
    }))
    .unwrap();
    let res = verify_standard(&env_json, &roots_json).unwrap();
    assert_eq!(res.status, "SIGNATURE_UNSUPPORTED");
    assert!(!res.signature_verified);
    assert_eq!(res.c2pa_standard_validation, "UNSUPPORTED");
    assert!(!res.authority);
}

#[cfg(feature = "c2pa-standard")]
#[test]
fn in_process_c2pa_asset_binding_enforces_claim_digest_and_tamper_resistance() {
    use arkhe_verify_core::c2pa::cose::{build_p256_cert_der, COSE_ALG_ES256};
    use arkhe_verify_core::c2pa::jumbf::build_c2pa_signed_jpeg_with_claim;
    use arkhe_verify_core::c2pa::signature::verify_with_c2pa_asset;
    use arkhe_verify_core::error::VerifyError;
    use p256::ecdsa::{signature::Signer as _, Signature as P256Signature, SigningKey as P256Key};

    const MINIMAL_JPEG: &[u8] = &[
        0xFF, 0xD8, 0xFF, 0xE0, 0x00, 0x10, 0x4A, 0x46, 0x49, 0x46, 0x00, 0x01, 0x01, 0x00, 0x00,
        0x01, 0x00, 0x01, 0x00, 0x00, 0xFF, 0xD9,
    ];

    let not_before = 1_700_000_000u64;
    let not_after = 1_900_000_000u64;
    let eval_time = 1_770_000_000u64;

    let root_key = P256Key::from_slice(&[0x51u8; 32]).unwrap();
    let leaf_key = P256Key::from_slice(&[0x52u8; 32]).unwrap();
    let root_der = build_p256_cert_der(
        1,
        "Arkhe In-Process Root CA",
        "Arkhe In-Process Root CA",
        not_before,
        not_after,
        root_key.verifying_key(),
        &root_key,
        true,
    )
    .unwrap();
    let leaf_der = build_p256_cert_der(
        2,
        "Arkhe In-Process Signer",
        "Arkhe In-Process Root CA",
        not_before,
        not_after,
        leaf_key.verifying_key(),
        &root_key,
        false,
    )
    .unwrap();
    let root_pem =
        der::pem::encode_string("CERTIFICATE", der::pem::LineEnding::LF, &root_der).unwrap();

    let (signed_jpeg, jumbf_claim) = build_c2pa_signed_jpeg_with_claim(
        MINIMAL_JPEG,
        "urn:c2pa:in-process-1",
        "in_process.jpg",
        COSE_ALG_ES256,
        &[leaf_der.clone(), root_der.clone()],
        |sig_structure| {
            let sig: P256Signature = leaf_key.sign(sig_structure);
            Ok(sig.to_bytes().to_vec())
        },
    )
    .unwrap();

    let sig = signed(&jumbf_claim, "signer-1", "arkhe.test", "Ed25519");
    let env_json = envelope(&jumbf_claim, "signer-1", "arkhe.test", "Ed25519", &sig);
    let roots_json = roots(active_root());

    let verified = verify_with_c2pa_asset(
        &env_json,
        &roots_json,
        &signed_jpeg,
        "image/jpeg",
        &root_pem,
        eval_time,
    )
    .unwrap();
    assert_eq!(verified.status, "SIGNATURE_VALID");
    assert!(verified.signature_verified);
    assert_eq!(verified.c2pa_standard_validation, "VALID");
    assert_eq!(verified.provenance_verification, "VERIFIED");
    assert!(!verified.authority);

    // Claim divergente em outro ativo JUMBF válido -> erro fail-closed
    let (other_jpeg, _) = build_c2pa_signed_jpeg_with_claim(
        MINIMAL_JPEG,
        "urn:c2pa:in-process-2",
        "different.jpg",
        COSE_ALG_ES256,
        &[leaf_der, root_der],
        |sig_structure| {
            let sig: P256Signature = leaf_key.sign(sig_structure);
            Ok(sig.to_bytes().to_vec())
        },
    )
    .unwrap();
    let err = verify_with_c2pa_asset(
        &env_json,
        &roots_json,
        &other_jpeg,
        "image/jpeg",
        &root_pem,
        eval_time,
    )
    .expect_err("claim JUMBF divergente deve ser rejeitado");
    assert!(matches!(err, VerifyError::InvalidInput(_)));

    // Ativo adulterado -> C2PA_STANDARD_INVALID com signature_verified = false
    let mut tampered = signed_jpeg.clone();
    let idx = tampered.len() - 3;
    tampered[idx] ^= 0xFF;
    let tampered_res = verify_with_c2pa_asset(
        &env_json,
        &roots_json,
        &tampered,
        "image/jpeg",
        &root_pem,
        eval_time,
    )
    .unwrap();
    assert_eq!(tampered_res.status, "C2PA_STANDARD_INVALID");
    assert!(!tampered_res.signature_verified);
    assert_eq!(tampered_res.c2pa_standard_validation, "INVALID");
    assert!(!tampered_res.authority);
}

#[test]
fn test_c2pa_envelope_rejects_duplicate_json_keys() {
    use arkhe_verify_core::c2pa::signature::STANDARD_PROFILE;
    use arkhe_verify_core::error::VerifyError;

    // Caso 1: chave `profile` duplicada no top-level do envelope (despacho de perfil)
    let dup_profile_envelope = format!(
        r#"{{"schema":1,"profile":"other-profile","profile":"{STANDARD_PROFILE}","claim":{{}},"cose_sign1_hex":"00"}}"#
    );
    let err_profile = verify(&dup_profile_envelope, "{}")
        .expect_err("envelope C2PA com chave profile duplicada deve falhar fechado");
    assert!(
        matches!(err_profile, VerifyError::InvalidInput(_)),
        "esperado InvalidInput para chave profile duplicada, obtido: {err_profile:?}"
    );

    // Caso 2: chave duplicada aninhada em `claim` (mesmo com assinatura válida para o valor last-key-wins)
    let valid_claim = claim();
    let signature = signed(&valid_claim, "signer-1", "arkhe.test", "Ed25519");
    let dup_claim_envelope = format!(
        r#"{{"schema":1,"profile":"{PROFILE}","claim":{{"instanceID":"urn:arkhe:shadow","instanceID":"urn:arkhe:test","claim_generator_info":[],"signature":"sha256","created_assertions":[]}},"signer":{{"kid":"signer-1","issuer":"arkhe.test","alg":"Ed25519"}},"signature_hex":"{signature}"}}"#
    );
    let err_claim = verify(&dup_claim_envelope, &roots(active_root()))
        .expect_err("envelope C2PA com chave duplicada em claim deve falhar fechado");
    assert!(
        matches!(err_claim, VerifyError::InvalidInput(_)),
        "esperado InvalidInput para chave duplicada em claim, obtido: {err_claim:?}"
    );
}

#[test]
fn test_dsse_statement_rejects_duplicate_json_keys() {
    use arkhe_verify_core::c2pa::claim::canonicalize_claim_v2;
    use arkhe_verify_core::c2pa::signature::{verify_with_sidecar_verdict, SIDECAR_PROFILE};
    use arkhe_verify_core::error::VerifyError;
    use sha2::{Digest, Sha256};

    const IN_TOTO_DSSE_PAYLOAD_TYPE: &str = "application/vnd.in-toto+json";
    const IN_TOTO_STATEMENT_TYPE: &str = "https://in-toto.io/Statement/v1";
    const SIDECAR_PREDICATE_TYPE: &str = "https://arkhe.dev/attestations/c2pa-sidecar-verdict/v1";

    fn b64_std(data: &[u8]) -> String {
        const TABLE: &[u8; 64] =
            b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut out = String::new();
        for chunk in data.chunks(3) {
            let b0 = chunk[0] as u32;
            let b1 = if chunk.len() > 1 { chunk[1] as u32 } else { 0 };
            let b2 = if chunk.len() > 2 { chunk[2] as u32 } else { 0 };
            let n = (b0 << 16) | (b1 << 8) | b2;
            out.push(TABLE[((n >> 18) & 63) as usize] as char);
            out.push(TABLE[((n >> 12) & 63) as usize] as char);
            out.push(if chunk.len() > 1 {
                TABLE[((n >> 6) & 63) as usize] as char
            } else {
                '='
            });
            out.push(if chunk.len() > 2 {
                TABLE[(n & 63) as usize] as char
            } else {
                '='
            });
        }
        out
    }

    fn dsse_pae(payload_type: &str, payload: &[u8]) -> Vec<u8> {
        let header = format!(
            "DSSEv1 {} {} {} ",
            payload_type.len(),
            payload_type,
            payload.len()
        );
        let mut out = Vec::with_capacity(header.len() + payload.len());
        out.extend_from_slice(header.as_bytes());
        out.extend_from_slice(payload);
        out
    }

    let claim_val = claim();
    let sig = signed(&claim_val, "signer-1", "arkhe.test", "Ed25519");
    let env_json = envelope(&claim_val, "signer-1", "arkhe.test", "Ed25519", &sig);
    let env_roots = roots(active_root());
    let canonical = canonicalize_claim_v2(&claim_val).unwrap();
    let claim_sha = hex::encode(Sha256::digest(&canonical));

    let sidecar_key = SigningKey::from_bytes(&[0x44u8; 32]);
    let sidecar_roots = serde_json::to_string(&TrustRoots {
        schema: 1,
        profile: SIDECAR_PROFILE.into(),
        roots: vec![TrustRoot {
            kid: "sidecar-1".into(),
            issuer: "arkhe.sidecar".into(),
            public_key_hex: hex::encode(sidecar_key.verifying_key().to_bytes()),
            status: "active".into(),
        }],
    })
    .unwrap();

    let asset_sha = "ab".repeat(32);
    let anchors_sha = "cd".repeat(32);

    // Caso 1: chave duplicada no top-level do statement DSSE (`predicateType`)
    let dup_top_stmt = format!(
        r#"{{"_type":"{IN_TOTO_STATEMENT_TYPE}","subject":[{{"name":"asset","digest":{{"sha256":"{asset_sha}"}}}}],"predicateType":"https://evil.example/v1","predicateType":"{SIDECAR_PREDICATE_TYPE}","predicate":{{"profile":"{SIDECAR_PROFILE}","c2pa_standard_validation":"VALID","provenance_verification":"VERIFIED","claim_canonical_sha256":"{claim_sha}","manifest_label":"urn:c2pa:test","trust_anchors_sha256":"{anchors_sha}","ocsp_network_disabled":true,"authority":false}}}}"#
    );
    // Caso 2: chave duplicada aninhada em `predicate` (`authority`: true seguido de false)
    let dup_nested_stmt = format!(
        r#"{{"_type":"{IN_TOTO_STATEMENT_TYPE}","subject":[{{"name":"asset","digest":{{"sha256":"{asset_sha}"}}}}],"predicateType":"{SIDECAR_PREDICATE_TYPE}","predicate":{{"profile":"{SIDECAR_PROFILE}","c2pa_standard_validation":"VALID","provenance_verification":"VERIFIED","claim_canonical_sha256":"{claim_sha}","manifest_label":"urn:c2pa:test","trust_anchors_sha256":"{anchors_sha}","ocsp_network_disabled":true,"authority":true,"authority":false}}}}"#
    );

    for (label, stmt_raw) in [
        ("top-level", dup_top_stmt),
        ("nested-predicate", dup_nested_stmt),
    ] {
        let stmt_bytes = stmt_raw.as_bytes();
        let pae = dsse_pae(IN_TOTO_DSSE_PAYLOAD_TYPE, stmt_bytes);
        let dsse_sig = sidecar_key.sign(&pae);
        let verdict = json!({
            "schema": 1,
            "profile": SIDECAR_PROFILE,
            "status": "C2PA_STANDARD_VALID",
            "c2pa_standard_validation": "VALID",
            "provenance_verification": "VERIFIED",
            "asset_sha256": asset_sha,
            "trust_anchors_sha256": anchors_sha,
            "claim_canonical_sha256": claim_sha,
            "manifest_label": "urn:c2pa:test",
            "trust_chain_valid": true,
            "ocsp_network_disabled": true,
            "dsse_receipt": {
                "payloadType": IN_TOTO_DSSE_PAYLOAD_TYPE,
                "payload": b64_std(stmt_bytes),
                "signatures": [{"keyid": "sidecar-1", "sig": b64_std(&dsse_sig.to_bytes())}]
            },
            "authority": false,
            "findings": []
        })
        .to_string();

        let err = verify_with_sidecar_verdict(
            &env_json,
            &env_roots,
            Some(&verdict),
            Some(&sidecar_roots),
        )
        .expect_err(&format!(
            "statement DSSE com chave duplicada ({label}) deve falhar fechado"
        ));
        assert!(
            matches!(err, VerifyError::InvalidInput(_)),
            "esperado InvalidInput para DSSE ({label}), obtido: {err:?}"
        );
    }
}

#[cfg(feature = "c2pa-standard")]
#[test]
fn test_c2pa_verify_standard_rejects_duplicate_json_keys_in_claim_and_roots() {
    use arkhe_verify_core::c2pa::signature::{verify_standard, STANDARD_PROFILE};
    use arkhe_verify_core::error::VerifyError;

    let valid_claim = claim();
    let (valid_env_json, valid_roots_json, cose_hex) =
        build_es256_fixture(&valid_claim, 1_700_000_000, 1_900_000_000, true);

    // Baseline: fixture válido passa antes da injeção de chaves duplicadas.
    let baseline = verify_standard(&valid_env_json, &valid_roots_json).unwrap();
    assert_eq!(baseline.status, "SIGNATURE_VALID");
    assert!(baseline.signature_verified);

    // Caso 1: chave duplicada aninhada em `claim` (last-key-wins bate com a assinatura COSE_Sign1)
    let dup_claim_env = format!(
        r#"{{"schema":1,"profile":"{STANDARD_PROFILE}","claim":{{"instanceID":"urn:arkhe:shadow","instanceID":"urn:arkhe:test","claim_generator_info":[],"signature":"sha256","created_assertions":[]}},"cose_sign1_hex":"{cose_hex}"}}"#
    );
    let err_claim = verify_standard(&dup_claim_env, &valid_roots_json)
        .expect_err("verify_standard deve rejeitar chave duplicada em claim");
    assert!(
        matches!(err_claim, VerifyError::InvalidInput(_)),
        "esperado InvalidInput para chave duplicada em claim, obtido: {err_claim:?}"
    );

    // Caso 2: chave duplicada em `trust_roots_json` (`status`: revoked seguido de active)
    let dup_roots_json = valid_roots_json.replacen(
        r#""status":"active""#,
        r#""status":"revoked","status":"active""#,
        1,
    );
    assert_ne!(dup_roots_json, valid_roots_json);
    let err_roots = verify_standard(&valid_env_json, &dup_roots_json)
        .expect_err("verify_standard deve rejeitar chave duplicada em trust_roots_json");
    assert!(
        matches!(err_roots, VerifyError::InvalidInput(_)),
        "esperado InvalidInput para chave duplicada em trust_roots_json, obtido: {err_roots:?}"
    );

    // Caso 3: chave duplicada no top-level do envelope em `verify_standard`
    let dup_top_env = valid_env_json.replacen(r#""schema":1"#, r#""schema":999,"schema":1"#, 1);
    assert_ne!(dup_top_env, valid_env_json);
    let err_top = verify_standard(&dup_top_env, &valid_roots_json)
        .expect_err("verify_standard deve rejeitar chave duplicada no top-level do envelope");
    assert!(
        matches!(err_top, VerifyError::InvalidInput(_)),
        "esperado InvalidInput para chave duplicada no top-level, obtido: {err_top:?}"
    );

    // Caso 4: chave duplicada em `trust_roots_json` no perfil legado `verify`
    let sig = signed(&valid_claim, "signer-1", "arkhe.test", "Ed25519");
    let legacy_env = envelope(&valid_claim, "signer-1", "arkhe.test", "Ed25519", &sig);
    let legacy_roots = roots(active_root());
    let dup_legacy_roots = legacy_roots.replacen(
        r#""status":"active""#,
        r#""status":"revoked","status":"active""#,
        1,
    );
    assert_ne!(dup_legacy_roots, legacy_roots);
    let err_legacy_roots = verify(&legacy_env, &dup_legacy_roots)
        .expect_err("verify deve rejeitar chave duplicada em trust_roots_json");
    assert!(
        matches!(err_legacy_roots, VerifyError::InvalidInput(_)),
        "esperado InvalidInput para chave duplicada em trust_roots_json legado, obtido: {err_legacy_roots:?}"
    );
}

#[cfg(feature = "c2pa-standard")]
#[test]
fn test_c2pa_cose_pqc_strict_rejects_isolated_classical_and_approves_mldsa65_hybrid() {
    use arkhe_pqc_core::keygen_ml_dsa_65_from_seed;
    use arkhe_verify_core::c2pa::claim::canonicalize_claim_v2;
    use arkhe_verify_core::c2pa::cose::{
        build_ed25519_cert_der, cose_sig_structure, encode_cose_protected_header,
        encode_cose_sign1, encode_cose_sign1_hybrid, parse_cose_sign1,
        verify_cose_and_x509_with_policy, AnchorCert, CosePqcPolicy, PqcCoSignature,
        C2PA_PQC_FIPS204_CONTEXT, COSE_ALG_EDDSA, COSE_ALG_ML_DSA_65, DEFAULT_C2PA_PQC_CUTOFF_UNIX,
    };
    use der::Decode;
    use x509_cert::Certificate;

    let valid_claim = claim();
    let canonical = canonicalize_claim_v2(&valid_claim).expect("canonical claim");

    // Construir cadeia X.509 Ed25519 (CA + folha) válida além do corte 2028-01-01.
    let ca_sk = SigningKey::from_bytes(&[0x31u8; 32]);
    let leaf_sk = SigningKey::from_bytes(&[0x32u8; 32]);
    let ca_der = build_ed25519_cert_der(
        1,
        "Arkhe PQC Test Root CA",
        "Arkhe PQC Test Root CA",
        1_700_000_000,
        2_000_000_000,
        &ca_sk.verifying_key(),
        &ca_sk,
        true,
    )
    .expect("ca cert der");
    let leaf_der = build_ed25519_cert_der(
        2,
        "Arkhe PQC Test Leaf",
        "Arkhe PQC Test Root CA",
        1_700_000_000,
        2_000_000_000,
        &leaf_sk.verifying_key(),
        &ca_sk,
        false,
    )
    .expect("leaf cert der");
    let anchor = AnchorCert {
        anchor_id: "pqc-root-1".into(),
        issuer_label: "Arkhe PQC Test Root CA".into(),
        status: "active".into(),
        cert: Certificate::from_der(&ca_der).expect("ca cert"),
    };

    let x5chain = vec![leaf_der.clone()];
    let protected_raw = encode_cose_protected_header(COSE_ALG_EDDSA, &x5chain);
    let sig_structure = cose_sig_structure(&protected_raw, &canonical);
    let classical_sig = leaf_sk.sign(&sig_structure).to_bytes();

    // 1. Assinatura clássica isolada: passa em LegacyAllowed, mas falha fechada em PqcStrict e pós-corte HybridPreferred.
    let classical_cose = encode_cose_sign1(COSE_ALG_EDDSA, &x5chain, &classical_sig);
    let parsed_classical = parse_cose_sign1(&classical_cose).expect("parse classical COSE");
    assert!(parsed_classical.pqc_cosignature.is_none());

    let legacy_ok = verify_cose_and_x509_with_policy(
        &parsed_classical,
        &canonical,
        std::slice::from_ref(&anchor),
        1_750_000_000,
        CosePqcPolicy::LegacyAllowed,
    )
    .expect("legacy verify");
    assert!(legacy_ok.signature_verified);
    assert_eq!(legacy_ok.status, "SIGNATURE_VALID");

    let strict_rejected = verify_cose_and_x509_with_policy(
        &parsed_classical,
        &canonical,
        std::slice::from_ref(&anchor),
        1_750_000_000,
        CosePqcPolicy::PqcStrict,
    )
    .expect("strict verify");
    assert!(!strict_rejected.signature_verified);
    assert_eq!(strict_rejected.status, "SIGNATURE_PQC_REQUIRED");

    let post_cutoff_rejected = verify_cose_and_x509_with_policy(
        &parsed_classical,
        &canonical,
        std::slice::from_ref(&anchor),
        DEFAULT_C2PA_PQC_CUTOFF_UNIX,
        CosePqcPolicy::HybridPreferred,
    )
    .expect("post-cutoff verify");
    assert!(!post_cutoff_rejected.signature_verified);
    assert_eq!(post_cutoff_rejected.status, "SIGNATURE_PQC_REQUIRED");

    // 2. Envelope híbrido (EdDSA + co-assinatura ML-DSA-65 via arkhe-pqc-core): aprova em PqcStrict e pós-corte.
    let (pqc_pk, pqc_sk) = keygen_ml_dsa_65_from_seed(&[0x65u8; 32]);
    let pqc_sig = pqc_sk
        .sign_deterministic(&sig_structure, C2PA_PQC_FIPS204_CONTEXT)
        .expect("ML-DSA-65 sign");
    let pqc_cosig = PqcCoSignature {
        alg: COSE_ALG_ML_DSA_65,
        public_key: pqc_pk.to_bytes().to_vec(),
        signature: pqc_sig.to_vec(),
        context: C2PA_PQC_FIPS204_CONTEXT.to_vec(),
    };
    let hybrid_cose =
        encode_cose_sign1_hybrid(COSE_ALG_EDDSA, &x5chain, &classical_sig, &pqc_cosig);
    let parsed_hybrid = parse_cose_sign1(&hybrid_cose).expect("parse hybrid COSE");
    assert!(parsed_hybrid.pqc_cosignature.is_some());

    let hybrid_ok = verify_cose_and_x509_with_policy(
        &parsed_hybrid,
        &canonical,
        std::slice::from_ref(&anchor),
        DEFAULT_C2PA_PQC_CUTOFF_UNIX,
        CosePqcPolicy::PqcStrict,
    )
    .expect("hybrid verify");
    assert!(hybrid_ok.signature_verified);
    assert_eq!(hybrid_ok.status, "SIGNATURE_VALID");
    assert_eq!(
        hybrid_ok.c2pa_standard_validation,
        "COSE_SIGN1_X509_PQC_HYBRID_VERIFIED"
    );

    // 3. Co-assinatura ML-DSA-65 adulterada falha fechada mesmo em LegacyAllowed.
    let mut tampered_cosig = pqc_cosig.clone();
    tampered_cosig.signature[0] ^= 0x01;
    let tampered_cose =
        encode_cose_sign1_hybrid(COSE_ALG_EDDSA, &x5chain, &classical_sig, &tampered_cosig);
    let parsed_tampered = parse_cose_sign1(&tampered_cose).expect("parse tampered hybrid COSE");
    let tampered_res = verify_cose_and_x509_with_policy(
        &parsed_tampered,
        &canonical,
        std::slice::from_ref(&anchor),
        1_750_000_000,
        CosePqcPolicy::LegacyAllowed,
    )
    .expect("tampered verify");
    assert!(!tampered_res.signature_verified);
    assert_eq!(tampered_res.status, "SIGNATURE_INVALID");
}
