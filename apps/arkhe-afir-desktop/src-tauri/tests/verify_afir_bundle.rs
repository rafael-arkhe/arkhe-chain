use arkhe_afir_desktop::{verify_afir_bundle, AfirDesktopVerifyError, AFIR_DESKTOP_BUNDLE_SCHEMA};

#[test]
fn verifies_valid_afir_bundle_and_keeps_authority_false() {
    let payload = "evidencia-afir-deterministica-v1";
    let digest = blake3::hash(payload.as_bytes()).to_hex().to_string();
    let raw = serde_json::json!({
        "schema": AFIR_DESKTOP_BUNDLE_SCHEMA,
        "bundle_id": "afir-001",
        "payload_utf8": payload,
        "payload_blake3": digest,
    })
    .to_string();

    let verdict = verify_afir_bundle(&raw).expect("bundle válido deve passar");
    assert!(verdict.verified);
    assert!(!verdict.authority);
    assert_eq!(verdict.bundle_id, "afir-001");
}

#[test]
fn rejects_tampered_digest_and_duplicate_json_keys_fail_closed() {
    let tampered = serde_json::json!({
        "schema": AFIR_DESKTOP_BUNDLE_SCHEMA,
        "bundle_id": "afir-002",
        "payload_utf8": "original",
        "payload_blake3": "0".repeat(64),
    })
    .to_string();

    assert_eq!(
        verify_afir_bundle(&tampered),
        Err(AfirDesktopVerifyError::PayloadDigestMismatch)
    );

    let dup = r#"{"schema":"arkhe-afir-bundle/v1","schema":"arkhe-afir-bundle/v1","bundle_id":"x","payload_utf8":"a","payload_blake3":"0000000000000000000000000000000000000000000000000000000000000000"}"#;
    assert!(matches!(
        verify_afir_bundle(dup),
        Err(AfirDesktopVerifyError::InvalidStrictJson(_))
    ));
}
