use arkhe_verify_core::c2pa::claim::canonicalize_claim_v2;
use arkhe_verify_core::c2pa::cose::{
    build_ed25519_cert_der, build_p256_cert_der, COSE_ALG_EDDSA, COSE_ALG_ES256, COSE_ALG_ES384,
    COSE_ALG_PS256,
};
use arkhe_verify_core::c2pa::jumbf::{
    build_c2pa_signed_jpeg, build_c2pa_signed_jpeg_with_claim, extract_jumbf_claim_json,
    verify_c2pa_asset_offline,
};
use arkhe_verify_core::c2pa::signature::{
    dsse_pae, signing_payload, verify_with_c2pa_asset, verify_with_sidecar_verdict, TrustRoot,
    TrustRoots, PROFILE as CLAIM_PROFILE, SIDECAR_PROFILE,
};
use arkhe_verify_core::error::VerifyError;
use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine;
use const_oid::ObjectIdentifier;
use der::asn1::{BitString, GeneralizedTime, OctetString};
use der::{Any, DateTime, Encode, EncodePem};
use ed25519_dalek::{Signer as _, SigningKey as Ed25519SigningKey};
use p256::ecdsa::{
    signature::Signer as _, Signature as P256Signature, SigningKey as P256SigningKey,
};
use p384::ecdsa::{Signature as P384Signature, SigningKey as P384SigningKey};
use rsa::pkcs1::EncodeRsaPublicKey;
use rsa::RsaPrivateKey;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use spki::{AlgorithmIdentifierOwned, SubjectPublicKeyInfoOwned};
use std::io::Write;
use std::path::Path;
use std::process::{Command, Stdio};
use std::str::FromStr;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use x509_cert::ext::pkix::{BasicConstraints, KeyUsage, KeyUsages};
use x509_cert::ext::Extension;
use x509_cert::name::Name;
use x509_cert::serial_number::SerialNumber;
use x509_cert::time::{Time, Validity};
use x509_cert::{Certificate, TbsCertificate, Version};

/// Minimal valid 1x1 JPEG image (SOI + APP0 + DQT + SOF0 + DHT + SOS + EOI).
const MINIMAL_JPEG: &[u8] = &[
    0xFF, 0xD8, 0xFF, 0xE0, 0x00, 0x10, 0x4A, 0x46, 0x49, 0x46, 0x00, 0x01, 0x01, 0x00, 0x00, 0x01,
    0x00, 0x01, 0x00, 0x00, 0xFF, 0xDB, 0x00, 0x43, 0x00, 0x08, 0x06, 0x06, 0x07, 0x06, 0x05, 0x08,
    0x07, 0x07, 0x07, 0x09, 0x09, 0x08, 0x0A, 0x0C, 0x14, 0x0D, 0x0C, 0x0B, 0x0B, 0x0C, 0x19, 0x12,
    0x13, 0x0F, 0x14, 0x1D, 0x1A, 0x1F, 0x1E, 0x1D, 0x1A, 0x1C, 0x1C, 0x20, 0x24, 0x2E, 0x27, 0x20,
    0x22, 0x2C, 0x23, 0x1C, 0x1C, 0x28, 0x37, 0x29, 0x2C, 0x30, 0x31, 0x34, 0x34, 0x34, 0x1F, 0x27,
    0x39, 0x3D, 0x38, 0x32, 0x3C, 0x2E, 0x33, 0x34, 0x32, 0xFF, 0xC0, 0x00, 0x0B, 0x08, 0x00, 0x01,
    0x00, 0x01, 0x01, 0x01, 0x11, 0x00, 0xFF, 0xC4, 0x00, 0x1F, 0x00, 0x00, 0x01, 0x05, 0x01, 0x01,
    0x01, 0x01, 0x01, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x02, 0x03, 0x04,
    0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B, 0xFF, 0xC4, 0x00, 0xB5, 0x10, 0x00, 0x02, 0x01, 0x03,
    0x03, 0x02, 0x04, 0x03, 0x05, 0x05, 0x04, 0x04, 0x00, 0x00, 0x01, 0x7D, 0x01, 0x02, 0x03, 0x00,
    0x04, 0x11, 0x05, 0x12, 0x21, 0x31, 0x41, 0x06, 0x13, 0x51, 0x61, 0x07, 0x22, 0x71, 0x14, 0x32,
    0x81, 0x91, 0xA1, 0x08, 0x23, 0x42, 0xB1, 0xC1, 0x15, 0x52, 0xD1, 0xF0, 0x24, 0x33, 0x62, 0x72,
    0x82, 0x09, 0x0A, 0x16, 0x17, 0x18, 0x19, 0x1A, 0x25, 0x26, 0x27, 0x28, 0x29, 0x2A, 0x34, 0x35,
    0x36, 0x37, 0x38, 0x39, 0x3A, 0x43, 0x44, 0x45, 0x46, 0x47, 0x48, 0x49, 0x4A, 0x53, 0x54, 0x55,
    0x56, 0x57, 0x58, 0x59, 0x5A, 0x63, 0x64, 0x65, 0x66, 0x67, 0x68, 0x69, 0x6A, 0x73, 0x74, 0x75,
    0x76, 0x77, 0x78, 0x79, 0x7A, 0x83, 0x84, 0x85, 0x86, 0x87, 0x88, 0x89, 0x8A, 0x92, 0x93, 0x94,
    0x95, 0x96, 0x97, 0x98, 0x99, 0x9A, 0xA2, 0xA3, 0xA4, 0xA5, 0xA6, 0xA7, 0xA8, 0xA9, 0xAA, 0xB2,
    0xB3, 0xB4, 0xB5, 0xB6, 0xB7, 0xB8, 0xB9, 0xBA, 0xC2, 0xC3, 0xC4, 0xC5, 0xC6, 0xC7, 0xC8, 0xC9,
    0xCA, 0xD2, 0xD3, 0xD4, 0xD5, 0xD6, 0xD7, 0xD8, 0xD9, 0xDA, 0xE1, 0xE2, 0xE3, 0xE4, 0xE5, 0xE6,
    0xE7, 0xE8, 0xE9, 0xEA, 0xF1, 0xF2, 0xF3, 0xF4, 0xF5, 0xF6, 0xF7, 0xF8, 0xF9, 0xFA, 0xFF, 0xDA,
    0x00, 0x08, 0x01, 0x01, 0x00, 0x00, 0x3F, 0x00, 0xFB, 0xD5, 0xDB, 0x20, 0xA8, 0xF1, 0x45, 0x00,
    0xFF, 0xD9,
];

struct TestP256Pki {
    root_pem: String,
    chain_der: Vec<Vec<u8>>,
    leaf_key: P256SigningKey,
}

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

fn der_to_pem_cert(cert_der: &[u8]) -> String {
    use der::Decode;
    let cert = Certificate::from_der(cert_der).unwrap();
    cert.to_pem(der::pem::LineEnding::LF).unwrap()
}

fn generate_test_p256_pki(seed: u8, not_before: u64, not_after: u64) -> TestP256Pki {
    let root_key = P256SigningKey::from_slice(&[seed; 32]).unwrap();
    let leaf_key = P256SigningKey::from_slice(&[seed.wrapping_add(1); 32]).unwrap();
    let root_der = build_p256_cert_der(
        1,
        "Arkhe C2PA Test Root CA",
        "Arkhe C2PA Test Root CA",
        not_before,
        not_after,
        root_key.verifying_key(),
        &root_key,
        true,
    )
    .unwrap();
    let leaf_der = build_p256_cert_der(
        2,
        "Arkhe C2PA Signer",
        "Arkhe C2PA Test Root CA",
        not_before,
        not_after,
        leaf_key.verifying_key(),
        &root_key,
        false,
    )
    .unwrap();
    let root_pem = der_to_pem_cert(&root_der);
    TestP256Pki {
        root_pem,
        chain_der: vec![leaf_der, root_der],
        leaf_key,
    }
}

fn sign_c2pa_001_jpeg(pki: &TestP256Pki) -> (Vec<u8>, String) {
    let vector_path =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../vectors/c2pa/valid-minimal.json");
    let vector: Value =
        serde_json::from_str(&std::fs::read_to_string(&vector_path).unwrap()).unwrap();
    assert_eq!(vector["id"], "C2PA-001");
    let claim = &vector["input"]["claim_v2"];
    let title = claim["dc:title"].as_str().unwrap();

    let signed_jpeg = build_c2pa_signed_jpeg(
        MINIMAL_JPEG,
        "urn:c2pa:00000000-0000-4000-8000-000000000001",
        title,
        COSE_ALG_ES256,
        &pki.chain_der,
        |sig_structure| {
            let sig: P256Signature = pki.leaf_key.sign(sig_structure);
            Ok(sig.to_bytes().to_vec())
        },
    )
    .unwrap();
    let jumbf_claim = extract_jumbf_claim_json(&signed_jpeg, "image/jpeg").unwrap();
    let canonical = canonicalize_claim_v2(&jumbf_claim).unwrap();
    let expected_sha = hex::encode(Sha256::digest(&canonical));
    (signed_jpeg, expected_sha)
}

const TEST_SIDECAR_KEY_ID: &str = "arkhe-c2pa-sidecar-test-1";

fn test_sidecar_signing_key() -> Ed25519SigningKey {
    Ed25519SigningKey::from_bytes(&[0xA5u8; 32])
}

fn sidecar_trust_roots_json(key: &Ed25519SigningKey, key_id: &str, status: &str) -> String {
    serde_json::to_string(&TrustRoots {
        schema: 1,
        profile: SIDECAR_PROFILE.into(),
        roots: vec![TrustRoot {
            kid: key_id.into(),
            issuer: "arkhe.sidecar.test".into(),
            public_key_hex: hex::encode(key.verifying_key().to_bytes()),
            status: status.into(),
        }],
    })
    .unwrap()
}

fn invoke_sidecar_with_signer(
    request_json: &str,
    extra_args: &[&str],
    signer: Option<(&Ed25519SigningKey, &str)>,
) -> (i32, String, String) {
    let bin = env!("CARGO_BIN_EXE_arkhe-c2pa-sidecar");
    let mut cmd = Command::new(bin);
    cmd.args(extra_args)
        .env("HTTP_PROXY", "http://127.0.0.1:1")
        .env("HTTPS_PROXY", "http://127.0.0.1:1")
        .env("NO_PROXY", "*")
        .env_remove("ARKHE_C2PA_SIDECAR_SIGNING_KEY_HEX")
        .env_remove("ARKHE_C2PA_SIDECAR_SIGNING_KEY_FILE")
        .env_remove("ARKHE_C2PA_SIDECAR_KEY_ID")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if let Some((key, kid)) = signer {
        cmd.env(
            "ARKHE_C2PA_SIDECAR_SIGNING_KEY_HEX",
            hex::encode(key.to_bytes()),
        )
        .env("ARKHE_C2PA_SIDECAR_KEY_ID", kid);
    }
    let mut child = cmd.spawn().expect("spawn arkhe-c2pa-sidecar");

    child
        .stdin
        .take()
        .unwrap()
        .write_all(request_json.as_bytes())
        .unwrap();
    let output = child.wait_with_output().unwrap();
    (
        output.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&output.stdout).to_string(),
        String::from_utf8_lossy(&output.stderr).to_string(),
    )
}

fn invoke_sidecar(request_json: &str, extra_args: &[&str]) -> (i32, String, String) {
    let key = test_sidecar_signing_key();
    invoke_sidecar_with_signer(request_json, extra_args, Some((&key, TEST_SIDECAR_KEY_ID)))
}

fn sign_envelope_for_claim(claim: &Value) -> (String, String) {
    let ed_key = Ed25519SigningKey::from_bytes(&[7u8; 32]);
    let payload = signing_payload(claim, "signer-1", "arkhe.test", "Ed25519").unwrap();
    let sig_hex = hex::encode(ed_key.sign(&payload).to_bytes());
    let envelope_json = serde_json::to_string(&json!({
        "schema": 1,
        "profile": CLAIM_PROFILE,
        "claim": claim,
        "signer": {"kid": "signer-1", "issuer": "arkhe.test", "alg": "Ed25519"},
        "signature_hex": sig_hex,
    }))
    .unwrap();
    let trust_roots_json = serde_json::to_string(&TrustRoots {
        schema: 1,
        profile: CLAIM_PROFILE.into(),
        roots: vec![TrustRoot {
            kid: "signer-1".into(),
            issuer: "arkhe.test".into(),
            public_key_hex: hex::encode(ed_key.verifying_key().to_bytes()),
            status: "active".into(),
        }],
    })
    .unwrap();
    (envelope_json, trust_roots_json)
}

#[test]
fn c2pa_001_standard_cose_sign1_x509_verifies_offline_with_jumbf_claim_digest() {
    let now = now_unix();
    let pki = generate_test_p256_pki(0x11, now - 3600, now + 86_400);
    let (signed_jpeg, expected_claim_sha) = sign_c2pa_001_jpeg(&pki);

    let req = json!({
        "schema": 1,
        "asset_base64": BASE64.encode(&signed_jpeg),
        "mime_type": "image/jpeg",
        "trust_anchors_pem": pki.root_pem,
        "vector_id": "C2PA-001"
    });
    let (code, stdout, stderr) = invoke_sidecar(&req.to_string(), &[]);
    assert_eq!(code, 0, "stderr: {stderr}\nstdout: {stdout}");

    let verdict: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(verdict["status"], "C2PA_STANDARD_VALID");
    assert_eq!(verdict["c2pa_standard_validation"], "VALID");
    assert_eq!(verdict["provenance_verification"], "VERIFIED");
    assert_eq!(verdict["trust_chain_valid"], true);
    assert_eq!(verdict["ocsp_network_disabled"], true);
    assert_eq!(verdict["vector_id"], "C2PA-001");
    assert_eq!(verdict["authority"], false);
    assert_eq!(verdict["signature_algorithm"], "ES256");
    assert!(verdict["manifest_label"].as_str().is_some());

    // Digest deve ser derivado exclusivamente do claim JUMBF verificado
    let offline = verify_c2pa_asset_offline(&signed_jpeg, "image/jpeg", &pki.root_pem, now)
        .expect("verificação offline JUMBF deve suceder");
    let expected_jumbf_digest = offline
        .claim_canonical_sha256
        .expect("claim_canonical_sha256 deve estar presente no resultado JUMBF válido");
    assert_eq!(expected_jumbf_digest.len(), 64);
    assert_eq!(expected_jumbf_digest, expected_claim_sha);

    // Validate in-toto DSSE receipt binds the asset digest, claim digest, and Ed25519 signature
    assert_eq!(
        verdict["claim_canonical_sha256"].as_str(),
        Some(expected_jumbf_digest.as_str())
    );
    assert_eq!(
        verdict["dsse_receipt"]["payloadType"],
        "application/vnd.in-toto+json"
    );
    let sigs = verdict["dsse_receipt"]["signatures"].as_array().unwrap();
    assert_eq!(sigs.len(), 1);
    assert_eq!(sigs[0]["keyid"], TEST_SIDECAR_KEY_ID);
    assert_eq!(
        BASE64
            .decode(sigs[0]["sig"].as_str().unwrap())
            .unwrap()
            .len(),
        64
    );
    let statement_bytes = BASE64
        .decode(verdict["dsse_receipt"]["payload"].as_str().unwrap())
        .unwrap();
    let statement: Value = serde_json::from_slice(&statement_bytes).unwrap();
    assert_eq!(statement["_type"], "https://in-toto.io/Statement/v1");
    assert_eq!(statement["subject"][0]["name"], "C2PA-001");
    assert_eq!(
        statement["predicate"]["claim_canonical_sha256"],
        verdict["claim_canonical_sha256"]
    );
    assert_eq!(statement["predicate"]["ocsp_network_disabled"], true);
    assert_eq!(statement["predicate"]["authority"], false);
}

#[test]
fn sidecar_rejects_missing_signing_key_fail_closed() {
    let now = now_unix();
    let pki = generate_test_p256_pki(0x19, now - 3600, now + 86_400);
    let (signed_jpeg, _) = sign_c2pa_001_jpeg(&pki);

    let req = json!({
        "schema": 1,
        "asset_base64": BASE64.encode(&signed_jpeg),
        "mime_type": "image/jpeg",
        "trust_anchors_pem": pki.root_pem
    });
    let (code, stdout, stderr) = invoke_sidecar_with_signer(&req.to_string(), &[], None);
    assert_eq!(code, 2, "expected exit 2 when signing key is missing");
    assert!(stdout.trim().is_empty(), "must not emit unsigned verdict");
    assert!(
        stderr.contains("signing key"),
        "expected signing key error, got: {stderr}"
    );
}

#[test]
fn tampered_asset_and_untrusted_root_are_rejected_offline() {
    let now = now_unix();
    let pki = generate_test_p256_pki(0x21, now - 3600, now + 86_400);
    let rogue_pki = generate_test_p256_pki(0x71, now - 3600, now + 86_400);
    let (signed_jpeg, _) = sign_c2pa_001_jpeg(&pki);

    // 1. Untrusted root CA -> TRUST_ROOT_REJECTED / UNTRUSTED
    let untrusted_req = json!({
        "schema": 1,
        "asset_base64": BASE64.encode(&signed_jpeg),
        "mime_type": "image/jpeg",
        "trust_anchors_pem": rogue_pki.root_pem
    });
    let (code, stdout, stderr) = invoke_sidecar(&untrusted_req.to_string(), &[]);
    assert_eq!(
        code, 1,
        "expected exit 1 for untrusted root, stderr={stderr}"
    );
    let verdict: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(verdict["status"], "TRUST_ROOT_REJECTED");
    assert_eq!(verdict["c2pa_standard_validation"], "UNTRUSTED");
    assert_eq!(verdict["trust_chain_valid"], false);
    assert_eq!(verdict["authority"], false);

    // 2. Tampered asset bytes -> C2PA_STANDARD_INVALID / INVALID
    let mut tampered = signed_jpeg.clone();
    let idx = tampered.len() - 4;
    tampered[idx] ^= 0xFF;
    let tampered_req = json!({
        "schema": 1,
        "asset_base64": BASE64.encode(&tampered),
        "mime_type": "image/jpeg",
        "trust_anchors_pem": pki.root_pem
    });
    let (code, stdout, stderr) = invoke_sidecar(&tampered_req.to_string(), &[]);
    assert_eq!(
        code, 1,
        "expected exit 1 for tampered asset, stderr={stderr}"
    );
    let verdict: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(verdict["status"], "C2PA_STANDARD_INVALID");
    assert_eq!(verdict["c2pa_standard_validation"], "INVALID");
    assert_eq!(verdict["trust_chain_valid"], false);
}

#[test]
fn sidecar_supports_explicit_trust_anchors_file_and_rejects_missing_trust() {
    let now = now_unix();
    let pki = generate_test_p256_pki(0x31, now - 3600, now + 86_400);
    let (signed_jpeg, _) = sign_c2pa_001_jpeg(&pki);

    // Missing trust anchors must fail closed (exit 2)
    let missing_trust = json!({
        "schema": 1,
        "asset_base64": BASE64.encode(&signed_jpeg),
        "mime_type": "image/jpeg"
    });
    let (code, _stdout, stderr) = invoke_sidecar(&missing_trust.to_string(), &[]);
    assert_eq!(code, 2, "expected exit 2 when trust anchors missing");
    assert!(stderr.contains("trust_anchors_pem"));

    // Explicit --trust-anchors path verifies offline
    let trust_file =
        std::env::temp_dir().join(format!("arkhe-c2pa-trust-{}.pem", std::process::id()));
    std::fs::write(&trust_file, &pki.root_pem).unwrap();
    let (code, stdout, stderr) = invoke_sidecar(
        &missing_trust.to_string(),
        &["--trust-anchors", trust_file.to_str().unwrap()],
    );
    let _ = std::fs::remove_file(&trust_file);
    assert_eq!(code, 0, "stderr: {stderr}\nstdout: {stdout}");
    let verdict: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(verdict["c2pa_standard_validation"], "VALID");
}

#[test]
fn c2pa_rs_golden_interoperability_jpeg_verifies_and_rejects_tampering() {
    let golden_jpeg = include_bytes!("fixtures/c2pa_rs_golden_es256.jpg");
    let golden_root_pem = include_str!("fixtures/c2pa_rs_golden_root.pem");

    let req = json!({
        "schema": 1,
        "asset_base64": BASE64.encode(golden_jpeg),
        "mime_type": "image/jpeg",
        "trust_anchors_pem": golden_root_pem,
        "vector_id": "C2PA-RS-GOLDEN-ES256"
    });
    let (code, stdout, stderr) = invoke_sidecar(&req.to_string(), &[]);
    assert_eq!(code, 0, "stderr: {stderr}\nstdout: {stdout}");

    let verdict: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(verdict["status"], "C2PA_STANDARD_VALID");
    assert_eq!(verdict["c2pa_standard_validation"], "VALID");
    assert_eq!(verdict["provenance_verification"], "VERIFIED");
    assert_eq!(verdict["trust_chain_valid"], true);
    assert_eq!(verdict["signature_algorithm"], "ES256");
    assert_eq!(verdict["authority"], false);
    assert_eq!(
        verdict["dsse_receipt"]["payloadType"],
        "application/vnd.in-toto+json"
    );
    let sigs = verdict["dsse_receipt"]["signatures"].as_array().unwrap();
    assert_eq!(sigs.len(), 1);
    assert_eq!(sigs[0]["keyid"], TEST_SIDECAR_KEY_ID);
    assert_eq!(
        verdict["claim_canonical_sha256"].as_str().map(str::len),
        Some(64)
    );

    // Flipping a pixel byte in the golden JPEG must fail hard-binding verification
    let mut tampered = golden_jpeg.to_vec();
    let last = tampered.len() - 3;
    tampered[last] ^= 0x01;
    let tampered_req = json!({
        "schema": 1,
        "asset_base64": BASE64.encode(&tampered),
        "mime_type": "image/jpeg",
        "trust_anchors_pem": golden_root_pem
    });
    let (code, stdout, _stderr) = invoke_sidecar(&tampered_req.to_string(), &[]);
    assert_eq!(code, 1);
    let verdict: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(verdict["status"], "C2PA_STANDARD_INVALID");
    assert_eq!(verdict["c2pa_standard_validation"], "INVALID");
}

#[test]
fn expired_certificate_is_rejected_as_untrusted() {
    let now = now_unix();
    let expired_pki = generate_test_p256_pki(0x41, now - 7200, now - 60);
    let (signed_jpeg, _) = sign_c2pa_001_jpeg(&expired_pki);

    let req = json!({
        "schema": 1,
        "asset_base64": BASE64.encode(&signed_jpeg),
        "mime_type": "image/jpeg",
        "trust_anchors_pem": expired_pki.root_pem
    });
    let (code, stdout, _stderr) = invoke_sidecar(&req.to_string(), &[]);
    assert_eq!(code, 1);
    let verdict: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(verdict["status"], "TRUST_ROOT_REJECTED");
    assert_eq!(verdict["c2pa_standard_validation"], "UNTRUSTED");
    assert_eq!(verdict["trust_chain_valid"], false);
}

#[test]
fn eddsa_es384_and_ps256_signed_jpegs_verify_offline() {
    let now = now_unix();
    let not_before = now - 3600;
    let not_after = now + 86_400;

    // 1. EdDSA (Ed25519)
    let ed_root = Ed25519SigningKey::from_bytes(&[0x51u8; 32]);
    let ed_leaf = Ed25519SigningKey::from_bytes(&[0x52u8; 32]);
    let ed_root_der = build_ed25519_cert_der(
        1,
        "Arkhe Ed25519 Root",
        "Arkhe Ed25519 Root",
        not_before,
        not_after,
        &ed_root.verifying_key(),
        &ed_root,
        true,
    )
    .unwrap();
    let ed_leaf_der = build_ed25519_cert_der(
        2,
        "Arkhe Ed25519 Signer",
        "Arkhe Ed25519 Root",
        not_before,
        not_after,
        &ed_leaf.verifying_key(),
        &ed_root,
        false,
    )
    .unwrap();
    let ed_jpeg = build_c2pa_signed_jpeg(
        MINIMAL_JPEG,
        "urn:c2pa:eddsa-test",
        "eddsa.jpg",
        COSE_ALG_EDDSA,
        &[ed_leaf_der, ed_root_der.clone()],
        |sig_structure| Ok(ed_leaf.sign(sig_structure).to_bytes().to_vec()),
    )
    .unwrap();
    let ed_req = json!({
        "schema": 1,
        "asset_base64": BASE64.encode(&ed_jpeg),
        "mime_type": "image/jpeg",
        "trust_anchors_pem": der_to_pem_cert(&ed_root_der)
    });
    let (code, stdout, stderr) = invoke_sidecar(&ed_req.to_string(), &[]);
    assert_eq!(code, 0, "EdDSA failed: stderr={stderr}\nstdout={stdout}");
    let verdict: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(verdict["status"], "C2PA_STANDARD_VALID");
    assert_eq!(verdict["signature_algorithm"], "EdDSA");

    // 2. ES384 (P-384)
    let p384_root = P384SigningKey::from_slice(&[0x61u8; 48]).unwrap();
    let p384_leaf = P384SigningKey::from_slice(&[0x62u8; 48]).unwrap();
    let p384_root_der = build_p384_cert_der(
        1,
        "Arkhe P-384 Root",
        "Arkhe P-384 Root",
        not_before,
        not_after,
        p384_root.verifying_key(),
        &p384_root,
        true,
    );
    let p384_leaf_der = build_p384_cert_der(
        2,
        "Arkhe P-384 Signer",
        "Arkhe P-384 Root",
        not_before,
        not_after,
        p384_leaf.verifying_key(),
        &p384_root,
        false,
    );
    let es384_jpeg = build_c2pa_signed_jpeg(
        MINIMAL_JPEG,
        "urn:c2pa:es384-test",
        "es384.jpg",
        COSE_ALG_ES384,
        &[p384_leaf_der, p384_root_der.clone()],
        |sig_structure| {
            let sig: P384Signature = p384_leaf.sign(sig_structure);
            Ok(sig.to_bytes().to_vec())
        },
    )
    .unwrap();
    let es384_req = json!({
        "schema": 1,
        "asset_base64": BASE64.encode(&es384_jpeg),
        "mime_type": "image/jpeg",
        "trust_anchors_pem": der_to_pem_cert(&p384_root_der)
    });
    let (code, stdout, stderr) = invoke_sidecar(&es384_req.to_string(), &[]);
    assert_eq!(code, 0, "ES384 failed: stderr={stderr}\nstdout={stdout}");
    let verdict: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(verdict["status"], "C2PA_STANDARD_VALID");
    assert_eq!(verdict["signature_algorithm"], "ES384");

    // 3. PS256 (RSA-2048 PSS SHA-256)
    let mut rng = rand::rngs::OsRng;
    let rsa_root = RsaPrivateKey::new(&mut rng, 2048).unwrap();
    let rsa_leaf = RsaPrivateKey::new(&mut rng, 2048).unwrap();
    let rsa_root_der = build_rsa_cert_der(
        1,
        "Arkhe RSA Root",
        "Arkhe RSA Root",
        not_before,
        not_after,
        &rsa_root.to_public_key(),
        &rsa_root,
        true,
    );
    let rsa_leaf_der = build_rsa_cert_der(
        2,
        "Arkhe RSA Signer",
        "Arkhe RSA Root",
        not_before,
        not_after,
        &rsa_leaf.to_public_key(),
        &rsa_root,
        false,
    );
    let ps256_jpeg = build_c2pa_signed_jpeg(
        MINIMAL_JPEG,
        "urn:c2pa:ps256-test",
        "ps256.jpg",
        COSE_ALG_PS256,
        &[rsa_leaf_der, rsa_root_der.clone()],
        |sig_structure| {
            use rsa::signature::{RandomizedSigner as _, SignatureEncoding as _};
            let signing_key = rsa::pss::SigningKey::<sha2::Sha256>::new(rsa_leaf.clone());
            let sig = signing_key.sign_with_rng(&mut rng, sig_structure);
            Ok(sig.to_vec())
        },
    )
    .unwrap();
    let ps256_req = json!({
        "schema": 1,
        "asset_base64": BASE64.encode(&ps256_jpeg),
        "mime_type": "image/jpeg",
        "trust_anchors_pem": der_to_pem_cert(&rsa_root_der)
    });
    let (code, stdout, stderr) = invoke_sidecar(&ps256_req.to_string(), &[]);
    assert_eq!(code, 0, "PS256 failed: stderr={stderr}\nstdout={stdout}");
    let verdict: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(verdict["status"], "C2PA_STANDARD_VALID");
    assert_eq!(verdict["signature_algorithm"], "PS256");
}

#[test]
fn verify_core_accepts_sidecar_verdict_without_schema_changes() {
    let now = now_unix();
    let pki = generate_test_p256_pki(0x81, now - 3600, now + 86_400);
    let (signed_jpeg, expected_claim_sha) = sign_c2pa_001_jpeg(&pki);

    let claim = extract_jumbf_claim_json(&signed_jpeg, "image/jpeg").unwrap();
    let (envelope_json, trust_roots_json) = sign_envelope_for_claim(&claim);
    let sidecar_key = test_sidecar_signing_key();
    let sidecar_roots_json = sidecar_trust_roots_json(&sidecar_key, TEST_SIDECAR_KEY_ID, "active");

    // Emit signed verdict from arkhe-c2pa-sidecar binary
    let req = json!({
        "schema": 1,
        "asset_base64": BASE64.encode(&signed_jpeg),
        "mime_type": "image/jpeg",
        "trust_anchors_pem": pki.root_pem,
        "vector_id": "C2PA-001"
    });
    let (code, stdout, stderr) = invoke_sidecar(&req.to_string(), &[]);
    assert_eq!(code, 0, "stderr: {stderr}\nstdout: {stdout}");

    let verdict: Value = serde_json::from_str(&stdout).unwrap();
    let sidecar_claim_sha = verdict["claim_canonical_sha256"]
        .as_str()
        .expect("sidecar must populate claim_canonical_sha256 from JUMBF");
    assert_eq!(sidecar_claim_sha, expected_claim_sha);

    // Feed sidecar stdout directly into arkhe-verify-core::c2pa::signature::verify_with_sidecar_verdict
    let combined = verify_with_sidecar_verdict(
        &envelope_json,
        &trust_roots_json,
        Some(&stdout),
        Some(&sidecar_roots_json),
    )
    .unwrap();
    assert_eq!(combined.status, "SIGNATURE_VALID");
    assert!(combined.signature_verified);
    assert_eq!(combined.c2pa_standard_validation, "VALID");
    assert_eq!(combined.provenance_verification, "VERIFIED");
    assert!(!combined.authority);
}

fn build_ed25519_envelope_and_roots(claim: &Value) -> (String, String) {
    sign_envelope_for_claim(claim)
}

#[test]
fn verify_core_binds_envelope_to_in_process_jumbf_claim() {
    let now = now_unix();
    let pki = generate_test_p256_pki(0x81, now - 3600, now + 86_400);
    let (signed_jpeg, jumbf_claim) = build_c2pa_signed_jpeg_with_claim(
        MINIMAL_JPEG,
        "urn:c2pa:00000000-0000-4000-8000-000000000001",
        "test_asset.jpg",
        COSE_ALG_ES256,
        &pki.chain_der,
        |sig_structure| {
            let sig: P256Signature = pki.leaf_key.sign(sig_structure);
            Ok(sig.to_bytes().to_vec())
        },
    )
    .unwrap();
    let (envelope_json, trust_roots_json) = build_ed25519_envelope_and_roots(&jumbf_claim);

    let combined = verify_with_c2pa_asset(
        &envelope_json,
        &trust_roots_json,
        &signed_jpeg,
        "image/jpeg",
        &pki.root_pem,
        now,
    )
    .unwrap();
    assert_eq!(combined.status, "SIGNATURE_VALID");
    assert!(combined.signature_verified);
    assert_eq!(combined.c2pa_standard_validation, "VALID");
    assert_eq!(combined.provenance_verification, "VERIFIED");
    assert!(!combined.authority);

    // Substituir o ativo por outro JPEG C2PA válido com claim diferente deve falhar;
    // esta asserção garante que remover a comparação de digest JUMBF derrube o teste.
    let (other_signed_jpeg, _) = build_c2pa_signed_jpeg_with_claim(
        MINIMAL_JPEG,
        "urn:c2pa:00000000-0000-4000-8000-000000000002",
        "other_asset.jpg",
        COSE_ALG_ES256,
        &pki.chain_der,
        |sig_structure| {
            let sig: P256Signature = pki.leaf_key.sign(sig_structure);
            Ok(sig.to_bytes().to_vec())
        },
    )
    .unwrap();
    let swapped = verify_with_c2pa_asset(
        &envelope_json,
        &trust_roots_json,
        &other_signed_jpeg,
        "image/jpeg",
        &pki.root_pem,
        now,
    );
    assert!(
        matches!(swapped, Err(VerifyError::InvalidInput(_))),
        "esperado fail-closed ao trocar ativo JUMBF por outro claim válido, obtido: {swapped:?}"
    );
}

#[test]
fn verify_core_rejects_mismatched_asset_claim_in_process() {
    let now = now_unix();
    let pki = generate_test_p256_pki(0x82, now - 3600, now + 86_400);
    let (signed_jpeg, _) = sign_c2pa_001_jpeg(&pki);

    let vector_path =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../vectors/c2pa/valid-minimal.json");
    let vector: Value =
        serde_json::from_str(&std::fs::read_to_string(&vector_path).unwrap()).unwrap();
    let unrelated_claim = &vector["input"]["claim_v2"];
    let (envelope_json, trust_roots_json) = build_ed25519_envelope_and_roots(unrelated_claim);

    let err = verify_with_c2pa_asset(
        &envelope_json,
        &trust_roots_json,
        &signed_jpeg,
        "image/jpeg",
        &pki.root_pem,
        now,
    )
    .expect_err("deve rejeitar envelope cujo claim diverge do claim JUMBF do ativo");
    assert!(
        matches!(err, VerifyError::InvalidInput(_)),
        "esperado VerifyError::InvalidInput, obtido: {err:?}"
    );
}

#[test]
fn verify_core_rejects_missing_or_mismatched_sidecar_claim_hash() {
    let now = now_unix();
    let pki = generate_test_p256_pki(0x82, now - 3600, now + 86_400);
    let (signed_jpeg, _) = sign_c2pa_001_jpeg(&pki);

    let claim = extract_jumbf_claim_json(&signed_jpeg, "image/jpeg").unwrap();
    let (envelope_json, trust_roots_json) = sign_envelope_for_claim(&claim);
    let sidecar_key = test_sidecar_signing_key();
    let sidecar_roots_json = sidecar_trust_roots_json(&sidecar_key, TEST_SIDECAR_KEY_ID, "active");

    // 1. Sidecar rejects caller-provided expected_claim_canonical_sha256 mismatch and never echoes it
    let wrong_expected = "00".repeat(32);
    let mismatch_req = json!({
        "schema": 1,
        "asset_base64": BASE64.encode(&signed_jpeg),
        "mime_type": "image/jpeg",
        "trust_anchors_pem": pki.root_pem,
        "expected_claim_canonical_sha256": wrong_expected,
        "vector_id": "C2PA-001"
    });
    let (code, stdout, stderr) = invoke_sidecar(&mismatch_req.to_string(), &[]);
    assert_eq!(
        code, 1,
        "expected exit 1 on expected_claim_canonical_sha256 mismatch, stderr={stderr}"
    );
    let mismatch_verdict: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(mismatch_verdict["status"], "C2PA_STANDARD_INVALID");
    assert_eq!(mismatch_verdict["c2pa_standard_validation"], "INVALID");
    assert_ne!(
        mismatch_verdict["claim_canonical_sha256"].as_str(),
        Some(wrong_expected.as_str()),
        "sidecar must never echo req.expected_claim_canonical_sha256"
    );

    // Produce a valid signed sidecar verdict for asset 1
    let valid_req = json!({
        "schema": 1,
        "asset_base64": BASE64.encode(&signed_jpeg),
        "mime_type": "image/jpeg",
        "trust_anchors_pem": pki.root_pem,
        "vector_id": "C2PA-001"
    });
    let (code, valid_stdout, stderr) = invoke_sidecar(&valid_req.to_string(), &[]);
    assert_eq!(code, 0, "stderr: {stderr}\nstdout: {valid_stdout}");

    // 2. Consumer rejects verdict with missing (null) claim_canonical_sha256
    let mut missing_hash: Value = serde_json::from_str(&valid_stdout).unwrap();
    missing_hash["claim_canonical_sha256"] = Value::Null;
    assert!(
        verify_with_sidecar_verdict(
            &envelope_json,
            &trust_roots_json,
            Some(&missing_hash.to_string()),
            Some(&sidecar_roots_json),
        )
        .is_err(),
        "verify_with_sidecar_verdict must fail closed when claim_canonical_sha256 is None"
    );

    // 3. Consumer rejects verdict with empty claim_canonical_sha256
    let mut empty_hash: Value = serde_json::from_str(&valid_stdout).unwrap();
    empty_hash["claim_canonical_sha256"] = json!("");
    assert!(
        verify_with_sidecar_verdict(
            &envelope_json,
            &trust_roots_json,
            Some(&empty_hash.to_string()),
            Some(&sidecar_roots_json),
        )
        .is_err(),
        "verify_with_sidecar_verdict must fail closed when claim_canonical_sha256 is empty"
    );

    // 4. Consumer rejects replay of a valid signed verdict from a different asset
    let other_jpeg = build_c2pa_signed_jpeg(
        MINIMAL_JPEG,
        "urn:c2pa:00000000-0000-4000-8000-000000000099",
        "other_asset.jpg",
        COSE_ALG_ES256,
        &pki.chain_der,
        |sig_structure| {
            let sig: P256Signature = pki.leaf_key.sign(sig_structure);
            Ok(sig.to_bytes().to_vec())
        },
    )
    .unwrap();
    let other_req = json!({
        "schema": 1,
        "asset_base64": BASE64.encode(&other_jpeg),
        "mime_type": "image/jpeg",
        "trust_anchors_pem": pki.root_pem,
        "vector_id": "C2PA-OTHER"
    });
    let (code, other_stdout, stderr) = invoke_sidecar(&other_req.to_string(), &[]);
    assert_eq!(code, 0, "stderr: {stderr}\nstdout: {other_stdout}");
    assert!(
        verify_with_sidecar_verdict(
            &envelope_json,
            &trust_roots_json,
            Some(&other_stdout),
            Some(&sidecar_roots_json),
        )
        .is_err(),
        "verify_with_sidecar_verdict must reject a verdict bound to a different JUMBF claim"
    );
}

#[test]
fn verify_core_rejects_unsigned_or_tampered_dsse_receipt() {
    let now = now_unix();
    let pki = generate_test_p256_pki(0x83, now - 3600, now + 86_400);
    let (signed_jpeg, _) = sign_c2pa_001_jpeg(&pki);

    let claim = extract_jumbf_claim_json(&signed_jpeg, "image/jpeg").unwrap();
    let (envelope_json, trust_roots_json) = sign_envelope_for_claim(&claim);
    let sidecar_key = test_sidecar_signing_key();
    let sidecar_roots_json = sidecar_trust_roots_json(&sidecar_key, TEST_SIDECAR_KEY_ID, "active");

    let req = json!({
        "schema": 1,
        "asset_base64": BASE64.encode(&signed_jpeg),
        "mime_type": "image/jpeg",
        "trust_anchors_pem": pki.root_pem,
        "vector_id": "C2PA-001"
    });
    let (code, stdout, stderr) = invoke_sidecar(&req.to_string(), &[]);
    assert_eq!(code, 0, "stderr: {stderr}\nstdout: {stdout}");

    // 1. Missing sidecar trust roots -> rejected
    assert!(
        verify_with_sidecar_verdict(&envelope_json, &trust_roots_json, Some(&stdout), None)
            .is_err(),
        "must reject when sidecar_trust_roots_json is None"
    );

    // 2. Missing dsse_receipt -> rejected
    let mut no_receipt: Value = serde_json::from_str(&stdout).unwrap();
    no_receipt.as_object_mut().unwrap().remove("dsse_receipt");
    assert!(
        verify_with_sidecar_verdict(
            &envelope_json,
            &trust_roots_json,
            Some(&no_receipt.to_string()),
            Some(&sidecar_roots_json),
        )
        .is_err(),
        "must reject verdict missing dsse_receipt"
    );

    // 3. Unsigned dsse_receipt (signatures: []) -> rejected
    let mut unsigned: Value = serde_json::from_str(&stdout).unwrap();
    unsigned["dsse_receipt"]["signatures"] = json!([]);
    assert!(
        verify_with_sidecar_verdict(
            &envelope_json,
            &trust_roots_json,
            Some(&unsigned.to_string()),
            Some(&sidecar_roots_json),
        )
        .is_err(),
        "must reject unsigned DSSE receipt"
    );

    // 4. Tampered DSSE signature bytes -> rejected
    let mut bad_sig: Value = serde_json::from_str(&stdout).unwrap();
    let mut sig_bytes = BASE64
        .decode(
            bad_sig["dsse_receipt"]["signatures"][0]["sig"]
                .as_str()
                .unwrap(),
        )
        .unwrap();
    sig_bytes[0] ^= 0xFF;
    bad_sig["dsse_receipt"]["signatures"][0]["sig"] = json!(BASE64.encode(sig_bytes));
    assert!(
        verify_with_sidecar_verdict(
            &envelope_json,
            &trust_roots_json,
            Some(&bad_sig.to_string()),
            Some(&sidecar_roots_json),
        )
        .is_err(),
        "must reject tampered DSSE signature"
    );

    // 5. Untrusted / rogue sidecar key -> rejected
    let rogue_key = Ed25519SigningKey::from_bytes(&[0x5Au8; 32]);
    let rogue_roots = sidecar_trust_roots_json(&rogue_key, TEST_SIDECAR_KEY_ID, "active");
    assert!(
        verify_with_sidecar_verdict(
            &envelope_json,
            &trust_roots_json,
            Some(&stdout),
            Some(&rogue_roots),
        )
        .is_err(),
        "must reject DSSE receipt signed by untrusted key"
    );

    // 6. Revoked sidecar trust root -> rejected
    let revoked_roots = sidecar_trust_roots_json(&sidecar_key, TEST_SIDECAR_KEY_ID, "revoked");
    assert!(
        verify_with_sidecar_verdict(
            &envelope_json,
            &trust_roots_json,
            Some(&stdout),
            Some(&revoked_roots),
        )
        .is_err(),
        "must reject DSSE receipt from revoked sidecar trust root"
    );

    // 7. Outer verdict trust_anchors_sha256 tampered relative to signed statement -> rejected
    let mut tampered_anchors: Value = serde_json::from_str(&stdout).unwrap();
    tampered_anchors["trust_anchors_sha256"] = json!("ff".repeat(32));
    assert!(
        verify_with_sidecar_verdict(
            &envelope_json,
            &trust_roots_json,
            Some(&tampered_anchors.to_string()),
            Some(&sidecar_roots_json),
        )
        .is_err(),
        "must reject when outer trust_anchors_sha256 diverges from signed DSSE statement"
    );

    // 8. Signed DSSE statement with mismatched c2pa_standard_validation or authority: true -> rejected
    let base_verdict: Value = serde_json::from_str(&stdout).unwrap();
    let payload_type = "application/vnd.in-toto+json";
    let payload_bytes = BASE64
        .decode(base_verdict["dsse_receipt"]["payload"].as_str().unwrap())
        .unwrap();
    let mut forged_stmt: Value = serde_json::from_slice(&payload_bytes).unwrap();
    forged_stmt["predicate"]["authority"] = json!(true);
    let forged_bytes = serde_json::to_vec(&forged_stmt).unwrap();
    let forged_sig = sidecar_key.sign(&dsse_pae(payload_type, &forged_bytes));
    let mut forged_auth = base_verdict.clone();
    forged_auth["dsse_receipt"]["payload"] = json!(BASE64.encode(&forged_bytes));
    forged_auth["dsse_receipt"]["signatures"] = json!([{
        "keyid": TEST_SIDECAR_KEY_ID,
        "sig": BASE64.encode(forged_sig.to_bytes()),
    }]);
    assert!(
        verify_with_sidecar_verdict(
            &envelope_json,
            &trust_roots_json,
            Some(&forged_auth.to_string()),
            Some(&sidecar_roots_json),
        )
        .is_err(),
        "must reject DSSE statement claiming authority: true"
    );

    let mut mismatched_val_stmt: Value = serde_json::from_slice(&payload_bytes).unwrap();
    mismatched_val_stmt["predicate"]["c2pa_standard_validation"] = json!("INVALID");
    let mismatched_val_bytes = serde_json::to_vec(&mismatched_val_stmt).unwrap();
    let mismatched_val_sig = sidecar_key.sign(&dsse_pae(payload_type, &mismatched_val_bytes));
    let mut mismatched_val = base_verdict;
    mismatched_val["dsse_receipt"]["payload"] = json!(BASE64.encode(&mismatched_val_bytes));
    mismatched_val["dsse_receipt"]["signatures"] = json!([{
        "keyid": TEST_SIDECAR_KEY_ID,
        "sig": BASE64.encode(mismatched_val_sig.to_bytes()),
    }]);
    assert!(
        verify_with_sidecar_verdict(
            &envelope_json,
            &trust_roots_json,
            Some(&mismatched_val.to_string()),
            Some(&sidecar_roots_json),
        )
        .is_err(),
        "must reject when DSSE statement c2pa_standard_validation disagrees with outer verdict"
    );
}

#[allow(clippy::too_many_arguments)]
fn build_p384_cert_der(
    serial: u8,
    subject_cn: &str,
    issuer_cn: &str,
    not_before_unix: u64,
    not_after_unix: u64,
    subject_vk: &p384::ecdsa::VerifyingKey,
    issuer_sk: &P384SigningKey,
    is_ca: bool,
) -> Vec<u8> {
    const OID_EC_PUBLIC_KEY: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.2.1");
    const OID_SECP384R1: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.132.0.34");
    const OID_ECDSA_WITH_SHA384: ObjectIdentifier =
        ObjectIdentifier::new_unwrap("1.2.840.10045.4.3.3");
    const OID_BASIC_CONSTRAINTS: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.29.19");
    const OID_KEY_USAGE: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.29.15");

    let nb = DateTime::from_unix_duration(Duration::from_secs(not_before_unix)).unwrap();
    let na = DateTime::from_unix_duration(Duration::from_secs(not_after_unix)).unwrap();
    let spki = SubjectPublicKeyInfoOwned {
        algorithm: AlgorithmIdentifierOwned {
            oid: OID_EC_PUBLIC_KEY,
            parameters: Some(Any::encode_from(&OID_SECP384R1).unwrap()),
        },
        subject_public_key: BitString::from_bytes(subject_vk.to_sec1_point(false).as_bytes())
            .unwrap(),
    };
    let bc_der = BasicConstraints {
        ca: is_ca,
        path_len_constraint: None,
    }
    .to_der()
    .unwrap();
    let ku_der = KeyUsage(if is_ca {
        KeyUsages::KeyCertSign | KeyUsages::CRLSign
    } else {
        KeyUsages::DigitalSignature.into()
    })
    .to_der()
    .unwrap();
    let sig_alg = AlgorithmIdentifierOwned {
        oid: OID_ECDSA_WITH_SHA384,
        parameters: None,
    };
    let tbs = TbsCertificate {
        version: Version::V3,
        serial_number: SerialNumber::from(serial),
        signature: sig_alg.clone(),
        issuer: Name::from_str(&format!("CN={issuer_cn}")).unwrap(),
        validity: Validity {
            not_before: Time::GeneralTime(GeneralizedTime::from_date_time(nb)),
            not_after: Time::GeneralTime(GeneralizedTime::from_date_time(na)),
        },
        subject: Name::from_str(&format!("CN={subject_cn}")).unwrap(),
        subject_public_key_info: spki,
        issuer_unique_id: None,
        subject_unique_id: None,
        extensions: Some(vec![
            Extension {
                extn_id: OID_BASIC_CONSTRAINTS,
                critical: true,
                extn_value: OctetString::new(bc_der).unwrap(),
            },
            Extension {
                extn_id: OID_KEY_USAGE,
                critical: true,
                extn_value: OctetString::new(ku_der).unwrap(),
            },
        ]),
    };
    let tbs_der = tbs.to_der().unwrap();
    let sig: P384Signature = issuer_sk.sign(&tbs_der);
    let sig_der = sig.to_der();
    Certificate {
        tbs_certificate: tbs,
        signature_algorithm: sig_alg,
        signature: BitString::from_bytes(sig_der.as_bytes()).unwrap(),
    }
    .to_der()
    .unwrap()
}

#[allow(clippy::too_many_arguments)]
fn build_rsa_cert_der(
    serial: u8,
    subject_cn: &str,
    issuer_cn: &str,
    not_before_unix: u64,
    not_after_unix: u64,
    subject_pk: &rsa::RsaPublicKey,
    issuer_sk: &RsaPrivateKey,
    is_ca: bool,
) -> Vec<u8> {
    use rsa::signature::{SignatureEncoding as _, Signer as _};
    const OID_RSA_ENCRYPTION: ObjectIdentifier =
        ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.1");
    const OID_SHA256_WITH_RSA: ObjectIdentifier =
        ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.11");
    const OID_BASIC_CONSTRAINTS: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.29.19");
    const OID_KEY_USAGE: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.29.15");

    let nb = DateTime::from_unix_duration(Duration::from_secs(not_before_unix)).unwrap();
    let na = DateTime::from_unix_duration(Duration::from_secs(not_after_unix)).unwrap();
    let pkcs1_der = subject_pk.to_pkcs1_der().unwrap();
    let spki = SubjectPublicKeyInfoOwned {
        algorithm: AlgorithmIdentifierOwned {
            oid: OID_RSA_ENCRYPTION,
            parameters: Some(Any::null()),
        },
        subject_public_key: BitString::from_bytes(pkcs1_der.as_bytes()).unwrap(),
    };
    let bc_der = BasicConstraints {
        ca: is_ca,
        path_len_constraint: None,
    }
    .to_der()
    .unwrap();
    let ku_der = KeyUsage(if is_ca {
        KeyUsages::KeyCertSign | KeyUsages::CRLSign
    } else {
        KeyUsages::DigitalSignature.into()
    })
    .to_der()
    .unwrap();
    let sig_alg = AlgorithmIdentifierOwned {
        oid: OID_SHA256_WITH_RSA,
        parameters: Some(Any::null()),
    };
    let tbs = TbsCertificate {
        version: Version::V3,
        serial_number: SerialNumber::from(serial),
        signature: sig_alg.clone(),
        issuer: Name::from_str(&format!("CN={issuer_cn}")).unwrap(),
        validity: Validity {
            not_before: Time::GeneralTime(GeneralizedTime::from_date_time(nb)),
            not_after: Time::GeneralTime(GeneralizedTime::from_date_time(na)),
        },
        subject: Name::from_str(&format!("CN={subject_cn}")).unwrap(),
        subject_public_key_info: spki,
        issuer_unique_id: None,
        subject_unique_id: None,
        extensions: Some(vec![
            Extension {
                extn_id: OID_BASIC_CONSTRAINTS,
                critical: true,
                extn_value: OctetString::new(bc_der).unwrap(),
            },
            Extension {
                extn_id: OID_KEY_USAGE,
                critical: true,
                extn_value: OctetString::new(ku_der).unwrap(),
            },
        ]),
    };
    let tbs_der = tbs.to_der().unwrap();
    let signing_key = rsa::pkcs1v15::SigningKey::<sha2::Sha256>::new(issuer_sk.clone());
    let sig = signing_key.sign(&tbs_der);
    Certificate {
        tbs_certificate: tbs,
        signature_algorithm: sig_alg,
        signature: BitString::from_bytes(&sig.to_vec()).unwrap(),
    }
    .to_der()
    .unwrap()
}
