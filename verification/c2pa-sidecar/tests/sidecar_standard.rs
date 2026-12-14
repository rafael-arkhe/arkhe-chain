use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine;
use c2pa::{create_signer, Builder, SigningAlg};
use serde_json::{json, Value};
use std::io::{Cursor, Write};
use std::path::Path;
use std::process::{Command, Stdio};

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

struct TestCertChain {
    root_pem: String,
    chain_pem: String,
    leaf_key_pem: String,
}

fn run_openssl(dir: &Path, args: &[&str]) {
    let out = Command::new("openssl")
        .current_dir(dir)
        .args(args)
        .output()
        .expect("openssl must be available for test certificate generation");
    assert!(
        out.status.success(),
        "openssl {:?} failed: {}",
        args,
        String::from_utf8_lossy(&out.stderr)
    );
}

fn generate_test_c2pa_pki(label: &str) -> TestCertChain {
    let dir = std::env::temp_dir().join(format!(
        "arkhe-c2pa-pki-{label}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).unwrap();

    // Generate Root CA (ES256 / prime256v1)
    std::fs::write(
        dir.join("root.cnf"),
        "[req]\ndistinguished_name=dn\nx509_extensions=v3_ca\nprompt=no\n\
         [dn]\nCN=Arkhe C2PA Test Root CA\nO=Arkhe Test\n\
         [v3_ca]\nbasicConstraints=critical,CA:TRUE\n\
         keyUsage=critical,keyCertSign,cRLSign\n\
         subjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid:always,issuer\n",
    )
    .unwrap();
    run_openssl(
        &dir,
        &[
            "ecparam",
            "-name",
            "prime256v1",
            "-genkey",
            "-noout",
            "-out",
            "root.key.pem",
        ],
    );
    run_openssl(
        &dir,
        &[
            "req",
            "-x509",
            "-new",
            "-key",
            "root.key.pem",
            "-sha256",
            "-days",
            "365",
            "-config",
            "root.cnf",
            "-out",
            "root.cert.pem",
        ],
    );

    // Generate End-Entity C2PA Signer cert (ES256, digitalSignature + emailProtection EKU)
    std::fs::write(
        dir.join("leaf.cnf"),
        "[req]\ndistinguished_name=dn\nprompt=no\n\
         [dn]\nCN=Arkhe C2PA Signer\nO=Arkhe Test\n\
         [v3_leaf]\nbasicConstraints=critical,CA:FALSE\n\
         keyUsage=critical,digitalSignature\n\
         extendedKeyUsage=emailProtection\n\
         subjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid,issuer\n",
    )
    .unwrap();
    run_openssl(
        &dir,
        &[
            "genpkey",
            "-algorithm",
            "EC",
            "-pkeyopt",
            "ec_paramgen_curve:P-256",
            "-out",
            "leaf.key.pem",
        ],
    );
    run_openssl(
        &dir,
        &[
            "req",
            "-new",
            "-key",
            "leaf.key.pem",
            "-config",
            "leaf.cnf",
            "-out",
            "leaf.csr.pem",
        ],
    );
    run_openssl(
        &dir,
        &[
            "x509",
            "-req",
            "-in",
            "leaf.csr.pem",
            "-CA",
            "root.cert.pem",
            "-CAkey",
            "root.key.pem",
            "-CAcreateserial",
            "-out",
            "leaf.cert.pem",
            "-days",
            "365",
            "-sha256",
            "-extfile",
            "leaf.cnf",
            "-extensions",
            "v3_leaf",
        ],
    );

    let root_pem = std::fs::read_to_string(dir.join("root.cert.pem")).unwrap();
    let leaf_pem = std::fs::read_to_string(dir.join("leaf.cert.pem")).unwrap();
    let leaf_key_pem = std::fs::read_to_string(dir.join("leaf.key.pem")).unwrap();
    let _ = std::fs::remove_dir_all(&dir);

    let chain_pem = format!("{leaf_pem}\n{root_pem}");
    TestCertChain {
        root_pem,
        chain_pem,
        leaf_key_pem,
    }
}

fn sign_c2pa_001_jpeg(pki: &TestCertChain) -> (Vec<u8>, String) {
    let vector_path =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../vectors/c2pa/valid-minimal.json");
    let vector: Value =
        serde_json::from_str(&std::fs::read_to_string(&vector_path).unwrap()).unwrap();
    assert_eq!(vector["id"], "C2PA-001");
    let claim = &vector["input"]["claim_v2"];
    let expected_sha = vector["expected_output"]["sha256_of_canonical_claim_bytes"]
        .as_str()
        .unwrap()
        .to_string();

    let manifest_json = json!({
        "claim_generator_info": [
            {
                "name": claim["claim_generator_info"]["name"],
                "version": claim["claim_generator_info"]["version"]
            }
        ],
        "title": claim["dc:title"],
        "assertions": [
            {
                "label": "c2pa.actions",
                "data": {
                    "actions": [
                        {
                            "action": "c2pa.created",
                            "digitalSourceType": "http://cv.iptc.org/newscodes/digitalsourcetype/digitalCreation"
                        }
                    ]
                }
            }
        ]
    });

    let mut builder = Builder::default()
        .with_definition(manifest_json.to_string())
        .unwrap();
    let signer = create_signer::from_keys(
        pki.chain_pem.as_bytes(),
        pki.leaf_key_pem.as_bytes(),
        SigningAlg::Es256,
        None,
    )
    .unwrap();

    let mut source = Cursor::new(MINIMAL_JPEG);
    let mut dest = Cursor::new(Vec::new());
    builder
        .sign(signer.as_ref(), "image/jpeg", &mut source, &mut dest)
        .unwrap();
    (dest.into_inner(), expected_sha)
}

fn invoke_sidecar(request_json: &str, extra_args: &[&str]) -> (i32, String, String) {
    let bin = env!("CARGO_BIN_EXE_arkhe-c2pa-sidecar");
    let mut child = Command::new(bin)
        .args(extra_args)
        .env("HTTP_PROXY", "http://127.0.0.1:1")
        .env("HTTPS_PROXY", "http://127.0.0.1:1")
        .env("NO_PROXY", "*")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn arkhe-c2pa-sidecar");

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

#[test]
fn c2pa_001_standard_cose_sign1_x509_verifies_offline_and_emits_dsse_receipt() {
    let pki = generate_test_c2pa_pki("positive");
    let (signed_jpeg, expected_claim_sha) = sign_c2pa_001_jpeg(&pki);

    let req = json!({
        "schema": 1,
        "asset_base64": BASE64.encode(&signed_jpeg),
        "mime_type": "image/jpeg",
        "trust_anchors_pem": pki.root_pem,
        "expected_claim_canonical_sha256": expected_claim_sha,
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
    assert!(verdict["manifest_label"].as_str().is_some());

    // Validate in-toto DSSE receipt binds the asset digest
    assert_eq!(
        verdict["dsse_receipt"]["payloadType"],
        "application/vnd.in-toto+json"
    );
    let statement_bytes = BASE64
        .decode(verdict["dsse_receipt"]["payload"].as_str().unwrap())
        .unwrap();
    let statement: Value = serde_json::from_slice(&statement_bytes).unwrap();
    assert_eq!(statement["_type"], "https://in-toto.io/Statement/v1");
    assert_eq!(statement["subject"][0]["name"], "C2PA-001");
    assert_eq!(
        statement["subject"][0]["digest"]["sha256"],
        verdict["asset_sha256"]
    );
}

#[test]
fn tampered_asset_and_untrusted_root_are_rejected_offline() {
    let pki = generate_test_c2pa_pki("valid-issuer");
    let rogue_pki = generate_test_c2pa_pki("untrusted-root");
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
    let pki = generate_test_c2pa_pki("cli-trust");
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
