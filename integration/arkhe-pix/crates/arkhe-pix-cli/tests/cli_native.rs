use const_oid::db::rfc5280::{
    ID_CE_BASIC_CONSTRAINTS, ID_CE_CERTIFICATE_POLICIES, ID_CE_EXT_KEY_USAGE, ID_CE_KEY_USAGE,
    ID_CE_SUBJECT_ALT_NAME, ID_KP_CLIENT_AUTH, ID_KP_SERVER_AUTH,
};
use const_oid::db::rfc5912::ECDSA_WITH_SHA_256;
use const_oid::ObjectIdentifier;
use der::asn1::{BitString, Ia5String, OctetString, UtcTime};
use der::{Encode, EncodePem};
use p256::ecdsa::signature::Signer;
use p256::ecdsa::{DerSignature, SigningKey};
use p256::elliptic_curve::Generate;
use p256::pkcs8::{EncodePrivateKey, EncodePublicKey};
use rustls::server::WebPkiClientVerifier;
use rustls::{RootCertStore, ServerConfig, ServerConnection, StreamOwned};
use rustls_pki_types::{CertificateDer, PrivateKeyDer};
use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::PathBuf;
use std::process::Command;
use std::str::FromStr;
use std::sync::Arc;
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use x509_cert::crl::{CertificateList, RevokedCert, TbsCertList};
use x509_cert::ext::pkix::certpolicy::PolicyInformation;
use x509_cert::ext::pkix::name::GeneralName;
use x509_cert::ext::pkix::{
    BasicConstraints, CertificatePolicies, ExtendedKeyUsage, KeyUsage, KeyUsages, SubjectAltName,
};
use x509_cert::ext::Extension;
use x509_cert::name::Name;
use x509_cert::serial_number::SerialNumber;
use x509_cert::spki::{AlgorithmIdentifierOwned, SubjectPublicKeyInfoOwned};
use x509_cert::time::{Time, Validity};
use x509_cert::{Certificate, TbsCertificate, Version};

const ICP_BRASIL_PIX_OID: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.16.76.1.2.101.1");

fn alg() -> AlgorithmIdentifierOwned {
    AlgorithmIdentifierOwned {
        oid: ECDSA_WITH_SHA_256,
        parameters: None,
    }
}

fn utc(ts: u64) -> Time {
    Time::UtcTime(UtcTime::from_unix_duration(Duration::from_secs(ts)).unwrap())
}

fn ext(oid: ObjectIdentifier, critical: bool, value: &impl Encode) -> Extension {
    Extension {
        extn_id: oid,
        critical,
        extn_value: OctetString::new(value.to_der().unwrap()).unwrap(),
    }
}

fn random_p256_signing_key() -> SigningKey {
    SigningKey::generate()
}

#[allow(clippy::too_many_arguments)]
fn build_cert(
    serial: u64,
    subject_dn: &str,
    issuer_dn: &str,
    subject_key: &SigningKey,
    issuer_key: &SigningKey,
    not_before: u64,
    not_after: u64,
    extensions: Vec<Extension>,
) -> Certificate {
    let spki_der = subject_key.verifying_key().to_public_key_der().unwrap();
    let tbs = TbsCertificate {
        version: Version::V3,
        serial_number: SerialNumber::from(serial),
        signature: alg(),
        issuer: Name::from_str(issuer_dn).unwrap(),
        validity: Validity {
            not_before: utc(not_before),
            not_after: utc(not_after),
        },
        subject: Name::from_str(subject_dn).unwrap(),
        subject_public_key_info: SubjectPublicKeyInfoOwned::try_from(spki_der.as_bytes()).unwrap(),
        issuer_unique_id: None,
        subject_unique_id: None,
        extensions: Some(extensions),
    };
    let tbs_der = tbs.to_der().unwrap();
    let sig: DerSignature = issuer_key.sign(&tbs_der);
    Certificate {
        tbs_certificate: tbs,
        signature_algorithm: alg(),
        signature: BitString::from_bytes(sig.as_bytes()).unwrap(),
    }
}

fn build_crl(
    issuer_dn: &str,
    issuer_key: &SigningKey,
    this_update: u64,
    next_update: u64,
    revoked_serials: &[u64],
) -> Vec<u8> {
    let revoked_certificates = if revoked_serials.is_empty() {
        None
    } else {
        Some(
            revoked_serials
                .iter()
                .map(|s| RevokedCert {
                    serial_number: SerialNumber::from(*s),
                    revocation_date: utc(this_update),
                    crl_entry_extensions: None,
                })
                .collect(),
        )
    };
    let tbs = TbsCertList {
        version: Version::V2,
        signature: alg(),
        issuer: Name::from_str(issuer_dn).unwrap(),
        this_update: utc(this_update),
        next_update: Some(utc(next_update)),
        revoked_certificates,
        crl_extensions: None,
    };
    let tbs_der = tbs.to_der().unwrap();
    let sig: DerSignature = issuer_key.sign(&tbs_der);
    CertificateList {
        tbs_cert_list: tbs,
        signature_algorithm: alg(),
        signature: BitString::from_bytes(sig.as_bytes()).unwrap(),
    }
    .to_der()
    .unwrap()
}

fn cli_bin() -> &'static str {
    env!("CARGO_BIN_EXE_arkhe-pix")
}

#[test]
fn cli_verify_synthetic_receipt_output_remains_unchanged() {
    let workspace_root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..");
    let receipt = workspace_root.join("tests/fixtures/receipt-clear.json");
    let key =
        std::fs::read_to_string(workspace_root.join("tests/fixtures/keys/test-signer.pub.hex"))
            .unwrap()
            .trim()
            .to_string();
    let golden: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(workspace_root.join("tests/fixtures/golden-outcome.json"))
            .unwrap(),
    )
    .unwrap();

    let output = Command::new(cli_bin())
        .args(["verify", "--receipt"])
        .arg(&receipt)
        .args(["--signer-hex", &key])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let actual: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(actual, golden);
    assert_eq!(actual["verdict"], "signature_valid_synthetic");
}

#[test]
fn cli_executes_verify_x509_verify_settlement_and_create_cob_in_process() {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let not_before = now - 3_600;
    let not_after = now + 86_400;

    let ca_dn = "CN=AC Raiz ICP-Brasil CLI Test,O=ICP-Brasil,C=BR";
    let ca_key = random_p256_signing_key();
    let ca_cert = build_cert(
        1,
        ca_dn,
        ca_dn,
        &ca_key,
        &ca_key,
        not_before,
        not_after,
        vec![
            ext(
                ID_CE_BASIC_CONSTRAINTS,
                true,
                &BasicConstraints {
                    ca: true,
                    path_len_constraint: Some(0),
                },
            ),
            ext(
                ID_CE_KEY_USAGE,
                true,
                &KeyUsage(KeyUsages::KeyCertSign | KeyUsages::CRLSign),
            ),
        ],
    );

    let server_key = random_p256_signing_key();
    let server_cert = build_cert(
        2,
        "CN=localhost,O=PSP CLI Test,C=BR",
        ca_dn,
        &server_key,
        &ca_key,
        not_before,
        not_after,
        vec![
            ext(
                ID_CE_KEY_USAGE,
                true,
                &KeyUsage(KeyUsages::DigitalSignature.into()),
            ),
            ext(
                ID_CE_EXT_KEY_USAGE,
                false,
                &ExtendedKeyUsage(vec![ID_KP_SERVER_AUTH]),
            ),
            ext(
                ID_CE_SUBJECT_ALT_NAME,
                false,
                &SubjectAltName(vec![GeneralName::DnsName(
                    Ia5String::new("localhost").unwrap(),
                )]),
            ),
        ],
    );

    let client_key = random_p256_signing_key();
    let client_cert = build_cert(
        3,
        "CN=certpic-cli.pix.example.br,O=Participante CLI,C=BR",
        ca_dn,
        &client_key,
        &ca_key,
        not_before,
        not_after,
        vec![
            ext(
                ID_CE_KEY_USAGE,
                true,
                &KeyUsage(KeyUsages::DigitalSignature.into()),
            ),
            ext(
                ID_CE_EXT_KEY_USAGE,
                false,
                &ExtendedKeyUsage(vec![ID_KP_CLIENT_AUTH]),
            ),
            ext(
                ID_CE_CERTIFICATE_POLICIES,
                false,
                &CertificatePolicies(vec![PolicyInformation {
                    policy_identifier: ICP_BRASIL_PIX_OID,
                    policy_qualifiers: None,
                }]),
            ),
        ],
    );

    let tmp_dir = std::env::temp_dir().join(format!("arkhe-pix-cli-test-{}", std::process::id()));
    std::fs::create_dir_all(&tmp_dir).unwrap();
    let ca_path = tmp_dir.join("ca.pem");
    let client_cert_path = tmp_dir.join("client.pem");
    let client_key_path = tmp_dir.join("client.key.pem");
    let crl_path = tmp_dir.join("ca.crl");

    std::fs::write(&ca_path, ca_cert.to_pem(der::pem::LineEnding::LF).unwrap()).unwrap();
    std::fs::write(
        &client_cert_path,
        client_cert.to_pem(der::pem::LineEnding::LF).unwrap(),
    )
    .unwrap();
    std::fs::write(
        &client_key_path,
        client_key
            .to_pkcs8_pem(p256::pkcs8::LineEnding::LF)
            .unwrap()
            .as_bytes(),
    )
    .unwrap();
    let crl_der = build_crl(ca_dn, &ca_key, now - 60, now + 7_200, &[]);
    std::fs::write(&crl_path, &crl_der).unwrap();

    // 1. CLI verify-x509 succeeds against local fixtures.
    let x509_out = Command::new(cli_bin())
        .args(["verify-x509", "--cert"])
        .arg(&client_cert_path)
        .arg("--ca-bundle")
        .arg(&ca_path)
        .arg("--crl")
        .arg(&crl_path)
        .args(["--purpose", "certpic", "--now", &now.to_string()])
        .output()
        .unwrap();
    assert!(
        x509_out.status.success(),
        "verify-x509 failed: {}",
        String::from_utf8_lossy(&x509_out.stderr)
    );
    let x509_json: serde_json::Value = serde_json::from_slice(&x509_out.stdout).unwrap();
    assert_eq!(x509_json["verdict"], "x509_valid");
    assert_eq!(x509_json["purpose"], "certpic_channel");

    // 2. Spin up local mTLS server for verify-settlement (OAuth2 + GET /pix/{e2eid}) and create-cob (PUT /cob/{txid}).
    let mut client_roots = RootCertStore::empty();
    client_roots
        .add(CertificateDer::from(ca_cert.to_der().unwrap()))
        .unwrap();
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let client_verifier =
        WebPkiClientVerifier::builder_with_provider(Arc::new(client_roots), provider.clone())
            .build()
            .unwrap();
    let server_key_der =
        PrivateKeyDer::try_from(server_key.to_pkcs8_der().unwrap().as_bytes().to_vec()).unwrap();
    let server_config = Arc::new(
        ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_client_cert_verifier(client_verifier)
            .with_single_cert(
                vec![CertificateDer::from(server_cert.to_der().unwrap())],
                server_key_der,
            )
            .unwrap(),
    );

    let e2eid = "E12345678202610231500abcdefghijk";
    let txid = "7978c0c97ea847e78e8849634473c1f1";

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let server_thread = thread::spawn(move || {
        for step in 0..3 {
            let (tcp, _) = listener.accept().unwrap();
            let conn = ServerConnection::new(server_config.clone()).unwrap();
            let mut tls = StreamOwned::new(conn, tcp);
            let mut buf = [0u8; 8192];
            let n = tls.read(&mut buf).unwrap();
            let req_text = String::from_utf8_lossy(&buf[..n]);

            let (status_line, body) = match step {
                0 => {
                    assert!(req_text.starts_with("POST /oauth/token HTTP/1.1"));
                    (
                        "200 OK",
                        serde_json::json!({
                            "access_token": "cli-oauth-token",
                            "token_type": "Bearer",
                            "expires_in": 3600
                        })
                        .to_string(),
                    )
                }
                1 => {
                    assert!(req_text.starts_with(&format!("GET /pix/v2/pix/{e2eid} HTTP/1.1")));
                    (
                        "200 OK",
                        serde_json::json!({
                            "endToEndId": e2eid,
                            "txid": txid,
                            "valor": "125.00",
                            "horario": "2026-10-23T15:00:00Z",
                            "chave": "7d9f0335-8dcc-4054-9bf9-0dbd61d36906"
                        })
                        .to_string(),
                    )
                }
                _ => {
                    assert!(req_text.starts_with(&format!("PUT /pix/v2/cob/{txid} HTTP/1.1")));
                    (
                        "201 Created",
                        serde_json::json!({
                            "calendario": { "criacao": "2026-10-23T15:00:00Z", "expiracao": 3600 },
                            "txid": txid,
                            "revisao": 0,
                            "status": "ATIVA",
                            "valor": { "original": "125.00" },
                            "chave": "7d9f0335-8dcc-4054-9bf9-0dbd61d36906"
                        })
                        .to_string(),
                    )
                }
            };

            let response = format!(
                "HTTP/1.1 {status_line}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            tls.write_all(response.as_bytes()).unwrap();
            tls.flush().unwrap();
        }
    });

    // 3a. Without --allow-loopback, verify-settlement fails closed against loopback by anti-SSRF policy.
    let settle_blocked = Command::new(cli_bin())
        .args([
            "verify-settlement",
            "--e2eid",
            e2eid,
            "--base-url",
            &format!("https://localhost:{port}/pix/v2"),
            "--oauth-token-url",
            &format!("https://localhost:{port}/oauth/token"),
            "--oauth-client-id",
            "cli-client",
            "--oauth-client-secret",
            "cli-secret",
            "--now",
            &now.to_string(),
        ])
        .arg("--client-cert")
        .arg(&client_cert_path)
        .arg("--client-key")
        .arg(&client_key_path)
        .arg("--server-ca")
        .arg(&ca_path)
        .arg("--ca-bundle")
        .arg(&ca_path)
        .arg("--crl")
        .arg(&crl_path)
        .output()
        .unwrap();
    assert!(
        !settle_blocked.status.success(),
        "verify-settlement without --allow-loopback must fail closed on localhost"
    );
    assert!(
        String::from_utf8_lossy(&settle_blocked.stderr).contains("anti-SSRF"),
        "expected anti-SSRF rejection, got: {}",
        String::from_utf8_lossy(&settle_blocked.stderr)
    );

    // 3b. CLI verify-settlement with OAuth2 + mTLS (explicit --allow-loopback for local test).
    let settle_out = Command::new(cli_bin())
        .args([
            "verify-settlement",
            "--e2eid",
            e2eid,
            "--base-url",
            &format!("https://localhost:{port}/pix/v2"),
            "--oauth-token-url",
            &format!("https://localhost:{port}/oauth/token"),
            "--oauth-client-id",
            "cli-client",
            "--oauth-client-secret",
            "cli-secret",
            "--now",
            &now.to_string(),
            "--allow-loopback",
        ])
        .arg("--client-cert")
        .arg(&client_cert_path)
        .arg("--client-key")
        .arg(&client_key_path)
        .arg("--server-ca")
        .arg(&ca_path)
        .arg("--ca-bundle")
        .arg(&ca_path)
        .arg("--crl")
        .arg(&crl_path)
        .output()
        .unwrap();
    assert!(
        settle_out.status.success(),
        "verify-settlement failed: {}",
        String::from_utf8_lossy(&settle_out.stderr)
    );
    let settle_json: serde_json::Value = serde_json::from_slice(&settle_out.stdout).unwrap();
    assert_eq!(settle_json["verdict"], "psp_settlement_confirmed");
    assert_eq!(settle_json["source"], "psp_api");
    assert_eq!(settle_json["settlement"]["endToEndId"], e2eid);
    assert_eq!(settle_json["settlement"]["valor"], "125.00");

    // 4. CLI create-cob with PUT /cob/{txid}.
    let cob_out = Command::new(cli_bin())
        .args([
            "create-cob",
            "--txid",
            txid,
            "--amount-cents",
            "12500",
            "--chave",
            "7d9f0335-8dcc-4054-9bf9-0dbd61d36906",
            "--base-url",
            &format!("https://localhost:{port}/pix/v2"),
            "--bearer-token",
            "cli-oauth-token",
            "--now",
            &now.to_string(),
            "--allow-loopback",
        ])
        .arg("--client-cert")
        .arg(&client_cert_path)
        .arg("--client-key")
        .arg(&client_key_path)
        .arg("--server-ca")
        .arg(&ca_path)
        .arg("--ca-bundle")
        .arg(&ca_path)
        .arg("--crl")
        .arg(&crl_path)
        .output()
        .unwrap();
    assert!(
        cob_out.status.success(),
        "create-cob failed: {}",
        String::from_utf8_lossy(&cob_out.stderr)
    );
    let cob_json: serde_json::Value = serde_json::from_slice(&cob_out.stdout).unwrap();
    assert_eq!(cob_json["verdict"], "psp_cob_created");
    assert_eq!(cob_json["cob"]["txid"], txid);

    server_thread.join().unwrap();
    let _ = std::fs::remove_dir_all(&tmp_dir);
}
