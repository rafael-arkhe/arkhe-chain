#![cfg(feature = "kms-aws")]

use arkhe_pix_bcb_native::certificates::{
    Environment, NativeCertificateRegistry, Purpose, Registration,
};
use arkhe_pix_bcb_native::signer::aws_kms::{AwsKmsConfig, AwsKmsSigningBackend};
use arkhe_pix_bcb_native::signer::{KmsMessageSigner, SignerError, SigningAlgorithm};
use arkhe_pix_bcb_native::NativeBcbClient;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use base64::Engine;
use const_oid::db::rfc5280::{
    ID_CE_BASIC_CONSTRAINTS, ID_CE_EXT_KEY_USAGE, ID_CE_KEY_USAGE, ID_CE_SUBJECT_ALT_NAME,
    ID_KP_SERVER_AUTH,
};
use const_oid::db::rfc5912::ECDSA_WITH_SHA_256;
use const_oid::ObjectIdentifier;
use der::asn1::{BitString, Ia5String, OctetString, UtcTime};
use der::{Encode, EncodePem};
use p256::ecdsa::signature::Signer;
use p256::ecdsa::{DerSignature, SigningKey};
use p256::pkcs8::{EncodePrivateKey, EncodePublicKey};
use rand_core::{OsRng, RngCore};
use rustls::{ServerConfig, ServerConnection, StreamOwned};
use rustls_pki_types::{CertificateDer, PrivateKeyDer};
use std::io::{Read, Write};
use std::net::TcpListener;
use std::str::FromStr;
use std::sync::Arc;
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use x509_cert::ext::pkix::name::GeneralName;
use x509_cert::ext::pkix::{
    BasicConstraints, ExtendedKeyUsage, KeyUsage, KeyUsages, SubjectAltName,
};
use x509_cert::ext::Extension;
use x509_cert::name::Name;
use x509_cert::serial_number::SerialNumber;
use x509_cert::spki::{AlgorithmIdentifierOwned, SubjectPublicKeyInfoOwned};
use x509_cert::time::{Time, Validity};
use x509_cert::{Certificate, TbsCertificate, Version};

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
    let mut seed = [0u8; 32];
    OsRng.fill_bytes(&mut seed);
    SigningKey::from_slice(&seed).expect("valid P-256 scalar")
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

#[test]
fn aws_kms_backend_signs_certpia_payload_against_local_https_mock_kms() {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let not_before = now - 3_600;
    let not_after = now + 86_400;

    let ca_dn = "CN=Mock KMS CA,O=Arkhe Test,C=BR";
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
        "CN=localhost,O=Mock KMS,C=BR",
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

    let ca_pem = ca_cert.to_pem(der::pem::LineEnding::LF).unwrap();

    // Reject insecure http:// endpoint URL.
    let insecure = AwsKmsSigningBackend::new(AwsKmsConfig {
        region: "sa-east-1".into(),
        access_key_id: "AKIAEXAMPLE".into(),
        secret_access_key: "secret-example".into(),
        session_token: None,
        endpoint_url: Some("http://localhost:9999".into()),
        server_ca_certs_pem: ca_pem.clone().into_bytes(),
        timeout: Duration::from_secs(5),
    });
    assert!(matches!(insecure, Err(SignerError::BackendError(_))));

    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let server_key_der =
        PrivateKeyDer::try_from(server_key.to_pkcs8_der().unwrap().as_bytes().to_vec()).unwrap();
    let server_config = Arc::new(
        ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![CertificateDer::from(server_cert.to_der().unwrap())],
                server_key_der,
            )
            .unwrap(),
    );

    let kms_signing_key = random_p256_signing_key();
    let expected_sig: DerSignature = kms_signing_key.sign(b"<pacs.008>pix-msg</pacs.008>");
    let expected_sig_bytes = expected_sig.as_bytes().to_vec();
    let sig_b64 = BASE64_STANDARD.encode(&expected_sig_bytes);

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let server_thread = thread::spawn(move || {
        let (tcp, _) = listener.accept().unwrap();
        let conn = ServerConnection::new(server_config).unwrap();
        let mut tls = StreamOwned::new(conn, tcp);
        let mut raw = Vec::new();
        let mut buf = [0u8; 4096];
        let mut header_end = None;
        let mut content_length = 0usize;
        loop {
            let n = tls.read(&mut buf).unwrap();
            if n == 0 {
                break;
            }
            raw.extend_from_slice(&buf[..n]);
            if header_end.is_none() {
                if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                    header_end = Some(pos + 4);
                    let headers = String::from_utf8_lossy(&raw[..pos]);
                    for line in headers.lines() {
                        if let Some((k, v)) = line.split_once(':') {
                            if k.eq_ignore_ascii_case("content-length") {
                                content_length = v.trim().parse().unwrap_or(0);
                            }
                        }
                    }
                }
            }
            if let Some(end) = header_end {
                if raw.len() >= end + content_length {
                    break;
                }
            }
        }
        let req_text = String::from_utf8_lossy(&raw);
        assert!(req_text.starts_with("POST / HTTP/1.1"));
        assert!(req_text
            .to_ascii_lowercase()
            .contains("x-amz-target: trentservice.sign"));
        assert!(req_text
            .to_ascii_lowercase()
            .contains("authorization: aws4-hmac-sha256 credential=akiaexample/"));
        assert!(req_text.contains("arn:aws:kms:sa-east-1:123456789012:key/pix-certpia"));

        let body = serde_json::json!({
            "KeyId": "arn:aws:kms:sa-east-1:123456789012:key/pix-certpia",
            "Signature": sig_b64,
            "SigningAlgorithm": "ECDSA_SHA_256"
        })
        .to_string();
        let response = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/x-amz-json-1.1\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            body.len(),
            body
        );
        tls.write_all(response.as_bytes()).unwrap();
        tls.flush().unwrap();
    });

    let backend = Arc::new(
        AwsKmsSigningBackend::new(AwsKmsConfig {
            region: "sa-east-1".into(),
            access_key_id: "AKIAEXAMPLE".into(),
            secret_access_key: "secret-example".into(),
            session_token: Some("session-token-xyz".into()),
            endpoint_url: Some(format!("https://localhost:{port}")),
            server_ca_certs_pem: ca_pem.into_bytes(),
            timeout: Duration::from_secs(5),
        })
        .unwrap(),
    );

    let certpia_fp = [0x42; 32];
    let registry = NativeCertificateRegistry::new(vec![Registration {
        certificate_sha256: certpia_fp,
        public_key_sha256: [0x24; 32],
        purpose: Purpose::CertpiaMessage,
        environment: Environment::Pix,
        valid_from: now - 100,
        valid_until: now + 10_000,
        chain_checked: true,
        revocation_good_until: Some(now + 5_000),
        revoked: false,
    }])
    .unwrap();

    let signer = Arc::new(
        KmsMessageSigner::new(SigningAlgorithm::EcdsaP256Sha256, backend).bind_key(
            certpia_fp,
            "arn:aws:kms:sa-east-1:123456789012:key/pix-certpia",
        ),
    );
    let client = NativeBcbClient::new("https://psp.example.com/pix/v2").with_signer(signer);
    let signed = client
        .sign_message(
            &registry,
            &certpia_fp,
            Environment::Pix,
            now,
            b"<pacs.008>pix-msg</pacs.008>",
        )
        .unwrap();

    assert_eq!(signed.certificate_sha256, certpia_fp);
    assert_eq!(signed.algorithm, SigningAlgorithm::EcdsaP256Sha256);
    assert_eq!(signed.signature, expected_sig_bytes);
    server_thread.join().unwrap();
}
