use arkhe_pix_bcb::certificates::{
    Environment, Purpose, Registration, TrustBrokerKey, TrustBrokerKeySet,
};
use arkhe_pix_bcb::DEFAULT_MAX_CLOCK_SKEW_SECS;
use arkhe_pix_bcb_native::certificates::NativeCertificateRegistry;
use arkhe_pix_bcb_native::psp::{PspHttpRequest, PspHttpResponse, PspTransport, TransportError};
use arkhe_pix_bcb_native::NativeBcbClient;
use arkhe_pix_gateway::{
    PixGatewayConfig, PixGatewayServer, DEFAULT_ATTESTATION_TTL_SECS, DEFAULT_MAX_REQUEST_BYTES,
    DEFAULT_SERVER_IO_TIMEOUT,
};
use const_oid::db::rfc5280::{
    ID_CE_BASIC_CONSTRAINTS, ID_CE_CERTIFICATE_POLICIES, ID_CE_EXT_KEY_USAGE, ID_CE_KEY_USAGE,
    ID_KP_CLIENT_AUTH,
};
use const_oid::db::rfc5912::ECDSA_WITH_SHA_256;
use const_oid::ObjectIdentifier;
use der::asn1::{BitString, OctetString, UtcTime};
use der::{Encode, EncodePem};
use ed25519_dalek::SigningKey as EdSigningKey;
use p256::ecdsa::{DerSignature, SigningKey};
use p256::pkcs8::EncodePublicKey;
use rand_core::OsRng;
use signature::Signer;
use std::net::TcpListener;
use std::path::PathBuf;
use std::process::Command;
use std::str::FromStr;
use std::sync::Arc;
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use x509_cert::crl::{CertificateList, TbsCertList};
use x509_cert::ext::pkix::certpolicy::PolicyInformation;
use x509_cert::ext::pkix::{
    BasicConstraints, CertificatePolicies, ExtendedKeyUsage, KeyUsage, KeyUsages,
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
) -> Vec<u8> {
    let tbs = TbsCertList {
        version: Version::V2,
        signature: alg(),
        issuer: Name::from_str(issuer_dn).unwrap(),
        this_update: utc(this_update),
        next_update: Some(utc(next_update)),
        revoked_certificates: None,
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

struct StubSettlementTransport {
    e2eid: String,
}

impl PspTransport for StubSettlementTransport {
    fn send(&self, request: &PspHttpRequest) -> Result<PspHttpResponse, TransportError> {
        assert_eq!(request.method, "GET");
        assert!(request.url.ends_with(&format!("/pix/{}", self.e2eid)));
        let body = serde_json::json!({
            "endToEndId": self.e2eid,
            "txid": "CLI123456789012345678901234567",
            "valor": "42.00",
            "horario": "2026-12-13T11:00:00Z",
            "chave": "cli@arkhe.example",
            "devolucoes": []
        })
        .to_string()
        .into_bytes();
        Ok(PspHttpResponse { status: 200, body })
    }
}

#[test]
fn cli_preserves_synthetic_verify_and_runs_verify_x509_and_verify_settlement() {
    let bin = env!("CARGO_BIN_EXE_arkhe-pix");
    let workspace_root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .to_path_buf();

    // 1. Existing `verify` subcommand keeps synthetic receipt behavior unchanged (ADR-001).
    let receipt_path = workspace_root.join("tests/fixtures/receipt-clear.json");
    let verify_out = Command::new(bin)
        .args([
            "verify",
            "--receipt",
            receipt_path.to_str().unwrap(),
            "--signer-hex",
            "ea4a6c63e29c520abef5507b132ec5f9954776aebebe7b92421eea691446d22c",
        ])
        .output()
        .unwrap();
    assert!(verify_out.status.success());
    let verify_json: serde_json::Value = serde_json::from_slice(&verify_out.stdout).unwrap();
    assert_eq!(verify_json["verdict"], "signature_valid_synthetic");
    assert_eq!(verify_json["settlement"], "NOT_VERIFIED");

    // 2. New `verify-x509` subcommand validates ICP-Brasil CERTPIC chain with offline CRL.
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let root_dn = "CN=AC Raiz CLI Test,O=ICP-Brasil,C=BR";
    let root_key = SigningKey::random(&mut OsRng);
    let root_cert = build_cert(
        1,
        root_dn,
        root_dn,
        &root_key,
        &root_key,
        now - 3_600,
        now + 86_400,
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
    let leaf_key = SigningKey::random(&mut OsRng);
    let leaf_cert = build_cert(
        2,
        "CN=cli-certpic.pix.example.br,O=Teste,C=BR",
        root_dn,
        &leaf_key,
        &root_key,
        now - 3_600,
        now + 86_400,
        vec![
            ext(
                ID_CE_BASIC_CONSTRAINTS,
                true,
                &BasicConstraints {
                    ca: false,
                    path_len_constraint: None,
                },
            ),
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
    let crl_der = build_crl(root_dn, &root_key, now - 60, now + 3_600);

    let tmp_dir = std::env::temp_dir().join(format!("arkhe-pix-cli-test-{}", std::process::id()));
    std::fs::create_dir_all(&tmp_dir).unwrap();
    let root_path = tmp_dir.join("root.pem");
    let leaf_path = tmp_dir.join("leaf.pem");
    let crl_path = tmp_dir.join("root.crl");
    std::fs::write(
        &root_path,
        root_cert.to_pem(der::pem::LineEnding::LF).unwrap(),
    )
    .unwrap();
    std::fs::write(
        &leaf_path,
        leaf_cert.to_pem(der::pem::LineEnding::LF).unwrap(),
    )
    .unwrap();
    std::fs::write(&crl_path, &crl_der).unwrap();

    let x509_out = Command::new(bin)
        .args([
            "verify-x509",
            "--cert",
            leaf_path.to_str().unwrap(),
            "--purpose",
            "certpic",
            "--root-ca",
            root_path.to_str().unwrap(),
            "--crl",
            crl_path.to_str().unwrap(),
            "--now",
            &now.to_string(),
        ])
        .output()
        .unwrap();
    assert!(
        x509_out.status.success(),
        "verify-x509 failed: {}",
        String::from_utf8_lossy(&x509_out.stdout)
    );
    let x509_json: serde_json::Value = serde_json::from_slice(&x509_out.stdout).unwrap();
    assert_eq!(x509_json["verdict"], "x509_valid");
    assert_eq!(x509_json["settlement"], "NOT_VERIFIED");

    // 3. New `verify-settlement` subcommand queries live Pix settlement through gateway.
    let e2eid = "E55555555202612131100abcdefghijk";
    let certpic_fp = [0x33; 32];
    let native_registry = Arc::new(
        NativeCertificateRegistry::new(vec![Registration {
            certificate_sha256: certpic_fp,
            public_key_sha256: [0x44; 32],
            purpose: Purpose::CertpicChannel,
            environment: Environment::Pix,
            valid_from: now - 100,
            valid_until: now + 3_600,
            chain_checked: true,
            revocation_good_until: Some(now + 1_800),
            revoked: false,
        }])
        .unwrap(),
    );
    let native_client = Arc::new(
        NativeBcbClient::new("https://psp.example.com/pix/v2").with_transport(Arc::new(
            StubSettlementTransport {
                e2eid: e2eid.to_string(),
            },
        )),
    );

    let client_sk = EdSigningKey::from_bytes(&[81; 32]);
    let gw_sk = EdSigningKey::from_bytes(&[82; 32]);
    let client_keys = TrustBrokerKeySet::new(vec![TrustBrokerKey::new(
        "cli-node",
        client_sk.verifying_key(),
        now - 100,
        now + 3_600,
    )
    .unwrap()])
    .unwrap();

    let gateway = PixGatewayServer::new(
        PixGatewayConfig {
            gateway_key_id: "cli-gw".into(),
            gateway_signing_key: gw_sk.clone(),
            broker_key_id: "cli-gw".into(),
            broker_signing_key: gw_sk.clone(),
            client_keys,
            max_request_bytes: DEFAULT_MAX_REQUEST_BYTES,
            max_clock_skew_secs: DEFAULT_MAX_CLOCK_SKEW_SECS,
            io_timeout: DEFAULT_SERVER_IO_TIMEOUT,
            attestation_ttl_secs: DEFAULT_ATTESTATION_TTL_SECS,
        },
        native_client,
        native_registry,
    )
    .unwrap();

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let gw_addr = listener.local_addr().unwrap();
    let gw_thread = thread::spawn(move || {
        gateway.serve_tcp(listener, Some(2)).unwrap();
    });

    let settle_out = Command::new(bin)
        .args([
            "verify-settlement",
            "--e2eid",
            e2eid,
            "--gateway-tcp",
            &gw_addr.to_string(),
            "--client-key-id",
            "cli-node",
            "--client-signing-key-hex",
            &hex::encode(client_sk.to_bytes()),
            "--gateway-key-id",
            "cli-gw",
            "--gateway-pub-hex",
            &hex::encode(gw_sk.verifying_key().to_bytes()),
        ])
        .output()
        .unwrap();
    assert!(
        settle_out.status.success(),
        "verify-settlement failed: stdout={} stderr={}",
        String::from_utf8_lossy(&settle_out.stdout),
        String::from_utf8_lossy(&settle_out.stderr)
    );
    let settle_json: serde_json::Value = serde_json::from_slice(&settle_out.stdout).unwrap();
    assert_eq!(settle_json["verdict"], "psp_settlement_verified");
    assert_eq!(settle_json["source"], "psp_gateway");
    assert_eq!(settle_json["end_to_end_id"], e2eid);
    assert_eq!(settle_json["valor"], "42.00");

    gw_thread.join().unwrap();
    let _ = std::fs::remove_dir_all(&tmp_dir);
}
