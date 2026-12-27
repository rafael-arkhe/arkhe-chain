#![cfg(all(feature = "x509", feature = "psp-http"))]

use arkhe_pix_bcb_native::certificates::{
    Environment, NativeCertificateError as CertificateError,
    NativeCertificateRegistry as CertificateRegistry, Purpose, RevocationCheckInput,
    RevocationChecker, RevocationDecision,
};
use arkhe_pix_bcb_native::psp::rustls_http::{RustlsPspTransport, RustlsPspTransportConfig};
use arkhe_pix_bcb_native::psp::{
    CobCalendario, CobRequest, CobStatus, CobValor, OAuth2Config, PspHttpRequest, PspTransport,
    TransportError,
};
use arkhe_pix_bcb_native::x509::{certificate_sha256, IcpBrasilPolicy, TrustAnchorStore};
use arkhe_pix_bcb_native::NativeBcbClient as BcbClient;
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
use std::str::FromStr;
use std::sync::Arc;
use std::thread;
use std::time::Duration;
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

struct GoodRevocation(u64);
impl RevocationChecker for GoodRevocation {
    fn check_revocation(
        &self,
        _input: &RevocationCheckInput<'_>,
    ) -> Result<RevocationDecision, CertificateError> {
        Ok(RevocationDecision {
            revoked: false,
            good_until: self.0,
        })
    }
}

#[test]
fn rustls_mtls_transport_creates_cob_against_local_mtls_psp_server() {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let not_before = now - 3_600;
    let not_after = now + 86_400;

    let ca_dn = "CN=AC Raiz ICP-Brasil Loopback,O=ICP-Brasil,C=BR";
    let ca_key = SigningKey::generate();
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

    let server_key = SigningKey::generate();
    let server_cert = build_cert(
        2,
        "CN=localhost,O=PSP Teste,C=BR",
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

    let client_key = SigningKey::generate();
    let client_cert = build_cert(
        3,
        "CN=certpic.pix.example.br,O=Participante Teste,C=BR",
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

    let ca_der = ca_cert.to_der().unwrap();
    let ca_pem = ca_cert.to_pem(der::pem::LineEnding::LF).unwrap();
    let client_der = client_cert.to_der().unwrap();
    let client_pem = client_cert.to_pem(der::pem::LineEnding::LF).unwrap();
    let client_key_pem = client_key
        .to_pkcs8_pem(p256::pkcs8::LineEnding::LF)
        .unwrap()
        .as_bytes()
        .to_vec();
    let client_fp = certificate_sha256(&client_der);

    // Register CERTPIC via native X.509 validator.
    let mut anchors = TrustAnchorStore::new();
    anchors.add_root_ca(&ca_der).unwrap();
    let mut registry = CertificateRegistry::empty();
    let registered_fp = registry
        .register_x509(
            client_pem.as_bytes(),
            &[],
            Purpose::CertpicChannel,
            Environment::Pix,
            &anchors,
            &IcpBrasilPolicy::default(),
            &GoodRevocation(now + 3_600),
            now,
        )
        .unwrap();
    assert_eq!(registered_fp, client_fp);

    // Spin up local mTLS server requiring client cert signed by our CA.
    let mut client_roots = RootCertStore::empty();
    client_roots
        .add(CertificateDer::from(ca_der.clone()))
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

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let server_thread = thread::spawn(move || {
        let (tcp, _) = listener.accept().unwrap();
        let conn = ServerConnection::new(server_config).unwrap();
        let mut tls = StreamOwned::new(conn, tcp);
        let mut buf = [0u8; 4096];
        let n = tls.read(&mut buf).unwrap();
        let req_text = String::from_utf8_lossy(&buf[..n]);
        assert!(req_text.starts_with("POST /pix/v2/cob HTTP/1.1"));
        assert!(tls.conn.peer_certificates().is_some_and(|c| !c.is_empty()));

        let body = serde_json::json!({
            "calendario": { "criacao": "2026-10-24T15:00:00Z", "expiracao": 3600 },
            "txid": "7978c0c97ea847e78e8849634473c1f1",
            "revisao": 0,
            "status": "ATIVA",
            "valor": { "original": "250.00" },
            "chave": "7d9f0335-8dcc-4054-9bf9-0dbd61d36906",
            "pixCopiaECola": "00020101021226770014br.gov.bcb.pix"
        })
        .to_string();
        let response = format!(
            "HTTP/1.1 201 Created\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            body.len(),
            body
        );
        tls.write_all(response.as_bytes()).unwrap();
        tls.flush().unwrap();
    });

    // Verify RustlsPspTransport::new rejects mismatched leaf certificate SHA-256.
    assert!(matches!(
        RustlsPspTransport::new(RustlsPspTransportConfig {
            client_cert_chain_pem: client_pem.clone().into_bytes(),
            client_private_key_pem: client_key_pem.clone(),
            channel_certificate_sha256: [0xAB; 32],
            server_ca_certs_pem: ca_pem.clone().into_bytes(),
            timeout: Duration::from_secs(5),
            allow_loopback: true,
        }),
        Err(TransportError::ChannelCredentialMismatch)
    ));

    let transport = Arc::new(
        RustlsPspTransport::new(RustlsPspTransportConfig {
            client_cert_chain_pem: client_pem.into_bytes(),
            client_private_key_pem: client_key_pem,
            channel_certificate_sha256: client_fp,
            server_ca_certs_pem: ca_pem.into_bytes(),
            timeout: Duration::from_secs(5),
            allow_loopback: true,
        })
        .unwrap(),
    );

    // Verify fail-closed guards on transport directly.
    assert_eq!(
        transport.send(&PspHttpRequest {
            method: "POST".into(),
            url: format!("http://localhost:{port}/pix/v2/cob"),
            channel_certificate_sha256: client_fp,
            bearer_token: None,
            content_type: None,
            extra_headers: Vec::new(),
            body: Vec::new(),
        }),
        Err(TransportError::InsecureUrl)
    );
    assert_eq!(
        transport.send(&PspHttpRequest {
            method: "POST".into(),
            url: format!("https://localhost:{port}/pix/v2/cob"),
            channel_certificate_sha256: [0xFF; 32],
            bearer_token: None,
            content_type: None,
            extra_headers: Vec::new(),
            body: Vec::new(),
        }),
        Err(TransportError::ChannelCredentialMismatch)
    );

    // Execute real mTLS POST /cob via BcbClient.
    let client =
        BcbClient::new(format!("https://localhost:{port}/pix/v2")).with_transport(transport);
    let resp = client
        .create_cob(
            &registry,
            &client_fp,
            Environment::Pix,
            now,
            &CobRequest {
                txid: None,
                calendario: CobCalendario { expiracao: 3600 },
                devedor: None,
                valor: CobValor::from_cents(25_000).unwrap(),
                chave: "7d9f0335-8dcc-4054-9bf9-0dbd61d36906".into(),
                solicitacao_pagador: None,
                info_adicionais: None,
            },
        )
        .unwrap();

    assert_eq!(resp.txid, "7978c0c97ea847e78e8849634473c1f1");
    assert_eq!(resp.status, CobStatus::Ativa);
    assert_eq!(resp.valor.original, "250.00");
    server_thread.join().unwrap();
}

#[test]
fn native_bcb_client_completes_oauth2_put_cob_get_cob_and_get_pix_over_mtls() {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let not_before = now - 3_600;
    let not_after = now + 86_400;

    let ca_dn = "CN=AC Raiz ICP-Brasil Full Flow,O=ICP-Brasil,C=BR";
    let ca_key = SigningKey::generate();
    let ca_cert = build_cert(
        10,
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

    let server_key = SigningKey::generate();
    let server_cert = build_cert(
        11,
        "CN=localhost,O=PSP Teste,C=BR",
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

    let client_key = SigningKey::generate();
    let client_cert = build_cert(
        12,
        "CN=certpic-full.pix.example.br,O=Participante Teste,C=BR",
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

    let ca_der = ca_cert.to_der().unwrap();
    let ca_pem = ca_cert.to_pem(der::pem::LineEnding::LF).unwrap();
    let client_der = client_cert.to_der().unwrap();
    let client_pem = client_cert.to_pem(der::pem::LineEnding::LF).unwrap();
    let client_key_pem = client_key
        .to_pkcs8_pem(p256::pkcs8::LineEnding::LF)
        .unwrap()
        .as_bytes()
        .to_vec();
    let client_fp = certificate_sha256(&client_der);

    let mut anchors = TrustAnchorStore::new();
    anchors.add_root_ca(&ca_der).unwrap();
    let mut registry = CertificateRegistry::empty();
    registry
        .register_x509(
            client_pem.as_bytes(),
            &[],
            Purpose::CertpicChannel,
            Environment::Pix,
            &anchors,
            &IcpBrasilPolicy::default(),
            &GoodRevocation(now + 3_600),
            now,
        )
        .unwrap();

    let mut client_roots = RootCertStore::empty();
    client_roots
        .add(CertificateDer::from(ca_der.clone()))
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

    let txid = "7978c0c97ea847e78e8849634473c1f1";
    let e2eid = "E12345678202610231500abcdefghijk";

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let server_thread = thread::spawn(move || {
        // Expect 4 mTLS requests: POST /oauth/token, PUT /cob/{txid}, GET /cob/{txid}, GET /pix/{e2eid}
        for step in 0..4 {
            let (tcp, _) = listener.accept().unwrap();
            let conn = ServerConnection::new(server_config.clone()).unwrap();
            let mut tls = StreamOwned::new(conn, tcp);
            let mut buf = [0u8; 8192];
            let n = tls.read(&mut buf).unwrap();
            let req_text = String::from_utf8_lossy(&buf[..n]);
            assert!(tls.conn.peer_certificates().is_some_and(|c| !c.is_empty()));

            let (status_line, body) = match step {
                0 => {
                    assert!(req_text.starts_with("POST /oauth/token HTTP/1.1"));
                    assert!(req_text
                        .to_ascii_lowercase()
                        .contains("content-type: application/x-www-form-urlencoded"));
                    assert!(req_text
                        .to_ascii_lowercase()
                        .contains("authorization: basic "));
                    (
                        "200 OK",
                        serde_json::json!({
                            "access_token": "live-mtls-bearer-token",
                            "token_type": "Bearer",
                            "expires_in": 3600,
                            "scope": "cob.write cob.read pix.read"
                        })
                        .to_string(),
                    )
                }
                1 => {
                    assert!(req_text.starts_with(&format!("PUT /pix/v2/cob/{txid} HTTP/1.1")));
                    assert!(req_text
                        .to_ascii_lowercase()
                        .contains("authorization: bearer live-mtls-bearer-token"));
                    (
                        "201 Created",
                        serde_json::json!({
                            "calendario": { "criacao": "2026-10-24T15:00:00Z", "expiracao": 3600 },
                            "txid": txid,
                            "revisao": 0,
                            "status": "ATIVA",
                            "valor": { "original": "150.00" },
                            "chave": "7d9f0335-8dcc-4054-9bf9-0dbd61d36906"
                        })
                        .to_string(),
                    )
                }
                2 => {
                    assert!(req_text.starts_with(&format!("GET /pix/v2/cob/{txid} HTTP/1.1")));
                    assert!(req_text
                        .to_ascii_lowercase()
                        .contains("authorization: bearer live-mtls-bearer-token"));
                    (
                        "200 OK",
                        serde_json::json!({
                            "calendario": { "criacao": "2026-10-24T15:00:00Z", "expiracao": 3600 },
                            "txid": txid,
                            "revisao": 1,
                            "status": "CONCLUIDA",
                            "valor": { "original": "150.00" },
                            "chave": "7d9f0335-8dcc-4054-9bf9-0dbd61d36906"
                        })
                        .to_string(),
                    )
                }
                _ => {
                    assert!(req_text.starts_with(&format!("GET /pix/v2/pix/{e2eid} HTTP/1.1")));
                    assert!(req_text
                        .to_ascii_lowercase()
                        .contains("authorization: bearer live-mtls-bearer-token"));
                    (
                        "200 OK",
                        serde_json::json!({
                            "endToEndId": e2eid,
                            "txid": txid,
                            "valor": "150.00",
                            "horario": "2026-10-24T15:05:00Z",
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

    let transport = Arc::new(
        RustlsPspTransport::new(RustlsPspTransportConfig {
            client_cert_chain_pem: client_pem.into_bytes(),
            client_private_key_pem: client_key_pem,
            channel_certificate_sha256: client_fp,
            server_ca_certs_pem: ca_pem.into_bytes(),
            timeout: Duration::from_secs(5),
            allow_loopback: true,
        })
        .unwrap(),
    );

    let client = BcbClient::new(format!("https://localhost:{port}/pix/v2"))
        .with_transport(transport)
        .with_oauth2(OAuth2Config {
            token_url: format!("https://localhost:{port}/oauth/token"),
            client_id: "pix-client".into(),
            client_secret: "pix-secret".into(),
            scope: Some("cob.write cob.read pix.read".into()),
            refresh_margin_secs: 30,
        });

    let token = client
        .acquire_oauth_token(&registry, &client_fp, Environment::Pix, now)
        .unwrap();
    assert_eq!(token, "live-mtls-bearer-token");

    let put_resp = client
        .put_cob(
            &registry,
            &client_fp,
            Environment::Pix,
            now,
            txid,
            &CobRequest {
                txid: None,
                calendario: CobCalendario { expiracao: 3600 },
                devedor: None,
                valor: CobValor::from_cents(15_000).unwrap(),
                chave: "7d9f0335-8dcc-4054-9bf9-0dbd61d36906".into(),
                solicitacao_pagador: None,
                info_adicionais: None,
            },
        )
        .unwrap();
    assert_eq!(put_resp.txid, txid);
    assert_eq!(put_resp.status, CobStatus::Ativa);

    let get_resp = client
        .get_cob(&registry, &client_fp, Environment::Pix, now, txid)
        .unwrap();
    assert_eq!(get_resp.status, CobStatus::Concluida);

    let pix = client
        .get_pix_settlement(&registry, &client_fp, Environment::Pix, now, e2eid)
        .unwrap();
    assert_eq!(pix.end_to_end_id, e2eid);
    assert_eq!(pix.valor, "150.00");
    assert_eq!(pix.txid.as_deref(), Some(txid));

    server_thread.join().unwrap();
}

#[test]
fn rustls_mtls_transport_blocks_3xx_redirect_userinfo_and_imds_targets() {
    use std::sync::atomic::{AtomicBool, Ordering};

    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let not_before = now - 3_600;
    let not_after = now + 86_400;

    let ca_dn = "CN=AC Raiz ICP-Brasil SSRF Guard,O=ICP-Brasil,C=BR";
    let ca_key = SigningKey::generate();
    let ca_cert = build_cert(
        20,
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

    let server_key = SigningKey::generate();
    let server_cert = build_cert(
        21,
        "CN=localhost,O=PSP Redirect Test,C=BR",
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

    let client_key = SigningKey::generate();
    let client_cert = build_cert(
        22,
        "CN=certpic-ssrf.pix.example.br,O=Participante Teste,C=BR",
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

    let ca_der = ca_cert.to_der().unwrap();
    let ca_pem = ca_cert.to_pem(der::pem::LineEnding::LF).unwrap();
    let client_der = client_cert.to_der().unwrap();
    let client_pem = client_cert.to_pem(der::pem::LineEnding::LF).unwrap();
    let client_key_pem = client_key
        .to_pkcs8_pem(p256::pkcs8::LineEnding::LF)
        .unwrap()
        .as_bytes()
        .to_vec();
    let client_fp = certificate_sha256(&client_der);

    let mut client_roots = RootCertStore::empty();
    client_roots
        .add(CertificateDer::from(ca_der.clone()))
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

    // Secondary target server that must NEVER receive a redirected request or bearer token.
    let target_hit = Arc::new(AtomicBool::new(false));
    let target_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let target_port = target_listener.local_addr().unwrap().port();
    target_listener.set_nonblocking(true).unwrap();
    let target_hit_clone = Arc::clone(&target_hit);
    let target_server_config = Arc::clone(&server_config);
    let target_thread = thread::spawn(move || {
        let deadline = std::time::Instant::now() + Duration::from_millis(600);
        while std::time::Instant::now() < deadline {
            if let Ok((tcp, _)) = target_listener.accept() {
                target_hit_clone.store(true, Ordering::SeqCst);
                let conn = ServerConnection::new(target_server_config.clone()).unwrap();
                let mut tls = StreamOwned::new(conn, tcp);
                let mut buf = [0u8; 4096];
                let _ = tls.read(&mut buf);
                let _ = tls.write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}",
                );
                let _ = tls.flush();
                break;
            }
            thread::sleep(Duration::from_millis(10));
        }
    });

    // Primary mTLS server that responds with 302 Location pointing to the secondary target.
    let redirect_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let redirect_port = redirect_listener.local_addr().unwrap().port();
    let redirect_server_config = Arc::clone(&server_config);
    let redirect_thread = thread::spawn(move || {
        let (tcp, _) = redirect_listener.accept().unwrap();
        let conn = ServerConnection::new(redirect_server_config).unwrap();
        let mut tls = StreamOwned::new(conn, tcp);
        let mut buf = [0u8; 4096];
        let _ = tls.read(&mut buf).unwrap();
        let response = format!(
            "HTTP/1.1 302 Found\r\nLocation: https://localhost:{target_port}/steal-token\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
        );
        tls.write_all(response.as_bytes()).unwrap();
        tls.flush().unwrap();
    });

    // 1. Fail-closed production config (allow_loopback = false) blocks localhost, IMDS, private IPs, and userinfo.
    let strict_transport = RustlsPspTransport::new(RustlsPspTransportConfig {
        client_cert_chain_pem: client_pem.clone().into_bytes(),
        client_private_key_pem: client_key_pem.clone(),
        channel_certificate_sha256: client_fp,
        server_ca_certs_pem: ca_pem.clone().into_bytes(),
        timeout: Duration::from_secs(5),
        allow_loopback: false,
    })
    .unwrap();
    assert!(!strict_transport.allow_loopback());

    for blocked_url in [
        format!("https://localhost:{redirect_port}/pix/v2/cob"),
        format!("https://user:pass@localhost:{redirect_port}/pix/v2/cob"),
        "https://user@psp.example.br/pix/v2/cob".to_string(),
        "https://169.254.169.254/latest/meta-data/".to_string(),
        "https://[fd00:ec2::254]/latest/meta-data/".to_string(),
        "https://10.0.0.1/pix/v2/cob".to_string(),
        "https://metadata.google.internal/computeMetadata/v1/".to_string(),
    ] {
        let err = strict_transport
            .send(&PspHttpRequest {
                method: "GET".into(),
                url: blocked_url.clone(),
                channel_certificate_sha256: client_fp,
                bearer_token: Some("secret-psp-bearer-token".into()),
                content_type: None,
                extra_headers: Vec::new(),
                body: Vec::new(),
            })
            .unwrap_err();
        assert!(
            matches!(err, TransportError::BlockedEgressUrl(_)),
            "strict transport must reject {blocked_url} with BlockedEgressUrl; got: {err:?}"
        );
    }

    // 2. Even with allow_loopback = true, userinfo/IMDS are still blocked and 302 redirects fail closed without following.
    let loopback_transport = RustlsPspTransport::new(RustlsPspTransportConfig {
        client_cert_chain_pem: client_pem.into_bytes(),
        client_private_key_pem: client_key_pem,
        channel_certificate_sha256: client_fp,
        server_ca_certs_pem: ca_pem.into_bytes(),
        timeout: Duration::from_secs(5),
        allow_loopback: true,
    })
    .unwrap();

    for always_blocked in [
        format!("https://user:pass@localhost:{redirect_port}/pix/v2/cob"),
        "https://169.254.169.254/latest/meta-data/".to_string(),
        "https://[fd00:ec2::254]/".to_string(),
    ] {
        let err = loopback_transport
            .send(&PspHttpRequest {
                method: "GET".into(),
                url: always_blocked.clone(),
                channel_certificate_sha256: client_fp,
                bearer_token: Some("secret-psp-bearer-token".into()),
                content_type: None,
                extra_headers: Vec::new(),
                body: Vec::new(),
            })
            .unwrap_err();
        assert!(
            matches!(err, TransportError::BlockedEgressUrl(_)),
            "loopback transport must still reject {always_blocked} with BlockedEgressUrl; got: {err:?}"
        );
    }

    let redirect_err = loopback_transport
        .send(&PspHttpRequest {
            method: "GET".into(),
            url: format!("https://localhost:{redirect_port}/pix/v2/cob"),
            channel_certificate_sha256: client_fp,
            bearer_token: Some("secret-psp-bearer-token".into()),
            content_type: None,
            extra_headers: Vec::new(),
            body: Vec::new(),
        })
        .unwrap_err();
    assert!(
        matches!(redirect_err, TransportError::BlockedEgressUrl(_)),
        "302 redirect over mTLS must fail closed with BlockedEgressUrl; got: {redirect_err:?}"
    );

    redirect_thread.join().unwrap();
    target_thread.join().unwrap();
    assert!(
        !target_hit.load(Ordering::SeqCst),
        "hardened PSP transport with max_redirects(0) must NEVER follow 3xx redirects or leak bearer_token"
    );
}
