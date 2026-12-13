#![cfg(all(feature = "x509", feature = "psp-http"))]

use arkhe_pix_bcb_native::certificates::{
    Environment, NativeCertificateError as CertificateError,
    NativeCertificateRegistry as CertificateRegistry, Purpose, RevocationCheckInput,
    RevocationChecker, RevocationDecision,
};
use arkhe_pix_bcb_native::psp::rustls_http::{RustlsPspTransport, RustlsPspTransportConfig};
use arkhe_pix_bcb_native::psp::{
    CobCalendario, CobRequest, CobStatus, CobValor, PspHttpRequest, PspTransport, TransportError,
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
use p256::ecdsa::{DerSignature, SigningKey};
use p256::pkcs8::{EncodePrivateKey, EncodePublicKey};
use rand_core::OsRng;
use rustls::server::WebPkiClientVerifier;
use rustls::{RootCertStore, ServerConfig, ServerConnection, StreamOwned};
use rustls_pki_types::{CertificateDer, PrivateKeyDer};
use signature::Signer;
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
    let ca_key = SigningKey::random(&mut OsRng);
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

    let server_key = SigningKey::random(&mut OsRng);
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

    let client_key = SigningKey::random(&mut OsRng);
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
        .to_pkcs8_pem(der::pem::LineEnding::LF)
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
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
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

    let transport = Arc::new(
        RustlsPspTransport::new(RustlsPspTransportConfig {
            client_cert_chain_pem: client_pem.into_bytes(),
            client_private_key_pem: client_key_pem,
            channel_certificate_sha256: client_fp,
            server_ca_certs_pem: ca_pem.into_bytes(),
            timeout: Duration::from_secs(5),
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

fn read_full_http_request<R: Read>(stream: &mut R) -> String {
    let mut data = Vec::new();
    let mut tmp = [0u8; 4096];
    let header_end = loop {
        let n = stream.read(&mut tmp).unwrap();
        assert!(n > 0, "unexpected EOF while reading HTTP headers");
        data.extend_from_slice(&tmp[..n]);
        if let Some(pos) = data.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
    };
    let headers_str = String::from_utf8_lossy(&data[..header_end]);
    let content_length: usize = headers_str
        .lines()
        .find_map(|line| {
            let (name, value) = line.split_once(':')?;
            if name.eq_ignore_ascii_case("content-length") {
                value.trim().parse().ok()
            } else {
                None
            }
        })
        .unwrap_or(0);
    while data.len() < header_end + content_length {
        let n = stream.read(&mut tmp).unwrap();
        assert!(n > 0, "unexpected EOF while reading HTTP body");
        data.extend_from_slice(&tmp[..n]);
    }
    String::from_utf8_lossy(&data).into_owned()
}

#[test]
fn rustls_mtls_transport_rejects_mismatched_sha256_and_supports_oauth2_put_get_cob_and_pix() {
    use arkhe_pix_bcb_native::OAuth2Config;

    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let not_before = now - 3_600;
    let not_after = now + 86_400;

    let ca_dn = "CN=AC Raiz ICP-Brasil OAuth2 Test,O=ICP-Brasil,C=BR";
    let ca_key = SigningKey::random(&mut OsRng);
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

    let server_key = SigningKey::random(&mut OsRng);
    let server_cert = build_cert(
        11,
        "CN=localhost,O=PSP OAuth2 Teste,C=BR",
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

    let client_key = SigningKey::random(&mut OsRng);
    let client_cert = build_cert(
        12,
        "CN=certpic-oauth.pix.example.br,O=Participante Teste,C=BR",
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
        .to_pkcs8_pem(der::pem::LineEnding::LF)
        .unwrap()
        .as_bytes()
        .to_vec();
    let client_fp = certificate_sha256(&client_der);

    // Requirement 5: mismatched channel_certificate_sha256 must fail closed on construction.
    assert!(matches!(
        RustlsPspTransport::new(RustlsPspTransportConfig {
            client_cert_chain_pem: client_pem.as_bytes().to_vec(),
            client_private_key_pem: client_key_pem.clone(),
            channel_certificate_sha256: [0xAB; 32],
            server_ca_certs_pem: ca_pem.as_bytes().to_vec(),
            timeout: Duration::from_secs(5),
        }),
        Err(TransportError::ChannelCredentialMismatch)
    ));

    let mut anchors = TrustAnchorStore::empty();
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
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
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

    let txid = "PUT123456789012345678901234567";
    let e2eid = "E12345678202612131000abcdefghijk";

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let server_thread = thread::spawn(move || {
        // Expect 4 mTLS requests: POST /oauth/token, PUT /cob/{txid}, GET /cob/{txid}, GET /pix/{e2eid}
        for step in 0..4 {
            let (tcp, _) = listener.accept().unwrap();
            let conn = ServerConnection::new(server_config.clone()).unwrap();
            let mut tls = StreamOwned::new(conn, tcp);
            let req_text = read_full_http_request(&mut tls);
            let req_lower = req_text.to_ascii_lowercase();
            assert!(tls.conn.peer_certificates().is_some_and(|c| !c.is_empty()));

            let (status, body) = match step {
                0 => {
                    assert!(req_text.starts_with("POST /oauth/token HTTP/1.1"));
                    assert!(req_lower.contains("content-type: application/x-www-form-urlencoded"));
                    assert!(req_lower.contains("authorization: basic "));
                    assert!(req_text.contains("grant_type=client_credentials"));
                    (
                        200,
                        serde_json::json!({
                            "access_token": "oauth-live-token-xyz",
                            "token_type": "Bearer",
                            "expires_in": 3600
                        })
                        .to_string(),
                    )
                }
                1 => {
                    assert!(req_text.starts_with(&format!("PUT /pix/v2/cob/{txid} HTTP/1.1")));
                    assert!(req_lower.contains("authorization: bearer oauth-live-token-xyz"));
                    (
                        201,
                        serde_json::json!({
                            "calendario": { "criacao": "2026-12-13T10:00:00Z", "expiracao": 3600 },
                            "txid": txid,
                            "revisao": 0,
                            "status": "ATIVA",
                            "valor": { "original": "150.00" },
                            "chave": "pix@arkhe.example"
                        })
                        .to_string(),
                    )
                }
                2 => {
                    assert!(req_text.starts_with(&format!("GET /pix/v2/cob/{txid} HTTP/1.1")));
                    assert!(req_lower.contains("authorization: bearer oauth-live-token-xyz"));
                    (
                        200,
                        serde_json::json!({
                            "calendario": { "criacao": "2026-12-13T10:00:00Z", "expiracao": 3600 },
                            "txid": txid,
                            "revisao": 1,
                            "status": "CONCLUIDA",
                            "valor": { "original": "150.00" },
                            "chave": "pix@arkhe.example"
                        })
                        .to_string(),
                    )
                }
                3 => {
                    assert!(req_text.starts_with(&format!("GET /pix/v2/pix/{e2eid} HTTP/1.1")));
                    assert!(req_lower.contains("authorization: bearer oauth-live-token-xyz"));
                    (
                        200,
                        serde_json::json!({
                            "endToEndId": e2eid,
                            "txid": txid,
                            "valor": "150.00",
                            "horario": "2026-12-13T10:01:00Z",
                            "chave": "pix@arkhe.example",
                            "devolucoes": []
                        })
                        .to_string(),
                    )
                }
                _ => unreachable!(),
            };

            let response = format!(
                "HTTP/1.1 {status} OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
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
        })
        .unwrap(),
    );

    let client = BcbClient::new(format!("https://localhost:{port}/pix/v2"))
        .with_transport(transport)
        .with_oauth2(OAuth2Config {
            token_url: format!("https://localhost:{port}/oauth/token"),
            client_id: "merchant-client".into(),
            client_secret: "merchant-secret".into(),
            scope: Some("cob.write cob.read pix.read".into()),
            refresh_margin_secs: 60,
        });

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
                chave: "pix@arkhe.example".into(),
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

    let settlement = client
        .get_pix_settlement(&registry, &client_fp, Environment::Pix, now, e2eid)
        .unwrap();
    assert_eq!(settlement.end_to_end_id, e2eid);
    assert_eq!(settlement.valor, "150.00");
    assert_eq!(settlement.txid.as_deref(), Some(txid));

    server_thread.join().unwrap();
}
