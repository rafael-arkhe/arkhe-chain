use arkhe_pix_bcb::certificates::{
    CertificateError, CertificateRegistry, Environment, Purpose, TrustBrokerKey, TrustBrokerKeySet,
};
use arkhe_pix_bcb::{
    BcbClient, BcbError, CobCalendario, CobRequest, CobStatus, CobValor, GatewayClientAuth,
    GatewayClientConfig, GatewayEndpoint, GatewayHttpClient, GatewayIcpBrasilVerifyRequest,
    PixGatewayClient, DEFAULT_MAX_CLOCK_SKEW_SECS, DEFAULT_MAX_RESPONSE_BYTES,
};
use arkhe_pix_bcb_native::certificates::{
    NativeCertificateError, NativeCertificateRegistry, RevocationCheckInput, RevocationChecker,
    RevocationDecision,
};
use arkhe_pix_bcb_native::psp::rustls_http::{RustlsPspTransport, RustlsPspTransportConfig};
use arkhe_pix_bcb_native::signer::{
    KmsMessageSigner, KmsSigningBackend, SignerError, SigningAlgorithm,
};
use arkhe_pix_bcb_native::x509::{
    certificate_sha256, IcpBrasilPolicy, TrustAnchorStore, ICP_BRASIL_CNPJ_OTHER_NAME_OID,
};
use arkhe_pix_bcb_native::{NativeBcbClient, OAuth2Config};
use arkhe_pix_gateway::{
    PixGatewayConfig, PixGatewayServer, DEFAULT_ATTESTATION_TTL_SECS, DEFAULT_MAX_REQUEST_BYTES,
    DEFAULT_MAX_SEEN_NONCES, DEFAULT_SERVER_IO_TIMEOUT,
};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use const_oid::db::rfc5280::{
    ID_CE_BASIC_CONSTRAINTS, ID_CE_CERTIFICATE_POLICIES, ID_CE_EXT_KEY_USAGE, ID_CE_KEY_USAGE,
    ID_CE_SUBJECT_ALT_NAME, ID_KP_CLIENT_AUTH, ID_KP_SERVER_AUTH,
};
use const_oid::db::rfc5912::ECDSA_WITH_SHA_256;
use const_oid::ObjectIdentifier;
use der::asn1::{BitString, Ia5String, OctetString, PrintableStringRef, UtcTime};
use der::{Any, Encode, EncodePem};
use ed25519_dalek::SigningKey as EdSigningKey;
use p256::ecdsa::signature::{Signer, Verifier};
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
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use x509_cert::ext::pkix::certpolicy::PolicyInformation;
use x509_cert::ext::pkix::name::{GeneralName, OtherName};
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

struct GoodRevocation(u64);
impl RevocationChecker for GoodRevocation {
    fn check_revocation(
        &self,
        _input: &RevocationCheckInput<'_>,
    ) -> Result<RevocationDecision, NativeCertificateError> {
        Ok(RevocationDecision {
            revoked: false,
            good_until: self.0,
        })
    }
}

struct InMemoryKmsBackend {
    expected_key_id: String,
    signing_key: SigningKey,
}

impl KmsSigningBackend for InMemoryKmsBackend {
    fn sign_with_key_id(
        &self,
        key_id: &str,
        _algorithm: SigningAlgorithm,
        payload: &[u8],
    ) -> Result<Vec<u8>, SignerError> {
        if key_id != self.expected_key_id {
            return Err(SignerError::UnknownKey);
        }
        let sig: DerSignature = self.signing_key.sign(payload);
        Ok(sig.as_bytes().to_vec())
    }
}

#[test]
fn key_free_bcb_client_verifies_cob_and_settlement_through_gateway_and_mtls_psp() {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let not_before = now - 3_600;
    let not_after = now + 86_400;

    let ca_dn = "CN=AC Raiz ICP-Brasil E2E Gateway,O=ICP-Brasil,C=BR";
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
        "CN=localhost,O=PSP E2E,C=BR",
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

    let certpic_key = SigningKey::generate();
    let certpic_cert = build_cert(
        3,
        "CN=certpic-e2e.pix.example.br,O=Participante E2E,C=BR",
        ca_dn,
        &certpic_key,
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

    let certpia_key = SigningKey::generate();
    let certpia_verifying_key = *certpia_key.verifying_key();
    let certpia_cert = build_cert(
        4,
        "CN=certpia-e2e.pix.example.br,O=Participante E2E,C=BR",
        ca_dn,
        &certpia_key,
        &ca_key,
        not_before,
        not_after,
        vec![
            ext(
                ID_CE_KEY_USAGE,
                true,
                &KeyUsage(KeyUsages::DigitalSignature | KeyUsages::NonRepudiation),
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
    let certpic_der = certpic_cert.to_der().unwrap();
    let certpic_pem = certpic_cert.to_pem(der::pem::LineEnding::LF).unwrap();
    let certpic_key_pem = certpic_key
        .to_pkcs8_pem(p256::pkcs8::LineEnding::LF)
        .unwrap()
        .as_bytes()
        .to_vec();
    let certpic_fp = certificate_sha256(&certpic_der);
    let certpia_der = certpia_cert.to_der().unwrap();
    let certpia_pem = certpia_cert.to_pem(der::pem::LineEnding::LF).unwrap();
    let certpia_fp = certificate_sha256(&certpia_der);

    // 1. Start local mTLS PSP stub expecting OAuth2 token + POST /cob + PUT /cob/{txid} + GET /cob/{txid} + GET /pix/{e2eid}.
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
    let tls_server_config = Arc::new(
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

    let post_txid = "E2EPOST12345678901234567890123";
    let txid = "E2E123456789012345678901234567";
    let e2eid = "E98765432202612131030abcdefghijk";

    let psp_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let psp_port = psp_listener.local_addr().unwrap().port();
    let psp_thread = thread::spawn(move || {
        for step in 0..5 {
            let (tcp, _) = psp_listener.accept().unwrap();
            let conn = ServerConnection::new(tls_server_config.clone()).unwrap();
            let mut tls = StreamOwned::new(conn, tcp);
            let mut data = Vec::new();
            let mut tmp = [0u8; 4096];
            let header_end = loop {
                let n = tls.read(&mut tmp).unwrap();
                assert!(n > 0);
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
                let n = tls.read(&mut tmp).unwrap();
                assert!(n > 0);
                data.extend_from_slice(&tmp[..n]);
            }
            let req_text = String::from_utf8_lossy(&data);
            assert!(tls.conn.peer_certificates().is_some_and(|c| !c.is_empty()));

            let (status, body) = match step {
                0 => {
                    assert!(req_text.starts_with("POST /oauth/token HTTP/1.1"));
                    (
                        200,
                        serde_json::json!({
                            "access_token": "e2e-psp-token",
                            "token_type": "Bearer",
                            "expires_in": 3600
                        })
                        .to_string(),
                    )
                }
                1 => {
                    assert!(req_text.starts_with("POST /pix/v2/cob HTTP/1.1"));
                    (
                        201,
                        serde_json::json!({
                            "calendario": { "criacao": "2026-12-13T10:29:00Z", "expiracao": 3600 },
                            "txid": post_txid,
                            "revisao": 0,
                            "status": "ATIVA",
                            "valor": { "original": "42.00" },
                            "chave": "merchant@arkhe.example"
                        })
                        .to_string(),
                    )
                }
                2 => {
                    assert!(req_text.starts_with(&format!("PUT /pix/v2/cob/{txid} HTTP/1.1")));
                    (
                        201,
                        serde_json::json!({
                            "calendario": { "criacao": "2026-12-13T10:30:00Z", "expiracao": 3600 },
                            "txid": txid,
                            "revisao": 0,
                            "status": "ATIVA",
                            "valor": { "original": "88.50" },
                            "chave": "merchant@arkhe.example"
                        })
                        .to_string(),
                    )
                }
                3 => {
                    assert!(req_text.starts_with(&format!("GET /pix/v2/cob/{txid} HTTP/1.1")));
                    (
                        200,
                        serde_json::json!({
                            "calendario": { "criacao": "2026-12-13T10:30:00Z", "expiracao": 3600 },
                            "txid": txid,
                            "revisao": 1,
                            "status": "CONCLUIDA",
                            "valor": { "original": "88.50" },
                            "chave": "merchant@arkhe.example"
                        })
                        .to_string(),
                    )
                }
                4 => {
                    assert!(req_text.starts_with(&format!("GET /pix/v2/pix/{e2eid} HTTP/1.1")));
                    (
                        200,
                        serde_json::json!({
                            "endToEndId": e2eid,
                            "txid": txid,
                            "valor": "88.50",
                            "horario": "2026-12-13T10:31:00Z",
                            "chave": "merchant@arkhe.example",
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

    // 2. Enroll CERTPIC + CERTPIA in NativeCertificateRegistry and start PixGatewayServer.
    let mut anchors = TrustAnchorStore::empty();
    anchors.add_root_ca(&ca_der).unwrap();
    let mut native_registry = NativeCertificateRegistry::empty();
    let enrolled_fp = native_registry
        .register_x509(
            certpic_pem.as_bytes(),
            &[],
            Purpose::CertpicChannel,
            Environment::Pix,
            &anchors,
            &IcpBrasilPolicy::default(),
            &GoodRevocation(now + 3_600),
            now,
        )
        .unwrap();
    assert_eq!(enrolled_fp, certpic_fp);

    let enrolled_certpia_fp = native_registry
        .register_x509(
            certpia_pem.as_bytes(),
            &[],
            Purpose::CertpiaMessage,
            Environment::Pix,
            &anchors,
            &IcpBrasilPolicy::default(),
            &GoodRevocation(now + 3_600),
            now,
        )
        .unwrap();
    assert_eq!(enrolled_certpia_fp, certpia_fp);

    let transport = Arc::new(
        RustlsPspTransport::new(RustlsPspTransportConfig {
            client_cert_chain_pem: certpic_pem.into_bytes(),
            client_private_key_pem: certpic_key_pem,
            channel_certificate_sha256: certpic_fp,
            server_ca_certs_pem: ca_pem.into_bytes(),
            timeout: Duration::from_secs(5),
            allow_loopback: true,
        })
        .unwrap(),
    );
    let kms_backend = Arc::new(InMemoryKmsBackend {
        expected_key_id: "arn:aws:kms:sa-east-1:123456789012:key/e2e-certpia".into(),
        signing_key: certpia_key,
    });
    let kms_signer = Arc::new(
        KmsMessageSigner::new(SigningAlgorithm::EcdsaP256Sha256, kms_backend).bind_key(
            certpia_fp,
            "arn:aws:kms:sa-east-1:123456789012:key/e2e-certpia",
        ),
    );
    let native_client = Arc::new(
        NativeBcbClient::new(format!("https://localhost:{psp_port}/pix/v2"))
            .with_transport(transport)
            .with_signer(kms_signer)
            .with_oauth2(OAuth2Config {
                token_url: format!("https://localhost:{psp_port}/oauth/token"),
                client_id: "gw-client".into(),
                client_secret: "gw-secret".into(),
                scope: Some("cob.write pix.read".into()),
                refresh_margin_secs: 60,
            }),
    );

    let node_sk = EdSigningKey::from_bytes(&[71; 32]);
    let gw_sk = EdSigningKey::from_bytes(&[72; 32]);
    let broker_sk = EdSigningKey::from_bytes(&[73; 32]);

    let client_keys = TrustBrokerKeySet::new(vec![TrustBrokerKey::new(
        "app-node-1",
        node_sk.verifying_key(),
        now - 100,
        now + 3_600,
    )
    .unwrap()])
    .unwrap();
    let gateway_keys = TrustBrokerKeySet::new(vec![TrustBrokerKey::new(
        "pix-gw-1",
        gw_sk.verifying_key(),
        now - 100,
        now + 3_600,
    )
    .unwrap()])
    .unwrap();
    let broker_keys = TrustBrokerKeySet::new(vec![TrustBrokerKey::new(
        "pix-broker-1",
        broker_sk.verifying_key(),
        now - 100,
        now + 3_600,
    )
    .unwrap()])
    .unwrap();

    let gateway = PixGatewayServer::new(
        PixGatewayConfig {
            gateway_key_id: "pix-gw-1".into(),
            gateway_signing_key: gw_sk,
            broker_key_id: "pix-broker-1".into(),
            broker_signing_key: broker_sk,
            client_keys,
            max_request_bytes: DEFAULT_MAX_REQUEST_BYTES,
            max_clock_skew_secs: DEFAULT_MAX_CLOCK_SKEW_SECS,
            io_timeout: DEFAULT_SERVER_IO_TIMEOUT,
            attestation_ttl_secs: DEFAULT_ATTESTATION_TTL_SECS,
            max_seen_nonces: DEFAULT_MAX_SEEN_NONCES,
        },
        native_client,
        Arc::new(native_registry),
    )
    .unwrap();

    let gw_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let gw_addr = gw_listener.local_addr().unwrap();
    let gw_thread = thread::spawn(move || {
        gateway.serve_tcp(gw_listener, Some(6)).unwrap();
    });

    // 3. Key-free application node uses arkhe-pix-bcb BcbClient + GatewayHttpClient.
    let gw_client = GatewayHttpClient::new(GatewayClientConfig {
        endpoint: GatewayEndpoint::Tcp(gw_addr),
        host_header: "pix-gateway.internal".into(),
        connect_timeout: Duration::from_secs(2),
        io_timeout: Duration::from_secs(5),
        max_response_bytes: DEFAULT_MAX_RESPONSE_BYTES,
        max_clock_skew_secs: DEFAULT_MAX_CLOCK_SKEW_SECS,
        client_auth: GatewayClientAuth::new("app-node-1", node_sk).unwrap(),
        gateway_keys,
    })
    .unwrap();

    let app_client = BcbClient::new("gateway://pix", gw_client);

    // Fetch signed trust-broker attestations (both CERTPIC and CERTPIA) and build local key-free registry.
    let attestations = app_client.fetch_attestations(Environment::Pix).unwrap();
    assert_eq!(attestations.len(), 2);
    let verify_now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let app_registry = CertificateRegistry::new(attestations, &broker_keys, verify_now).unwrap();

    // Sign a PIX message via POST /v1/sign using enrolled CERTPIA + KMS signer and verify signature.
    let payload = b"<pacs.008>e2e-pix-message</pacs.008>";
    let signed_msg = app_client
        .prepare_message_signing(
            &app_registry,
            &certpia_fp,
            Environment::Pix,
            verify_now,
            payload,
        )
        .unwrap();
    assert_eq!(signed_msg.certificate_sha256, hex::encode(certpia_fp));
    assert_eq!(signed_msg.algorithm, "ES256");
    let sig_bytes = URL_SAFE_NO_PAD
        .decode(signed_msg.signature_b64.as_bytes())
        .unwrap();
    let parsed_sig = DerSignature::from_bytes(&sig_bytes).unwrap();
    certpia_verifying_key.verify(payload, &parsed_sig).unwrap();

    // Create charge via POST /v1/cob -> POST /cob through gateway -> mTLS PSP.
    let created_cob = app_client
        .create_cob(
            &app_registry,
            &certpic_fp,
            Environment::Pix,
            verify_now,
            &CobRequest {
                txid: None,
                calendario: CobCalendario { expiracao: 3600 },
                devedor: None,
                valor: CobValor::from_cents(4_200).unwrap(),
                chave: "merchant@arkhe.example".into(),
                solicitacao_pagador: None,
                info_adicionais: None,
            },
        )
        .unwrap();
    assert_eq!(created_cob.txid, post_txid);
    assert_eq!(created_cob.status, CobStatus::Ativa);

    // Create charge via PUT /cob/{txid} through gateway -> mTLS PSP.
    let cob = app_client
        .put_cob(
            &app_registry,
            &certpic_fp,
            Environment::Pix,
            verify_now,
            txid,
            &CobRequest {
                txid: None,
                calendario: CobCalendario { expiracao: 3600 },
                devedor: None,
                valor: CobValor::from_cents(8_850).unwrap(),
                chave: "merchant@arkhe.example".into(),
                solicitacao_pagador: None,
                info_adicionais: None,
            },
        )
        .unwrap();
    assert_eq!(cob.txid, txid);
    assert_eq!(cob.status, CobStatus::Ativa);

    // Query charge via GET /cob/{txid} through gateway -> mTLS PSP.
    let looked_up = app_client
        .get_cob(
            &app_registry,
            &certpic_fp,
            Environment::Pix,
            verify_now,
            txid,
        )
        .unwrap();
    assert_eq!(looked_up.txid, txid);
    assert_eq!(looked_up.status, CobStatus::Concluida);

    // Verify bank settlement via GET /pix/{e2eid} through gateway -> mTLS PSP.
    let settlement = app_client
        .get_pix_settlement(
            &app_registry,
            &certpic_fp,
            Environment::Pix,
            verify_now,
            e2eid,
        )
        .unwrap();
    assert_eq!(settlement.end_to_end_id, e2eid);
    assert_eq!(settlement.txid.as_deref(), Some(txid));
    assert_eq!(settlement.valor, "88.50");
    assert_eq!(settlement.horario, "2026-12-13T10:31:00Z");

    gw_thread.join().unwrap();
    psp_thread.join().unwrap();
}

#[test]
fn gateway_sign_endpoint_signs_certpia_via_remote_sidecar_and_maps_failures_to_502() {
    use arkhe_pix_bcb::BcbError;
    use arkhe_pix_bcb_native::signer::{
        RemoteMessageSigner, RemoteSignerConfig, RemoteSignerEndpoint, SigningAlgorithm,
    };
    use base64::engine::general_purpose::{STANDARD as BASE64_STANDARD, URL_SAFE_NO_PAD};
    use base64::Engine;

    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let not_before = now - 3_600;
    let not_after = now + 86_400;

    let ca_dn = "CN=AC Raiz ICP-Brasil E2E Sign,O=ICP-Brasil,C=BR";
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

    // Distinct CERTPIA key and certificate (DigitalSignature + NonRepudiation, no clientAuth EKU).
    let certpia_key = SigningKey::generate();
    let certpia_cert = build_cert(
        11,
        "CN=certpia-e2e.pix.example.br,O=Participante E2E,C=BR",
        ca_dn,
        &certpia_key,
        &ca_key,
        not_before,
        not_after,
        vec![
            ext(
                ID_CE_KEY_USAGE,
                true,
                &KeyUsage(KeyUsages::DigitalSignature | KeyUsages::NonRepudiation),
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
    let certpia_der = certpia_cert.to_der().unwrap();
    let certpia_pem = certpia_cert.to_pem(der::pem::LineEnding::LF).unwrap();
    let certpia_fp = certificate_sha256(&certpia_der);

    let mut anchors = TrustAnchorStore::empty();
    anchors.add_root_ca(&ca_der).unwrap();
    let mut native_registry = NativeCertificateRegistry::empty();
    let enrolled_fp = native_registry
        .register_x509(
            certpia_pem.as_bytes(),
            &[],
            Purpose::CertpiaMessage,
            Environment::Pix,
            &anchors,
            &IcpBrasilPolicy::default(),
            &GoodRevocation(now + 3_600),
            now,
        )
        .unwrap();
    assert_eq!(enrolled_fp, certpia_fp);

    // Mock signing sidecar:
    //   req 0 -> HTTP 200 with valid ECDSA P-256 signature from certpia_key
    //   req 1 -> HTTP 503 (must map to HTTP 502 from gateway)
    //   req 2 -> sleeps past signer timeout (must map to HTTP 502 from gateway)
    let sidecar_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let sidecar_addr = sidecar_listener.local_addr().unwrap();
    let sidecar_key = certpia_key.clone();
    let sidecar_thread = thread::spawn(move || {
        for step in 0..3 {
            let (mut stream, _) = sidecar_listener.accept().unwrap();
            let mut data = Vec::new();
            let mut tmp = [0u8; 4096];
            let header_end = loop {
                let n = stream.read(&mut tmp).unwrap();
                assert!(n > 0);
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
                assert!(n > 0);
                data.extend_from_slice(&tmp[..n]);
            }
            let req_json: serde_json::Value =
                serde_json::from_slice(&data[header_end..header_end + content_length]).unwrap();

            match step {
                0 => {
                    let raw_payload = BASE64_STANDARD
                        .decode(req_json["payload_b64"].as_str().unwrap())
                        .unwrap();
                    let sig: DerSignature = sidecar_key.sign(&raw_payload);
                    let body = serde_json::json!({
                        "certificate_sha256": req_json["certificate_sha256"],
                        "algorithm": "ES256",
                        "signature_b64": BASE64_STANDARD.encode(sig.as_bytes()),
                    })
                    .to_string();
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    stream.write_all(resp.as_bytes()).unwrap();
                    stream.flush().unwrap();
                }
                1 => {
                    let body = r#"{"error":"sidecar HSM error"}"#;
                    let resp = format!(
                        "HTTP/1.1 503 Service Unavailable\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    stream.write_all(resp.as_bytes()).unwrap();
                    stream.flush().unwrap();
                }
                2 => {
                    thread::sleep(Duration::from_millis(500));
                }
                _ => unreachable!(),
            }
        }
    });

    let remote_signer = Arc::new(
        RemoteMessageSigner::new(RemoteSignerConfig {
            endpoint: RemoteSignerEndpoint::parse(&format!("http://{sidecar_addr}/v1/sign"))
                .unwrap(),
            algorithm: SigningAlgorithm::EcdsaP256Sha256,
            server_ca_certs_pem: None,
            timeout: Duration::from_millis(200),
        })
        .unwrap(),
    );

    let native_client = Arc::new(
        NativeBcbClient::new("https://psp.unused.local/pix/v2").with_signer(remote_signer),
    );

    let node_sk = EdSigningKey::from_bytes(&[81; 32]);
    let gw_sk = EdSigningKey::from_bytes(&[82; 32]);
    let broker_sk = EdSigningKey::from_bytes(&[83; 32]);

    let client_keys = TrustBrokerKeySet::new(vec![TrustBrokerKey::new(
        "app-node-sign",
        node_sk.verifying_key(),
        now - 100,
        now + 3_600,
    )
    .unwrap()])
    .unwrap();
    let gateway_keys = TrustBrokerKeySet::new(vec![TrustBrokerKey::new(
        "pix-gw-sign",
        gw_sk.verifying_key(),
        now - 100,
        now + 3_600,
    )
    .unwrap()])
    .unwrap();
    let broker_keys = TrustBrokerKeySet::new(vec![TrustBrokerKey::new(
        "pix-broker-sign",
        broker_sk.verifying_key(),
        now - 100,
        now + 3_600,
    )
    .unwrap()])
    .unwrap();

    let gateway = PixGatewayServer::new(
        PixGatewayConfig {
            gateway_key_id: "pix-gw-sign".into(),
            gateway_signing_key: gw_sk,
            broker_key_id: "pix-broker-sign".into(),
            broker_signing_key: broker_sk,
            client_keys,
            max_request_bytes: DEFAULT_MAX_REQUEST_BYTES,
            max_clock_skew_secs: DEFAULT_MAX_CLOCK_SKEW_SECS,
            io_timeout: DEFAULT_SERVER_IO_TIMEOUT,
            attestation_ttl_secs: DEFAULT_ATTESTATION_TTL_SECS,
            max_seen_nonces: DEFAULT_MAX_SEEN_NONCES,
        },
        native_client,
        Arc::new(native_registry),
    )
    .unwrap();

    let gw_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let gw_addr = gw_listener.local_addr().unwrap();
    let gw_thread = thread::spawn(move || {
        gateway.serve_tcp(gw_listener, Some(4)).unwrap();
    });

    let gw_client = GatewayHttpClient::new(GatewayClientConfig {
        endpoint: GatewayEndpoint::Tcp(gw_addr),
        host_header: "pix-gateway.internal".into(),
        connect_timeout: Duration::from_secs(2),
        io_timeout: Duration::from_secs(5),
        max_response_bytes: DEFAULT_MAX_RESPONSE_BYTES,
        max_clock_skew_secs: DEFAULT_MAX_CLOCK_SKEW_SECS,
        client_auth: GatewayClientAuth::new("app-node-sign", node_sk).unwrap(),
        gateway_keys,
    })
    .unwrap();

    let app_client = BcbClient::new("gateway://pix", gw_client);
    let attestations = app_client.fetch_attestations(Environment::Pix).unwrap();
    assert_eq!(attestations.len(), 1);
    let attested_at = attestations[0].payload.attested_at;
    let verify_now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
        .max(attested_at);
    assert!(verify_now >= attested_at);
    assert_eq!(
        CertificateRegistry::new(attestations.clone(), &broker_keys, attested_at - 1).err(),
        Some(CertificateError::AttestationExpired)
    );
    let app_registry = CertificateRegistry::new(attestations, &broker_keys, verify_now).unwrap();

    // 1. POST /v1/sign returns HTTP 200 with a cryptographically valid ECDSA P-256 signature.
    let payload = b"spi-message-to-sign-via-remote-sidecar";
    let signed = app_client
        .prepare_message_signing(
            &app_registry,
            &certpia_fp,
            Environment::Pix,
            verify_now,
            payload,
        )
        .unwrap();
    assert_eq!(signed.certificate_sha256, hex::encode(certpia_fp));
    assert_eq!(signed.algorithm, "ES256");
    let sig_bytes = URL_SAFE_NO_PAD
        .decode(signed.signature_b64.as_bytes())
        .unwrap();
    let der_sig = DerSignature::try_from(sig_bytes.as_slice()).unwrap();
    certpia_key
        .verifying_key()
        .verify(payload, &der_sig)
        .unwrap();

    // 2. Sidecar HTTP 503 fails closed and maps to HTTP 502 from gateway.
    let err_503 = app_client
        .prepare_message_signing(
            &app_registry,
            &certpia_fp,
            Environment::Pix,
            verify_now,
            payload,
        )
        .unwrap_err();
    assert!(
        matches!(err_503, BcbError::GatewayHttpStatus { status: 502, .. }),
        "expected HTTP 502 on sidecar 503, got {err_503:?}"
    );

    // 3. Sidecar timeout fails closed and maps to HTTP 502 from gateway.
    let err_timeout = app_client
        .prepare_message_signing(
            &app_registry,
            &certpia_fp,
            Environment::Pix,
            verify_now,
            payload,
        )
        .unwrap_err();
    assert!(
        matches!(err_timeout, BcbError::GatewayHttpStatus { status: 502, .. }),
        "expected HTTP 502 on sidecar timeout, got {err_timeout:?}"
    );

    gw_thread.join().unwrap();
    sidecar_thread.join().unwrap();
}

struct UnavailableRevocation;
impl RevocationChecker for UnavailableRevocation {
    fn check_revocation(
        &self,
        _input: &RevocationCheckInput<'_>,
    ) -> Result<RevocationDecision, NativeCertificateError> {
        Err(NativeCertificateError::RevocationCheckFailed(
            "OCSP responder unreachable".into(),
        ))
    }
}

#[test]
fn icp_brasil_verify_endpoint_enforces_chain_oid_and_fail_closed_revocation() {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();

    let root_key = random_p256_signing_key();
    let root_cert = build_cert(
        101,
        "CN=Test ICP-Brasil AC-Raiz",
        "CN=Test ICP-Brasil AC-Raiz",
        &root_key,
        &root_key,
        now - 3600,
        now + 86_400,
        vec![
            ext(
                ID_CE_BASIC_CONSTRAINTS,
                true,
                &BasicConstraints {
                    ca: true,
                    path_len_constraint: Some(1),
                },
            ),
            ext(
                ID_CE_KEY_USAGE,
                true,
                &KeyUsage(KeyUsages::KeyCertSign | KeyUsages::CRLSign),
            ),
        ],
    );
    let root_der = root_cert.to_der().unwrap();

    let ecnpj_key = random_p256_signing_key();
    let ecnpj_cert = build_cert(
        102,
        "CN=EMPRESA REGULADA:11222333000181",
        "CN=Test ICP-Brasil AC-Raiz",
        &ecnpj_key,
        &root_key,
        now - 600,
        now + 7200,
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
                &KeyUsage(KeyUsages::DigitalSignature | KeyUsages::NonRepudiation),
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
    let ecnpj_pem = ecnpj_cert.to_pem(der::pem::LineEnding::LF).unwrap();

    // Certificate without ICP-Brasil policy OID must be rejected with 422.
    let bad_oid_cert = build_cert(
        103,
        "CN=NO-ICP-OID",
        "CN=Test ICP-Brasil AC-Raiz",
        &ecnpj_key,
        &root_key,
        now - 600,
        now + 7200,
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
        ],
    );
    let bad_oid_pem = bad_oid_cert.to_pem(der::pem::LineEnding::LF).unwrap();

    // Valid ICP-Brasil cert without any CNPJ (neither SAN otherName 2.16.76.1.3.3 nor CN ':<CNPJ>')
    // must be rejected with 422 for kind == "ECnpj".
    let no_cnpj_cert = build_cert(
        104,
        "CN=EMPRESA SEM CNPJ",
        "CN=Test ICP-Brasil AC-Raiz",
        &ecnpj_key,
        &root_key,
        now - 600,
        now + 7200,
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
                &KeyUsage(KeyUsages::DigitalSignature | KeyUsages::NonRepudiation),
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
    let no_cnpj_pem = no_cnpj_cert.to_pem(der::pem::LineEnding::LF).unwrap();

    // Valid ICP-Brasil e-CNPJ carrying an alphanumeric CNPJ via SAN otherName OID 2.16.76.1.3.3.
    let san_cnpj_value =
        Any::encode_from(&PrintableStringRef::new("12ABC34501DE35").unwrap()).unwrap();
    let san_ecnpj_cert = build_cert(
        105,
        "CN=EMPRESA ALFANUMERICA",
        "CN=Test ICP-Brasil AC-Raiz",
        &ecnpj_key,
        &root_key,
        now - 600,
        now + 7200,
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
                &KeyUsage(KeyUsages::DigitalSignature | KeyUsages::NonRepudiation),
            ),
            ext(
                ID_CE_CERTIFICATE_POLICIES,
                false,
                &CertificatePolicies(vec![PolicyInformation {
                    policy_identifier: ICP_BRASIL_PIX_OID,
                    policy_qualifiers: None,
                }]),
            ),
            ext(
                ID_CE_SUBJECT_ALT_NAME,
                false,
                &SubjectAltName(vec![GeneralName::OtherName(OtherName {
                    type_id: ICP_BRASIL_CNPJ_OTHER_NAME_OID,
                    value: san_cnpj_value,
                })]),
            ),
        ],
    );
    let san_ecnpj_pem = san_ecnpj_cert.to_pem(der::pem::LineEnding::LF).unwrap();

    let mut anchors = TrustAnchorStore::empty();
    anchors.add_root_ca(&root_der).unwrap();

    let node_sk = EdSigningKey::from_bytes(&[0x31; 32]);
    let gw_sk = EdSigningKey::from_bytes(&[0x41; 32]);
    let client_keys = TrustBrokerKeySet::new(vec![TrustBrokerKey::new(
        "intra-node",
        node_sk.verifying_key(),
        0,
        u64::MAX,
    )
    .unwrap()])
    .unwrap();
    let gateway_keys = TrustBrokerKeySet::new(vec![TrustBrokerKey::new(
        "gw-icp-1",
        gw_sk.verifying_key(),
        0,
        u64::MAX,
    )
    .unwrap()])
    .unwrap();

    let native_client = Arc::new(NativeBcbClient::new("https://psp.internal"));
    let native_registry = Arc::new(NativeCertificateRegistry::default());

    let gateway = PixGatewayServer::new(
        PixGatewayConfig {
            gateway_key_id: "gw-icp-1".into(),
            gateway_signing_key: gw_sk.clone(),
            broker_key_id: "gw-icp-1".into(),
            broker_signing_key: gw_sk.clone(),
            client_keys: client_keys.clone(),
            max_request_bytes: DEFAULT_MAX_REQUEST_BYTES,
            max_clock_skew_secs: DEFAULT_MAX_CLOCK_SKEW_SECS,
            io_timeout: DEFAULT_SERVER_IO_TIMEOUT,
            attestation_ttl_secs: DEFAULT_ATTESTATION_TTL_SECS,
            max_seen_nonces: DEFAULT_MAX_SEEN_NONCES,
        },
        Arc::clone(&native_client),
        Arc::clone(&native_registry),
    )
    .unwrap()
    .with_icp_brasil_verifier(
        anchors.clone(),
        IcpBrasilPolicy::default(),
        Arc::new(GoodRevocation(now + 3600)),
    );

    let gw_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let gw_addr = gw_listener.local_addr().unwrap();
    let gw_thread = thread::spawn(move || {
        gateway.serve_tcp(gw_listener, Some(6)).unwrap();
    });

    let gw_client = GatewayHttpClient::new(GatewayClientConfig {
        endpoint: GatewayEndpoint::Tcp(gw_addr),
        host_header: "pix-gateway.internal".into(),
        connect_timeout: Duration::from_secs(2),
        io_timeout: Duration::from_secs(5),
        max_response_bytes: DEFAULT_MAX_RESPONSE_BYTES,
        max_clock_skew_secs: DEFAULT_MAX_CLOCK_SKEW_SECS,
        client_auth: GatewayClientAuth::new("intra-node", node_sk.clone()).unwrap(),
        gateway_keys: gateway_keys.clone(),
    })
    .unwrap();

    // 1. Valid ICP-Brasil e-CNPJ chain succeeds.
    let ok = gw_client
        .verify_icp_brasil(&GatewayIcpBrasilVerifyRequest {
            kind: "ECnpj".into(),
            certificate_pem: ecnpj_pem.clone(),
            intermediate_pems: vec![],
            cnpj: "11222333000181".into(),
            purpose: None,
            scope_document_sha256: None,
        })
        .unwrap();
    assert!(ok.verified);
    assert!(ok.chain_checked);
    assert_eq!(ok.kind, "ECnpj");
    assert_eq!(ok.cnpj, "11222333000181");
    assert_eq!(ok.policy_oid_prefix, "2.16.76.1.");
    assert_eq!(
        ok.certificate_sha256,
        hex::encode(certificate_sha256(&ecnpj_cert.to_der().unwrap()))
    );

    // 2. Missing ICP-Brasil policy OID fails closed with HTTP 422.
    let bad_err = gw_client
        .verify_icp_brasil(&GatewayIcpBrasilVerifyRequest {
            kind: "ECnpj".into(),
            certificate_pem: bad_oid_pem,
            intermediate_pems: vec![],
            cnpj: "11222333000181".into(),
            purpose: None,
            scope_document_sha256: None,
        })
        .unwrap_err();
    assert!(
        matches!(bad_err, BcbError::GatewayHttpStatus { status: 422, .. }),
        "expected HTTP 422 for missing ICP-Brasil policy OID, got {bad_err:?}"
    );

    // 3. Valid ICP-Brasil e-CNPJ presented for a different company's CNPJ must fail closed with HTTP 422.
    let mismatch_err = gw_client
        .verify_icp_brasil(&GatewayIcpBrasilVerifyRequest {
            kind: "ECnpj".into(),
            certificate_pem: ecnpj_pem.clone(),
            intermediate_pems: vec![],
            cnpj: "99888777000166".into(),
            purpose: None,
            scope_document_sha256: None,
        })
        .unwrap_err();
    assert!(
        matches!(
            mismatch_err,
            BcbError::GatewayHttpStatus { status: 422, .. }
        ),
        "expected HTTP 422 for divergent CNPJ in e-CNPJ certificate, got {mismatch_err:?}"
    );

    // 4. e-CNPJ certificate without any CNPJ (neither SAN otherName 2.16.76.1.3.3 nor CN ':<CNPJ>')
    // must fail closed with HTTP 422.
    let missing_cnpj_err = gw_client
        .verify_icp_brasil(&GatewayIcpBrasilVerifyRequest {
            kind: "ECnpj".into(),
            certificate_pem: no_cnpj_pem,
            intermediate_pems: vec![],
            cnpj: "11222333000181".into(),
            purpose: None,
            scope_document_sha256: None,
        })
        .unwrap_err();
    assert!(
        matches!(
            missing_cnpj_err,
            BcbError::GatewayHttpStatus { status: 422, .. }
        ),
        "expected HTTP 422 for e-CNPJ certificate without CNPJ, got {missing_cnpj_err:?}"
    );

    // 5. e-CNPJ with alphanumeric CNPJ in SAN otherName OID 2.16.76.1.3.3 matches case-insensitively.
    let san_ok = gw_client
        .verify_icp_brasil(&GatewayIcpBrasilVerifyRequest {
            kind: "ECnpj".into(),
            certificate_pem: san_ecnpj_pem.clone(),
            intermediate_pems: vec![],
            cnpj: "12abc34501de35".into(),
            purpose: None,
            scope_document_sha256: None,
        })
        .unwrap();
    assert!(san_ok.verified);
    assert_eq!(san_ok.cnpj, "12abc34501de35");

    // 6. e-CNPJ with SAN otherName OID 2.16.76.1.3.3 rejects divergent CNPJ with HTTP 422.
    let san_mismatch_err = gw_client
        .verify_icp_brasil(&GatewayIcpBrasilVerifyRequest {
            kind: "ECnpj".into(),
            certificate_pem: san_ecnpj_pem,
            intermediate_pems: vec![],
            cnpj: "99XYZ34501DE35".into(),
            purpose: None,
            scope_document_sha256: None,
        })
        .unwrap_err();
    assert!(
        matches!(
            san_mismatch_err,
            BcbError::GatewayHttpStatus { status: 422, .. }
        ),
        "expected HTTP 422 for divergent SAN otherName CNPJ, got {san_mismatch_err:?}"
    );
    gw_thread.join().unwrap();

    // 3. Unreachable OCSP/CRL fails closed with HTTP 503.
    let gateway_unavailable = PixGatewayServer::new(
        PixGatewayConfig {
            gateway_key_id: "gw-icp-1".into(),
            gateway_signing_key: gw_sk.clone(),
            broker_key_id: "gw-icp-1".into(),
            broker_signing_key: gw_sk,
            client_keys,
            max_request_bytes: DEFAULT_MAX_REQUEST_BYTES,
            max_clock_skew_secs: DEFAULT_MAX_CLOCK_SKEW_SECS,
            io_timeout: DEFAULT_SERVER_IO_TIMEOUT,
            attestation_ttl_secs: DEFAULT_ATTESTATION_TTL_SECS,
            max_seen_nonces: DEFAULT_MAX_SEEN_NONCES,
        },
        native_client,
        native_registry,
    )
    .unwrap()
    .with_icp_brasil_verifier(
        anchors,
        IcpBrasilPolicy::default(),
        Arc::new(UnavailableRevocation),
    );
    let gw_listener2 = TcpListener::bind("127.0.0.1:0").unwrap();
    let gw_addr2 = gw_listener2.local_addr().unwrap();
    let gw_thread2 = thread::spawn(move || {
        gateway_unavailable
            .serve_tcp(gw_listener2, Some(1))
            .unwrap();
    });
    let gw_client2 = GatewayHttpClient::new(GatewayClientConfig {
        endpoint: GatewayEndpoint::Tcp(gw_addr2),
        host_header: "pix-gateway.internal".into(),
        connect_timeout: Duration::from_secs(2),
        io_timeout: Duration::from_secs(5),
        max_response_bytes: DEFAULT_MAX_RESPONSE_BYTES,
        max_clock_skew_secs: DEFAULT_MAX_CLOCK_SKEW_SECS,
        client_auth: GatewayClientAuth::new("intra-node", node_sk).unwrap(),
        gateway_keys,
    })
    .unwrap();
    let unavail_err = gw_client2
        .verify_icp_brasil(&GatewayIcpBrasilVerifyRequest {
            kind: "ECnpj".into(),
            certificate_pem: ecnpj_pem,
            intermediate_pems: vec![],
            cnpj: "11222333000181".into(),
            purpose: None,
            scope_document_sha256: None,
        })
        .unwrap_err();
    assert!(
        matches!(unavail_err, BcbError::GatewayHttpStatus { status: 503, .. }),
        "expected HTTP 503 on OCSP/CRL outage, got {unavail_err:?}"
    );
    gw_thread2.join().unwrap();
}

#[test]
fn gateway_rejects_duplicate_headers_trailing_bytes_duplicate_json_keys_and_nonce_cap() {
    use arkhe_pix_bcb::{
        compute_request_digest, GatewayAttestationsRequest, HEADER_CLIENT_KEY_ID, HEADER_NONCE,
        HEADER_SIGNATURE, HEADER_TIMESTAMP,
    };
    use arkhe_pix_gateway::GatewayServerConfig;
    use ed25519_dalek::Signer as EdSigner;
    use std::net::TcpStream;

    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();

    let node_sk = EdSigningKey::from_bytes(&[0x51; 32]);
    let gw_sk = EdSigningKey::from_bytes(&[0x52; 32]);
    let client_keys = TrustBrokerKeySet::new(vec![TrustBrokerKey::new(
        "strict-node",
        node_sk.verifying_key(),
        0,
        u64::MAX,
    )
    .unwrap()])
    .unwrap();
    let gateway_keys = TrustBrokerKeySet::new(vec![TrustBrokerKey::new(
        "strict-gw",
        gw_sk.verifying_key(),
        0,
        u64::MAX,
    )
    .unwrap()])
    .unwrap();

    let native_client = Arc::new(NativeBcbClient::new("https://psp.internal"));
    let native_registry = Arc::new(NativeCertificateRegistry::default());

    // Zero max_seen_nonces must fail closed at server construction.
    assert!(PixGatewayServer::new(
        GatewayServerConfig {
            gateway_key_id: "strict-gw".into(),
            gateway_signing_key: gw_sk.clone(),
            broker_key_id: "strict-gw".into(),
            broker_signing_key: gw_sk.clone(),
            client_keys: client_keys.clone(),
            max_request_bytes: DEFAULT_MAX_REQUEST_BYTES,
            max_clock_skew_secs: DEFAULT_MAX_CLOCK_SKEW_SECS,
            io_timeout: DEFAULT_SERVER_IO_TIMEOUT,
            attestation_ttl_secs: DEFAULT_ATTESTATION_TTL_SECS,
            max_seen_nonces: 0,
        },
        Arc::clone(&native_client),
        Arc::clone(&native_registry),
    )
    .is_err());

    // Cap seen_nonces at 3:
    //  - 3 raw invalid HTTP requests (rejected before nonce recording: duplicate headers,
    //    Transfer-Encoding, trailing bytes)
    //  - 1 signed request with duplicate JSON keys (consumes nonce #1, fails F0.1 with HTTP 400)
    //  - 2 valid GatewayHttpClient requests (consume nonces #2 and #3, succeed with HTTP 200)
    //  - 1 additional valid GatewayHttpClient request (hits max_seen_nonces=3 -> HTTP 429)
    let gateway = PixGatewayServer::new(
        GatewayServerConfig {
            gateway_key_id: "strict-gw".into(),
            gateway_signing_key: gw_sk.clone(),
            broker_key_id: "strict-gw".into(),
            broker_signing_key: gw_sk,
            client_keys,
            max_request_bytes: DEFAULT_MAX_REQUEST_BYTES,
            max_clock_skew_secs: DEFAULT_MAX_CLOCK_SKEW_SECS,
            io_timeout: DEFAULT_SERVER_IO_TIMEOUT,
            attestation_ttl_secs: DEFAULT_ATTESTATION_TTL_SECS,
            max_seen_nonces: 3,
        },
        native_client,
        native_registry,
    )
    .unwrap();

    let gw_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let gw_addr = gw_listener.local_addr().unwrap();
    let gw_thread = thread::spawn(move || {
        gateway.serve_tcp(gw_listener, Some(7)).unwrap();
    });

    let send_raw = |raw: &[u8]| -> String {
        let mut stream = TcpStream::connect(gw_addr).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        stream
            .set_write_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        stream.write_all(raw).unwrap();
        stream.flush().unwrap();
        let mut resp = Vec::new();
        stream.read_to_end(&mut resp).unwrap();
        String::from_utf8(resp).unwrap()
    };

    let build_signed_raw =
        |path: &str, nonce: &str, body: &[u8], extra_header: &str, trailing: &[u8]| -> Vec<u8> {
            let digest = compute_request_digest("POST", path, "strict-node", now, nonce, body);
            let sig = node_sk.sign(&digest);
            let sig_b64 = URL_SAFE_NO_PAD.encode(sig.to_bytes());
            let mut raw = format!(
                "POST {path} HTTP/1.1\r\n\
                 Host: pix-gateway.internal\r\n\
                 Content-Type: application/json\r\n\
                 Content-Length: {len}\r\n\
                 Connection: close\r\n\
                 {extra_header}\
                 {HEADER_CLIENT_KEY_ID}: strict-node\r\n\
                 {HEADER_TIMESTAMP}: {now}\r\n\
                 {HEADER_NONCE}: {nonce}\r\n\
                 {HEADER_SIGNATURE}: {sig_b64}\r\n\
                 \r\n",
                len = body.len(),
            )
            .into_bytes();
            raw.extend_from_slice(body);
            raw.extend_from_slice(trailing);
            raw
        };

    // 1. Duplicate HTTP header (duplicate Content-Length) must fail closed with HTTP 400.
    let dup_hdr_body = br#"{"environment":"Pix"}"#;
    let dup_hdr_raw = build_signed_raw(
        "/v1/attestations",
        "nonce-dup-header",
        dup_hdr_body,
        "Content-Length: 21\r\n",
        b"",
    );
    let dup_hdr_resp = send_raw(&dup_hdr_raw);
    assert!(
        dup_hdr_resp.starts_with("HTTP/1.1 400 Bad Request\r\n"),
        "expected HTTP 400 for duplicate Content-Length header, got: {dup_hdr_resp}"
    );
    assert!(
        dup_hdr_resp.contains("duplicate HTTP/1.1 header"),
        "expected duplicate header diagnostic, got: {dup_hdr_resp}"
    );

    // 2. Transfer-Encoding: chunked must fail closed with HTTP 400.
    let te_raw = b"POST /v1/attestations HTTP/1.1\r\n\
                   Host: pix-gateway.internal\r\n\
                   Transfer-Encoding: chunked\r\n\
                   Content-Length: 21\r\n\
                   \r\n\
                   {\"environment\":\"Pix\"}";
    let te_resp = send_raw(te_raw);
    assert!(
        te_resp.starts_with("HTTP/1.1 400 Bad Request\r\n"),
        "expected HTTP 400 for Transfer-Encoding, got: {te_resp}"
    );

    // 3. Trailing bytes beyond Content-Length must fail closed with HTTP 400 (no silent truncation).
    let trailing_raw = build_signed_raw(
        "/v1/attestations",
        "nonce-trailing-bytes",
        dup_hdr_body,
        "",
        b"EXTRA",
    );
    let trailing_resp = send_raw(&trailing_raw);
    assert!(
        trailing_resp.starts_with("HTTP/1.1 400 Bad Request\r\n"),
        "expected HTTP 400 for trailing bytes after Content-Length, got: {trailing_resp}"
    );
    assert!(
        trailing_resp.contains("trailing bytes"),
        "expected trailing bytes diagnostic, got: {trailing_resp}"
    );

    // 4. Signed request with duplicate JSON keys must fail closed under F0.1 with HTTP 400.
    let dup_json_body = br#"{"environment":"Pix","environment":"Pix"}"#;
    let dup_json_raw = build_signed_raw(
        "/v1/attestations",
        "nonce-dup-json-key",
        dup_json_body,
        "",
        b"",
    );
    let dup_json_resp = send_raw(&dup_json_raw);
    assert!(
        dup_json_resp.starts_with("HTTP/1.1 400 Bad Request\r\n"),
        "expected HTTP 400 for duplicate JSON keys under F0.1, got: {dup_json_resp}"
    );

    // 5. Nonce cache cap: 2 more valid requests succeed (reaching max_seen_nonces=3),
    //    and the next distinct request within the replay window fails closed with HTTP 429.
    let gw_client = GatewayHttpClient::new(GatewayClientConfig {
        endpoint: GatewayEndpoint::Tcp(gw_addr),
        host_header: "pix-gateway.internal".into(),
        connect_timeout: Duration::from_secs(2),
        io_timeout: Duration::from_secs(5),
        max_response_bytes: DEFAULT_MAX_RESPONSE_BYTES,
        max_clock_skew_secs: DEFAULT_MAX_CLOCK_SKEW_SECS,
        client_auth: GatewayClientAuth::new("strict-node", node_sk).unwrap(),
        gateway_keys,
    })
    .unwrap();

    gw_client
        .get_attestations(&GatewayAttestationsRequest {
            environment: Environment::Pix,
        })
        .unwrap();
    gw_client
        .get_attestations(&GatewayAttestationsRequest {
            environment: Environment::Pix,
        })
        .unwrap();
    let cap_err = gw_client
        .get_attestations(&GatewayAttestationsRequest {
            environment: Environment::Pix,
        })
        .unwrap_err();
    assert!(
        matches!(cap_err, BcbError::GatewayHttpStatus { status: 429, .. }),
        "expected HTTP 429 when seen_nonces reaches max_seen_nonces, got {cap_err:?}"
    );

    gw_thread.join().unwrap();
}

struct DuplexStream {
    input: std::io::Cursor<Vec<u8>>,
    output: Vec<u8>,
}

impl DuplexStream {
    fn new(input: Vec<u8>) -> Self {
        Self {
            input: std::io::Cursor::new(input),
            output: Vec::new(),
        }
    }

    fn response_status_and_body(&self) -> (u16, String) {
        let raw = String::from_utf8_lossy(&self.output);
        let (head, body) = raw
            .split_once("\r\n\r\n")
            .expect("HTTP response must contain header terminator");
        let status_line = head.lines().next().expect("HTTP status line");
        let status: u16 = status_line
            .split_whitespace()
            .nth(1)
            .expect("HTTP status code")
            .parse()
            .expect("numeric HTTP status code");
        (status, body.to_owned())
    }
}

impl Read for DuplexStream {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        self.input.read(buf)
    }
}

impl Write for DuplexStream {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.output.extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

#[test]
fn gateway_handle_stream_rejects_malformed_request_line_and_evicts_expired_nonces() {
    use arkhe_pix_bcb::{
        compute_request_digest, HEADER_CLIENT_KEY_ID, HEADER_NONCE, HEADER_SIGNATURE,
        HEADER_TIMESTAMP,
    };
    use ed25519_dalek::Signer as EdSigner;

    let now = 1_760_000_000u64;
    let node_sk = EdSigningKey::from_bytes(&[0x51; 32]);
    let gw_sk = EdSigningKey::from_bytes(&[0x52; 32]);
    let client_keys = TrustBrokerKeySet::new(vec![TrustBrokerKey::new(
        "hardened-node",
        node_sk.verifying_key(),
        0,
        u64::MAX,
    )
    .unwrap()])
    .unwrap();

    let native_client = Arc::new(NativeBcbClient::new("https://psp.internal"));
    let native_registry = Arc::new(NativeCertificateRegistry::default());

    let gateway = PixGatewayServer::new(
        PixGatewayConfig {
            gateway_key_id: "gw-hardened".into(),
            gateway_signing_key: gw_sk.clone(),
            broker_key_id: "gw-hardened".into(),
            broker_signing_key: gw_sk,
            client_keys,
            max_request_bytes: DEFAULT_MAX_REQUEST_BYTES,
            max_clock_skew_secs: DEFAULT_MAX_CLOCK_SKEW_SECS,
            io_timeout: DEFAULT_SERVER_IO_TIMEOUT,
            attestation_ttl_secs: DEFAULT_ATTESTATION_TTL_SECS,
            max_seen_nonces: 2,
        },
        native_client,
        native_registry,
    )
    .unwrap();

    let sign_req = |path: &str, ts: u64, nonce: &str, body: &[u8]| -> String {
        let digest = compute_request_digest("POST", path, "hardened-node", ts, nonce, body);
        let sig = node_sk.sign(&digest);
        URL_SAFE_NO_PAD.encode(sig.to_bytes())
    };

    // 1. Tokens extras na request-line após a versão HTTP devem retornar HTTP 400.
    let valid_body = br#"{"environment":"pix"}"#;
    let sig_extra = sign_req("/v1/attestations", now, "nonce-extra-tok", valid_body);
    let extra_token_wire = format!(
        "POST /v1/attestations HTTP/1.1 EXTRA\r\n\
         Host: pix-gateway.internal\r\n\
         Content-Length: {len}\r\n\
         {HEADER_CLIENT_KEY_ID}: hardened-node\r\n\
         {HEADER_TIMESTAMP}: {now}\r\n\
         {HEADER_NONCE}: nonce-extra-tok\r\n\
         {HEADER_SIGNATURE}: {sig_extra}\r\n\
         \r\n",
        len = valid_body.len(),
    );
    let mut extra_tok_bytes = extra_token_wire.into_bytes();
    extra_tok_bytes.extend_from_slice(valid_body);
    let mut stream = DuplexStream::new(extra_tok_bytes);
    gateway.handle_stream(&mut stream, now).unwrap();
    let (status, resp_body) = stream.response_status_and_body();
    assert_eq!(
        status, 400,
        "extra request-line token must fail closed: {resp_body}"
    );

    // 2. Capacidade máxima de seen_nonces (max_seen_nonces = 2) e evicção após janela de replay.
    let build_valid_req = |ts: u64, nonce: &str| -> Vec<u8> {
        let sig = sign_req("/v1/attestations", ts, nonce, valid_body);
        let head = format!(
            "POST /v1/attestations HTTP/1.1\r\n\
             Host: pix-gateway.internal\r\n\
             Content-Length: {len}\r\n\
             {HEADER_CLIENT_KEY_ID}: hardened-node\r\n\
             {HEADER_TIMESTAMP}: {ts}\r\n\
             {HEADER_NONCE}: {nonce}\r\n\
             {HEADER_SIGNATURE}: {sig}\r\n\
             \r\n",
            len = valid_body.len(),
        );
        let mut raw = head.into_bytes();
        raw.extend_from_slice(valid_body);
        raw
    };

    for nonce in ["nonce-cap-1", "nonce-cap-2"] {
        let mut stream = DuplexStream::new(build_valid_req(now, nonce));
        gateway.handle_stream(&mut stream, now).unwrap();
        let (status, resp_body) = stream.response_status_and_body();
        assert_eq!(status, 200, "nonce within cap must succeed: {resp_body}");
    }

    // 3º nonce distinto dentro da mesma janela com tabela cheia -> HTTP 429 fail-closed.
    let mut stream = DuplexStream::new(build_valid_req(now, "nonce-cap-3"));
    gateway.handle_stream(&mut stream, now).unwrap();
    let (status, resp_body) = stream.response_status_and_body();
    assert_eq!(
        status, 429,
        "distinct nonce above max_seen_nonces must fail closed with 429: {resp_body}"
    );

    // Após avançar o relógio além da janela de replay (2 * max_clock_skew_secs = 120s),
    // nonces expirados são removidos por retain e novo nonce volta a ser aceito (HTTP 200).
    let after_window = now + (DEFAULT_MAX_CLOCK_SKEW_SECS * 2) + 10;
    let mut stream = DuplexStream::new(build_valid_req(after_window, "nonce-cap-3"));
    gateway.handle_stream(&mut stream, after_window).unwrap();
    let (status, resp_body) = stream.response_status_and_body();
    assert_eq!(
        status, 200,
        "nonce after replay-window eviction must succeed: {resp_body}"
    );
}

#[cfg(unix)]
fn build_minimal_uds_gateway_and_keys(
    io_timeout: Duration,
) -> (Arc<PixGatewayServer>, EdSigningKey, TrustBrokerKeySet) {
    let node_sk = EdSigningKey::from_bytes(&[0x61; 32]);
    let gw_sk = EdSigningKey::from_bytes(&[0x62; 32]);
    let client_keys = TrustBrokerKeySet::new(vec![TrustBrokerKey::new(
        "uds-node",
        node_sk.verifying_key(),
        0,
        u64::MAX,
    )
    .unwrap()])
    .unwrap();
    let gateway_keys = TrustBrokerKeySet::new(vec![TrustBrokerKey::new(
        "uds-gw",
        gw_sk.verifying_key(),
        0,
        u64::MAX,
    )
    .unwrap()])
    .unwrap();

    let server = Arc::new(
        PixGatewayServer::new(
            PixGatewayConfig {
                gateway_key_id: "uds-gw".into(),
                gateway_signing_key: gw_sk.clone(),
                broker_key_id: "uds-gw".into(),
                broker_signing_key: gw_sk,
                client_keys,
                max_request_bytes: DEFAULT_MAX_REQUEST_BYTES,
                max_clock_skew_secs: DEFAULT_MAX_CLOCK_SKEW_SECS,
                io_timeout,
                attestation_ttl_secs: DEFAULT_ATTESTATION_TTL_SECS,
                max_seen_nonces: DEFAULT_MAX_SEEN_NONCES,
            },
            Arc::new(NativeBcbClient::new("https://psp.internal")),
            Arc::new(NativeCertificateRegistry::default()),
        )
        .unwrap(),
    );

    (server, node_sk, gateway_keys)
}

#[cfg(unix)]
#[tokio::test]
async fn unix_listener_enforces_0600_rejects_symlink_and_checks_peercred() {
    use arkhe_pix_bcb::GatewayAttestationsRequest;
    use arkhe_pix_gateway::{
        current_effective_uid, HardenedUnixListener, HardenedUnixListenerConfig,
    };
    use std::os::unix::fs::{symlink, PermissionsExt};

    let base = std::env::temp_dir().join(format!(
        "arkhe-pix-gw-uds-sec-{}-{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let _ = std::fs::remove_dir_all(&base);

    // 1. Permissões 0o700 no diretório pai dedicado e 0o600 no arquivo de socket.
    let sock_dir = base.join("run");
    let sock_path = sock_dir.join("gateway.sock");
    let my_uid = current_effective_uid();
    let listener = HardenedUnixListener::bind(
        &sock_path,
        HardenedUnixListenerConfig {
            allowed_peer_uids: vec![my_uid],
            max_concurrent_connections: 8,
            read_timeout: Duration::from_secs(2),
            write_timeout: Duration::from_secs(2),
            ..HardenedUnixListenerConfig::default()
        },
    )
    .expect("vincular HardenedUnixListener em diretório dedicado");

    let dir_mode = std::fs::symlink_metadata(&sock_dir)
        .expect("ler metadados do diretório do socket")
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(
        dir_mode, 0o700,
        "diretório pai do socket deve impor permissão estrita 0o700"
    );

    let sock_mode = std::fs::symlink_metadata(&sock_path)
        .expect("ler metadados do socket")
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(
        sock_mode, 0o600,
        "socket Unix do gateway deve impor permissão estrita 0o600"
    );

    // 2. Cliente autorizado via SO_PEERCRED é atendido normalmente por serve_unix e
    //    cabeçalho duplicado continua rejeitado com HTTP 400 via HttparseStrictCodec.
    let (server, node_sk, gateway_keys) =
        build_minimal_uds_gateway_and_keys(Duration::from_secs(2));
    let server_task = tokio::spawn(async move { server.serve_unix(listener, Some(2)).await });

    let sock_for_client = sock_path.clone();
    let node_sk_clone = node_sk.clone();
    let gw_keys_clone = gateway_keys.clone();
    let auth_resp = tokio::task::spawn_blocking(move || {
        let client = GatewayHttpClient::new(GatewayClientConfig {
            endpoint: GatewayEndpoint::UnixSocket(sock_for_client),
            host_header: "pix-gateway.internal".into(),
            connect_timeout: Duration::from_secs(2),
            io_timeout: Duration::from_secs(2),
            max_response_bytes: DEFAULT_MAX_RESPONSE_BYTES,
            max_clock_skew_secs: DEFAULT_MAX_CLOCK_SKEW_SECS,
            client_auth: GatewayClientAuth::new("uds-node", node_sk_clone).unwrap(),
            gateway_keys: gw_keys_clone,
        })
        .unwrap();
        client.get_attestations(&GatewayAttestationsRequest {
            environment: Environment::Pix,
        })
    })
    .await
    .unwrap()
    .expect("peer com UID autorizado deve receber resposta assinada");
    assert!(auth_resp.attestations.is_empty());

    let sock_for_bad_req = sock_path.clone();
    let bad_resp = tokio::task::spawn_blocking(move || {
        let mut raw_client = std::os::unix::net::UnixStream::connect(&sock_for_bad_req).unwrap();
        raw_client
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        raw_client
            .set_write_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        raw_client
            .write_all(
                b"POST /v1/attestations HTTP/1.1\r\n\
                  Host: pix-gateway.internal\r\n\
                  Content-Length: 21\r\n\
                  Content-Length: 21\r\n\
                  \r\n\
                  {\"environment\":\"Pix\"}",
            )
            .unwrap();
        raw_client.flush().unwrap();
        let mut resp = Vec::new();
        raw_client.read_to_end(&mut resp).unwrap();
        String::from_utf8(resp).unwrap()
    })
    .await
    .unwrap();
    assert!(
        bad_resp.starts_with("HTTP/1.1 400 Bad Request\r\n"),
        "HttparseStrictCodec deve rejeitar cabeçalho duplicado em UDS, obtido: {bad_resp}"
    );

    server_task
        .await
        .unwrap()
        .expect("serve_unix deve encerrar limpo após max_requests=2");

    // 3. Rejeição anti-symlink, arquivo regular não-socket e lista vazia de UIDs.
    assert!(
        HardenedUnixListener::bind(
            sock_dir.join("empty-uids.sock"),
            HardenedUnixListenerConfig {
                allowed_peer_uids: vec![],
                ..HardenedUnixListenerConfig::default()
            }
        )
        .is_err(),
        "allowed_peer_uids vazio deve falhar fechado"
    );

    let regular_file = sock_dir.join("regular-file.sock");
    std::fs::write(&regular_file, b"regular-file").unwrap();
    assert!(
        HardenedUnixListener::bind(&regular_file, HardenedUnixListenerConfig::default()).is_err(),
        "arquivo regular no caminho do socket deve ser rejeitado fail-closed"
    );
    assert_eq!(
        std::fs::read(&regular_file).unwrap(),
        b"regular-file",
        "arquivo regular existente não pode ser removido"
    );

    let target_file = base.join("target-victim.txt");
    std::fs::write(&target_file, b"untouched").unwrap();
    let symlink_to_file = sock_dir.join("symlink-file.sock");
    symlink(&target_file, &symlink_to_file).unwrap();
    let err = HardenedUnixListener::bind(&symlink_to_file, HardenedUnixListenerConfig::default())
        .err()
        .expect("bind sobre symlink para arquivo deve falhar fechado");
    assert!(
        err.to_string().contains("symlink"),
        "esperado diagnóstico anti-symlink, obtido: {err}"
    );
    assert_eq!(
        std::fs::read(&target_file).unwrap(),
        b"untouched",
        "alvo do symlink não pode ser alterado"
    );

    let dangling_symlink = sock_dir.join("dangling.sock");
    symlink(base.join("does-not-exist"), &dangling_symlink).unwrap();
    assert!(
        HardenedUnixListener::bind(&dangling_symlink, HardenedUnixListenerConfig::default())
            .is_err(),
        "bind sobre symlink pendente deve falhar fechado"
    );

    let symlink_dir = base.join("dir-symlink");
    symlink(&sock_dir, &symlink_dir).unwrap();
    assert!(
        HardenedUnixListener::bind(
            symlink_dir.join("nested.sock"),
            HardenedUnixListenerConfig::default()
        )
        .is_err(),
        "bind com diretório pai symlink deve falhar fechado"
    );

    // 4. SO_PEERCRED rejeita fail-closed peer com UID fora de allowed_peer_uids.
    let unauthorized_uid = if my_uid == u32::MAX {
        my_uid - 1
    } else {
        my_uid + 1
    };
    let unauth_sock = sock_dir.join("unauth.sock");
    let unauth_listener = HardenedUnixListener::bind(
        &unauth_sock,
        HardenedUnixListenerConfig {
            allowed_peer_uids: vec![unauthorized_uid],
            max_concurrent_connections: 4,
            read_timeout: Duration::from_millis(500),
            write_timeout: Duration::from_millis(500),
            ..HardenedUnixListenerConfig::default()
        },
    )
    .expect("vincular listener com UID distinto");

    let (unauth_server, node_sk2, gw_keys2) =
        build_minimal_uds_gateway_and_keys(Duration::from_secs(2));
    let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel::<()>();
    let unauth_task = tokio::spawn(async move {
        unauth_server
            .serve_unix_with_shutdown(
                unauth_listener,
                async move {
                    let _ = shutdown_rx.await;
                },
                None,
            )
            .await
    });

    let unauth_sock_for_client = unauth_sock.clone();
    let unauth_err = tokio::task::spawn_blocking(move || {
        let client = GatewayHttpClient::new(GatewayClientConfig {
            endpoint: GatewayEndpoint::UnixSocket(unauth_sock_for_client),
            host_header: "pix-gateway.internal".into(),
            connect_timeout: Duration::from_secs(2),
            io_timeout: Duration::from_secs(2),
            max_response_bytes: DEFAULT_MAX_RESPONSE_BYTES,
            max_clock_skew_secs: DEFAULT_MAX_CLOCK_SKEW_SECS,
            client_auth: GatewayClientAuth::new("uds-node", node_sk2).unwrap(),
            gateway_keys: gw_keys2,
        })
        .unwrap();
        client.get_attestations(&GatewayAttestationsRequest {
            environment: Environment::Pix,
        })
    })
    .await
    .unwrap()
    .expect_err("peer com UID não autorizado deve ser rejeitado via SO_PEERCRED");

    assert!(
        matches!(
            unauth_err,
            BcbError::InvalidGatewayResponse(_) | BcbError::GatewayTransport(_)
        ),
        "esperada rejeição imediata por encerramento de socket via SO_PEERCRED, obtido: {unauth_err:?}"
    );

    let _ = shutdown_tx.send(());
    unauth_task
        .await
        .unwrap()
        .expect("serve_unix_with_shutdown deve encerrar limpo");
    let _ = std::fs::remove_dir_all(&base);
}

#[cfg(unix)]
#[tokio::test]
async fn unix_listener_concurrent_burst_without_head_of_line_starvation() {
    use arkhe_pix_bcb::GatewayAttestationsRequest;
    use arkhe_pix_gateway::{
        current_effective_uid, HardenedUnixListener, HardenedUnixListenerConfig,
    };
    use std::os::unix::net::UnixStream as StdUnixStream;
    use std::time::Instant;

    let base = std::env::temp_dir().join(format!(
        "arkhe-pix-gw-uds-burst-{}-{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let _ = std::fs::remove_dir_all(&base);
    let sock_path = base.join("burst.sock");
    let my_uid = current_effective_uid();

    // 1. Sem head-of-line blocking: 2 clientes lentos travam por 1500ms, mas uma rajada de
    //    6 clientes legítimos concorrentes conclui muito antes do read_timeout dos lentos.
    let slow_read_timeout = Duration::from_millis(1500);
    let listener = HardenedUnixListener::bind(
        &sock_path,
        HardenedUnixListenerConfig {
            allowed_peer_uids: vec![my_uid],
            max_concurrent_connections: 12,
            read_timeout: slow_read_timeout,
            write_timeout: Duration::from_secs(2),
            ..HardenedUnixListenerConfig::default()
        },
    )
    .expect("vincular HardenedUnixListener para rajada concorrente");

    let (server, node_sk, gateway_keys) = build_minimal_uds_gateway_and_keys(slow_read_timeout);
    let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel::<()>();
    let server_task = tokio::spawn(async move {
        server
            .serve_unix_with_shutdown(
                listener,
                async move {
                    let _ = shutdown_rx.await;
                },
                None,
            )
            .await
    });

    // Conecta 2 clientes lentos que enviam apenas cabeçalho parcial e seguram a conexão aberta.
    let mut stalled_clients = Vec::new();
    for _ in 0..2 {
        let mut s = StdUnixStream::connect(&sock_path).expect("conectar cliente lento");
        s.write_all(b"POST /v1/attestations HTTP/1.1\r\n")
            .expect("escrever cabeçalho parcial");
        s.flush().unwrap();
        stalled_clients.push(s);
    }
    tokio::time::sleep(Duration::from_millis(30)).await;

    // Dispara rajada concorrente de 6 clientes legítimos enquanto os 2 lentos ainda bloqueiam.
    let shared_client = Arc::new(
        GatewayHttpClient::new(GatewayClientConfig {
            endpoint: GatewayEndpoint::UnixSocket(sock_path.clone()),
            host_header: "pix-gateway.internal".into(),
            connect_timeout: Duration::from_secs(2),
            io_timeout: Duration::from_secs(2),
            max_response_bytes: DEFAULT_MAX_RESPONSE_BYTES,
            max_clock_skew_secs: DEFAULT_MAX_CLOCK_SKEW_SECS,
            client_auth: GatewayClientAuth::new("uds-node", node_sk).unwrap(),
            gateway_keys,
        })
        .unwrap(),
    );
    let burst_start = Instant::now();
    let mut burst_handles = Vec::new();
    for _ in 0..6 {
        let client = Arc::clone(&shared_client);
        burst_handles.push(tokio::task::spawn_blocking(move || {
            client.get_attestations(&GatewayAttestationsRequest {
                environment: Environment::Pix,
            })
        }));
    }

    for handle in burst_handles {
        let resp = handle
            .await
            .unwrap()
            .expect("cliente legítimo na rajada concorrente deve ser atendido sem starvation");
        assert!(resp.attestations.is_empty());
    }
    let burst_elapsed = burst_start.elapsed();
    assert!(
        burst_elapsed < Duration::from_millis(1000),
        "rajada concorrente sofreu head-of-line blocking pelos clientes lentos: {burst_elapsed:?} >= 1s (slow_read_timeout={slow_read_timeout:?})"
    );

    drop(stalled_clients);
    let _ = shutdown_tx.send(());
    server_task
        .await
        .unwrap()
        .expect("encerrar servidor de rajada concorrente");

    // 2. Semáforo de concorrência limitada (max_concurrent_connections = 1) rejeita excedente
    //    fail-closed enquanto o único permit está ocupado e recupera após read_timeout.
    let cap_sock = base.join("semaphore.sock");
    let cap_listener = HardenedUnixListener::bind(
        &cap_sock,
        HardenedUnixListenerConfig {
            allowed_peer_uids: vec![my_uid],
            max_concurrent_connections: 1,
            read_timeout: Duration::from_millis(150),
            write_timeout: Duration::from_secs(1),
            ..HardenedUnixListenerConfig::default()
        },
    )
    .expect("vincular listener com semáforo=1");

    let (cap_server, cap_sk, cap_gk) =
        build_minimal_uds_gateway_and_keys(Duration::from_millis(150));
    let (cap_tx, cap_rx) = tokio::sync::oneshot::channel::<()>();
    let cap_task = tokio::spawn(async move {
        cap_server
            .serve_unix_with_shutdown(
                cap_listener,
                async move {
                    let _ = cap_rx.await;
                },
                None,
            )
            .await
    });

    let mut holder = StdUnixStream::connect(&cap_sock).expect("ocupar único permit do semáforo");
    holder
        .write_all(b"POST /v1/attestations HTTP/1.1\r\n")
        .unwrap();
    holder.flush().unwrap();
    tokio::time::sleep(Duration::from_millis(30)).await;

    let cap_sock_overflow = cap_sock.clone();
    let cap_sk_overflow = cap_sk.clone();
    let cap_gk_overflow = cap_gk.clone();
    let overflow_err = tokio::task::spawn_blocking(move || {
        let client = GatewayHttpClient::new(GatewayClientConfig {
            endpoint: GatewayEndpoint::UnixSocket(cap_sock_overflow),
            host_header: "pix-gateway.internal".into(),
            connect_timeout: Duration::from_secs(1),
            io_timeout: Duration::from_secs(1),
            max_response_bytes: DEFAULT_MAX_RESPONSE_BYTES,
            max_clock_skew_secs: DEFAULT_MAX_CLOCK_SKEW_SECS,
            client_auth: GatewayClientAuth::new("uds-node", cap_sk_overflow).unwrap(),
            gateway_keys: cap_gk_overflow,
        })
        .unwrap();
        client.get_attestations(&GatewayAttestationsRequest {
            environment: Environment::Pix,
        })
    })
    .await
    .unwrap()
    .expect_err("conexão excedente acima de max_concurrent_connections deve falhar fechado");
    assert!(
        matches!(
            overflow_err,
            BcbError::InvalidGatewayResponse(_) | BcbError::GatewayTransport(_)
        ),
        "esperada rejeição fail-closed por saturação do semáforo, obtido: {overflow_err:?}"
    );

    // Aguarda despejo do cliente lento por read_timeout (150ms) e confirma recuperação.
    tokio::time::sleep(Duration::from_millis(250)).await;
    drop(holder);

    let cap_sock_recover = cap_sock.clone();
    let recover_resp = tokio::task::spawn_blocking(move || {
        let client = GatewayHttpClient::new(GatewayClientConfig {
            endpoint: GatewayEndpoint::UnixSocket(cap_sock_recover),
            host_header: "pix-gateway.internal".into(),
            connect_timeout: Duration::from_secs(1),
            io_timeout: Duration::from_secs(1),
            max_response_bytes: DEFAULT_MAX_RESPONSE_BYTES,
            max_clock_skew_secs: DEFAULT_MAX_CLOCK_SKEW_SECS,
            client_auth: GatewayClientAuth::new("uds-node", cap_sk).unwrap(),
            gateway_keys: cap_gk,
        })
        .unwrap();
        client.get_attestations(&GatewayAttestationsRequest {
            environment: Environment::Pix,
        })
    })
    .await
    .unwrap()
    .expect("após liberação do semáforo por timeout, cliente legítimo deve suceder");
    assert!(recover_resp.attestations.is_empty());

    let _ = cap_tx.send(());
    cap_task
        .await
        .unwrap()
        .expect("encerrar servidor de semáforo");
    let _ = std::fs::remove_dir_all(&base);
}
