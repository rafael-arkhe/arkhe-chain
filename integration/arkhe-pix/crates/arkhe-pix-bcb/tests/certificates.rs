use arkhe_pix_bcb::certificates::*;
use arkhe_pix_bcb::{
    BcbClient, BcbError, CobCalendario, CobCalendarioResponse, CobDevedor, CobRequest, CobResponse,
    CobStatus, CobValor, GatewayCobRequest, PixGatewayClient, SignMessageRequest,
    SignedMessageResponse,
};
use ed25519_dalek::SigningKey;
use std::cell::Cell;

fn broker_signing_key(seed: u8) -> SigningKey {
    SigningKey::from_bytes(&[seed; 32])
}

fn default_broker_keys() -> (SigningKey, TrustBrokerKeySet) {
    let sk = broker_signing_key(7);
    let key = TrustBrokerKey::new("broker-v1", sk.verifying_key(), 50, 500).unwrap();
    let keys = TrustBrokerKeySet::new(vec![key]).unwrap();
    (sk, keys)
}

fn registration(purpose: Purpose) -> Registration {
    Registration {
        certificate_sha256: [1; 32],
        public_key_sha256: [2; 32],
        purpose,
        environment: Environment::Pix,
        valid_from: 100,
        valid_until: 300,
        chain_checked: true,
        revocation_good_until: Some(250),
        revoked: false,
    }
}

fn attest(entry: Registration, sk: &SigningKey) -> TrustAttestation {
    TrustAttestation::sign(entry, "broker-v1", 100, 350, sk).unwrap()
}

struct MockGateway {
    sign_calls: Cell<usize>,
    cob_calls: Cell<usize>,
    fail_with_timeout: bool,
    tamper_sign_fingerprint: bool,
}

impl MockGateway {
    fn ok() -> Self {
        Self {
            sign_calls: Cell::new(0),
            cob_calls: Cell::new(0),
            fail_with_timeout: false,
            tamper_sign_fingerprint: false,
        }
    }
}

impl PixGatewayClient for MockGateway {
    fn sign_message(
        &self,
        request: &SignMessageRequest,
    ) -> Result<SignedMessageResponse, BcbError> {
        self.sign_calls.set(self.sign_calls.get() + 1);
        if self.fail_with_timeout {
            return Err(BcbError::GatewayTimeout);
        }
        let fingerprint = if self.tamper_sign_fingerprint {
            hex::encode([0xaa; 32])
        } else {
            request.certificate_sha256.clone()
        };
        Ok(SignedMessageResponse {
            certificate_sha256: fingerprint,
            algorithm: "RS256".into(),
            signature_b64: "c2lnbmF0dXJlLWZyb20taHNt".into(),
            signed_at: 200,
        })
    }

    fn create_cob(&self, request: &GatewayCobRequest) -> Result<CobResponse, BcbError> {
        self.cob_calls.set(self.cob_calls.get() + 1);
        if self.fail_with_timeout {
            return Err(BcbError::GatewayTimeout);
        }
        Ok(CobResponse {
            txid: request
                .cob
                .txid
                .clone()
                .unwrap_or_else(|| "a1b2c3d4e5f6g7h8i9j0k1l2m3n4o5".into()),
            revisao: 0,
            status: CobStatus::Ativa,
            calendario: CobCalendarioResponse {
                criacao: "2026-10-24T12:00:00Z".into(),
                expiracao: request.cob.calendario.expiracao,
            },
            valor: request.cob.valor.clone(),
            chave: request.cob.chave.clone(),
            location: Some("pix.psp.example/qr/v2/9d36b84fc70b478fb95c12729b90ca25".into()),
            pix_copia_e_cola: Some("00020126580014br.gov.bcb.pix".into()),
            solicitacao_pagador: request.cob.solicitacao_pagador.clone(),
        })
    }
}

#[test]
fn certpic_cannot_sign_and_certpia_cannot_authenticate_a_channel() {
    let (sk, broker_keys) = default_broker_keys();
    for (purpose, wrong) in [
        (Purpose::CertpicChannel, Purpose::CertpiaMessage),
        (Purpose::CertpiaMessage, Purpose::CertpicChannel),
    ] {
        let registry =
            CertificateRegistry::new(vec![attest(registration(purpose), &sk)], &broker_keys, 200)
                .unwrap();
        assert_eq!(
            registry.authorize(&[1; 32], purpose, Environment::Pix, 200),
            Ok(())
        );
        assert_eq!(
            registry.authorize(&[1; 32], wrong, Environment::Pix, 200),
            Err(CertificateError::WrongPurpose)
        );
        for environment in [Environment::Spb, Environment::Mes] {
            assert_eq!(
                registry.authorize(&[1; 32], purpose, environment, 200),
                Err(CertificateError::WrongEnvironment)
            );
        }
    }
}

#[test]
fn unknown_revoked_expired_and_unchecked_certificates_fail_closed() {
    let (sk, broker_keys) = default_broker_keys();
    let valid = registration(Purpose::CertpicChannel);
    let registry =
        CertificateRegistry::new(vec![attest(valid.clone(), &sk)], &broker_keys, 150).unwrap();
    assert_eq!(
        registry.authorize(&[9; 32], valid.purpose, Environment::Pix, 200),
        Err(CertificateError::UnknownCertificate)
    );
    for now in [99, 300] {
        assert_eq!(
            registry.authorize(&[1; 32], valid.purpose, Environment::Pix, now),
            Err(if now < 100 {
                CertificateError::AttestationExpired
            } else {
                CertificateError::InactiveCertificate
            })
        );
    }
    let mut not_yet_valid = valid.clone();
    not_yet_valid.valid_from = 120;
    let not_yet_valid_registry =
        CertificateRegistry::new(vec![attest(not_yet_valid, &sk)], &broker_keys, 110).unwrap();
    assert_eq!(
        not_yet_valid_registry.authorize(&[1; 32], valid.purpose, Environment::Pix, 110),
        Err(CertificateError::InactiveCertificate)
    );

    let mut revoked = valid.clone();
    revoked.revoked = true;
    assert_eq!(
        CertificateRegistry::new(vec![attest(revoked, &sk)], &broker_keys, 150)
            .unwrap()
            .authorize(&[1; 32], valid.purpose, Environment::Pix, 200),
        Err(CertificateError::InactiveCertificate)
    );
    for entry in [
        Registration {
            chain_checked: false,
            ..valid.clone()
        },
        Registration {
            revocation_good_until: None,
            ..valid.clone()
        },
        Registration {
            revocation_good_until: Some(200),
            ..valid.clone()
        },
    ] {
        assert_eq!(
            CertificateRegistry::new(vec![attest(entry, &sk)], &broker_keys, 150)
                .unwrap()
                .authorize(&[1; 32], valid.purpose, Environment::Pix, 200),
            Err(CertificateError::TrustNotChecked)
        );
    }
}

#[test]
fn reusing_certificate_or_key_across_purposes_is_rejected() {
    let (sk, broker_keys) = default_broker_keys();
    let channel = registration(Purpose::CertpicChannel);
    let mut message = registration(Purpose::CertpiaMessage);
    message.certificate_sha256 = [3; 32];
    assert!(matches!(
        CertificateRegistry::new(
            vec![attest(channel.clone(), &sk), attest(message, &sk)],
            &broker_keys,
            200,
        ),
        Err(CertificateError::ReusedCredential)
    ));
    assert!(matches!(
        CertificateRegistry::new(
            vec![attest(channel.clone(), &sk), attest(channel, &sk)],
            &broker_keys,
            200,
        ),
        Err(CertificateError::ReusedCredential)
    ));
}

#[test]
fn signing_entry_point_rejects_certpic_and_delegates_certpia_to_gateway() {
    let (sk, broker_keys) = default_broker_keys();
    let client = BcbClient::new("https://psp.internal", MockGateway::ok());

    let channel = CertificateRegistry::new(
        vec![attest(registration(Purpose::CertpicChannel), &sk)],
        &broker_keys,
        200,
    )
    .unwrap();
    assert!(matches!(
        client.prepare_message_signing(&channel, &[1; 32], Environment::Pix, 200, b"pacs.008"),
        Err(BcbError::Certificate(CertificateError::WrongPurpose))
    ));
    assert_eq!(client.gateway().sign_calls.get(), 0);

    let message = CertificateRegistry::new(
        vec![attest(registration(Purpose::CertpiaMessage), &sk)],
        &broker_keys,
        200,
    )
    .unwrap();
    let signed = client
        .prepare_message_signing(&message, &[1; 32], Environment::Pix, 200, b"pacs.008")
        .unwrap();
    assert_eq!(client.gateway().sign_calls.get(), 1);
    assert_eq!(signed.certificate_sha256, hex::encode([1; 32]));
    assert_eq!(signed.algorithm, "RS256");
    assert!(!signed.signature_b64.is_empty());
}

#[test]
fn registry_rejects_tampered_unknown_key_and_expired_attestations() {
    let (sk, broker_keys) = default_broker_keys();
    let entry = registration(Purpose::CertpiaMessage);

    // Tampered registration after signing fails closed.
    let mut tampered = attest(entry.clone(), &sk);
    tampered.payload.registration.chain_checked = false;
    assert!(matches!(
        CertificateRegistry::new(vec![tampered], &broker_keys, 200),
        Err(CertificateError::InvalidAttestationSignature)
    ));

    // Empty / unsigned attestation fails closed.
    let mut unsigned = attest(entry.clone(), &sk);
    unsigned.signature.clear();
    assert!(matches!(
        CertificateRegistry::new(vec![unsigned], &broker_keys, 200),
        Err(CertificateError::InvalidAttestationSignature)
    ));

    // Unpinned key ID fails closed.
    let rogue_sk = broker_signing_key(99);
    let unknown_key_att =
        TrustAttestation::sign(entry.clone(), "rogue-broker", 100, 350, &rogue_sk).unwrap();
    assert!(matches!(
        CertificateRegistry::new(vec![unknown_key_att], &broker_keys, 200),
        Err(CertificateError::UnknownBrokerKey)
    ));

    // Claiming pinned key ID but signing with unpinned key fails closed.
    let forged_att =
        TrustAttestation::sign(entry.clone(), "broker-v1", 100, 350, &rogue_sk).unwrap();
    assert!(matches!(
        CertificateRegistry::new(vec![forged_att], &broker_keys, 200),
        Err(CertificateError::InvalidAttestationSignature)
    ));

    // Expired attestation fails closed at ingestion.
    let expired_att = TrustAttestation::sign(entry.clone(), "broker-v1", 100, 180, &sk).unwrap();
    assert!(matches!(
        CertificateRegistry::new(vec![expired_att], &broker_keys, 200),
        Err(CertificateError::AttestationExpired)
    ));

    // Attestation that expires after ingestion fails closed on authorize.
    let short_att = TrustAttestation::sign(entry.clone(), "broker-v1", 100, 210, &sk).unwrap();
    let registry = CertificateRegistry::new(vec![short_att], &broker_keys, 150).unwrap();
    assert_eq!(
        registry.authorize(&[1; 32], Purpose::CertpiaMessage, Environment::Pix, 210),
        Err(CertificateError::AttestationExpired)
    );

    // Expired broker key fails closed.
    let expired_broker_att = TrustAttestation::sign(entry, "broker-v1", 100, 600, &sk).unwrap();
    assert!(matches!(
        CertificateRegistry::new(vec![expired_broker_att], &broker_keys, 500),
        Err(CertificateError::BrokerKeyExpired)
    ));
}

#[test]
fn trust_broker_key_rotation_preserves_active_credentials_across_overlap_window() {
    let sk_v1 = broker_signing_key(11);
    let sk_v2 = broker_signing_key(22);
    let keys = TrustBrokerKeySet::new(vec![
        TrustBrokerKey::new("broker-v1", sk_v1.verifying_key(), 50, 300).unwrap(),
        TrustBrokerKey::new("broker-v2", sk_v2.verifying_key(), 200, 600).unwrap(),
    ])
    .unwrap();

    // Admit CERTPIC attested by v1 at t=150.
    let certpic = registration(Purpose::CertpicChannel);
    let att_v1 = TrustAttestation::sign(certpic.clone(), "broker-v1", 100, 280, &sk_v1).unwrap();
    let mut registry = CertificateRegistry::new(vec![att_v1], &keys, 150).unwrap();

    // During overlap window [200, 300), ingest a CERTPIA credential attested by v2 without
    // dropping the active v1-attested CERTPIC credential.
    let certpia = Registration {
        certificate_sha256: [3; 32],
        public_key_sha256: [4; 32],
        purpose: Purpose::CertpiaMessage,
        ..certpic.clone()
    };
    let att_v2 = TrustAttestation::sign(certpia, "broker-v2", 210, 400, &sk_v2).unwrap();
    registry.ingest(att_v2, &keys, 220).unwrap();

    assert_eq!(
        registry.authorize(&[1; 32], Purpose::CertpicChannel, Environment::Pix, 220),
        Ok(())
    );
    assert_eq!(
        registry.authorize(&[3; 32], Purpose::CertpiaMessage, Environment::Pix, 220),
        Ok(())
    );

    // Refresh CERTPIC using v2 before v1 expires.
    let renewed_certpic = Registration {
        revocation_good_until: Some(450),
        valid_until: 500,
        ..certpic
    };
    let refreshed_att =
        TrustAttestation::sign(renewed_certpic, "broker-v2", 250, 450, &sk_v2).unwrap();
    registry.refresh(refreshed_att, &keys, 260).unwrap();
    assert_eq!(
        registry.authorize(&[1; 32], Purpose::CertpicChannel, Environment::Pix, 350),
        Ok(())
    );
}

#[test]
fn prepare_message_signing_fails_closed_on_gateway_error_or_mismatched_fingerprint() {
    let (sk, broker_keys) = default_broker_keys();
    let registry = CertificateRegistry::new(
        vec![attest(registration(Purpose::CertpiaMessage), &sk)],
        &broker_keys,
        200,
    )
    .unwrap();

    let mut failing_gw = MockGateway::ok();
    failing_gw.fail_with_timeout = true;
    let client_timeout = BcbClient::new("https://psp.internal", failing_gw);
    assert!(matches!(
        client_timeout.prepare_message_signing(
            &registry,
            &[1; 32],
            Environment::Pix,
            200,
            b"pacs.008"
        ),
        Err(BcbError::GatewayTimeout)
    ));

    let mut tampered_gw = MockGateway::ok();
    tampered_gw.tamper_sign_fingerprint = true;
    let client_tampered = BcbClient::new("https://psp.internal", tampered_gw);
    assert!(matches!(
        client_tampered.prepare_message_signing(
            &registry,
            &[1; 32],
            Environment::Pix,
            200,
            b"pacs.008"
        ),
        Err(BcbError::InvalidGatewayResponse(_))
    ));
}

#[test]
fn create_cob_enforces_certpic_purpose_and_returns_parsed_bcb_response() {
    let (sk, broker_keys) = default_broker_keys();
    let client = BcbClient::new("https://psp.internal", MockGateway::ok());

    let cob_req = CobRequest {
        txid: Some("TXID12345678901234567890123456".into()),
        calendario: CobCalendario { expiracao: 3600 },
        devedor: Some(CobDevedor {
            nome: "Empresa Exemplo LTDA".into(),
            cpf: None,
            cnpj: Some("12345678000195".into()),
        }),
        valor: CobValor::from_cents(15_050).unwrap(),
        chave: "pix@arkhe.example".into(),
        solicitacao_pagador: Some("Pagamento fatura #42".into()),
        info_adicionais: None,
    };

    // CERTPIA must be rejected locally without contacting the gateway.
    let certpia_registry = CertificateRegistry::new(
        vec![attest(registration(Purpose::CertpiaMessage), &sk)],
        &broker_keys,
        200,
    )
    .unwrap();
    assert!(matches!(
        client.create_cob(&certpia_registry, &[1; 32], Environment::Pix, 200, &cob_req),
        Err(BcbError::Certificate(CertificateError::WrongPurpose))
    ));
    assert_eq!(client.gateway().cob_calls.get(), 0);

    // CERTPIC is authorized and returns parsed CobResponse.
    let certpic_registry = CertificateRegistry::new(
        vec![attest(registration(Purpose::CertpicChannel), &sk)],
        &broker_keys,
        200,
    )
    .unwrap();
    let resp = client
        .create_cob(&certpic_registry, &[1; 32], Environment::Pix, 200, &cob_req)
        .unwrap();
    assert_eq!(client.gateway().cob_calls.get(), 1);
    assert_eq!(resp.txid, "TXID12345678901234567890123456");
    assert_eq!(resp.status, CobStatus::Ativa);
    assert_eq!(resp.valor.original, "150.50");
    assert_eq!(resp.chave, "pix@arkhe.example");
    assert!(resp.location.is_some());
    assert!(resp.pix_copia_e_cola.is_some());

    // Invalid BCB Pix API payload fails closed before calling gateway.
    let mut bad_req = cob_req;
    bad_req.txid = Some("short".into());
    assert!(matches!(
        client.create_cob(&certpic_registry, &[1; 32], Environment::Pix, 200, &bad_req),
        Err(BcbError::InvalidRequest(_))
    ));
    assert_eq!(client.gateway().cob_calls.get(), 1);
}
