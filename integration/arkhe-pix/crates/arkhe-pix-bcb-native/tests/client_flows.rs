use arkhe_pix_bcb_native::certificates::{
    Environment, NativeCertificateError as CertificateError,
    NativeCertificateRegistry as CertificateRegistry, Purpose, Registration,
};
use arkhe_pix_bcb_native::psp::{
    CobCalendario, CobDevedor, CobInfoAdicional, CobRequest, CobStatus, CobValor, PspHttpRequest,
    PspHttpResponse, PspTransport, TransportError,
};
use arkhe_pix_bcb_native::signer::{
    KmsMessageSigner, KmsSigningBackend, MessageSigner, SignerError, SigningAlgorithm,
};
use arkhe_pix_bcb_native::{NativeBcbClient as BcbClient, NativeBcbError as BcbError};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

fn reg(cert_fp: [u8; 32], pubkey_fp: [u8; 32], purpose: Purpose) -> Registration {
    Registration {
        certificate_sha256: cert_fp,
        public_key_sha256: pubkey_fp,
        purpose,
        environment: Environment::Pix,
        valid_from: 1_000,
        valid_until: 5_000,
        chain_checked: true,
        revocation_good_until: Some(3_000),
        revoked: false,
    }
}

struct MockSigner {
    calls: AtomicUsize,
}

impl MockSigner {
    fn new() -> Self {
        Self {
            calls: AtomicUsize::new(0),
        }
    }

    fn call_count(&self) -> usize {
        self.calls.load(Ordering::SeqCst)
    }
}

impl MessageSigner for MockSigner {
    fn algorithm(&self) -> SigningAlgorithm {
        SigningAlgorithm::EcdsaP256Sha256
    }

    fn sign(&self, certificate_sha256: &[u8; 32], payload: &[u8]) -> Result<Vec<u8>, SignerError> {
        if payload.is_empty() {
            return Err(SignerError::EmptyPayload);
        }
        self.calls.fetch_add(1, Ordering::SeqCst);
        let mut sig = Vec::with_capacity(32 + payload.len());
        sig.extend_from_slice(certificate_sha256);
        sig.extend_from_slice(payload);
        Ok(sig)
    }
}

struct MockKmsBackend {
    last_key_id: Mutex<Option<String>>,
}

impl KmsSigningBackend for MockKmsBackend {
    fn sign_with_key_id(
        &self,
        key_id: &str,
        _algorithm: SigningAlgorithm,
        payload: &[u8],
    ) -> Result<Vec<u8>, SignerError> {
        *self.last_key_id.lock().unwrap() = Some(key_id.to_string());
        Ok([b"kms-sig:".as_slice(), payload].concat())
    }
}

struct MockTransport {
    requests: Mutex<Vec<PspHttpRequest>>,
    response: Mutex<Result<PspHttpResponse, TransportError>>,
}

impl MockTransport {
    fn returning(response: Result<PspHttpResponse, TransportError>) -> Self {
        Self {
            requests: Mutex::new(Vec::new()),
            response: Mutex::new(response),
        }
    }

    fn captured_requests(&self) -> Vec<PspHttpRequest> {
        self.requests.lock().unwrap().clone()
    }
}

impl PspTransport for MockTransport {
    fn send(&self, request: &PspHttpRequest) -> Result<PspHttpResponse, TransportError> {
        self.requests.lock().unwrap().push(request.clone());
        self.response.lock().unwrap().clone()
    }
}

fn sample_cob_request() -> CobRequest {
    CobRequest {
        txid: None,
        calendario: CobCalendario { expiracao: 3600 },
        devedor: Some(CobDevedor {
            nome: "Maria Silva".into(),
            cpf: Some("12345678901".into()),
            cnpj: None,
        }),
        valor: CobValor::from_cents(12_500).unwrap(),
        chave: "7d9f0335-8dcc-4054-9bf9-0dbd61d36906".into(),
        solicitacao_pagador: Some("Pedido #42".into()),
        info_adicionais: Some(vec![CobInfoAdicional {
            nome: "Pedido".into(),
            valor: "42".into(),
        }]),
    }
}

fn sample_cob_response_json() -> Vec<u8> {
    serde_json::json!({
        "calendario": {
            "criacao": "2026-10-24T15:00:00Z",
            "expiracao": 3600
        },
        "txid": "7978c0c97ea847e78e8849634473c1f1",
        "revisao": 0,
        "loc": {
            "id": 789,
            "location": "pix.example.com/qr/v2/9d36b84fc70b478fb95c12729b90ca25",
            "tipoCob": "cob"
        },
        "location": "pix.example.com/qr/v2/9d36b84fc70b478fb95c12729b90ca25",
        "status": "ATIVA",
        "valor": {
            "original": "125.00"
        },
        "chave": "7d9f0335-8dcc-4054-9bf9-0dbd61d36906",
        "pixCopiaECola": "00020101021226770014br.gov.bcb.pix"
    })
    .to_string()
    .into_bytes()
}

#[test]
fn sign_message_succeeds_for_certpia_and_rejects_certpic_before_reaching_signer() {
    let certpic_fp = [0x11; 32];
    let certpia_fp = [0x22; 32];
    let registry = CertificateRegistry::new(vec![
        reg(certpic_fp, [0xA1; 32], Purpose::CertpicChannel),
        reg(certpia_fp, [0xB2; 32], Purpose::CertpiaMessage),
    ])
    .unwrap();

    let signer = Arc::new(MockSigner::new());
    let client = BcbClient::new("https://psp.example.com/pix/v2").with_signer(signer.clone());

    // CERTPIC must fail closed with WrongPurpose before reaching the signer.
    let err = client
        .sign_message(&registry, &certpic_fp, Environment::Pix, 2_000, b"payload")
        .unwrap_err();
    assert!(matches!(
        err,
        BcbError::Certificate(CertificateError::WrongPurpose)
    ));
    assert_eq!(signer.call_count(), 0);

    // Non-Pix environment must fail closed before reaching the signer.
    for env in [Environment::Spb, Environment::Mes] {
        let err = client
            .sign_message(&registry, &certpia_fp, env, 2_000, b"payload")
            .unwrap_err();
        assert!(matches!(
            err,
            BcbError::Certificate(CertificateError::WrongEnvironment)
        ));
    }
    assert_eq!(signer.call_count(), 0);

    // Stale revocation window must fail closed before reaching the signer.
    let err = client
        .sign_message(&registry, &certpia_fp, Environment::Pix, 3_000, b"payload")
        .unwrap_err();
    assert!(matches!(
        err,
        BcbError::Certificate(CertificateError::TrustNotChecked)
    ));
    assert_eq!(signer.call_count(), 0);

    // Authorized CERTPIA succeeds.
    let signed = client
        .sign_message(
            &registry,
            &certpia_fp,
            Environment::Pix,
            2_000,
            b"<pacs.008/>",
        )
        .unwrap();
    assert_eq!(signed.certificate_sha256, certpia_fp);
    assert_eq!(signed.algorithm, SigningAlgorithm::EcdsaP256Sha256);
    assert_eq!(signer.call_count(), 1);
}

#[test]
fn kms_message_signer_routes_bound_certpia_key_and_rejects_unknown() {
    let certpia_fp = [0x33; 32];
    let unbound_fp = [0x44; 32];
    let registry = CertificateRegistry::new(vec![
        reg(certpia_fp, [0xC1; 32], Purpose::CertpiaMessage),
        reg(unbound_fp, [0xC2; 32], Purpose::CertpiaMessage),
    ])
    .unwrap();

    let backend = Arc::new(MockKmsBackend {
        last_key_id: Mutex::new(None),
    });
    let kms_signer = Arc::new(
        KmsMessageSigner::new(SigningAlgorithm::RsaPkcs1v15Sha256, backend.clone()).bind_key(
            certpia_fp,
            "arn:aws:kms:sa-east-1:123456789012:key/pix-certpia",
        ),
    );
    let client = BcbClient::new("https://psp.example.com/pix/v2").with_signer(kms_signer);

    let signed = client
        .sign_message(&registry, &certpia_fp, Environment::Pix, 2_000, b"spi-msg")
        .unwrap();
    assert_eq!(signed.signature, b"kms-sig:spi-msg");
    assert_eq!(
        backend.last_key_id.lock().unwrap().as_deref(),
        Some("arn:aws:kms:sa-east-1:123456789012:key/pix-certpia")
    );

    let err = client
        .sign_message(&registry, &unbound_fp, Environment::Pix, 2_000, b"spi-msg")
        .unwrap_err();
    assert!(matches!(err, BcbError::Signer(SignerError::UnknownKey)));
}

#[test]
fn create_cob_sends_post_cob_with_certpic_and_parses_bcb_v2_10_0_response() {
    let certpic_fp = [0x55; 32];
    let certpia_fp = [0x66; 32];
    let registry = CertificateRegistry::new(vec![
        reg(certpic_fp, [0xD1; 32], Purpose::CertpicChannel),
        reg(certpia_fp, [0xD2; 32], Purpose::CertpiaMessage),
    ])
    .unwrap();

    let transport = Arc::new(MockTransport::returning(Ok(PspHttpResponse {
        status: 201,
        body: sample_cob_response_json(),
    })));
    let client = BcbClient::new("https://psp.example.com/pix/v2/")
        .with_transport(transport.clone())
        .with_bearer_token("oauth-token-123");

    let req = sample_cob_request();

    // CERTPIA must fail closed with WrongPurpose before reaching transport.
    let err = client
        .create_cob(&registry, &certpia_fp, Environment::Pix, 2_000, &req)
        .unwrap_err();
    assert!(matches!(
        err,
        BcbError::Certificate(CertificateError::WrongPurpose)
    ));
    assert!(transport.captured_requests().is_empty());

    // Authorized CERTPIC sends POST /cob and parses response.
    let resp = client
        .create_cob(&registry, &certpic_fp, Environment::Pix, 2_000, &req)
        .unwrap();
    assert_eq!(resp.txid, "7978c0c97ea847e78e8849634473c1f1");
    assert_eq!(resp.status, CobStatus::Ativa);
    assert_eq!(resp.valor.original, "125.00");
    assert_eq!(resp.chave, req.chave);
    assert!(resp.pix_copia_e_cola.is_some());

    let captured = transport.captured_requests();
    assert_eq!(captured.len(), 1);
    assert_eq!(captured[0].method, "POST");
    assert_eq!(captured[0].url, "https://psp.example.com/pix/v2/cob");
    assert_eq!(captured[0].channel_certificate_sha256, certpic_fp);
    assert_eq!(captured[0].bearer_token.as_deref(), Some("oauth-token-123"));
    let sent_json: serde_json::Value = serde_json::from_slice(&captured[0].body).unwrap();
    assert_eq!(sent_json["valor"]["original"], "125.00");
    assert_eq!(sent_json["calendario"]["expiracao"], 3600);
}

#[test]
fn create_cob_fails_closed_on_invalid_request_http_error_or_malformed_response() {
    let certpic_fp = [0x77; 32];
    let registry =
        CertificateRegistry::new(vec![reg(certpic_fp, [0xE1; 32], Purpose::CertpicChannel)])
            .unwrap();

    // Missing transport returns NoCredentials.
    let unconfigured = BcbClient::new("https://psp.example.com/pix/v2");
    assert!(matches!(
        unconfigured.create_cob(
            &registry,
            &certpic_fp,
            Environment::Pix,
            2_000,
            &sample_cob_request()
        ),
        Err(BcbError::NoCredentials)
    ));

    // Zero value fails validation before transport.
    let transport = Arc::new(MockTransport::returning(Ok(PspHttpResponse {
        status: 201,
        body: sample_cob_response_json(),
    })));
    let client = BcbClient::new("https://psp.example.com/pix/v2").with_transport(transport.clone());
    let mut bad_req = sample_cob_request();
    bad_req.valor = CobValor {
        original: "0.00".into(),
    };
    assert!(matches!(
        client.create_cob(&registry, &certpic_fp, Environment::Pix, 2_000, &bad_req),
        Err(BcbError::InvalidRequest(_))
    ));
    assert!(transport.captured_requests().is_empty());

    // HTTP 401 fails closed.
    let err_transport = Arc::new(MockTransport::returning(Ok(PspHttpResponse {
        status: 401,
        body: b"unauthorized".to_vec(),
    })));
    let err_client = BcbClient::new("https://psp.example.com/pix/v2").with_transport(err_transport);
    assert!(matches!(
        err_client.create_cob(
            &registry,
            &certpic_fp,
            Environment::Pix,
            2_000,
            &sample_cob_request()
        ),
        Err(BcbError::Transport(TransportError::HttpStatus {
            status: 401,
            ..
        }))
    ));

    // Malformed txid in response fails closed.
    let bad_resp_transport = Arc::new(MockTransport::returning(Ok(PspHttpResponse {
        status: 201,
        body: serde_json::json!({
            "calendario": { "criacao": "2026-10-24T15:00:00Z", "expiracao": 3600 },
            "txid": "short",
            "revisao": 0,
            "status": "ATIVA",
            "valor": { "original": "125.00" },
            "chave": "pix@example.com"
        })
        .to_string()
        .into_bytes(),
    })));
    let bad_resp_client =
        BcbClient::new("https://psp.example.com/pix/v2").with_transport(bad_resp_transport);
    assert!(matches!(
        bad_resp_client.create_cob(
            &registry,
            &certpic_fp,
            Environment::Pix,
            2_000,
            &sample_cob_request()
        ),
        Err(BcbError::InvalidResponse(_))
    ));
}
