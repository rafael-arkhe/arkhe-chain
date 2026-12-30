//! Contrato consumidor RFC 9457 (`application/problem+json`) e `Idempotency-Key`
//! com reconciliação persistida em `POST /v1/custody/commit` (`arkhe-custody`).
//!
//! Falha imediatamente se `ProblemDetails`, sanitização de erros internos
//! (`Kms`/`Tsa`/`Rekor`/`Bitcoin`/`Storage`) ou o replay/conflito `409` de
//! `Idempotency-Key` (sem fan-out duplicado nos trilhos KMS/TSA/Rekor/Bitcoin)
//! forem removidos.

use arkhe_chain::{
    btc_op_return, synthetic_witness_for_digest, AnchorProof, RekorInclusionWitness,
};
use arkhe_custody::bundle::{BitcoinAnchorReceipt, CustodyCommitRequest, CustodyCommitResponse};
use arkhe_custody::revocation::{RevocationCollateral, RevocationFetcher};
use arkhe_custody::service::{
    build_router, BitcoinRail, CustodyAppState, CustodyService, KmsCheckpointSigner, RekorRail,
    TsaClient,
};
use arkhe_custody::store::InMemoryCustodyStore;
use arkhe_custody::CustodyError;
use arkhe_verify_core::snapshot_checkpoint::{
    SignedSnapshotCheckpoint, SnapshotCheckpointTrust, SNAPSHOT_CHECKPOINT_VERSION,
};
use async_trait::async_trait;
use axum::body::Body;
use axum::http::{header, Request, StatusCode};
use base64::{engine::general_purpose::STANDARD, Engine as _};
use ed25519_dalek::{Signer as _, SigningKey};
use http_body_util::BodyExt;
use serde_json::Value;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use tower::ServiceExt;

const INTERNAL_SECRET_SENTINEL: &str =
    "KMS HSM panic: hsm_pin=998877 pg_password=secret_pg_pass postgres://custody_admin:TOP_SECRET_PASS@10.0.42.9:5432/prod";

struct CountingKmsSigner {
    sk: SigningKey,
    calls: Arc<AtomicUsize>,
    fail_next: Arc<AtomicBool>,
}

#[async_trait]
impl KmsCheckpointSigner for CountingKmsSigner {
    async fn sign_commitment(
        &self,
        commitment: &[u8; 32],
    ) -> Result<(String, String), CustodyError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        if self.fail_next.swap(false, Ordering::SeqCst) {
            return Err(CustodyError::Kms(INTERNAL_SECRET_SENTINEL.to_string()));
        }
        let sig = self.sk.sign(commitment);
        Ok((STANDARD.encode(sig.to_bytes()), "kms-idem-key-1".into()))
    }
}

struct StubTsaClient {
    calls: Arc<AtomicUsize>,
}

#[async_trait]
impl TsaClient for StubTsaClient {
    async fn timestamp_digest(&self, _commitment: &[u8; 32]) -> Result<Vec<u8>, CustodyError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        Ok(vec![0x30, 0x03, 0x02, 0x01, 0x01])
    }
}

struct NoopRevocationFetcher;

#[async_trait]
impl RevocationFetcher for NoopRevocationFetcher {
    async fn fetch_for_cms_token(
        &self,
        _token_der: &[u8],
    ) -> Result<RevocationCollateral, CustodyError> {
        Ok(RevocationCollateral {
            crls_der_b64: Vec::new(),
            ocsp_responses_der_b64: Vec::new(),
            captured_at_unix: 1_770_000_000,
            source_urls: Vec::new(),
        })
    }
}

struct CountingRekorRail {
    calls: Arc<AtomicUsize>,
}

#[async_trait]
impl RekorRail for CountingRekorRail {
    async fn anchor_digest(
        &self,
        commitment: &[u8; 32],
    ) -> Result<RekorInclusionWitness, CustodyError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        let mut witness = synthetic_witness_for_digest(commitment);
        witness.log_index = 42;
        Ok(witness)
    }
}

struct CountingBitcoinRail {
    calls: Arc<AtomicUsize>,
}

#[async_trait]
impl BitcoinRail for CountingBitcoinRail {
    async fn anchor_digest(
        &self,
        commitment: &[u8; 32],
    ) -> Result<BitcoinAnchorReceipt, CustodyError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        let op_return = btc_op_return(commitment);
        let proof = AnchorProof {
            raw_tx: vec![0x02, 0x00, 0x00, 0x00],
            txid: [0xab; 32],
            merkle_branch: Vec::new(),
            tx_index: 0,
            headers: vec![[0x01; 80]],
            confirmations: 3,
        };
        Ok(BitcoinAnchorReceipt {
            txid: proof.txid_display_hex(),
            op_return_hex: hex::encode(op_return),
            broadcast: true,
            proof,
        })
    }
}

fn make_signed_commit_request(snapshot_sk: &SigningKey, answer_byte: u8) -> CustodyCommitRequest {
    let mmr_root = [0xaa; 32];
    let mut checkpoint = SignedSnapshotCheckpoint {
        version: SNAPSHOT_CHECKPOINT_VERSION,
        tenant_id: "tenant-idem".into(),
        snapshot_id: "snap-idem-001".into(),
        mmr_root,
        leaf_count: 5,
        issued_at: 1_770_000_000,
        key_id: "snap-key-1".into(),
        signature_hex: String::new(),
    };
    let canonical = checkpoint.signing_bytes();
    checkpoint.signature_hex = hex::encode(snapshot_sk.sign(&canonical).to_bytes());

    CustodyCommitRequest {
        query_digest_hex: hex::encode([0x11; 32]),
        answer_digest_hex: hex::encode([answer_byte; 32]),
        evidence_ids: vec!["ev-1".into()],
        mmr_root_hex: hex::encode(mmr_root),
        snapshot_checkpoint: checkpoint,
        tenant_id: Some("tenant-idem".into()),
    }
}

fn assert_rfc9457_problem(
    content_type: Option<&str>,
    body: &Value,
    expected_status: StatusCode,
    expected_code: &str,
) {
    let ct = content_type.expect("resposta de erro deve incluir cabeçalho Content-Type");
    assert!(
        ct.to_ascii_lowercase()
            .starts_with("application/problem+json"),
        "esperado Content-Type application/problem+json, obtido: {ct}"
    );
    let obj = body
        .as_object()
        .expect("payload ProblemDetails deve ser um objeto JSON");
    assert!(
        obj.get("type")
            .and_then(Value::as_str)
            .is_some_and(|s| !s.is_empty()),
        "ProblemDetails.type ausente ou vazio: {body}"
    );
    assert!(
        obj.get("title")
            .and_then(Value::as_str)
            .is_some_and(|s| !s.is_empty()),
        "ProblemDetails.title ausente ou vazio: {body}"
    );
    assert_eq!(
        obj.get("status").and_then(Value::as_u64),
        Some(expected_status.as_u16() as u64),
        "ProblemDetails.status divergente: {body}"
    );
    assert!(
        obj.get("detail")
            .and_then(Value::as_str)
            .is_some_and(|s| !s.is_empty()),
        "ProblemDetails.detail ausente ou vazio: {body}"
    );
    assert_eq!(
        obj.get("code").and_then(Value::as_str),
        Some(expected_code),
        "ProblemDetails.code divergente: {body}"
    );
    assert!(
        !obj.contains_key("error"),
        "campo legado ErrorBody 'error' deve ser removido em favor de ProblemDetails: {body}"
    );
}

#[tokio::test]
async fn custody_commit_replays_idempotently_and_returns_rfc9457_errors() {
    // 0. Contrato OpenAPI 3.1 declara Idempotency-Key (opcional), 503 (sem 502), 409, 422 e ProblemDetails (sem ErrorBody).
    let openapi_path = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("openapi.json");
    let doc: Value = serde_json::from_slice(&std::fs::read(&openapi_path).unwrap()).unwrap();
    assert!(
        doc["components"]["schemas"]["ProblemDetails"].is_object(),
        "apps/arkhe-custody/openapi.json deve declarar ProblemDetails"
    );
    assert!(
        doc["components"]["schemas"].get("ErrorBody").is_none(),
        "schema legado ErrorBody deve ser removido de apps/arkhe-custody/openapi.json"
    );
    let commit_op = &doc["paths"]["/v1/custody/commit"]["post"];
    let idem_param = commit_op["parameters"]
        .as_array()
        .and_then(|params| {
            params.iter().find(|p| {
                p["in"] == "header"
                    && p["name"]
                        .as_str()
                        .is_some_and(|n| n.eq_ignore_ascii_case("Idempotency-Key"))
            })
        })
        .expect("POST /v1/custody/commit deve declarar parâmetro de cabeçalho Idempotency-Key");
    assert_eq!(
        idem_param["required"],
        Value::Bool(false),
        "Idempotency-Key deve ser opcional para retrocompatibilidade"
    );
    assert!(
        commit_op["responses"].get("502").is_none(),
        "POST /v1/custody/commit não deve mais declarar 502 (corrigido para 503)"
    );
    for status in ["400", "401", "409", "422", "503"] {
        assert_eq!(
            commit_op["responses"][status]["content"]["application/problem+json"]["schema"]["$ref"],
            "#/components/schemas/ProblemDetails",
            "POST /v1/custody/commit ({status}) deve usar application/problem+json -> ProblemDetails"
        );
    }

    let snapshot_sk = SigningKey::from_bytes(&[0x42; 32]);
    let snapshot_trust =
        SnapshotCheckpointTrust::single_key("snap-key-1", snapshot_sk.verifying_key().to_bytes());
    let kms_calls = Arc::new(AtomicUsize::new(0));
    let kms_fail_next = Arc::new(AtomicBool::new(true));
    let tsa_calls = Arc::new(AtomicUsize::new(0));
    let rekor_calls = Arc::new(AtomicUsize::new(0));
    let bitcoin_calls = Arc::new(AtomicUsize::new(0));

    let service = Arc::new(
        CustodyService::new(
            Arc::new(InMemoryCustodyStore::new()),
            snapshot_trust,
            Arc::new(CountingKmsSigner {
                sk: SigningKey::from_bytes(&[0x31; 32]),
                calls: Arc::clone(&kms_calls),
                fail_next: Arc::clone(&kms_fail_next),
            }),
            Arc::new(StubTsaClient {
                calls: Arc::clone(&tsa_calls),
            }),
            Vec::new(),
            Arc::new(NoopRevocationFetcher),
            Some(Arc::new(CountingRekorRail {
                calls: Arc::clone(&rekor_calls),
            })),
            Some(Arc::new(CountingBitcoinRail {
                calls: Arc::clone(&bitcoin_calls),
            })),
        )
        .with_verify_tsa_on_commit(false),
    );
    let app = build_router(Arc::new(CustodyAppState {
        service,
        bearer_token: "custody-secret-token".into(),
    }));

    let req_payload_1 = make_signed_commit_request(&snapshot_sk, 0x22);
    let req_json_1 = serde_json::to_string(&req_payload_1).unwrap();

    // 1. 401 Unauthorized -> RFC 9457 ProblemDetails
    let resp_401 = app
        .clone()
        .oneshot(
            Request::post("/v1/custody/commit")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(req_json_1.clone()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp_401.status(), StatusCode::UNAUTHORIZED);
    let ct_401 = resp_401
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);
    let body_401: Value =
        serde_json::from_slice(&resp_401.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert_rfc9457_problem(
        ct_401.as_deref(),
        &body_401,
        StatusCode::UNAUTHORIZED,
        "unauthorized",
    );

    // 2. Cabeçalho Idempotency-Key vazio/com espaços -> 400 Bad Request RFC 9457
    for bad_key in ["   ", "bad key with spaces"] {
        let resp_400 = app
            .clone()
            .oneshot(
                Request::post("/v1/custody/commit")
                    .header(header::CONTENT_TYPE, "application/json")
                    .header(header::AUTHORIZATION, "Bearer custody-secret-token")
                    .header("x-tenant-id", "tenant-idem")
                    .header("Idempotency-Key", bad_key)
                    .body(Body::from(req_json_1.clone()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp_400.status(), StatusCode::BAD_REQUEST);
        let ct_400 = resp_400
            .headers()
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned);
        let body_400: Value =
            serde_json::from_slice(&resp_400.into_body().collect().await.unwrap().to_bytes())
                .unwrap();
        assert_rfc9457_problem(
            ct_400.as_deref(),
            &body_400,
            StatusCode::BAD_REQUEST,
            "invalid_idempotency_key",
        );
    }

    // 3. 503 Service Unavailable (KMS falhando com segredo interno) -> RFC 9457 sem vazamento
    //    e SEM envenenar a persistência de idempotência para retentativa subsequente.
    let resp_503 = app
        .clone()
        .oneshot(
            Request::post("/v1/custody/commit")
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::AUTHORIZATION, "Bearer custody-secret-token")
                .header("x-tenant-id", "tenant-idem")
                .header("Idempotency-Key", "idem-custody-001")
                .body(Body::from(req_json_1.clone()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp_503.status(), StatusCode::SERVICE_UNAVAILABLE);
    let ct_503 = resp_503
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);
    let bytes_503 = resp_503.into_body().collect().await.unwrap().to_bytes();
    let raw_503 = String::from_utf8_lossy(&bytes_503);
    let body_503: Value = serde_json::from_slice(&bytes_503).unwrap();
    assert_rfc9457_problem(
        ct_503.as_deref(),
        &body_503,
        StatusCode::SERVICE_UNAVAILABLE,
        "kms_unavailable",
    );
    assert!(
        !raw_503.contains("hsm_pin")
            && !raw_503.contains("998877")
            && !raw_503.contains("secret_pg_pass")
            && !raw_503.contains("TOP_SECRET_PASS"),
        "CustodyError::Kms não pode vazar detalhes internos de KMS/HSM: {raw_503}"
    );

    // Reseta contadores após a tentativa transitória falha para medir o replay idempotente exato.
    kms_calls.store(0, Ordering::SeqCst);
    tsa_calls.store(0, Ordering::SeqCst);
    rekor_calls.store(0, Ordering::SeqCst);
    bitcoin_calls.store(0, Ordering::SeqCst);

    // 4. Primeira chamada bem-sucedida com Idempotency-Key -> 201 Created, KMS/TSA/Rekor/Bitcoin executados 1x.
    let resp_1 = app
        .clone()
        .oneshot(
            Request::post("/v1/custody/commit")
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::AUTHORIZATION, "Bearer custody-secret-token")
                .header("x-tenant-id", "tenant-idem")
                .header("Idempotency-Key", "idem-custody-001")
                .body(Body::from(req_json_1.clone()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp_1.status(), StatusCode::CREATED);
    let commit_1: CustodyCommitResponse =
        serde_json::from_slice(&resp_1.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert_eq!(kms_calls.load(Ordering::SeqCst), 1);
    assert_eq!(tsa_calls.load(Ordering::SeqCst), 1);
    assert_eq!(rekor_calls.load(Ordering::SeqCst), 1);
    assert_eq!(bitcoin_calls.load(Ordering::SeqCst), 1);

    // 5. Reenvio com MESMA Idempotency-Key e MESMO payload -> replay determinístico sem rechamar nenhum trilho.
    let resp_2 = app
        .clone()
        .oneshot(
            Request::post("/v1/custody/commit")
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::AUTHORIZATION, "Bearer custody-secret-token")
                .header("x-tenant-id", "tenant-idem")
                .header("Idempotency-Key", "idem-custody-001")
                .body(Body::from(req_json_1))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp_2.status(), StatusCode::CREATED);
    let commit_2: CustodyCommitResponse =
        serde_json::from_slice(&resp_2.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert_eq!(
        commit_2, commit_1,
        "replay idempotente deve retornar exatamente o mesmo CustodyCommitResponse persistido"
    );
    assert_eq!(
        kms_calls.load(Ordering::SeqCst),
        1,
        "replay idempotente não pode invocar KMS novamente"
    );
    assert_eq!(
        tsa_calls.load(Ordering::SeqCst),
        1,
        "replay idempotente não pode invocar TSA novamente"
    );
    assert_eq!(
        rekor_calls.load(Ordering::SeqCst),
        1,
        "replay idempotente não pode invocar Rekor novamente"
    );
    assert_eq!(
        bitcoin_calls.load(Ordering::SeqCst),
        1,
        "replay idempotente não pode invocar Bitcoin novamente"
    );

    // 6. Reuso da MESMA Idempotency-Key com PAYLOAD DIFERENTE -> 409 Conflict RFC 9457, zero novo fan-out.
    let req_payload_conflict = make_signed_commit_request(&snapshot_sk, 0x33);
    let resp_409 = app
        .clone()
        .oneshot(
            Request::post("/v1/custody/commit")
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::AUTHORIZATION, "Bearer custody-secret-token")
                .header("x-tenant-id", "tenant-idem")
                .header("Idempotency-Key", "idem-custody-001")
                .body(Body::from(
                    serde_json::to_string(&req_payload_conflict).unwrap(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp_409.status(), StatusCode::CONFLICT);
    let ct_409 = resp_409
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);
    let body_409: Value =
        serde_json::from_slice(&resp_409.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert_rfc9457_problem(
        ct_409.as_deref(),
        &body_409,
        StatusCode::CONFLICT,
        "idempotency_key_conflict",
    );
    assert_eq!(kms_calls.load(Ordering::SeqCst), 1);
    assert_eq!(tsa_calls.load(Ordering::SeqCst), 1);
    assert_eq!(rekor_calls.load(Ordering::SeqCst), 1);
    assert_eq!(bitcoin_calls.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn custody_rejects_unauthenticated_malformed_json_with_401_and_enforces_f01_strict_json() {
    let snapshot_sk = SigningKey::from_bytes(&[0x42; 32]);
    let snapshot_trust =
        SnapshotCheckpointTrust::single_key("snap-key-1", snapshot_sk.verifying_key().to_bytes());
    let kms_calls = Arc::new(AtomicUsize::new(0));
    let tsa_calls = Arc::new(AtomicUsize::new(0));
    let rekor_calls = Arc::new(AtomicUsize::new(0));
    let bitcoin_calls = Arc::new(AtomicUsize::new(0));

    let service = Arc::new(
        CustodyService::new(
            Arc::new(InMemoryCustodyStore::new()),
            snapshot_trust,
            Arc::new(CountingKmsSigner {
                sk: SigningKey::from_bytes(&[0x31; 32]),
                calls: Arc::clone(&kms_calls),
                fail_next: Arc::new(AtomicBool::new(false)),
            }),
            Arc::new(StubTsaClient {
                calls: Arc::clone(&tsa_calls),
            }),
            Vec::new(),
            Arc::new(NoopRevocationFetcher),
            Some(Arc::new(CountingRekorRail {
                calls: Arc::clone(&rekor_calls),
            })),
            Some(Arc::new(CountingBitcoinRail {
                calls: Arc::clone(&bitcoin_calls),
            })),
        )
        .with_verify_tsa_on_commit(false),
    );
    let app = build_router(Arc::new(CustodyAppState {
        service,
        bearer_token: "custody-secret-token".into(),
    }));

    // 1. Requisições não autenticadas com JSON malformado (ou sem Content-Type) devem retornar 401 RFC 9457,
    //    nunca 400/415/422 por extração de JSON antes da autenticação Bearer em middleware.
    for (uri, auth_header, content_type, body) in [
        (
            "/v1/custody/commit",
            None,
            Some("application/json"),
            "{not-json",
        ),
        ("/v1/custody/commit", None, None, "{not-json"),
        (
            "/v1/custody/commit",
            Some("Bearer wrong-token"),
            Some("application/json"),
            "{\"query_digest_hex\":",
        ),
        (
            "/v1/custody/proofs/rcpt-unauth/compensate",
            None,
            Some("application/json"),
            "{not-json",
        ),
        (
            "/v1/custody/proofs/rcpt-unauth/compensate",
            Some("Bearer wrong-token"),
            None,
            "",
        ),
    ] {
        let mut req_builder = Request::post(uri);
        if let Some(ct) = content_type {
            req_builder = req_builder.header(header::CONTENT_TYPE, ct);
        }
        if let Some(auth) = auth_header {
            req_builder = req_builder.header(header::AUTHORIZATION, auth);
        }
        let resp = app
            .clone()
            .oneshot(req_builder.body(Body::from(body)).unwrap())
            .await
            .unwrap();
        assert_eq!(
            resp.status(),
            StatusCode::UNAUTHORIZED,
            "endpoint {uri} deve retornar 401 antes de validar JSON para requisição não autenticada"
        );
        let ct = resp
            .headers()
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned);
        let payload: Value =
            serde_json::from_slice(&resp.into_body().collect().await.unwrap().to_bytes()).unwrap();
        assert_rfc9457_problem(
            ct.as_deref(),
            &payload,
            StatusCode::UNAUTHORIZED,
            "unauthorized",
        );
    }

    // /healthz continua acessível sem Bearer
    let health_resp = app
        .clone()
        .oneshot(Request::get("/healthz").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(health_resp.status(), StatusCode::OK);

    // 2. Requisições autenticadas com violações F-01 (chaves duplicadas, campos desconhecidos, JSON malformado)
    //    em POST /v1/custody/commit devem retornar 400 Bad Request RFC 9457.
    let valid_commit = make_signed_commit_request(&snapshot_sk, 0x44);
    let valid_commit_json = serde_json::to_string(&valid_commit).unwrap();
    let commit_duplicate_root_key = valid_commit_json.replacen(
        "\"query_digest_hex\":",
        &format!(
            "\"query_digest_hex\":\"{}\",\"query_digest_hex\":",
            hex::encode([0x99; 32])
        ),
        1,
    );
    let commit_duplicate_nested_key = valid_commit_json.replacen(
        "\"snapshot_id\":",
        "\"snapshot_id\":\"snap-shadow\",\"snapshot_id\":",
        1,
    );
    let mut commit_unknown_field_val = serde_json::to_value(&valid_commit).unwrap();
    commit_unknown_field_val
        .as_object_mut()
        .unwrap()
        .insert("unexpected_field".into(), Value::Bool(true));
    let commit_unknown_field = serde_json::to_string(&commit_unknown_field_val).unwrap();

    for (label, payload) in [
        ("duplicate_root_key", commit_duplicate_root_key),
        ("duplicate_nested_key", commit_duplicate_nested_key),
        ("unknown_field", commit_unknown_field),
        ("malformed_json", "{broken".to_string()),
    ] {
        let resp = app
            .clone()
            .oneshot(
                Request::post("/v1/custody/commit")
                    .header(header::CONTENT_TYPE, "application/json")
                    .header(header::AUTHORIZATION, "Bearer custody-secret-token")
                    .header("x-tenant-id", "tenant-idem")
                    .body(Body::from(payload))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            resp.status(),
            StatusCode::BAD_REQUEST,
            "POST /v1/custody/commit ({label}) deve falhar fechado com 400 Bad Request"
        );
        let ct = resp
            .headers()
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned);
        let body: Value =
            serde_json::from_slice(&resp.into_body().collect().await.unwrap().to_bytes()).unwrap();
        assert_rfc9457_problem(
            ct.as_deref(),
            &body,
            StatusCode::BAD_REQUEST,
            "invalid_request",
        );
    }

    // 3. Requisições autenticadas com violações F-01 em POST /v1/custody/proofs/{receipt_id}/compensate
    //    devem retornar 400 Bad Request RFC 9457.
    for (label, payload) in [
        (
            "duplicate_key",
            r#"{"saga_id":"saga-1","saga_id":"saga-2","stage":"ask_outbox_reconcile","reason":"divergencia"}"#,
        ),
        (
            "unknown_field",
            r#"{"saga_id":"saga-1","stage":"ask_outbox_reconcile","reason":"divergencia","extra":123}"#,
        ),
        ("malformed_json", "{broken"),
    ] {
        let resp = app
            .clone()
            .oneshot(
                Request::post("/v1/custody/proofs/rcpt-strict-001/compensate")
                    .header(header::CONTENT_TYPE, "application/json")
                    .header(header::AUTHORIZATION, "Bearer custody-secret-token")
                    .header("x-tenant-id", "tenant-idem")
                    .body(Body::from(payload))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            resp.status(),
            StatusCode::BAD_REQUEST,
            "POST /v1/custody/proofs/{{receipt_id}}/compensate ({label}) deve falhar fechado com 400 Bad Request"
        );
        let ct = resp
            .headers()
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned);
        let body: Value =
            serde_json::from_slice(&resp.into_body().collect().await.unwrap().to_bytes()).unwrap();
        assert_rfc9457_problem(
            ct.as_deref(),
            &body,
            StatusCode::BAD_REQUEST,
            "invalid_request",
        );
    }

    assert_eq!(kms_calls.load(Ordering::SeqCst), 0);
    assert_eq!(tsa_calls.load(Ordering::SeqCst), 0);
    assert_eq!(rekor_calls.load(Ordering::SeqCst), 0);
    assert_eq!(bitcoin_calls.load(Ordering::SeqCst), 0);
}
