//! Contrato consumidor RFC 9457 (`application/problem+json`) e `Idempotency-Key`
//! com reconciliação persistida em `POST /v1/custody/commit` (`arkhe-custody`).
//!
//! Falha imediatamente se `ProblemDetails`, sanitização de erros internos
//! (`Kms`/`Tsa`/`Rekor`/`Bitcoin`/`Storage`) ou o replay/conflito `409` de
//! `Idempotency-Key` forem removidos.

use arkhe_custody::bundle::{CustodyCommitRequest, CustodyCommitResponse};
use arkhe_custody::revocation::{RevocationCollateral, RevocationFetcher};
use arkhe_custody::service::{
    build_router, CustodyAppState, CustodyService, KmsCheckpointSigner, TsaClient,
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
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use tower::ServiceExt;

struct CountingKmsSigner {
    sk: SigningKey,
    calls: Arc<AtomicUsize>,
    fail_with_secret: Option<String>,
}

#[async_trait]
impl KmsCheckpointSigner for CountingKmsSigner {
    async fn sign_commitment(
        &self,
        commitment: &[u8; 32],
    ) -> Result<(String, String), CustodyError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        if let Some(ref secret_err) = self.fail_with_secret {
            return Err(CustodyError::Kms(secret_err.clone()));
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
    assert!(
        body["type"].as_str().is_some_and(|s| !s.is_empty()),
        "ProblemDetails.type ausente ou vazio: {body}"
    );
    assert!(
        body["title"].as_str().is_some_and(|s| !s.is_empty()),
        "ProblemDetails.title ausente ou vazio: {body}"
    );
    assert_eq!(
        body["status"].as_u64(),
        Some(expected_status.as_u16() as u64),
        "ProblemDetails.status divergente: {body}"
    );
    assert!(
        body["detail"].as_str().is_some_and(|s| !s.is_empty()),
        "ProblemDetails.detail ausente ou vazio: {body}"
    );
    assert_eq!(
        body["code"].as_str(),
        Some(expected_code),
        "ProblemDetails.code divergente: {body}"
    );
}

#[tokio::test]
async fn custody_commit_replays_idempotently_and_returns_rfc9457_errors() {
    // 0. Contrato OpenAPI 3.1 declara Idempotency-Key, 503 (sem 502), 409 e ProblemDetails (sem ErrorBody).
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
    let has_idem_header = commit_op["parameters"].as_array().is_some_and(|params| {
        params.iter().any(|p| {
            p["in"] == "header"
                && p["name"]
                    .as_str()
                    .is_some_and(|n| n.eq_ignore_ascii_case("Idempotency-Key"))
        })
    });
    assert!(
        has_idem_header,
        "POST /v1/custody/commit deve declarar parâmetro de cabeçalho Idempotency-Key"
    );
    assert!(
        commit_op["responses"].get("502").is_none(),
        "POST /v1/custody/commit não deve mais declarar 502 (corrigido para 503)"
    );
    for status in ["400", "401", "409", "503"] {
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
    let tsa_calls = Arc::new(AtomicUsize::new(0));

    let service = Arc::new(
        CustodyService::new(
            Arc::new(InMemoryCustodyStore::new()),
            snapshot_trust.clone(),
            Arc::new(CountingKmsSigner {
                sk: SigningKey::from_bytes(&[0x31; 32]),
                calls: Arc::clone(&kms_calls),
                fail_with_secret: None,
            }),
            Arc::new(StubTsaClient {
                calls: Arc::clone(&tsa_calls),
            }),
            Vec::new(),
            Arc::new(NoopRevocationFetcher),
            None,
            None,
        )
        .with_verify_tsa_on_commit(false),
    );
    let app = build_router(Arc::new(CustodyAppState {
        service,
        bearer_token: "custody-secret-token".into(),
    }));

    let req_payload_1 = make_signed_commit_request(&snapshot_sk, 0x22);
    let req_json_1 = serde_json::to_string(&req_payload_1).unwrap();

    // 1. Primeira chamada com Idempotency-Key -> 201 Created, KMS/TSA executados 1 vez.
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

    // 2. Reenvio com MESMA Idempotency-Key e MESMO payload -> replay determinístico sem rechamar KMS/TSA.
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
        commit_2.receipt_id, commit_1.receipt_id,
        "replay idempotente deve retornar exatamente o mesmo receipt_id persistido"
    );
    assert_eq!(
        commit_2.commitment_digest_hex, commit_1.commitment_digest_hex,
        "replay idempotente deve retornar o mesmo commitment_digest_hex"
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

    // 3. Reuso da MESMA Idempotency-Key com PAYLOAD DIFERENTE -> 409 Conflict RFC 9457.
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

    // 4. 401 Unauthorized -> RFC 9457 ProblemDetails
    let resp_401 = app
        .clone()
        .oneshot(
            Request::post("/v1/custody/commit")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(serde_json::to_string(&req_payload_1).unwrap()))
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

    // 5. 503 Service Unavailable (KMS falhando com segredo interno) -> RFC 9457 sem vazamento
    let failing_service = Arc::new(
        CustodyService::new(
            Arc::new(InMemoryCustodyStore::new()),
            snapshot_trust,
            Arc::new(CountingKmsSigner {
                sk: SigningKey::from_bytes(&[0x31; 32]),
                calls: Arc::new(AtomicUsize::new(0)),
                fail_with_secret: Some(
                    "KMS HSM panic: hsm_pin=998877 pg_password=secret_pg_pass".into(),
                ),
            }),
            Arc::new(StubTsaClient {
                calls: Arc::new(AtomicUsize::new(0)),
            }),
            Vec::new(),
            Arc::new(NoopRevocationFetcher),
            None,
            None,
        )
        .with_verify_tsa_on_commit(false),
    );
    let failing_app = build_router(Arc::new(CustodyAppState {
        service: failing_service,
        bearer_token: "custody-secret-token".into(),
    }));
    let resp_503 = failing_app
        .oneshot(
            Request::post("/v1/custody/commit")
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::AUTHORIZATION, "Bearer custody-secret-token")
                .header("x-tenant-id", "tenant-idem")
                .body(Body::from(serde_json::to_string(&req_payload_1).unwrap()))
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
            && !raw_503.contains("secret_pg_pass"),
        "CustodyError::Kms não pode vazar detalhes internos de KMS/HSM: {raw_503}"
    );
}
