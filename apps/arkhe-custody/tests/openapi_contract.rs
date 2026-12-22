//! Teste consumidor de contrato OpenAPI 3.1 para `arkhe-custody`:
//! - Idempotência em `POST /v1/custody/commit` via cabeçalho `Idempotency-Key` (evitando fan-out duplicado KMS/TSA/Rekor/Bitcoin).
//! - Respostas de erro RFC 9457 (`application/problem+json` + `ProblemDetails`) com sanitização de detalhes internos em `503`.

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
use axum::http::{header, Request, StatusCode};
use base64::{engine::general_purpose::STANDARD, Engine as _};
use ed25519_dalek::{Signer as _, SigningKey};
use http_body_util::BodyExt;
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use tower::ServiceExt;

const INTERNAL_SECRET_SENTINEL: &str =
    "postgres://custody_admin:TOP_SECRET_PASS@10.0.42.9:5432/prod";

struct CountingKmsSigner {
    calls: Arc<AtomicUsize>,
    fail_next: Arc<AtomicBool>,
    sk: SigningKey,
}

#[async_trait]
impl KmsCheckpointSigner for CountingKmsSigner {
    async fn sign_commitment(
        &self,
        commitment: &[u8; 32],
    ) -> Result<(String, String), CustodyError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        if self.fail_next.swap(false, Ordering::SeqCst) {
            return Err(CustodyError::Kms(format!(
                "KMS upstream timeout contacting {INTERNAL_SECRET_SENTINEL}"
            )));
        }
        let sig = self.sk.sign(commitment);
        Ok((STANDARD.encode(sig.to_bytes()), "kms-idem-key-1".into()))
    }
}

struct CountingTsaClient {
    calls: Arc<AtomicUsize>,
}

#[async_trait]
impl TsaClient for CountingTsaClient {
    async fn timestamp_digest(&self, _commitment: &[u8; 32]) -> Result<Vec<u8>, CustodyError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        Ok(vec![0x30, 0x03, 0x02, 0x01, 0x01])
    }
}

struct StaticRevocationFetcher;

#[async_trait]
impl RevocationFetcher for StaticRevocationFetcher {
    async fn fetch_for_cms_token(
        &self,
        _cms_token_der: &[u8],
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

fn make_signed_commit_request(
    snapshot_sk: &SigningKey,
    tenant_id: &str,
    query_seed: &str,
) -> CustodyCommitRequest {
    let mmr_root: [u8; 32] =
        Sha256::digest(format!("mmr:{tenant_id}:{query_seed}").as_bytes()).into();
    let mut checkpoint = SignedSnapshotCheckpoint {
        version: SNAPSHOT_CHECKPOINT_VERSION,
        tenant_id: tenant_id.to_string(),
        snapshot_id: format!("snap-{query_seed}"),
        mmr_root,
        leaf_count: 10,
        issued_at: 1_770_000_000,
        key_id: "snap-idem-key-1".into(),
        signature_hex: String::new(),
    };
    let signing_bytes = checkpoint.signing_bytes();
    let sig = snapshot_sk.sign(&signing_bytes);
    checkpoint.signature_hex = hex::encode(sig.to_bytes());

    CustodyCommitRequest {
        query_digest_hex: hex::encode(Sha256::digest(query_seed.as_bytes())),
        answer_digest_hex: hex::encode(Sha256::digest(format!("ans:{query_seed}").as_bytes())),
        evidence_ids: vec!["ev-1".into(), "ev-2".into()],
        mmr_root_hex: hex::encode(mmr_root),
        snapshot_checkpoint: checkpoint,
        tenant_id: Some(tenant_id.to_string()),
    }
}

fn assert_problem_details(
    resp_status: StatusCode,
    content_type: Option<&str>,
    body: &Value,
    expected_status: StatusCode,
    expected_code: &str,
) {
    assert_eq!(resp_status, expected_status);
    assert_eq!(
        content_type,
        Some("application/problem+json"),
        "error responses must use RFC 9457 application/problem+json"
    );
    let obj = body
        .as_object()
        .expect("ProblemDetails payload must be a JSON object");
    assert!(
        obj.get("type")
            .and_then(Value::as_str)
            .is_some_and(|s| s.starts_with("https://")),
        "ProblemDetails.type must be a URI, got {body}"
    );
    assert!(
        obj.get("title")
            .and_then(Value::as_str)
            .is_some_and(|s| !s.is_empty()),
        "ProblemDetails.title must be a non-empty string, got {body}"
    );
    assert_eq!(
        obj.get("status").and_then(Value::as_u64),
        Some(expected_status.as_u16() as u64),
        "ProblemDetails.status must match HTTP status code, got {body}"
    );
    assert!(
        obj.get("detail")
            .and_then(Value::as_str)
            .is_some_and(|s| !s.is_empty()),
        "ProblemDetails.detail must be a non-empty string, got {body}"
    );
    assert_eq!(
        obj.get("code").and_then(Value::as_str),
        Some(expected_code),
        "ProblemDetails.code mismatch, got {body}"
    );
    assert!(
        !obj.contains_key("error"),
        "legacy ErrorBody field 'error' must be removed in favor of ProblemDetails, got {body}"
    );
}

#[tokio::test]
async fn custody_commit_replays_idempotently_and_returns_rfc9457_errors() {
    // 1. Contrato OpenAPI 3.1 deve documentar Idempotency-Key (opcional), 503, 409 e ProblemDetails (sem ErrorBody).
    let openapi_path = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("openapi.json");
    let raw_spec = std::fs::read(&openapi_path).expect("read apps/arkhe-custody/openapi.json");
    let doc: Value = serde_json::from_slice(&raw_spec).expect("parse openapi.json");

    let schemas = doc["components"]["schemas"]
        .as_object()
        .expect("components.schemas object");
    assert!(
        !schemas.contains_key("ErrorBody"),
        "ErrorBody schema must be removed from openapi.json"
    );
    assert!(
        schemas.contains_key("ProblemDetails"),
        "ProblemDetails schema must be defined in openapi.json"
    );

    let commit_op = &doc["paths"]["/v1/custody/commit"]["post"];
    let params = commit_op["parameters"]
        .as_array()
        .expect("POST /v1/custody/commit parameters");
    let idem_param = params
        .iter()
        .find(|p| p["name"] == "Idempotency-Key" && p["in"] == "header")
        .expect("POST /v1/custody/commit must declare header Idempotency-Key");
    assert_eq!(
        idem_param["required"],
        Value::Bool(false),
        "Idempotency-Key must be optional for backward compatibility"
    );
    assert!(
        commit_op["responses"]["503"]["content"]["application/problem+json"]["schema"]["$ref"]
            == "#/components/schemas/ProblemDetails",
        "POST /v1/custody/commit must document 503 with application/problem+json ProblemDetails"
    );
    assert!(
        commit_op["responses"]["409"]["content"]["application/problem+json"]["schema"]["$ref"]
            == "#/components/schemas/ProblemDetails",
        "POST /v1/custody/commit must document 409 with application/problem+json ProblemDetails"
    );

    // 2. Monta serviço com dublês contadores em todos os trilhos externos (KMS, TSA, Rekor, Bitcoin).
    let snapshot_sk = SigningKey::from_bytes(&[0x44; 32]);
    let snapshot_trust = SnapshotCheckpointTrust::single_key(
        "snap-idem-key-1",
        snapshot_sk.verifying_key().to_bytes(),
    );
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
                calls: Arc::clone(&kms_calls),
                fail_next: Arc::clone(&kms_fail_next),
                sk: SigningKey::from_bytes(&[0x33; 32]),
            }),
            Arc::new(CountingTsaClient {
                calls: Arc::clone(&tsa_calls),
            }),
            Vec::new(),
            Arc::new(StaticRevocationFetcher),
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
        bearer_token: "custody-idem-token".into(),
    }));

    let req_a = make_signed_commit_request(&snapshot_sk, "tenant-alpha", "query-a");
    let req_a_json = serde_json::to_string(&req_a).unwrap();

    // 3. Falha 401 deve retornar RFC 9457 application/problem+json.
    let unauth_resp = app
        .clone()
        .oneshot(
            Request::post("/v1/custody/commit")
                .header(header::CONTENT_TYPE, "application/json")
                .body(axum::body::Body::from(req_a_json.clone()))
                .unwrap(),
        )
        .await
        .unwrap();
    let unauth_status = unauth_resp.status();
    let unauth_ct = unauth_resp
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .map(ToOwned::to_owned);
    let unauth_body: Value =
        serde_json::from_slice(&unauth_resp.into_body().collect().await.unwrap().to_bytes())
            .unwrap();
    assert_problem_details(
        unauth_status,
        unauth_ct.as_deref(),
        &unauth_body,
        StatusCode::UNAUTHORIZED,
        "unauthorized",
    );

    // 4. Cabeçalho Idempotency-Key vazio/inválido deve retornar 400 ProblemDetails.
    let bad_key_resp = app
        .clone()
        .oneshot(
            Request::post("/v1/custody/commit")
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::AUTHORIZATION, "Bearer custody-idem-token")
                .header("x-tenant-id", "tenant-alpha")
                .header("Idempotency-Key", "   ")
                .body(axum::body::Body::from(req_a_json.clone()))
                .unwrap(),
        )
        .await
        .unwrap();
    let bad_key_status = bad_key_resp.status();
    let bad_key_ct = bad_key_resp
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .map(ToOwned::to_owned);
    let bad_key_body: Value =
        serde_json::from_slice(&bad_key_resp.into_body().collect().await.unwrap().to_bytes())
            .unwrap();
    assert_problem_details(
        bad_key_status,
        bad_key_ct.as_deref(),
        &bad_key_body,
        StatusCode::BAD_REQUEST,
        "invalid_request",
    );

    // 5. Falha 503 de KMS deve retornar ProblemDetails sanitizado SEM vazar err.to_string() / segredo interno,
    //    e NÃO deve envenenar o cache de idempotência.
    let fail_resp = app
        .clone()
        .oneshot(
            Request::post("/v1/custody/commit")
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::AUTHORIZATION, "Bearer custody-idem-token")
                .header("x-tenant-id", "tenant-alpha")
                .header("Idempotency-Key", "idem-key-001")
                .body(axum::body::Body::from(req_a_json.clone()))
                .unwrap(),
        )
        .await
        .unwrap();
    let fail_status = fail_resp.status();
    let fail_ct = fail_resp
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .map(ToOwned::to_owned);
    let fail_bytes = fail_resp.into_body().collect().await.unwrap().to_bytes();
    let fail_raw = String::from_utf8_lossy(&fail_bytes);
    assert!(
        !fail_raw.contains(INTERNAL_SECRET_SENTINEL) && !fail_raw.contains("TOP_SECRET_PASS"),
        "503 response leaked internal error details: {fail_raw}"
    );
    let fail_body: Value = serde_json::from_slice(&fail_bytes).unwrap();
    assert_problem_details(
        fail_status,
        fail_ct.as_deref(),
        &fail_body,
        StatusCode::SERVICE_UNAVAILABLE,
        "kms_unavailable",
    );

    // Reseta contadores após a tentativa transitória falha para medir exatamente o replay idempotente.
    kms_calls.store(0, Ordering::SeqCst);
    tsa_calls.store(0, Ordering::SeqCst);
    rekor_calls.store(0, Ordering::SeqCst);
    bitcoin_calls.store(0, Ordering::SeqCst);

    // 6. Primeira chamada bem-sucedida com Idempotency-Key -> 201 Created, fan-out 1x.
    let first_resp = app
        .clone()
        .oneshot(
            Request::post("/v1/custody/commit")
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::AUTHORIZATION, "Bearer custody-idem-token")
                .header("x-tenant-id", "tenant-alpha")
                .header("Idempotency-Key", "idem-key-001")
                .body(axum::body::Body::from(req_a_json.clone()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(first_resp.status(), StatusCode::CREATED);
    let first_receipt: CustodyCommitResponse =
        serde_json::from_slice(&first_resp.into_body().collect().await.unwrap().to_bytes())
            .unwrap();
    assert_eq!(kms_calls.load(Ordering::SeqCst), 1);
    assert_eq!(tsa_calls.load(Ordering::SeqCst), 1);
    assert_eq!(rekor_calls.load(Ordering::SeqCst), 1);
    assert_eq!(bitcoin_calls.load(Ordering::SeqCst), 1);

    // 7. Replay com o mesmo Idempotency-Key e mesmo payload -> 201 Created com recibo idêntico e ZERO novo fan-out.
    let replay_resp = app
        .clone()
        .oneshot(
            Request::post("/v1/custody/commit")
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::AUTHORIZATION, "Bearer custody-idem-token")
                .header("x-tenant-id", "tenant-alpha")
                .header("Idempotency-Key", "idem-key-001")
                .body(axum::body::Body::from(req_a_json))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(replay_resp.status(), StatusCode::CREATED);
    let replay_receipt: CustodyCommitResponse =
        serde_json::from_slice(&replay_resp.into_body().collect().await.unwrap().to_bytes())
            .unwrap();
    assert_eq!(replay_receipt, first_receipt);
    assert_eq!(kms_calls.load(Ordering::SeqCst), 1);
    assert_eq!(tsa_calls.load(Ordering::SeqCst), 1);
    assert_eq!(rekor_calls.load(Ordering::SeqCst), 1);
    assert_eq!(bitcoin_calls.load(Ordering::SeqCst), 1);

    // 8. Reuso do mesmo Idempotency-Key com payload diferente -> 409 Conflict ProblemDetails, ZERO novo fan-out.
    let req_b = make_signed_commit_request(&snapshot_sk, "tenant-alpha", "query-b-different");
    let req_b_json = serde_json::to_string(&req_b).unwrap();
    let conflict_resp = app
        .clone()
        .oneshot(
            Request::post("/v1/custody/commit")
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::AUTHORIZATION, "Bearer custody-idem-token")
                .header("x-tenant-id", "tenant-alpha")
                .header("Idempotency-Key", "idem-key-001")
                .body(axum::body::Body::from(req_b_json))
                .unwrap(),
        )
        .await
        .unwrap();
    let conflict_status = conflict_resp.status();
    let conflict_ct = conflict_resp
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .map(ToOwned::to_owned);
    let conflict_body: Value = serde_json::from_slice(
        &conflict_resp
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes(),
    )
    .unwrap();
    assert_problem_details(
        conflict_status,
        conflict_ct.as_deref(),
        &conflict_body,
        StatusCode::CONFLICT,
        "idempotency_conflict",
    );
    assert_eq!(kms_calls.load(Ordering::SeqCst), 1);
    assert_eq!(tsa_calls.load(Ordering::SeqCst), 1);
    assert_eq!(rekor_calls.load(Ordering::SeqCst), 1);
    assert_eq!(bitcoin_calls.load(Ordering::SeqCst), 1);
}
