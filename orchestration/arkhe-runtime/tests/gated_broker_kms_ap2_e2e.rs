//! End-to-end verification for:
//! 1. `ContainmentGate::with_capability_gate` enforcement (`capability_gate_enforced() == true`).
//! 2. `ExecAdapterCapabilityExecutor` local-only boundary + `FencedBrokerDispatchExecutor` /
//!    `RoutedCapabilityExecutor` routing external/protected intents to `BrokerDispatchEnqueue`.
//! 3. KMS/HSM receipt signing in `HostPaymentExecutor` and attestation signing in `Ap2RoleVerifier`.
//! 4. Explicit `Ap2MountPolicy` (`Required`, `FailClosed503`, `Disabled`).
//! 5. Persistent PostgreSQL AP2 `kb+jwt` challenge nonce consumption across process restarts.

use arkhe_core::{
    evidence::{EvidenceCommitter, EvidenceEnvelope, EvidenceReader},
    formal_proof::{Ap2Flow, PaymentExecution},
    work::{RequestIdentity, WorkIntent, WorkIntentType},
    Digest32,
};
use arkhe_governance::{PolicyBinding, PolicyResolver, PolicyVerdict};
use arkhe_kernel::{
    broker::AsyncCapabilityExecutor, kill_switch_model::EStopState, ContainmentGate,
};
use arkhe_runtime::{
    ap2_role_connector::{
        build_ap2_role_router_with_policy, build_signed_sd_jwt, make_sd_disclosure, sign_eddsa_jws,
        Ap2AttestRequest, Ap2MountPolicy, Ap2RoleVerifier, InMemoryAp2NonceStore, PgAp2NonceStore,
    },
    capability_broker_daemon::{
        HostPaymentChannel, HostPaymentChannelConfig, HostPaymentExecutor, HostPaymentReceipt,
    },
    control_plane::{BrokerDispatchEnqueue, InMemoryBrokerDispatchEnqueue},
    exec_dispatch::{
        ExecAdapterCapabilityExecutor, FencedBrokerDispatchExecutor, RoutedCapabilityExecutor,
    },
    policy::parse_capability_gate_json,
    portable_wer::{HttpKmsBackend, KmsHsmSigner, WerSigner},
};
use arkhe_verify_core::hash::sha256;
use async_trait::async_trait;
use axum::{
    extract::State,
    http::{HeaderMap, StatusCode},
    routing::post,
    Json, Router,
};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde_json::{json, Value};
use std::{
    collections::{BTreeMap, HashMap},
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc, Mutex,
    },
};
use tokio::net::TcpListener;
use tracing::Instrument;

#[derive(Default)]
struct InMemoryEvidenceStore {
    envelopes: Mutex<HashMap<Digest32, EvidenceEnvelope>>,
}

#[async_trait]
impl EvidenceCommitter for InMemoryEvidenceStore {
    async fn append_verified(&self, envelope: EvidenceEnvelope) -> Result<Digest32, String> {
        let h = envelope.record_hash;
        self.envelopes.lock().unwrap().insert(h, envelope);
        Ok(h)
    }
}

#[async_trait]
impl EvidenceReader for InMemoryEvidenceStore {
    async fn get(&self, record_hash: Digest32) -> Result<Option<EvidenceEnvelope>, String> {
        Ok(self.envelopes.lock().unwrap().get(&record_hash).cloned())
    }
}

struct AllowAllPolicy;

impl PolicyResolver for AllowAllPolicy {
    fn resolve(&self, _intent: &WorkIntent, _binding: &PolicyBinding) -> PolicyVerdict {
        PolicyVerdict::Allow
    }
}

async fn spawn_mock_kms(signing_key: SigningKey) -> (String, [u8; 32], Arc<AtomicUsize>) {
    let pk = signing_key.verifying_key().to_bytes();
    let calls = Arc::new(AtomicUsize::new(0));
    let state = (Arc::new(signing_key), calls.clone());
    let app = Router::new()
        .route(
            "/sign",
            post(
                |State((sk, counter)): State<(Arc<SigningKey>, Arc<AtomicUsize>)>,
                 Json(body): Json<Value>| async move {
                    counter.fetch_add(1, Ordering::SeqCst);
                    let payload_hex = body["payload_hex"].as_str().unwrap_or_default();
                    let payload = hex::decode(payload_hex).unwrap();
                    let sig = sk.sign(&payload);
                    (
                        StatusCode::OK,
                        Json(json!({ "signature_hex": hex::encode(sig.to_bytes()) })),
                    )
                },
            ),
        )
        .with_state(state);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    (format!("http://{addr}/sign"), pk, calls)
}

type ObservedTraceHeaders = Arc<Mutex<Vec<(Option<String>, Option<String>)>>>;

async fn spawn_mock_settlement_rail() -> (String, ObservedTraceHeaders) {
    let observed: ObservedTraceHeaders = Arc::new(Mutex::new(Vec::new()));
    let observed_srv = Arc::clone(&observed);
    let app = Router::new().route(
        "/settle",
        post(move |headers: HeaderMap| {
            let observed = Arc::clone(&observed_srv);
            async move {
                let traceparent = headers
                    .get("traceparent")
                    .and_then(|v| v.to_str().ok())
                    .map(str::to_owned);
                let tracestate = headers
                    .get("tracestate")
                    .and_then(|v| v.to_str().ok())
                    .map(str::to_owned);
                observed.lock().unwrap().push((traceparent, tracestate));
                (
                    StatusCode::OK,
                    Json(json!({
                        "rail_receipt_id": "rail-rcpt-001",
                        "status": "settled"
                    })),
                )
            }
        }),
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    (format!("http://{addr}/settle"), observed)
}

#[test]
fn containment_gate_with_capability_gate_enforces_capabilities() {
    let cap_gate = parse_capability_gate_json(
        r#"[{"principal":"agent-1","action":"Publish","scope":"pol-prod","expires_at":5000}]"#,
        1000,
    )
    .expect("valid capability gate");
    let gate = ContainmentGate::with_capability_gate(AllowAllPolicy, cap_gate, EStopState::Nominal);
    assert!(
        gate.capability_gate_enforced(),
        "ContainmentGate initialized with capability gate must report capability_gate_enforced() == true"
    );
}

#[tokio::test]
async fn exec_adapter_rejects_protected_intents_and_routed_executor_enqueues_to_broker() {
    let store = Arc::new(InMemoryEvidenceStore::default());
    let queue = Arc::new(InMemoryBrokerDispatchEnqueue::default());
    let policy = PolicyBinding {
        policy_id: "pol-prod".into(),
        version: 1,
        policy_digest: Digest32([7u8; 32]),
    };

    let protected_intent = WorkIntent {
        requested_by: "agent-prod".into(),
        intent_type: WorkIntentType::Publish,
        target: Digest32([2u8; 32]),
        parameters_digest: Digest32([3u8; 32]),
        request_identity: RequestIdentity(Digest32([4u8; 32])),
        claimed_created_at: 1_700_000_000,
        context: vec![],
        context_refs: vec![],
    };

    // 1. Direct ExecAdapterCapabilityExecutor MUST reject protected/external intents fail-closed.
    let local_exec = ExecAdapterCapabilityExecutor::default_with_store(store.clone());
    let err = local_exec
        .execute(&protected_intent)
        .await
        .expect_err("ExecAdapterCapabilityExecutor must refuse protected intents");
    assert!(
        err.contains("FAIL_CLOSED"),
        "expected FAIL_CLOSED error, got: {err}"
    );

    // 2. RoutedCapabilityExecutor routes protected intents to the fenced broker queue without credentials.
    let broker_exec = FencedBrokerDispatchExecutor::new(
        queue.clone(),
        "tenant-prod",
        policy,
        vec!["network".into()],
    );
    let routed = RoutedCapabilityExecutor::new(local_exec, broker_exec);
    let receipt_bytes = routed
        .execute(&protected_intent)
        .await
        .expect("routed executor should enqueue protected intent");
    let receipt: Value = serde_json::from_slice(&receipt_bytes).unwrap();
    assert_eq!(receipt["execution_mode"], "fenced_broker_enqueue");
    assert_eq!(receipt["state"], "READY");

    let status = queue
        .status("agent-prod", protected_intent.operation_id())
        .await
        .unwrap()
        .expect("job must exist in broker dispatch queue");
    assert_eq!(status.state, "READY");
}

#[tokio::test(flavor = "current_thread")]
async fn host_payment_executor_signs_receipt_via_kms_hsm_signer() {
    static TELEMETRY_INIT: tokio::sync::OnceCell<()> = tokio::sync::OnceCell::const_new();
    TELEMETRY_INIT
        .get_or_init(|| async {
            let _ = arkhe_telemetry::init("arkhe-runtime-gated-broker-test", "info").await;
        })
        .await;

    let kms_key = SigningKey::from_bytes(&[42u8; 32]);
    let (kms_url, kms_pk, kms_calls) = spawn_mock_kms(kms_key).await;
    let (rail_url, rail_trace_headers) = spawn_mock_settlement_rail().await;

    let backend = Arc::new(HttpKmsBackend::new(kms_url, None).unwrap());
    let signer: Arc<dyn WerSigner> =
        Arc::new(KmsHsmSigner::new("broker-receipt-kms-key", kms_pk, backend).unwrap());

    let mut channels = BTreeMap::new();
    channels.insert(
        "pix".into(),
        HostPaymentChannel {
            channel_id: "ch-pix-1".into(),
            settlement_rail: rail_url,
            credential_secret: "host-only-secret-0123456789".into(),
            allowed_currencies: vec!["BRL".into()],
            max_amount_minor: 100_000,
        },
    );
    let executor = HostPaymentExecutor::new_with_client_and_signer(
        HostPaymentChannelConfig { channels },
        signer.clone(),
        reqwest::Client::new(),
        true,
    )
    .unwrap();
    assert_eq!(executor.receipt_verifying_key_bytes(), kms_pk);

    let intent = WorkIntent {
        requested_by: "agent-pay".into(),
        intent_type: WorkIntentType::Publish,
        target: Digest32([5u8; 32]),
        parameters_digest: Digest32([6u8; 32]),
        request_identity: RequestIdentity(Digest32([7u8; 32])),
        claimed_created_at: 1_700_000_000,
        context: vec![],
        context_refs: vec![],
    };
    let execution = PaymentExecution {
        network: "pix".into(),
        payee: "merchant-br-1".into(),
        currency: "BRL".into(),
        amount_minor: 2_500,
        instrument_digest: Digest32([8u8; 32]),
        checkout_sha256: [9u8; 32],
    };

    let parent_trace_id = "4bf92f3577b34da6a3ce929d0e0e4736";
    let mut incoming_trace = HashMap::new();
    incoming_trace.insert(
        "traceparent".to_string(),
        format!("00-{parent_trace_id}-00f067aa0ba902b7-01"),
    );
    incoming_trace.insert(
        "tracestate".to_string(),
        "arkhe=settlement-rail".to_string(),
    );
    let dispatch_span = tracing::info_span!("test.host_payment_executor.dispatch");
    arkhe_telemetry::restore_parent(&dispatch_span, &incoming_trace);

    let receipt_bytes = executor
        .execute_payment_async(&intent, &execution)
        .instrument(dispatch_span)
        .await
        .expect("KMS-signed payment receipt should succeed");
    assert_eq!(kms_calls.load(Ordering::SeqCst), 1);

    {
        let observed = rail_trace_headers.lock().unwrap();
        assert_eq!(
            observed.len(),
            1,
            "settlement rail deve receber exatamente 1 requisição"
        );
        let received_tp = observed[0]
            .0
            .as_deref()
            .expect("settlement rail deve receber cabeçalho W3C traceparent");
        let parts: Vec<&str> = received_tp.split('-').collect();
        assert_eq!(
            parts.len(),
            4,
            "traceparent W3C deve ter 4 segmentos, obtido: {received_tp}"
        );
        assert_eq!(parts[0], "00");
        assert_eq!(
            parts[1], parent_trace_id,
            "traceparent no settlement rail deve preservar o trace_id pai, obtido: {received_tp}"
        );
        assert_eq!(parts[2].len(), 16);
        assert_eq!(parts[3].len(), 2);
        assert_eq!(
            observed[0].1.as_deref(),
            Some("arkhe=settlement-rail"),
            "settlement rail deve receber cabeçalho W3C tracestate"
        );
    }

    let receipt: HostPaymentReceipt = serde_json::from_slice(&receipt_bytes).unwrap();
    let mut commit_bytes = Vec::new();
    commit_bytes.extend_from_slice(receipt.receipt_id.as_bytes());
    commit_bytes.push(0);
    commit_bytes.extend_from_slice(&receipt.operation_id.0);
    commit_bytes.extend_from_slice(receipt.channel_id.as_bytes());
    commit_bytes.push(0);
    commit_bytes.extend_from_slice(&receipt.execution_digest.0);
    commit_bytes.extend_from_slice(&receipt.executed_at_ns.to_be_bytes());
    let commit_digest = Digest32::blake3(b"AKG:BROKER:PAYMENT-RECEIPT:v1\0", &commit_bytes);
    let sig_bytes = hex::decode(&receipt.broker_signature_hex).unwrap();
    let sig = Signature::from_slice(&sig_bytes).unwrap();
    VerifyingKey::from_bytes(&kms_pk)
        .unwrap()
        .verify_strict(&commit_digest.0, &sig)
        .expect("KMS receipt signature must verify strictly");

    // Fail-closed URL validation: reject SSRF metadata/link-local, userinfo, and loopback HTTP when disallowed.
    let mk_channel_cfg = |url: &str| {
        let mut chs = BTreeMap::new();
        chs.insert(
            "pix".into(),
            HostPaymentChannel {
                channel_id: "ch-pix-1".into(),
                settlement_rail: url.into(),
                credential_secret: "host-only-secret-0123456789".into(),
                allowed_currencies: vec!["BRL".into()],
                max_amount_minor: 100_000,
            },
        );
        HostPaymentChannelConfig { channels: chs }
    };
    for forbidden_url in [
        "https://169.254.169.254/latest/meta-data/",
        "https://user:pass@rail.example/settle",
        "http://127.0.0.1:9999/settle",
    ] {
        assert!(
            HostPaymentExecutor::new_with_signer(mk_channel_cfg(forbidden_url), signer.clone())
                .is_err(),
            "HostPaymentExecutor::new_with_signer must reject {forbidden_url}"
        );
    }

    // Fail-closed HTTP 302 redirect blocking (no Authorization leak) and >2 MiB response body rejection.
    let redirect_hits = Arc::new(AtomicUsize::new(0));
    let redirect_leaked_auth = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let hits_clone = Arc::clone(&redirect_hits);
    let leaked_clone = Arc::clone(&redirect_leaked_auth);
    let hostile_app = Router::new()
        .route(
            "/redirect-302",
            post(|| async {
                (
                    StatusCode::FOUND,
                    [(axum::http::header::LOCATION, "/redirect-target")],
                    "redirecting",
                )
            }),
        )
        .route(
            "/redirect-target",
            axum::routing::any(move |headers: axum::http::HeaderMap| {
                let hits = Arc::clone(&hits_clone);
                let leaked = Arc::clone(&leaked_clone);
                async move {
                    hits.fetch_add(1, Ordering::SeqCst);
                    if headers.contains_key(axum::http::header::AUTHORIZATION) {
                        leaked.store(true, Ordering::SeqCst);
                    }
                    (
                        StatusCode::OK,
                        Json(json!({ "rail_receipt_id": "leaked-rcpt", "status": "settled" })),
                    )
                }
            }),
        )
        .route(
            "/oversized",
            post(|| async {
                let pad = "a".repeat(arkhe_runtime::portable_wer::MAX_HTTP_RESPONSE_BYTES + 1024);
                (
                    StatusCode::OK,
                    Json(json!({
                        "rail_receipt_id": "rail-oversized",
                        "status": pad
                    })),
                )
            }),
        );
    let hostile_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let hostile_addr = hostile_listener.local_addr().unwrap();
    let hostile_task = tokio::spawn(async move {
        let _ = axum::serve(hostile_listener, hostile_app).await;
    });

    let redirect_exec = HostPaymentExecutor::new_with_signer_and_loopback(
        mk_channel_cfg(&format!("http://{hostile_addr}/redirect-302")),
        signer.clone(),
        true,
    )
    .expect("loopback redirect test rail should construct");
    let redirect_err = redirect_exec
        .execute_payment_async(&intent, &execution)
        .await
        .expect_err("HTTP 302 redirect must be rejected fail-closed");
    assert!(
        redirect_err.contains("302"),
        "expected HTTP 302 rejection error, got: {redirect_err}"
    );
    assert_eq!(
        redirect_hits.load(Ordering::SeqCst),
        0,
        "redirect target must never be contacted"
    );
    assert!(
        !redirect_leaked_auth.load(Ordering::SeqCst),
        "Authorization header must never leak across HTTP 302 redirect"
    );

    let oversized_exec = HostPaymentExecutor::new_with_signer_and_loopback(
        mk_channel_cfg(&format!("http://{hostile_addr}/oversized")),
        signer,
        true,
    )
    .expect("loopback oversized test rail should construct");
    let oversized_err = oversized_exec
        .execute_payment_async(&intent, &execution)
        .await
        .expect_err("response body > 2 MiB must be rejected");
    assert!(
        oversized_err.contains("maximum size limit"),
        "expected bounded-body size limit error, got: {oversized_err}"
    );

    hostile_task.abort();
}

#[tokio::test]
async fn ap2_mount_policy_enforces_required_fail_closed_503_and_disabled() {
    let token = "0123456789abcdef0123456789abcdef";

    // 1. Required + unset URL fails startup fail-closed.
    let err = build_ap2_role_router_with_policy(None, Ap2MountPolicy::Required, token)
        .expect_err("Required policy with unset URL must fail closed");
    assert!(err.contains("FAIL_CLOSED"), "unexpected error: {err}");

    // 2. Disabled + unset URL returns Ok(None).
    assert!(
        build_ap2_role_router_with_policy(None, Ap2MountPolicy::Disabled, token)
            .unwrap()
            .is_none()
    );

    // 3. FailClosed503 + unset URL mounts routes returning 503 Service Unavailable.
    let (label, router) =
        build_ap2_role_router_with_policy(None, Ap2MountPolicy::FailClosed503, token)
            .unwrap()
            .expect("FailClosed503 must mount fallback router");
    assert_eq!(label, "unconfigured:503");

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, router).await;
    });

    let client = reqwest::Client::new();
    let resp = client
        .post(format!("http://{addr}/v1/ap2/challenge"))
        .bearer_auth(token)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);
    let body: Value = resp.json().await.unwrap();
    assert_eq!(body["code"], "AP2_ROLE_UNCONFIGURED");
    assert!(
        body["error"]
            .as_str()
            .unwrap_or_default()
            .contains("ARKHE_AP2_ROLE_URL"),
        "expected localized pt-BR error message mentioning ARKHE_AP2_ROLE_URL, got: {body}"
    );
}

fn build_ap2_attest_fixture(
    issuer_key: &SigningKey,
    holder_key: &SigningKey,
    checkout_key: &SigningKey,
    role_id: &str,
    nonce: &str,
    now: i64,
) -> Ap2AttestRequest {
    let checkout_payload = json!({
        "iss": "merchant-1",
        "payee": "merchant-br-1",
        "currency": "BRL",
        "amount_minor": 4_200u64,
        "network": "pix",
    });
    let checkout_jwt = sign_eddsa_jws(Some("JWT"), &checkout_payload, checkout_key).unwrap();
    let checkout_hash = hex::encode(sha256(checkout_jwt.as_bytes()));
    let instrument = hex::encode([0x11u8; 32]);

    let disclosures = vec![
        make_sd_disclosure("s1", "network", json!("pix")).unwrap(),
        make_sd_disclosure("s2", "payee", json!("merchant-br-1")).unwrap(),
        make_sd_disclosure("s3", "currency", json!("BRL")).unwrap(),
        make_sd_disclosure("s4", "amount_minor", json!(4_200u64)).unwrap(),
        make_sd_disclosure("s5", "instrument_digest", json!(instrument)).unwrap(),
        make_sd_disclosure("s6", "checkout_sha256", json!(checkout_hash)).unwrap(),
    ];
    let closed_sd_jwt = build_signed_sd_jwt(
        issuer_key,
        holder_key,
        "issuer-1",
        "jti-mandate-1",
        now - 10,
        now + 600,
        &disclosures,
        role_id,
        nonce,
        now,
    )
    .unwrap();

    Ap2AttestRequest {
        flow: Ap2Flow::Direct,
        principal: "agent-pay".into(),
        operation_id: Digest32([0x22u8; 32]),
        policy_digest: Digest32([0x33u8; 32]),
        closed_sd_jwt,
        open_sd_jwt: None,
        checkout_jwt,
        now,
    }
}

#[tokio::test(flavor = "current_thread")]
async fn ap2_role_verifier_signs_via_kms_and_rejects_nonce_replay_across_instances() {
    let kms_key = SigningKey::from_bytes(&[55u8; 32]);
    let (kms_url, kms_pk, kms_calls) = spawn_mock_kms(kms_key).await;
    let backend = Arc::new(HttpKmsBackend::new(kms_url, None).unwrap());
    let signer: Arc<dyn WerSigner> =
        Arc::new(KmsHsmSigner::new("ap2-role-kms-key", kms_pk, backend).unwrap());

    let issuer_key = SigningKey::from_bytes(&[11u8; 32]);
    let holder_key = SigningKey::from_bytes(&[12u8; 32]);
    let checkout_key = SigningKey::from_bytes(&[13u8; 32]);
    let mut issuers = BTreeMap::new();
    issuers.insert("issuer-1".into(), issuer_key.verifying_key().to_bytes());
    let mut checkouts = BTreeMap::new();
    checkouts.insert("merchant-1".into(), checkout_key.verifying_key().to_bytes());

    let shared_store = Arc::new(InMemoryAp2NonceStore::default());
    let now = 1_700_000_000i64;

    // Instance 1 issues challenge.
    let v1 = Ap2RoleVerifier::new_with_signer_and_store(
        "ap2-role-prod",
        signer.clone(),
        issuers.clone(),
        checkouts.clone(),
        shared_store.clone(),
    )
    .unwrap();
    let challenge = v1.issue_challenge_async("tenant-test", now).await.unwrap();
    drop(v1);

    // Instance 2 (after restart) attests once via KMS and consumes nonce atomically.
    let v2 = Ap2RoleVerifier::new_with_signer_and_store(
        "ap2-role-prod",
        signer.clone(),
        issuers.clone(),
        checkouts.clone(),
        shared_store.clone(),
    )
    .unwrap();
    let req = build_ap2_attest_fixture(
        &issuer_key,
        &holder_key,
        &checkout_key,
        "ap2-role-prod",
        &challenge.nonce,
        now + 5,
    );
    let resp = v2
        .attest_async("tenant-test", &req)
        .await
        .expect("first attest must pass");
    assert_eq!(kms_calls.load(Ordering::SeqCst), 1);
    let sig = Signature::from_slice(&resp.role_signature).unwrap();
    VerifyingKey::from_bytes(&kms_pk)
        .unwrap()
        .verify_strict(&resp.role.digest().0, &sig)
        .expect("KMS attestation signature must verify strictly");

    // Replaying the same nonce fails closed.
    let replay_err = v2
        .attest_async("tenant-test", &req)
        .await
        .expect_err("replayed nonce must be rejected");
    assert!(
        replay_err.contains("consumed"),
        "expected consumed nonce error, got: {replay_err}"
    );
}

#[tokio::test(flavor = "current_thread")]
async fn pg_ap2_nonce_store_persists_and_consumes_atomically_across_restarts() {
    let Ok(db_url) = std::env::var("DATABASE_URL") else {
        eprintln!("skipping pg_ap2_nonce_store test: DATABASE_URL unset");
        return;
    };

    let kms_key = SigningKey::from_bytes(&[77u8; 32]);
    let (kms_url, kms_pk, _) = spawn_mock_kms(kms_key).await;
    let backend = Arc::new(HttpKmsBackend::new(kms_url, None).unwrap());
    let signer: Arc<dyn WerSigner> =
        Arc::new(KmsHsmSigner::new("ap2-role-pg-kms", kms_pk, backend).unwrap());

    let issuer_key = SigningKey::from_bytes(&[21u8; 32]);
    let holder_key = SigningKey::from_bytes(&[22u8; 32]);
    let checkout_key = SigningKey::from_bytes(&[23u8; 32]);
    let mut issuers = BTreeMap::new();
    issuers.insert("issuer-1".into(), issuer_key.verifying_key().to_bytes());
    let mut checkouts = BTreeMap::new();
    checkouts.insert("merchant-1".into(), checkout_key.verifying_key().to_bytes());

    let role_id = format!("ap2-role-pg-{}", uuid::Uuid::new_v4());
    let now = 1_700_000_000i64;

    // Process 1: connect to PostgreSQL, issue challenge, then shut down.
    let store1 = Arc::new(PgAp2NonceStore::connect(&db_url).await.unwrap());
    let v1 = Ap2RoleVerifier::new_with_signer_and_store(
        role_id.clone(),
        signer.clone(),
        issuers.clone(),
        checkouts.clone(),
        store1,
    )
    .unwrap();
    let challenge = v1.issue_challenge_async("tenant-test", now).await.unwrap();
    drop(v1);

    // Process 2 (fresh connection pool & verifier): attest using persisted nonce.
    let store2 = Arc::new(PgAp2NonceStore::connect(&db_url).await.unwrap());
    let v2 = Ap2RoleVerifier::new_with_signer_and_store(
        role_id.clone(),
        signer.clone(),
        issuers.clone(),
        checkouts.clone(),
        store2,
    )
    .unwrap();
    let req = build_ap2_attest_fixture(
        &issuer_key,
        &holder_key,
        &checkout_key,
        &role_id,
        &challenge.nonce,
        now + 5,
    );
    let resp = v2
        .attest_async("tenant-test", &req)
        .await
        .expect("persisted nonce must survive restart and attest once");
    let sig = Signature::from_slice(&resp.role_signature).unwrap();
    VerifyingKey::from_bytes(&kms_pk)
        .unwrap()
        .verify_strict(&resp.role.digest().0, &sig)
        .expect("KMS attestation signature must verify strictly");
    drop(v2);

    // Process 3 (fresh connection pool & verifier): replaying the consumed nonce MUST fail.
    let store3 = Arc::new(PgAp2NonceStore::connect(&db_url).await.unwrap());
    let v3 =
        Ap2RoleVerifier::new_with_signer_and_store(role_id, signer, issuers, checkouts, store3)
            .unwrap();
    let replay_err = v3
        .attest_async("tenant-test", &req)
        .await
        .expect_err("consumed nonce must remain rejected after restart");
    assert!(
        replay_err.contains("consumed"),
        "expected consumed nonce error, got: {replay_err}"
    );
}

#[tokio::test(flavor = "current_thread")]
async fn host_payment_executor_enforces_shared_http_egress_controls() {
    use arkhe_runtime_client::http_egress::{build_hardened_http_client, MAX_HTTP_RESPONSE_BYTES};
    use axum::{
        http::{header, HeaderMap},
        routing::any,
    };
    use std::sync::atomic::AtomicBool;
    use std::time::Duration;

    let signer: Arc<dyn WerSigner> = Arc::new(
        arkhe_runtime::portable_wer::InMemoryEd25519Signer::new(SigningKey::from_bytes(&[7u8; 32])),
    );

    // 1. Rejeita destinos de metadados/link-local e userinfo (anti-SSRF).
    for forbidden_url in [
        "https://169.254.169.254/latest/meta-data/",
        "http://169.254.169.254/latest/meta-data/",
        "https://metadata.google.internal/computeMetadata/v1/",
        "https://[fe80::1]/settle",
        "https://user:pass@rail.example.com/settle",
    ] {
        let mut channels = BTreeMap::new();
        channels.insert(
            "pix".into(),
            HostPaymentChannel {
                channel_id: "ch-pix-ssrf".into(),
                settlement_rail: forbidden_url.into(),
                credential_secret: "host-only-secret-0123456789".into(),
                allowed_currencies: vec!["BRL".into()],
                max_amount_minor: 100_000,
            },
        );
        assert!(
            HostPaymentExecutor::new_with_signer(
                HostPaymentChannelConfig { channels },
                Arc::clone(&signer),
            )
            .is_err(),
            "HostPaymentExecutor deve rejeitar {forbidden_url}"
        );
    }

    // 2. Servidor loopback para validar HTTP 302 sem vazamento de Authorization e corpo > 2 MiB.
    let redirect_hits = Arc::new(AtomicUsize::new(0));
    let auth_leaked = Arc::new(AtomicBool::new(false));
    let hits_clone = Arc::clone(&redirect_hits);
    let leaked_clone = Arc::clone(&auth_leaked);

    let app = Router::new()
        .route(
            "/redirect-302",
            post(|| async {
                (
                    StatusCode::FOUND,
                    [(header::LOCATION, "/redirect-target")],
                    "redirecting",
                )
            }),
        )
        .route(
            "/redirect-target",
            any(move |headers: HeaderMap| {
                let hits = Arc::clone(&hits_clone);
                let leaked = Arc::clone(&leaked_clone);
                async move {
                    hits.fetch_add(1, Ordering::SeqCst);
                    if headers.contains_key(header::AUTHORIZATION) {
                        leaked.store(true, Ordering::SeqCst);
                    }
                    (
                        StatusCode::OK,
                        Json(serde_json::json!({ "rail_receipt_id": "leaked", "status": "ok" })),
                    )
                }
            }),
        )
        .route(
            "/oversized",
            post(|| async {
                let pad = "a".repeat(MAX_HTTP_RESPONSE_BYTES + 1024);
                (
                    StatusCode::OK,
                    Json(serde_json::json!({
                        "rail_receipt_id": "rail-oversized",
                        "status": pad
                    })),
                )
            }),
        );

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let intent = WorkIntent {
        requested_by: "agent-pay".into(),
        intent_type: WorkIntentType::Publish,
        target: Digest32([5u8; 32]),
        parameters_digest: Digest32([6u8; 32]),
        request_identity: RequestIdentity(Digest32([7u8; 32])),
        claimed_created_at: 1_700_000_000,
        context: vec![],
        context_refs: vec![],
    };
    let execution = PaymentExecution {
        network: "pix".into(),
        payee: "merchant-br-1".into(),
        currency: "BRL".into(),
        amount_minor: 2_500,
        instrument_digest: Digest32([8u8; 32]),
        checkout_sha256: [9u8; 32],
    };

    let make_exec = |path: &str| {
        let mut channels = BTreeMap::new();
        channels.insert(
            "pix".into(),
            HostPaymentChannel {
                channel_id: "ch-pix-egress".into(),
                settlement_rail: format!("http://{addr}{path}"),
                credential_secret: "host-only-secret-0123456789".into(),
                allowed_currencies: vec!["BRL".into()],
                max_amount_minor: 100_000,
            },
        );
        HostPaymentExecutor::new_with_client_and_signer(
            HostPaymentChannelConfig { channels },
            Arc::clone(&signer),
            build_hardened_http_client(Some(Duration::from_secs(5)), "settlement rail").unwrap(),
            true,
        )
        .unwrap()
    };

    let redirect_err = make_exec("/redirect-302")
        .execute_payment_async(&intent, &execution)
        .await
        .expect_err("HTTP 302 no trilho de liquidação deve ser rejeitado");
    assert!(
        redirect_err.contains("302"),
        "esperado erro HTTP 302, obtido: {redirect_err}"
    );
    assert_eq!(redirect_hits.load(Ordering::SeqCst), 0);
    assert!(!auth_leaked.load(Ordering::SeqCst));

    let oversized_err = make_exec("/oversized")
        .execute_payment_async(&intent, &execution)
        .await
        .expect_err("resposta > 2 MiB do trilho de liquidação deve ser rejeitada");
    assert!(
        oversized_err.contains("exceeds maximum size limit"),
        "esperado erro de limite de tamanho, obtido: {oversized_err}"
    );

    server.abort();
}
