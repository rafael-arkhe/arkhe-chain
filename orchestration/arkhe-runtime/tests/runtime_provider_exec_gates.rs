//! Integration tests for embedded provider execution, capability gating,
//! strict `0600` signing key files, persistent AP2 nonces, and fail-closed
//! AP2 route mounting in `arkhe-runtime`.

use arkhe_core::{
    evidence::{EvidenceEnvelope, EvidenceReader},
    formal_proof::Ap2Flow,
    work::{ContextEntry, ContextKind, RequestIdentity, WorkIntent, WorkIntentType},
    worker::{CognitiveOperation, WorkerExecutionRecord},
    Digest32,
};
use arkhe_governance::{EvidenceKindRequirement, PolicyBinding, PolicyResolver, PolicyVerdict};
use arkhe_kernel::{
    broker::{AsyncCapabilityExecutor, AsyncDispatchJournal, Reservation},
    kill_switch_model::EStopState,
    AuthorizationDecision, ContainmentGate,
};
use arkhe_runtime::{
    ap2_role_connector::{
        build_required_ap2_role_router, build_signed_sd_jwt, make_sd_disclosure, sign_eddsa_jws,
        Ap2AttestRequest, Ap2NonceStore, Ap2RoleVerifier, Ap2RoleVerifierConfig,
    },
    exec_dispatch::{
        ExecAdapterCapabilityExecutor, HttpExternalProviderClient, HttpExternalProviderConfig,
        HttpProviderEndpointConfig,
    },
    policy::{load_strict_signing_key_file, parse_capability_gate_json},
    Runtime,
};
use arkhe_verify_core::hash::sha256;
use arkhe_wormgraph::WormGraph;
use async_trait::async_trait;
use axum::{
    extract::State,
    http::{HeaderMap, StatusCode},
    routing::post,
    Json, Router,
};
use ed25519_dalek::SigningKey;
use serde_json::{json, Value};
use std::{
    collections::{BTreeMap, HashMap},
    fs,
    sync::{Arc, Mutex},
    time::Duration,
};

struct AllowAllResolver;

impl PolicyResolver for AllowAllResolver {
    fn resolve(&self, _intent: &WorkIntent, _binding: &PolicyBinding) -> PolicyVerdict {
        PolicyVerdict::Allow
    }

    fn required_worker_evidence(
        &self,
        _intent: &WorkIntent,
        _binding: &PolicyBinding,
    ) -> Option<EvidenceKindRequirement> {
        Some(EvidenceKindRequirement {
            allowed_modules: vec!["analyzer-v1".into()],
            allowed_operations: vec![CognitiveOperation::Analyze],
        })
    }
}

fn sample_intent(principal: &str, request_key: &[u8]) -> WorkIntent {
    let source = Digest32::blake3(b"TEST:SRC\0", request_key);
    let params = Digest32::blake3(b"TEST:PARAMS\0", request_key);
    WorkIntent {
        requested_by: principal.into(),
        intent_type: WorkIntentType::Publish,
        target: Digest32::blake3(b"TEST:TARGET\0", b"provider-target"),
        parameters_digest: params,
        context: vec![ContextEntry {
            kind: ContextKind::SourceReport,
            hash: source,
        }],
        context_refs: vec![source],
        request_identity: RequestIdentity::new(request_key),
        claimed_created_at: 1_700_000_000,
    }
}

#[derive(Default)]
struct TrackingDispatchJournal {
    slots: Mutex<HashMap<(String, Digest32), (Digest32, String, Option<Vec<u8>>)>>,
}

impl TrackingDispatchJournal {
    fn status_of(&self, caller: &str, op: Digest32) -> Option<(String, Option<Vec<u8>>)> {
        self.slots
            .lock()
            .unwrap()
            .get(&(caller.to_owned(), op))
            .map(|(_, status, receipt)| (status.clone(), receipt.clone()))
    }
}

#[async_trait]
impl AsyncDispatchJournal for TrackingDispatchJournal {
    async fn check_global_kill_switch(&self) -> Result<(), String> {
        Ok(())
    }

    async fn reserve(
        &self,
        caller: &str,
        operation: Digest32,
        binding: Digest32,
    ) -> Result<Reservation, String> {
        let mut guard = self.slots.lock().unwrap();
        let key = (caller.to_owned(), operation);
        match guard.get(&key) {
            None => {
                guard.insert(key, (binding, "UNCERTAIN".into(), None));
                Ok(Reservation::Acquired)
            }
            Some((existing, _, _)) if *existing != binding => Err("binding conflict".into()),
            Some((_, status, Some(receipt))) if status == "COMPLETED" => {
                Ok(Reservation::Replay(receipt.clone()))
            }
            Some((_, status, None)) if status == "UNCERTAIN" => Ok(Reservation::Uncertain),
            _ => Err("corrupted state".into()),
        }
    }

    async fn complete(
        &self,
        caller: &str,
        operation: Digest32,
        binding: Digest32,
        receipt: &[u8],
    ) -> Result<(), String> {
        let mut guard = self.slots.lock().unwrap();
        let key = (caller.to_owned(), operation);
        match guard.get_mut(&key) {
            Some((existing, status, slot)) if *existing == binding && status == "UNCERTAIN" => {
                *status = "COMPLETED".into();
                *slot = Some(receipt.to_vec());
                Ok(())
            }
            _ => Err("invalid completion transition".into()),
        }
    }
}

#[tokio::test]
async fn containment_gate_with_capability_gate_enforces_capabilities() {
    let now = 1_700_000_000u64;
    let cap_json = json!([{
        "principal": "alice",
        "action": "Publish",
        "scope": "pol-runtime-1",
        "expires_at": now + 3600
    }])
    .to_string();
    let cap_gate = parse_capability_gate_json(&cap_json, now).expect("valid capabilities");
    let gate =
        ContainmentGate::with_capability_gate(AllowAllResolver, cap_gate, EStopState::Nominal);
    assert!(
        gate.capability_gate_enforced(),
        "ContainmentGate::with_capability_gate must enable capability enforcement"
    );

    let runtime = Runtime { gate };
    let store = WormGraph::new();
    let policy = PolicyBinding {
        policy_id: "pol-runtime-1".into(),
        version: 1,
        policy_digest: Digest32::blake3(b"TEST:POL\0", b"pol-runtime-1"),
    };
    let unauthorized = sample_intent("mallory", b"req-unauth-1");
    let worker = WorkerExecutionRecord {
        classification: None,
        operation: Some(CognitiveOperation::Analyze),
        module_id: "analyzer-v1".into(),
        module_version: "1.0.0".into(),
        execution_id: "exec-1".into(),
        input_digest: unauthorized.digest(),
        output_digest: unauthorized.parameters_digest,
        evidence_refs: vec![],
        confidence_bps: Some(9_500),
        uncertainty_note: None,
        formal_invariant_proof: None,
    };
    let metrics = arkhe_kernel::AgiAuthorizationMetrics {
        transition: arkhe_kernel::agi_gate::AgiTransitionMetrics {
            prev: arkhe_kernel::agi_gate::AgiStateMetrics {
                safety_e6: 950_000,
                utility_e6: 900_000,
                capability_e6: 700_000,
            },
            prev_violations: 0,
            next: arkhe_kernel::agi_gate::AgiStateMetrics {
                safety_e6: 960_000,
                utility_e6: 910_000,
                capability_e6: 750_000,
            },
            next_violations: 0,
        },
        perturbed: None,
        rsi_step_delta: None,
    };
    let decision = runtime
        .authorize_protected_work(
            &store,
            &unauthorized,
            &worker,
            &policy,
            None,
            None,
            now as i64,
            &metrics,
        )
        .await;
    match decision {
        AuthorizationDecision::Reject { reason } => {
            assert!(
                reason.contains("capability gate denied"),
                "expected capability gate denial, got: {reason}"
            );
        }
        AuthorizationDecision::Allow { .. } => {
            panic!("unauthorized principal must be denied by capability gate");
        }
    }
}

#[tokio::test]
async fn exec_adapter_fails_closed_without_configured_provider() {
    let store = Arc::new(WormGraph::new());
    let executor = ExecAdapterCapabilityExecutor::default_with_store(store);
    let intent = sample_intent("alice", b"req-unconfigured-1");

    let err = executor
        .execute(&intent)
        .await
        .expect_err("unconfigured provider must fail closed");
    assert!(
        err.contains("external provider not configured"),
        "unexpected error: {err}"
    );
}

#[derive(Clone)]
struct MockProviderState {
    expected_token: String,
    calls: Arc<Mutex<Vec<(Option<String>, Value)>>>,
    mode: Arc<Mutex<MockProviderMode>>,
}

#[derive(Clone, Copy)]
enum MockProviderMode {
    Accept,
    FailHttp500,
    DelaySecs(u64),
}

async fn mock_provider_handler(
    State(state): State<MockProviderState>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> (StatusCode, Json<Value>) {
    let expected_auth = format!("Bearer {}", state.expected_token);
    if headers.get("authorization").and_then(|v| v.to_str().ok()) != Some(expected_auth.as_str()) {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({"error": "unauthorized"})),
        );
    }
    let idem_key = headers
        .get("idempotency-key")
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);
    state.calls.lock().unwrap().push((idem_key.clone(), body));

    let mode = *state.mode.lock().unwrap();
    match mode {
        MockProviderMode::Accept => (
            StatusCode::OK,
            Json(json!({
                "receipt_id": format!("prov-rcpt-{}", idem_key.unwrap_or_default()),
                "status": "settled",
                "provider_ref": "ext-99"
            })),
        ),
        MockProviderMode::FailHttp500 => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({"error": "provider failure"})),
        ),
        MockProviderMode::DelaySecs(secs) => {
            tokio::time::sleep(Duration::from_secs(secs)).await;
            (
                StatusCode::OK,
                Json(json!({"receipt_id": "too-late", "status": "delayed"})),
            )
        }
    }
}

#[tokio::test]
async fn exec_adapter_dispatches_provider_with_operation_id_idempotency_and_marks_failures_uncertain(
) {
    let calls = Arc::new(Mutex::new(Vec::new()));
    let mode = Arc::new(Mutex::new(MockProviderMode::Accept));
    let token = "host-provider-secret-token-123456";
    let state = MockProviderState {
        expected_token: token.into(),
        calls: calls.clone(),
        mode: mode.clone(),
    };
    let app = Router::new()
        .route("/execute", post(mock_provider_handler))
        .with_state(state);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server_task = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let mut providers = BTreeMap::new();
    providers.insert(
        "Publish".into(),
        HttpProviderEndpointConfig {
            provider_id: "mock-publish-provider".into(),
            endpoint_url: format!("http://{addr}/execute"),
            bearer_token: token.into(),
            timeout_secs: 1,
        },
    );
    let client = HttpExternalProviderClient::new_with_client(
        HttpExternalProviderConfig { providers },
        reqwest::Client::new(),
        true,
    )
    .expect("loopback test provider client must construct");

    let store = Arc::new(WormGraph::new());
    let executor = ExecAdapterCapabilityExecutor::default_with_store(store.clone())
        .with_provider(Arc::new(client));
    let journal = TrackingDispatchJournal::default();

    // 1. Happy path: admit -> external provider dispatch -> journal COMPLETED with provider receipt.
    let intent_ok = sample_intent("alice", b"req-provider-ok");
    let op_ok = intent_ok.operation_id();
    let binding_ok = Digest32::blake3(b"TEST:BIND\0", b"ok");
    assert!(matches!(
        journal.reserve("alice", op_ok, binding_ok).await.unwrap(),
        Reservation::Acquired
    ));
    let receipt_bytes = executor
        .execute(&intent_ok)
        .await
        .expect("configured provider dispatch must succeed");
    journal
        .complete("alice", op_ok, binding_ok, &receipt_bytes)
        .await
        .unwrap();

    let receipt_json: Value = serde_json::from_slice(&receipt_bytes).unwrap();
    assert_eq!(receipt_json["provider_id"], "mock-publish-provider");
    assert_eq!(
        receipt_json["idempotency_key"],
        Value::String(op_ok.to_hex())
    );
    assert_eq!(
        receipt_json["provider_receipt_id"],
        Value::String(format!("prov-rcpt-{}", op_ok.to_hex()))
    );
    // Verify evidence was committed to store by arkhe_exec_adapter::admit before provider dispatch.
    let analysis_hex = receipt_json["analysis_digest"].as_str().unwrap();
    let analysis_digest = Digest32(hex::decode(analysis_hex).unwrap().try_into().unwrap());
    assert!(store.get(analysis_digest).await.unwrap().is_some());

    // Verify Idempotency-Key header matched WorkIntent::operation_id().to_hex().
    {
        let recorded = calls.lock().unwrap();
        assert_eq!(recorded.len(), 1);
        assert_eq!(recorded[0].0.as_deref(), Some(op_ok.to_hex().as_str()));
    }

    // 2. Failed provider call (HTTP 500): journal stays UNCERTAIN and subsequent retry sees Uncertain.
    *mode.lock().unwrap() = MockProviderMode::FailHttp500;
    let intent_fail = sample_intent("alice", b"req-provider-fail");
    let op_fail = intent_fail.operation_id();
    let binding_fail = Digest32::blake3(b"TEST:BIND\0", b"fail");
    assert!(matches!(
        journal
            .reserve("alice", op_fail, binding_fail)
            .await
            .unwrap(),
        Reservation::Acquired
    ));
    assert!(executor.execute(&intent_fail).await.is_err());
    let (status_fail, receipt_fail) = journal.status_of("alice", op_fail).unwrap();
    assert_eq!(status_fail, "UNCERTAIN");
    assert!(receipt_fail.is_none());
    assert!(matches!(
        journal
            .reserve("alice", op_fail, binding_fail)
            .await
            .unwrap(),
        Reservation::Uncertain
    ));

    // 3. Timed-out provider call: journal stays UNCERTAIN.
    *mode.lock().unwrap() = MockProviderMode::DelaySecs(3);
    let intent_timeout = sample_intent("alice", b"req-provider-timeout");
    let op_timeout = intent_timeout.operation_id();
    let binding_timeout = Digest32::blake3(b"TEST:BIND\0", b"timeout");
    assert!(matches!(
        journal
            .reserve("alice", op_timeout, binding_timeout)
            .await
            .unwrap(),
        Reservation::Acquired
    ));
    let timeout_err = executor
        .execute(&intent_timeout)
        .await
        .expect_err("timed-out provider must fail");
    assert!(
        timeout_err.contains("transport/timeout error"),
        "unexpected timeout error: {timeout_err}"
    );
    let (status_to, receipt_to) = journal.status_of("alice", op_timeout).unwrap();
    assert_eq!(status_to, "UNCERTAIN");
    assert!(receipt_to.is_none());

    server_task.abort();
}

/// Shared persistent nonce store simulating a database across verifier restarts.
#[derive(Default)]
struct SharedPersistentNonceStore {
    rows: Mutex<BTreeMap<(String, String, String), (i64, Option<i64>)>>,
}

#[async_trait]
impl Ap2NonceStore for SharedPersistentNonceStore {
    async fn insert_nonce(
        &self,
        tenant_id: &str,
        role_id: &str,
        nonce: &str,
        issued_at: i64,
        expires_at: i64,
    ) -> Result<(), String> {
        let mut guard = self.rows.lock().unwrap();
        guard.retain(|_, (exp, _)| *exp > issued_at);
        guard.insert(
            (tenant_id.to_owned(), role_id.to_owned(), nonce.to_owned()),
            (expires_at, None),
        );
        Ok(())
    }

    async fn consume_nonce(
        &self,
        tenant_id: &str,
        role_id: &str,
        nonce: &str,
        now: i64,
    ) -> Result<(), String> {
        let mut guard = self.rows.lock().unwrap();
        let Some((expires_at, consumed_at)) =
            guard.get_mut(&(tenant_id.to_owned(), role_id.to_owned(), nonce.to_owned()))
        else {
            return Err("unknown or already consumed kb+jwt nonce".into());
        };
        if consumed_at.is_some() {
            return Err("unknown or already consumed kb+jwt nonce".into());
        }
        *consumed_at = Some(now);
        if *expires_at <= now {
            return Err("kb+jwt nonce expired".into());
        }
        Ok(())
    }
}

#[tokio::test]
async fn ap2_role_verifier_persists_nonces_and_rejects_replays_across_restart() {
    let role_key = SigningKey::from_bytes(&[0x11; 32]);
    let issuer_key = SigningKey::from_bytes(&[0x22; 32]);
    let holder_key = SigningKey::from_bytes(&[0x33; 32]);
    let merchant_key = SigningKey::from_bytes(&[0x44; 32]);

    let mut trusted_issuer_keys = BTreeMap::new();
    trusted_issuer_keys.insert(
        "https://cp.arkhe.test".into(),
        issuer_key.verifying_key().to_bytes(),
    );
    let mut trusted_checkout_keys = BTreeMap::new();
    trusted_checkout_keys.insert(
        "https://merchant.arkhe.test".into(),
        merchant_key.verifying_key().to_bytes(),
    );

    let shared_store = Arc::new(SharedPersistentNonceStore::default());

    let verifier_before_restart = Ap2RoleVerifier::with_nonce_store(
        Ap2RoleVerifierConfig {
            role_id: "arkhe-ap2-role-restart".into(),
            role_signing_key: role_key.clone(),
            trusted_issuer_keys: trusted_issuer_keys.clone(),
            trusted_checkout_keys: trusted_checkout_keys.clone(),
        },
        shared_store.clone(),
    )
    .unwrap();

    let now = 1_700_000_000i64;
    let challenge = verifier_before_restart
        .issue_challenge("tenant-test", now)
        .await
        .expect("challenge issuance must succeed");

    // Simulate process restart: drop original verifier and construct a fresh one on the same persistent store.
    drop(verifier_before_restart);
    let verifier_after_restart = Ap2RoleVerifier::with_nonce_store(
        Ap2RoleVerifierConfig {
            role_id: "arkhe-ap2-role-restart".into(),
            role_signing_key: role_key,
            trusted_issuer_keys,
            trusted_checkout_keys,
        },
        shared_store,
    )
    .unwrap();

    let checkout_jwt = sign_eddsa_jws(
        Some("jwt"),
        &json!({
            "iss": "https://merchant.arkhe.test",
            "payee": "merchant-1",
            "currency": "BRL",
            "amount_minor": 5000,
            "network": "pix",
            "iat": now - 10
        }),
        &merchant_key,
    )
    .unwrap();
    let checkout_sha256 = sha256(checkout_jwt.as_bytes());
    let instrument_digest = Digest32([0x55; 32]);
    let disclosures = vec![
        make_sd_disclosure("s1", "network", json!("pix")).unwrap(),
        make_sd_disclosure("s2", "payee", json!("merchant-1")).unwrap(),
        make_sd_disclosure("s3", "currency", json!("BRL")).unwrap(),
        make_sd_disclosure("s4", "amount_minor", json!(5000)).unwrap(),
        make_sd_disclosure("s5", "instrument_digest", json!(instrument_digest.to_hex())).unwrap(),
        make_sd_disclosure("s6", "checkout_sha256", json!(hex::encode(checkout_sha256))).unwrap(),
    ];
    let closed_sd_jwt = build_signed_sd_jwt(
        &issuer_key,
        &holder_key,
        "https://cp.arkhe.test",
        "jti-restart-1",
        now - 10,
        now + 300,
        &disclosures,
        "arkhe-ap2-role-restart",
        &challenge.nonce,
        now,
    )
    .unwrap();

    let req = Ap2AttestRequest {
        flow: Ap2Flow::Direct,
        principal: "alice".into(),
        operation_id: Digest32([0x77; 32]),
        policy_digest: Digest32([0x88; 32]),
        closed_sd_jwt,
        open_sd_jwt: None,
        checkout_jwt,
        now,
    };

    // Pending challenge issued before restart must succeed after restart.
    verifier_after_restart
        .attest("tenant-test", &req)
        .await
        .expect("challenge issued before restart must be valid after restart");

    // Replaying the same nonce after consumption must be rejected.
    let replay_err = verifier_after_restart
        .attest("tenant-test", &req)
        .await
        .expect_err("replayed nonce must be rejected");
    assert!(
        replay_err.contains("already consumed"),
        "unexpected replay error: {replay_err}"
    );
}

#[test]
fn required_ap2_router_fails_closed_when_url_absent() {
    let err = build_required_ap2_role_router(None, "token-12345678901234567890123456789012", true)
        .err()
        .expect("required AP2 router must fail when URL is absent");
    assert!(err.contains("ARKHE_AP2_ROLE_URL"));

    let empty_err =
        build_required_ap2_role_router(Some("   "), "token-12345678901234567890123456789012", true)
            .err()
            .expect("required AP2 router must fail when URL is blank");
    assert!(empty_err.contains("ARKHE_AP2_ROLE_URL"));

    assert!(
        build_required_ap2_role_router(None, "token-12345678901234567890123456789012", false)
            .unwrap()
            .is_none()
    );

    let mounted = build_required_ap2_role_router(
        Some("http://127.0.0.1:8791"),
        "token-12345678901234567890123456789012",
        true,
    )
    .expect("valid URL must mount");
    assert!(mounted.is_some());
}

#[cfg(unix)]
#[test]
fn signing_key_file_rejects_missing_and_non_0600_modes() {
    use std::os::unix::fs::PermissionsExt;

    let dir = std::env::temp_dir().join(format!("arkhe-strict-key-{}", uuid::Uuid::new_v4()));
    fs::create_dir_all(&dir).unwrap();
    let key_path = dir.join("daemon.key.hex");

    assert!(load_strict_signing_key_file(&key_path, "daemon").is_err());

    fs::write(&key_path, hex::encode([0x99u8; 32])).unwrap();
    fs::set_permissions(&key_path, fs::Permissions::from_mode(0o644)).unwrap();
    assert!(load_strict_signing_key_file(&key_path, "daemon").is_err());

    fs::set_permissions(&key_path, fs::Permissions::from_mode(0o600)).unwrap();
    let loaded = load_strict_signing_key_file(&key_path, "daemon").unwrap();
    assert_eq!(loaded.to_bytes(), [0x99u8; 32]);

    let _ = fs::remove_dir_all(&dir);
}

#[allow(dead_code)]
fn _assert_evidence_envelope_type(_: EvidenceEnvelope) {}

#[tokio::test(flavor = "current_thread")]
async fn external_provider_client_enforces_shared_http_egress_controls() {
    use arkhe_runtime_client::http_egress::{build_hardened_http_client, MAX_HTTP_RESPONSE_BYTES};
    use axum::{
        http::{header, HeaderMap, StatusCode},
        routing::any,
        Json,
    };
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    // 1. Rejeita destinos de metadados/link-local e userinfo (anti-SSRF).
    for forbidden_url in [
        "https://169.254.169.254/latest/meta-data/",
        "http://169.254.169.254/latest/meta-data/",
        "https://metadata.google.internal/computeMetadata/v1/",
        "https://[fe80::1]/execute",
        "https://user:pass@provider.example.com/execute",
    ] {
        let mut providers = BTreeMap::new();
        providers.insert(
            "Publish".into(),
            HttpProviderEndpointConfig {
                provider_id: "ssrf-provider".into(),
                endpoint_url: forbidden_url.into(),
                bearer_token: "host-provider-secret-token-123456".into(),
                timeout_secs: 5,
            },
        );
        assert!(
            HttpExternalProviderClient::new(HttpExternalProviderConfig { providers }).is_err(),
            "HttpExternalProviderClient deve rejeitar {forbidden_url}"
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
                        Json(serde_json::json!({ "receipt_id": "leaked", "status": "ok" })),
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
                        "receipt_id": "prov-oversized",
                        "status": pad
                    })),
                )
            }),
        );

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let make_client = |path: &str| {
        let mut providers = BTreeMap::new();
        providers.insert(
            "Publish".into(),
            HttpProviderEndpointConfig {
                provider_id: "egress-provider".into(),
                endpoint_url: format!("http://{addr}{path}"),
                bearer_token: "host-provider-secret-token-123456".into(),
                timeout_secs: 5,
            },
        );
        HttpExternalProviderClient::new_with_client(
            HttpExternalProviderConfig { providers },
            build_hardened_http_client(None, "external provider").unwrap(),
            true,
        )
        .unwrap()
    };

    let sample_req = |op_suffix: &str| arkhe_runtime::exec_dispatch::ExternalProviderRequest {
        intent_digest: "aa".repeat(32),
        operation_id: format!("op-{op_suffix}"),
        idempotency_key: format!("idem-{op_suffix}"),
        requested_by: "alice".into(),
        intent_type: "Publish".into(),
        target: "bb".repeat(32),
        parameters_digest: "cc".repeat(32),
        analysis_digest: "dd".repeat(32),
        source_digest: "ee".repeat(32),
        output_digest: "ff".repeat(32),
        invariant_id: "inv-test".into(),
        module_id: "mod-test".into(),
    };

    let redirect_err = arkhe_runtime::exec_dispatch::ExternalProviderClient::dispatch(
        &make_client("/redirect-302"),
        &sample_req("redirect"),
    )
    .await
    .expect_err("HTTP 302 no provedor externo deve ser rejeitado");
    assert!(
        redirect_err.contains("302"),
        "esperado erro HTTP 302, obtido: {redirect_err}"
    );
    assert_eq!(redirect_hits.load(Ordering::SeqCst), 0);
    assert!(!auth_leaked.load(Ordering::SeqCst));

    let oversized_err = arkhe_runtime::exec_dispatch::ExternalProviderClient::dispatch(
        &make_client("/oversized"),
        &sample_req("oversized"),
    )
    .await
    .expect_err("resposta > 2 MiB do provedor externo deve ser rejeitada");
    assert!(
        oversized_err.contains("exceeds maximum size limit"),
        "esperado erro de limite de tamanho, obtido: {oversized_err}"
    );

    server.abort();
}

#[tokio::test(flavor = "current_thread")]
async fn http_external_provider_client_enforces_ssrf_no_redirect_and_bounded_body() {
    use arkhe_runtime::exec_dispatch::{ExternalProviderClient, ExternalProviderRequest};
    use arkhe_runtime::portable_wer::MAX_HTTP_RESPONSE_BYTES;
    use axum::http::header;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    let mk_cfg = |url: &str| {
        let mut providers = BTreeMap::new();
        providers.insert(
            "Publish".into(),
            HttpProviderEndpointConfig {
                provider_id: "hardened-provider".into(),
                endpoint_url: url.into(),
                bearer_token: "host-provider-secret-token-123456".into(),
                timeout_secs: 5,
            },
        );
        HttpExternalProviderConfig { providers }
    };

    // 1. Fail-closed URL validation: reject metadata/link-local, userinfo, and non-https in production.
    for forbidden_url in [
        "https://169.254.169.254/latest/meta-data/",
        "https://user:pass@provider.example/execute",
        "http://provider.example/execute",
        "http://127.0.0.1:9999/execute",
    ] {
        assert!(
            HttpExternalProviderClient::new(mk_cfg(forbidden_url)).is_err(),
            "HttpExternalProviderClient::new must reject {forbidden_url}"
        );
    }

    // 2. Hostile loopback server testing HTTP 302 redirect (no Bearer leak) and >2 MiB body.
    let redirect_hits = Arc::new(AtomicUsize::new(0));
    let redirect_leaked_auth = Arc::new(AtomicBool::new(false));
    let hits_clone = Arc::clone(&redirect_hits);
    let leaked_clone = Arc::clone(&redirect_leaked_auth);

    let hostile_app = Router::new()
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
            axum::routing::any(move |headers: HeaderMap| {
                let hits = Arc::clone(&hits_clone);
                let leaked = Arc::clone(&leaked_clone);
                async move {
                    hits.fetch_add(1, Ordering::SeqCst);
                    if headers.contains_key(header::AUTHORIZATION) {
                        leaked.store(true, Ordering::SeqCst);
                    }
                    (
                        StatusCode::OK,
                        Json(json!({ "receipt_id": "leaked-rcpt", "status": "ok" })),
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
                    Json(json!({
                        "receipt_id": "oversized-rcpt",
                        "status": pad
                    })),
                )
            }),
        );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server_task = tokio::spawn(async move {
        let _ = axum::serve(listener, hostile_app).await;
    });

    let req = ExternalProviderRequest {
        intent_digest: "aa".repeat(32),
        operation_id: "bb".repeat(32),
        idempotency_key: "bb".repeat(32),
        requested_by: "agent-sec".into(),
        intent_type: "Publish".into(),
        target: "cc".repeat(32),
        parameters_digest: "dd".repeat(32),
        analysis_digest: "ee".repeat(32),
        source_digest: "ff".repeat(32),
        output_digest: "11".repeat(32),
        invariant_id: "inv-1".into(),
        module_id: "mod-1".into(),
    };

    let redirect_client = HttpExternalProviderClient::new_with_loopback(
        mk_cfg(&format!("http://{addr}/redirect-302")),
        true,
    )
    .expect("loopback redirect provider client must construct");
    let redirect_err = redirect_client
        .dispatch(&req)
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
        "Bearer token must never leak across HTTP 302 redirect"
    );

    let oversized_client = HttpExternalProviderClient::new_with_loopback(
        mk_cfg(&format!("http://{addr}/oversized")),
        true,
    )
    .expect("loopback oversized provider client must construct");
    let oversized_err = oversized_client
        .dispatch(&req)
        .await
        .expect_err("response body > 2 MiB must be rejected");
    assert!(
        oversized_err.contains("maximum size limit"),
        "expected bounded-body size limit error, got: {oversized_err}"
    );

    server_task.abort();
}
