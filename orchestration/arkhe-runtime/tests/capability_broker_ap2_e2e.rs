#![cfg(feature = "sqlite-dispatch")]

use arkhe_core::{
    formal_proof::{
        Ap2Flow, PaymentCheckpoint, PaymentExecution, PaymentPolicy, PaymentProof,
        ProofCarryingOutput,
    },
    work::{ContextEntry, ContextKind, RequestIdentity, WorkIntent, WorkIntentType},
    worker::{CognitiveOperation, WorkerExecutionRecord},
    Digest32,
};
use arkhe_governance::{authenticated::AuthenticatedResolver, PolicyBinding};
use arkhe_kernel::{
    broker::CapabilityBroker, broker_sqlite::SqliteDispatchJournal, ContainmentGate,
};
use arkhe_runtime::{
    ap2_role_connector::{
        ap2_role_client_router, ap2_role_service_router, build_signed_sd_jwt, make_sd_disclosure,
        sign_eddsa_jws, Ap2AttestRequest, Ap2AttestResponse, Ap2ChallengeResponse, Ap2RoleVerifier,
        Ap2RoleVerifierConfig, HttpAp2RoleConnector,
    },
    capability_broker_daemon::{
        current_effective_uid, enforce_l1_uid_separation, AdmittedPaymentEvidence,
        BrokerAdminRequest, BrokerDaemonState, BrokerDispatchRequest, HostPaymentChannel,
        HostPaymentChannelConfig, HostPaymentExecutor, HostPaymentPolicyResolver,
        HostPaymentReceipt, SettlementRailRequest, SettlementRailResponse,
    },
};
use arkhe_verify_core::{
    hash::sha256,
    mmr::{profile::AKG_MMR_V2_PROFILE_DIGEST_HEX, Mmr},
    payment,
    policy::{
        Action, Context as AuthContext, Intent as AuthIntent, Policy as AuthPolicy,
        Request as AuthRequest, SignedIntent, WorkerRecord as AuthWorkerRecord,
    },
};
use ed25519_dalek::{Signer, SigningKey};
use serde_json::json;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::{
    atomic::{AtomicBool, AtomicU64, Ordering},
    Arc, Mutex,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tracing::Instrument;

const TEST_RAIL_SECRET: &str = "host-only-secret-token-0123456789";

struct TestKeys {
    issuer: SigningKey,
    holder: SigningKey,
    merchant: SigningKey,
    role: SigningKey,
    log: SigningKey,
    broker_receipt: SigningKey,
}

impl TestKeys {
    fn deterministic() -> Self {
        Self {
            issuer: SigningKey::from_bytes(&[11; 32]),
            holder: SigningKey::from_bytes(&[12; 32]),
            merchant: SigningKey::from_bytes(&[13; 32]),
            role: SigningKey::from_bytes(&[14; 32]),
            log: SigningKey::from_bytes(&[15; 32]),
            broker_receipt: SigningKey::from_bytes(&[16; 32]),
        }
    }
}

fn policy_binding() -> PolicyBinding {
    PolicyBinding {
        policy_id: "ap2-prod-payment".into(),
        version: 1,
        policy_digest: Digest32([77; 32]),
    }
}

#[derive(Debug, Clone)]
struct RecordedRailCall {
    authorization: Option<String>,
    idempotency_key: Option<String>,
    payload: SettlementRailRequest,
}

struct MockHttpsRail {
    url: String,
    http_client: reqwest::Client,
    calls: Arc<Mutex<Vec<RecordedRailCall>>>,
    fail_transport: Arc<AtomicBool>,
    task: tokio::task::JoinHandle<()>,
}

impl MockHttpsRail {
    async fn start() -> Self {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();

        let certified =
            rcgen::generate_simple_self_signed(vec!["127.0.0.1".into(), "localhost".into()])
                .expect("generate self-signed cert");
        let cert_der = certified.cert.der().clone();
        let key_der =
            rustls::pki_types::PrivateKeyDer::Pkcs8(certified.signing_key.serialize_der().into());

        let server_cfg = rustls::ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .expect("rustls protocol versions")
        .with_no_client_auth()
        .with_single_cert(vec![cert_der.clone()], key_der)
        .expect("rustls server config");
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(server_cfg));

        let reqwest_cert = reqwest::Certificate::from_der(cert_der.as_ref()).expect("reqwest cert");
        let http_client = reqwest::Client::builder()
            .add_root_certificate(reqwest_cert)
            .timeout(std::time::Duration::from_secs(5))
            .build()
            .expect("reqwest client");

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let calls: Arc<Mutex<Vec<RecordedRailCall>>> = Arc::new(Mutex::new(Vec::new()));
        let calls_ref = Arc::clone(&calls);
        let fail_transport = Arc::new(AtomicBool::new(false));
        let fail_ref = Arc::clone(&fail_transport);
        let seq = Arc::new(AtomicU64::new(0));

        let task = tokio::spawn(async move {
            loop {
                let Ok((tcp, _)) = listener.accept().await else {
                    break;
                };
                let acceptor = acceptor.clone();
                let calls_ref = Arc::clone(&calls_ref);
                let fail_ref = Arc::clone(&fail_ref);
                let seq = Arc::clone(&seq);
                tokio::spawn(async move {
                    let Ok(mut tls) = acceptor.accept(tcp).await else {
                        return;
                    };
                    let mut buf = Vec::new();
                    let mut chunk = [0u8; 4096];
                    let header_end = loop {
                        let Ok(n) = tls.read(&mut chunk).await else {
                            return;
                        };
                        if n == 0 {
                            return;
                        }
                        buf.extend_from_slice(&chunk[..n]);
                        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                            break pos + 4;
                        }
                    };
                    let header_text = String::from_utf8_lossy(&buf[..header_end]).to_string();
                    let mut content_length: usize = 0;
                    let mut authorization: Option<String> = None;
                    let mut idempotency_key: Option<String> = None;
                    for line in header_text.lines().skip(1) {
                        if let Some((k, v)) = line.split_once(':') {
                            match k.trim().to_ascii_lowercase().as_str() {
                                "content-length" => {
                                    content_length = v.trim().parse().unwrap_or(0);
                                }
                                "authorization" => {
                                    authorization = Some(v.trim().to_owned());
                                }
                                "idempotency-key" => {
                                    idempotency_key = Some(v.trim().to_owned());
                                }
                                _ => {}
                            }
                        }
                    }
                    while buf.len() < header_end + content_length {
                        let Ok(n) = tls.read(&mut chunk).await else {
                            return;
                        };
                        if n == 0 {
                            break;
                        }
                        buf.extend_from_slice(&chunk[..n]);
                    }
                    let body = &buf[header_end..header_end + content_length];
                    let Ok(payload) = serde_json::from_slice::<SettlementRailRequest>(body) else {
                        let resp = b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                        let _ = tls.write_all(resp).await;
                        return;
                    };
                    calls_ref.lock().unwrap().push(RecordedRailCall {
                        authorization: authorization.clone(),
                        idempotency_key: idempotency_key.clone(),
                        payload,
                    });

                    if fail_ref.load(Ordering::SeqCst) {
                        // Drop the TLS stream abruptly to simulate an uncertain transport failure.
                        drop(tls);
                        return;
                    }

                    if authorization.as_deref() != Some(&format!("Bearer {TEST_RAIL_SECRET}")) {
                        let resp = b"HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                        let _ = tls.write_all(resp).await;
                        return;
                    }

                    let id = seq.fetch_add(1, Ordering::SeqCst) + 1;
                    let resp_body = serde_json::to_vec(&SettlementRailResponse {
                        rail_receipt_id: format!("rail-tx-{id:04}"),
                        status: Some("settled".into()),
                    })
                    .unwrap();
                    let header = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        resp_body.len()
                    );
                    let _ = tls.write_all(header.as_bytes()).await;
                    let _ = tls.write_all(&resp_body).await;
                    let _ = tls.shutdown().await;
                });
            }
        });

        Self {
            url: format!("https://{addr}/v1/settle"),
            http_client,
            calls,
            fail_transport,
            task,
        }
    }

    fn channels(&self) -> HostPaymentChannelConfig {
        let mut channels = BTreeMap::new();
        channels.insert(
            "pix-sandbox".into(),
            HostPaymentChannel {
                channel_id: "ch-pix-01".into(),
                settlement_rail: self.url.clone(),
                credential_secret: TEST_RAIL_SECRET.into(),
                allowed_currencies: vec!["BRL".into()],
                max_amount_minor: 500_000,
            },
        );
        HostPaymentChannelConfig { channels }
    }

    fn executor(&self, receipt_signer: SigningKey) -> HostPaymentExecutor {
        HostPaymentExecutor::new_with_client(
            self.channels(),
            receipt_signer,
            self.http_client.clone(),
            false,
        )
        .expect("HTTPS mock rail executor must construct")
    }

    fn call_count(&self) -> usize {
        self.calls.lock().unwrap().len()
    }

    fn recorded_calls(&self) -> Vec<RecordedRailCall> {
        self.calls.lock().unwrap().clone()
    }
}

impl Drop for MockHttpsRail {
    fn drop(&mut self) {
        self.task.abort();
    }
}

const TEST_AP2_DELEGATION_KEY: &[u8] = b"test-ap2-role-delegation-key-32b!";

fn test_ap2_auth_config() -> Arc<arkhe_runtime::http_auth::HttpAuthConfig> {
    Arc::new(arkhe_runtime::http_auth::HttpAuthConfig {
        static_token: String::new(),
        static_actor: String::new(),
        allow_static_dev_token: false,
        delegation_key: Some(TEST_AP2_DELEGATION_KEY.to_vec()),
        jti_replay_cache: Arc::new(arkhe_runtime::http_auth::JtiReplayCache::default()),
        fencing_epoch_guard: Arc::new(arkhe_runtime::http_auth::FencingEpochGuard::default()),
    })
}

type ObservedAp2TraceHeaders = Arc<Mutex<Vec<(String, Option<String>, Option<String>)>>>;

async fn spawn_local_ap2_role_service_with_trace_capture(
    keys: &TestKeys,
) -> (String, tokio::task::JoinHandle<()>, ObservedAp2TraceHeaders) {
    let mut trusted_issuer_keys = BTreeMap::new();
    trusted_issuer_keys.insert(
        "https://cp.arkhe.test".into(),
        keys.issuer.verifying_key().to_bytes(),
    );
    let mut trusted_checkout_keys = BTreeMap::new();
    trusted_checkout_keys.insert(
        "https://merchant.arkhe.test".into(),
        keys.merchant.verifying_key().to_bytes(),
    );
    let verifier = Arc::new(
        Ap2RoleVerifier::new(Ap2RoleVerifierConfig {
            role_id: "arkhe-ap2-role-1".into(),
            role_signing_key: keys.role.clone(),
            trusted_issuer_keys,
            trusted_checkout_keys,
        })
        .unwrap(),
    );
    let observed: ObservedAp2TraceHeaders = Arc::new(Mutex::new(Vec::new()));
    let observed_mw = Arc::clone(&observed);
    let app =
        ap2_role_service_router(verifier, test_ap2_auth_config()).layer(axum::middleware::from_fn(
            move |req: axum::extract::Request, next: axum::middleware::Next| {
                let observed = Arc::clone(&observed_mw);
                async move {
                    let path = req.uri().path().to_owned();
                    let traceparent = req
                        .headers()
                        .get("traceparent")
                        .and_then(|v| v.to_str().ok())
                        .map(str::to_owned);
                    let tracestate = req
                        .headers()
                        .get("tracestate")
                        .and_then(|v| v.to_str().ok())
                        .map(str::to_owned);
                    observed
                        .lock()
                        .unwrap()
                        .push((path, traceparent, tracestate));
                    next.run(req).await
                }
            },
        ));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    (format!("http://{addr}"), handle, observed)
}

async fn spawn_local_ap2_role_service(keys: &TestKeys) -> (String, tokio::task::JoinHandle<()>) {
    let (url, handle, _) = spawn_local_ap2_role_service_with_trace_capture(keys).await;
    (url, handle)
}

#[allow(clippy::too_many_arguments)]
async fn build_real_ap2_payment_bundle(
    connector: &HttpAp2RoleConnector,
    keys: &TestKeys,
    flow: Ap2Flow,
    jti: &str,
    policy_digest: Digest32,
    request_id: &[u8],
    extra_disclosure: Option<(&str, serde_json::Value)>,
    now: i64,
) -> (
    WorkIntent,
    WorkerExecutionRecord,
    PaymentPolicy,
    PaymentProof,
) {
    let closed_challenge = connector
        .request_challenge("tenant-test")
        .await
        .expect("challenge issuance must succeed");
    assert_eq!(closed_challenge.aud, "arkhe-ap2-role-1");

    let instrument_digest = Digest32([0x42; 32]);
    let checkout_jwt = sign_eddsa_jws(
        Some("jwt"),
        &json!({
            "iss": "https://merchant.arkhe.test",
            "payee": "merchant-acquirer-01",
            "currency": "BRL",
            "amount_minor": 12500,
            "network": "pix-sandbox",
            "iat": now - 15
        }),
        &keys.merchant,
    )
    .unwrap();
    let checkout_sha256 = sha256(checkout_jwt.as_bytes());

    let mut disclosures = vec![
        make_sd_disclosure("s1", "network", json!("pix-sandbox")).unwrap(),
        make_sd_disclosure("s2", "payee", json!("merchant-acquirer-01")).unwrap(),
        make_sd_disclosure("s3", "currency", json!("BRL")).unwrap(),
        make_sd_disclosure("s4", "amount_minor", json!(12500)).unwrap(),
        make_sd_disclosure(
            "s5",
            "instrument_digest",
            json!(hex::encode(instrument_digest.0)),
        )
        .unwrap(),
        make_sd_disclosure("s6", "checkout_sha256", json!(hex::encode(checkout_sha256))).unwrap(),
    ];
    if let Some((claim_name, val)) = extra_disclosure {
        disclosures.push(make_sd_disclosure("s-extra", claim_name, val).unwrap());
    }

    let closed_sd_jwt = build_signed_sd_jwt(
        &keys.issuer,
        &keys.holder,
        "https://cp.arkhe.test",
        jti,
        now - 10,
        now + 300,
        &disclosures,
        "arkhe-ap2-role-1",
        &closed_challenge.nonce,
        now - 2,
    )
    .unwrap();

    let open_sd_jwt = match flow {
        Ap2Flow::Direct => None,
        Ap2Flow::Autonomous => {
            let open_challenge = connector
                .request_challenge("tenant-test")
                .await
                .expect("open mandate challenge issuance must succeed");
            let open_disclosures = vec![
                make_sd_disclosure("o1", "network", json!("pix-sandbox")).unwrap(),
                make_sd_disclosure("o2", "currency", json!("BRL")).unwrap(),
                make_sd_disclosure("o3", "max_amount_minor", json!(50000)).unwrap(),
            ];
            Some(
                build_signed_sd_jwt(
                    &keys.issuer,
                    &keys.holder,
                    "https://cp.arkhe.test",
                    "open-mandate-001",
                    now - 30,
                    now + 600,
                    &open_disclosures,
                    "arkhe-ap2-role-1",
                    &open_challenge.nonce,
                    now - 25,
                )
                .unwrap(),
            )
        }
    };

    let expected_exec = PaymentExecution {
        network: "pix-sandbox".into(),
        payee: "merchant-acquirer-01".into(),
        currency: "BRL".into(),
        amount_minor: 12500,
        instrument_digest,
        checkout_sha256,
    };

    let mut intent = WorkIntent {
        intent_type: WorkIntentType::ApproveExpense,
        requested_by: "sandbox-agent-01".into(),
        request_identity: RequestIdentity::new(request_id),
        target: payment::closed_digest(&closed_sd_jwt),
        parameters_digest: expected_exec.digest(),
        context: vec![],
        context_refs: vec![],
        claimed_created_at: now * 1_000_000_000,
    };

    let attest_resp = connector
        .request_attestation(
            "tenant-test",
            &Ap2AttestRequest {
                flow: flow.clone(),
                principal: intent.requested_by.clone(),
                operation_id: intent.operation_id(),
                policy_digest,
                closed_sd_jwt: closed_sd_jwt.clone(),
                open_sd_jwt: open_sd_jwt.clone(),
                checkout_jwt: checkout_jwt.clone(),
                now,
            },
        )
        .await
        .expect("external AP2 role service should attest valid SD-JWT");

    let anchored_token = open_sd_jwt.as_ref().unwrap_or(&closed_sd_jwt);
    let mmr = Mmr::from_raw_leaves(&[anchored_token.as_bytes().to_vec()]);
    let root = mmr.root();
    let inclusion_proof = mmr.generate_proof(0).unwrap();
    let checkpoint = PaymentCheckpoint {
        profile_digest: AKG_MMR_V2_PROFILE_DIGEST_HEX.into(),
        root,
        leaf_count: 1,
        issued_at: match flow {
            Ap2Flow::Direct => now - 5,
            Ap2Flow::Autonomous => now - 20,
        },
    };
    let checkpoint_signature = keys.log.sign(&checkpoint.digest().0).to_bytes().to_vec();

    let proof = PaymentProof {
        role: attest_resp.role.clone(),
        role_signature: attest_resp.role_signature,
        closed_sd_jwt,
        open_sd_jwt,
        checkout_jwt,
        checkpoint_signature,
        leaf_index: 0,
        proof: inclusion_proof,
    };

    let worker = WorkerExecutionRecord {
        classification: None,
        operation: Some(CognitiveOperation::Analyze),
        module_id: "ap2-payment-worker".into(),
        module_version: "1.0.0".into(),
        input_digest: proof.role.digest(),
        output_digest: proof.role.execution.digest(),
        evidence_refs: vec![],
        confidence_bps: Some(10000),
        uncertainty_note: None,
        execution_id: format!("exec-{}", closed_challenge.nonce),
        formal_invariant_proof: None,
    };
    intent.context = vec![
        ContextEntry {
            kind: ContextKind::SourceReport,
            hash: worker.input_digest,
        },
        ContextEntry {
            kind: ContextKind::AnalysisRecord,
            hash: worker.digest(),
        },
    ];

    let payment_policy = PaymentPolicy {
        version: 1,
        role_id: "arkhe-ap2-role-1".into(),
        role_public_key: keys.role.verifying_key().to_bytes(),
        log_public_key: keys.log.verifying_key().to_bytes(),
        retained_checkpoint: checkpoint,
        now: now + 2,
        max_role_age: 60,
        max_checkpoint_age: 60,
        pinned_jwks: None,
    };

    (intent, worker, payment_policy, proof)
}

#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn isolated_broker_daemon_ap2_e2e_kill_switch_replay_and_presentation_reuse_rejection() {
    use arkhe_runtime::capability_broker_daemon::unix_sockets::{
        bind_admin_listener, bind_dispatch_listener, send_admin_command, send_dispatch_request,
        serve_admin_listener, serve_dispatch_listener,
    };

    static TELEMETRY_INIT: tokio::sync::OnceCell<()> = tokio::sync::OnceCell::const_new();
    TELEMETRY_INIT
        .get_or_init(|| async {
            let _ = arkhe_telemetry::init("arkhe-runtime-ap2-e2e-test", "info").await;
        })
        .await;

    let keys = TestKeys::deterministic();
    let (role_url, role_task, role_trace_headers) =
        spawn_local_ap2_role_service_with_trace_capture(&keys).await;
    let rail = MockHttpsRail::start().await;
    let connector = HttpAp2RoleConnector::new(&role_url, TEST_AP2_DELEGATION_KEY.to_vec()).unwrap();
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;

    let parent_trace_id = "0af7651916cd43dd8448eb211c80319c";
    let mut incoming_trace = HashMap::new();
    incoming_trace.insert(
        "traceparent".to_string(),
        format!("00-{parent_trace_id}-b7ad6b7169203331-01"),
    );
    incoming_trace.insert("tracestate".to_string(), "arkhe=ap2-role".to_string());
    let ap2_span = tracing::info_span!("test.ap2_role_connector.bundle");
    arkhe_telemetry::restore_parent(&ap2_span, &incoming_trace);

    let (intent, worker, payment_policy, proof) = build_real_ap2_payment_bundle(
        &connector,
        &keys,
        Ap2Flow::Direct,
        "cred-mandate-9001",
        policy_binding().policy_digest,
        b"op-req-1",
        None,
        now,
    )
    .instrument(ap2_span)
    .await;

    {
        let observed = role_trace_headers.lock().unwrap();
        for expected_path in ["/v1/ap2/challenge", "/v1/ap2/attest"] {
            let matching: Vec<_> = observed
                .iter()
                .filter(|(path, _, _)| path == expected_path)
                .collect();
            assert!(
                !matching.is_empty(),
                "mock arkhe-ap2-role deve receber requisição em {expected_path}"
            );
            for (_, tp, ts) in matching {
                let received_tp = tp.as_deref().unwrap_or_else(|| {
                    panic!(
                        "mock arkhe-ap2-role em {expected_path} deve receber cabeçalho W3C traceparent"
                    )
                });
                let parts: Vec<&str> = received_tp.split('-').collect();
                assert_eq!(
                    parts.len(),
                    4,
                    "traceparent W3C em {expected_path} deve ter 4 segmentos, obtido: {received_tp}"
                );
                assert_eq!(parts[0], "00");
                assert_eq!(
                    parts[1], parent_trace_id,
                    "traceparent em {expected_path} deve preservar o trace_id pai, obtido: {received_tp}"
                );
                assert_eq!(parts[2].len(), 16);
                assert_eq!(parts[3].len(), 2);
                assert_eq!(
                    ts.as_deref(),
                    Some("arkhe=ap2-role"),
                    "mock arkhe-ap2-role em {expected_path} deve receber cabeçalho W3C tracestate"
                );
            }
        }
    }

    let tmp = std::env::temp_dir().join(format!("arkhe-broker-e2e-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&tmp).unwrap();
    let db_path = tmp.join("journal.sqlite");
    let admin_sock = tmp.join("admin.sock");
    let dispatch_sock = tmp.join("dispatch.sock");

    let executor = rail.executor(keys.broker_receipt.clone());
    let resolver = HostPaymentPolicyResolver {
        payment_policy: payment_policy.clone(),
        allowed_modules: vec!["ap2-payment-worker".into()],
    };
    let my_uid = current_effective_uid().unwrap();
    let state = Arc::new(
        BrokerDaemonState::open_halted_with_gate(
            &db_path,
            resolver,
            arkhe_gate::Gate {
                capabilities: vec![arkhe_kernel::capability_for_intent(
                    &intent,
                    &policy_binding(),
                    u64::MAX,
                )],
            },
            executor,
            vec![my_uid],
        )
        .unwrap()
        .with_allowed_dispatch_uids(vec![my_uid])
        .unwrap(),
    );

    let admin_listener = bind_admin_listener(&admin_sock, &state).unwrap();
    let dispatch_listener = bind_dispatch_listener(&dispatch_sock, &state).unwrap();
    let admin_task = tokio::spawn(serve_admin_listener(admin_listener, Arc::clone(&state)));
    let dispatch_task = tokio::spawn(serve_dispatch_listener(
        dispatch_listener,
        Arc::clone(&state),
    ));

    // 1. Daemon starts fail-closed (halted) and rejects dispatch before operator disengages.
    let status_resp = send_admin_command(&admin_sock, &BrokerAdminRequest::Status)
        .await
        .unwrap();
    assert!(status_resp.ok);
    assert!(status_resp.state.as_ref().unwrap().engaged);

    let dispatch_req = BrokerDispatchRequest {
        intent: intent.clone(),
        worker: worker.clone(),
        policy: policy_binding().into(),
        proof: ProofCarryingOutput::PaymentMandate(Box::new(proof.clone())),
        authenticated_policy_request: None,
    };
    let halted_resp = send_dispatch_request(&dispatch_sock, &dispatch_req)
        .await
        .unwrap();
    assert!(!halted_resp.ok);
    assert!(halted_resp
        .error
        .as_deref()
        .unwrap_or("")
        .contains("kill_switch_engaged"));
    assert_eq!(rail.call_count(), 0);

    // 2. Authenticated OS peer (SO_PEERCRED) disengages the global kill switch.
    let disengage_resp = send_admin_command(
        &admin_sock,
        &BrokerAdminRequest::Disengage {
            reason: "operator-qualified-activation".into(),
        },
    )
    .await
    .unwrap();
    assert!(disengage_resp.ok);
    assert!(!disengage_resp.state.as_ref().unwrap().engaged);
    assert!(disengage_resp
        .operator
        .as_deref()
        .unwrap_or("")
        .starts_with(&format!("os-uid:{my_uid}")));
    assert!(disengage_resp.state.as_ref().unwrap().updated_at_ns > 0);

    // 3. Guarded AP2 payment executes through HostPaymentExecutor -> HTTPS settlement rail.
    let ok_resp = send_dispatch_request(&dispatch_sock, &dispatch_req)
        .await
        .unwrap();
    assert!(ok_resp.ok, "unexpected error: {:?}", ok_resp.error);
    let receipt: HostPaymentReceipt = ok_resp.receipt.unwrap();
    assert_eq!(receipt.receipt_id, "rail-tx-0001");
    assert_eq!(receipt.network, "pix-sandbox");
    assert_eq!(receipt.payee, "merchant-acquirer-01");
    assert_eq!(receipt.currency, "BRL");
    assert_eq!(receipt.amount_minor, 12500);
    assert_eq!(receipt.channel_id, "ch-pix-01");
    let receipt_json = serde_json::to_string(&receipt).unwrap();
    assert!(
        !receipt_json.contains(TEST_RAIL_SECRET),
        "rail credential must never appear in receipt"
    );

    let recorded = rail.recorded_calls();
    assert_eq!(recorded.len(), 1);
    assert_eq!(
        recorded[0].authorization.as_deref(),
        Some(format!("Bearer {TEST_RAIL_SECRET}").as_str())
    );
    assert_eq!(
        recorded[0].idempotency_key.as_deref(),
        Some(intent.operation_id().to_hex().as_str())
    );
    assert_eq!(recorded[0].payload.network, "pix-sandbox");
    assert_eq!(recorded[0].payload.payee, "merchant-acquirer-01");
    assert_eq!(recorded[0].payload.currency, "BRL");
    assert_eq!(recorded[0].payload.amount_minor, 12500);

    // 4. Retrying the exact same request replays the exact receipt without re-calling HTTPS rail.
    let replay_resp = send_dispatch_request(&dispatch_sock, &dispatch_req)
        .await
        .unwrap();
    assert!(replay_resp.ok);
    assert_eq!(replay_resp.receipt.unwrap(), receipt);
    assert_eq!(rail.call_count(), 1);

    // 5. A different SD-JWT presentation (different disclosure + fresh KB-JWT nonce) of the SAME
    //    credential (`cred-mandate-9001`) maps to the same `closed_mandate_id` and is rejected!
    let (alt_intent, alt_worker, _alt_policy, alt_proof) = build_real_ap2_payment_bundle(
        &connector,
        &keys,
        Ap2Flow::Direct,
        "cred-mandate-9001",
        policy_binding().policy_digest,
        b"op-req-alt-presentation",
        Some(("memo", json!("alternate-disclosure-claim"))),
        now,
    )
    .await;
    assert_eq!(
        alt_proof.role.closed_mandate_id, proof.role.closed_mandate_id,
        "same credential jti must derive identical closed_mandate_id across presentations"
    );
    assert_ne!(alt_proof.closed_sd_jwt, proof.closed_sd_jwt);
    let alt_resp = send_dispatch_request(
        &dispatch_sock,
        &BrokerDispatchRequest {
            intent: alt_intent,
            worker: alt_worker,
            policy: policy_binding().into(),
            proof: ProofCarryingOutput::PaymentMandate(Box::new(alt_proof)),
            authenticated_policy_request: None,
        },
    )
    .await
    .unwrap();
    assert!(
        !alt_resp.ok,
        "reused credential presentation must fail closed"
    );
    assert_eq!(rail.call_count(), 1);

    // 6. Operator re-engages kill switch during an incident -> subsequent dispatch fails closed.
    let engage_resp = send_admin_command(
        &admin_sock,
        &BrokerAdminRequest::Engage {
            reason: "incident-containment".into(),
        },
    )
    .await
    .unwrap();
    assert!(engage_resp.ok);
    assert!(engage_resp.state.as_ref().unwrap().engaged);

    let audit_resp = send_admin_command(&admin_sock, &BrokerAdminRequest::Audit)
        .await
        .unwrap();
    assert!(audit_resp.ok);
    let audit = audit_resp.audit.unwrap();
    assert!(audit.len() >= 2);
    assert!(audit.iter().all(|e| e.updated_at_ns >= 0));

    let after_halt = send_dispatch_request(&dispatch_sock, &dispatch_req)
        .await
        .unwrap();
    assert!(!after_halt.ok);
    assert!(after_halt
        .error
        .as_deref()
        .unwrap_or("")
        .contains("kill_switch_engaged"));

    admin_task.abort();
    dispatch_task.abort();
    role_task.abort();
    let _ = std::fs::remove_dir_all(&tmp);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ap2_autonomous_flow_and_authenticated_profile_combined_mandate_nonce_consumption() {
    let keys = TestKeys::deterministic();
    let (role_url, role_task) = spawn_local_ap2_role_service(&keys).await;
    let rail = MockHttpsRail::start().await;
    let connector = HttpAp2RoleConnector::new(&role_url, TEST_AP2_DELEGATION_KEY.to_vec()).unwrap();
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;

    let mut allowed = BTreeSet::new();
    allowed.insert(("ap2-payment-worker".into(), "1.0.0".into()));
    let auth_policy = AuthPolicy {
        policy_id: "ap2-prod-payment".into(),
        max_amount_cents: 500_000,
        allowed,
    };
    let auth_policy_digest = Digest32(auth_policy.digest());
    let auth_policy_binding = PolicyBinding {
        policy_id: "ap2-prod-payment".into(),
        version: 1,
        policy_digest: auth_policy_digest,
    };

    let (intent, worker, payment_policy, proof) = build_real_ap2_payment_bundle(
        &connector,
        &keys,
        Ap2Flow::Autonomous,
        "cred-auto-7001",
        auth_policy_digest,
        b"op-auto-1",
        None,
        now,
    )
    .await;

    let caller_signer = SigningKey::from_bytes(&[31; 32]);
    let worker_signer = SigningKey::from_bytes(&[32; 32]);
    let action = Action {
        operation_id: intent.operation_id().to_hex(),
        amount_cents: proof.role.execution.amount_minor,
        module_id: worker.module_id.clone(),
        module_version: worker.module_version.clone(),
        payload: intent.parameters_digest.0.to_vec(),
    };
    let auth_intent = AuthIntent {
        principal_id: intent.requested_by.clone(),
        audience: "arkhe-capability-broker".into(),
        policy_digest: auth_policy_digest.0,
        not_before: now - 60,
        expires_at: now + 600,
        action: action.clone(),
    };
    let intent_sig = caller_signer
        .sign(&auth_intent.signed_message())
        .to_bytes()
        .to_vec();
    let mut auth_worker = AuthWorkerRecord {
        worker_id: "ap2-worker-key-1".into(),
        action: action.clone(),
        intent_digest: auth_intent.digest(),
        signature: vec![],
    };
    auth_worker.signature = worker_signer
        .sign(&auth_worker.signed_message())
        .to_bytes()
        .to_vec();
    let record_hash = auth_worker.digest();
    let auth_req = AuthRequest {
        parameters_digest: auth_intent.digest(),
        record_hash,
        action,
        worker_record: auth_worker,
        signed_intent: SignedIntent {
            intent: auth_intent,
            signature: intent_sig,
        },
    };
    let auth_req_bytes = serde_json::to_vec(&auth_req).unwrap();

    let mut principal_keys = BTreeMap::new();
    principal_keys.insert(
        intent.requested_by.clone(),
        caller_signer.verifying_key().to_bytes(),
    );
    let mut worker_keys = BTreeMap::new();
    worker_keys.insert(
        "ap2-worker-key-1".into(),
        worker_signer.verifying_key().to_bytes(),
    );
    let auth_ctx = AuthContext {
        policy: auth_policy,
        principal_keys,
        worker_keys,
        audience: "arkhe-capability-broker".into(),
        now,
    };

    let base_resolver = HostPaymentPolicyResolver {
        payment_policy: payment_policy.clone(),
        allowed_modules: vec!["ap2-payment-worker".into()],
    };
    let auth_resolver = AuthenticatedResolver::new(base_resolver, auth_ctx);

    let db_path = std::env::temp_dir().join(format!(
        "arkhe-broker-auth-ap2-{}.sqlite",
        uuid::Uuid::new_v4()
    ));
    let mut journal = SqliteDispatchJournal::open_halted(&db_path).unwrap();
    journal
        .disengage_global_kill_switch("os-uid:0", "test-activation", 1)
        .unwrap();
    let executor = rail.executor(keys.broker_receipt.clone());
    let mut broker = CapabilityBroker::new(
        ContainmentGate::with_capability_gate(
            auth_resolver,
            arkhe_gate::Gate {
                capabilities: vec![arkhe_kernel::capability_for_intent(
                    &intent,
                    &auth_policy_binding,
                    u64::MAX,
                )],
            },
            arkhe_kernel::kill_switch_model::EStopState::Nominal,
        ),
        journal,
        executor,
    );

    let evidence = AdmittedPaymentEvidence {
        worker: worker.clone(),
        proof: ProofCarryingOutput::PaymentMandate(Box::new(proof.clone())),
        policy_digest: auth_policy_digest,
        authenticated_policy_request: Some(auth_req_bytes.clone()),
    };

    // Combined AP2 closed_mandate_id + authenticated caller nonce executes atomically.
    let receipt_bytes = broker
        .execute_payment(&intent, &worker, &auth_policy_binding, &evidence)
        .await
        .expect("authenticated AP2 autonomous payment must succeed");
    let receipt: HostPaymentReceipt = serde_json::from_slice(&receipt_bytes).unwrap();
    assert_eq!(receipt.amount_minor, 12500);
    assert_eq!(receipt.receipt_id, "rail-tx-0001");
    assert_eq!(rail.call_count(), 1);

    // Exact retry replays cached receipt without repeating side effect.
    let replay_bytes = broker
        .execute_payment(&intent, &worker, &auth_policy_binding, &evidence)
        .await
        .expect("exact retry should replay");
    assert_eq!(replay_bytes, receipt_bytes);
    assert_eq!(rail.call_count(), 1);

    drop(broker);
    role_task.abort();
    let _ = std::fs::remove_file(&db_path);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ap2_role_connector_rejects_tampered_sd_jwt_replayed_unknown_and_expired_kb_nonces() {
    static TELEMETRY_INIT: tokio::sync::OnceCell<()> = tokio::sync::OnceCell::const_new();
    TELEMETRY_INIT
        .get_or_init(|| async {
            let _ = arkhe_telemetry::init("arkhe-runtime-ap2-e2e-test", "info").await;
        })
        .await;

    let keys = TestKeys::deterministic();
    let (role_url, role_task, role_trace_headers) =
        spawn_local_ap2_role_service_with_trace_capture(&keys).await;
    let connector = HttpAp2RoleConnector::new(&role_url, TEST_AP2_DELEGATION_KEY.to_vec()).unwrap();
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;

    let parent_trace_id = "0af7651916cd43dd8448eb211c80319c";
    let mut incoming_trace = HashMap::new();
    incoming_trace.insert(
        "traceparent".to_string(),
        format!("00-{parent_trace_id}-b7ad6b7169203331-01"),
    );
    incoming_trace.insert("tracestate".to_string(), "arkhe=ap2-role".to_string());
    let ap2_span = tracing::info_span!("test.ap2_role_connector.negative_suite");
    arkhe_telemetry::restore_parent(&ap2_span, &incoming_trace);

    let (intent, _worker, _policy, proof) = build_real_ap2_payment_bundle(
        &connector,
        &keys,
        Ap2Flow::Direct,
        "cred-neg-01",
        policy_binding().policy_digest,
        b"op-neg-1",
        None,
        now,
    )
    .instrument(ap2_span)
    .await;

    {
        let observed = role_trace_headers.lock().unwrap();
        for expected_path in ["/v1/ap2/challenge", "/v1/ap2/attest"] {
            let matching: Vec<_> = observed
                .iter()
                .filter(|(path, _, _)| path == expected_path)
                .collect();
            assert!(
                !matching.is_empty(),
                "mock arkhe-ap2-role deve receber requisição em {expected_path}"
            );
            for (_, tp, ts) in matching {
                let received_tp = tp.as_deref().unwrap_or_else(|| {
                    panic!(
                        "mock arkhe-ap2-role em {expected_path} deve receber cabeçalho W3C traceparent"
                    )
                });
                let parts: Vec<&str> = received_tp.split('-').collect();
                assert_eq!(parts.len(), 4, "traceparent inválido: {received_tp}");
                assert_eq!(parts[0], "00");
                assert_eq!(parts[1], parent_trace_id);
                assert_eq!(parts[2].len(), 16);
                assert_eq!(parts[3].len(), 2);
                assert_eq!(ts.as_deref(), Some("arkhe=ap2-role"));
            }
        }
    }

    let base_req = Ap2AttestRequest {
        flow: Ap2Flow::Direct,
        principal: intent.requested_by.clone(),
        operation_id: intent.operation_id(),
        policy_digest: policy_binding().policy_digest,
        closed_sd_jwt: proof.closed_sd_jwt.clone(),
        open_sd_jwt: None,
        checkout_jwt: proof.checkout_jwt.clone(),
        now,
    };

    // Case 1: Replaying the exact same valid presentation must fail (single-use kb_nonce consumed).
    let replay_err = connector
        .request_attestation("tenant-test", &base_req)
        .await
        .expect_err("replayed kb+jwt nonce must be rejected");
    assert!(
        replay_err.contains("422") && replay_err.contains("AP2_ATTESTATION_REJECTED"),
        "unexpected error: {replay_err}"
    );

    // Case 2: Unissued/fabricated kb_nonce must be rejected.
    let checkout_sha256 = sha256(proof.checkout_jwt.as_bytes());
    let instrument_digest = Digest32([0x42; 32]);
    let disclosures = vec![
        make_sd_disclosure("s1", "network", json!("pix-sandbox")).unwrap(),
        make_sd_disclosure("s2", "payee", json!("merchant-acquirer-01")).unwrap(),
        make_sd_disclosure("s3", "currency", json!("BRL")).unwrap(),
        make_sd_disclosure("s4", "amount_minor", json!(12500)).unwrap(),
        make_sd_disclosure(
            "s5",
            "instrument_digest",
            json!(hex::encode(instrument_digest.0)),
        )
        .unwrap(),
        make_sd_disclosure("s6", "checkout_sha256", json!(hex::encode(checkout_sha256))).unwrap(),
    ];
    let fabricated_sd_jwt = build_signed_sd_jwt(
        &keys.issuer,
        &keys.holder,
        "https://cp.arkhe.test",
        "cred-neg-unissued",
        now - 10,
        now + 300,
        &disclosures,
        "arkhe-ap2-role-1",
        "fabricated-nonce-never-issued",
        now - 1,
    )
    .unwrap();
    let mut unissued_req = base_req.clone();
    unissued_req.closed_sd_jwt = fabricated_sd_jwt;
    assert!(connector
        .request_attestation("tenant-test", &unissued_req)
        .await
        .is_err());

    // Case 3: Expired challenge nonce (real server clock past challenge expires_at) must be rejected.
    let mut short_ttl_issuers = BTreeMap::new();
    short_ttl_issuers.insert(
        "https://cp.arkhe.test".into(),
        keys.issuer.verifying_key().to_bytes(),
    );
    let mut short_ttl_checkouts = BTreeMap::new();
    short_ttl_checkouts.insert(
        "https://merchant.arkhe.test".into(),
        keys.merchant.verifying_key().to_bytes(),
    );
    let short_ttl_verifier = Arc::new(
        Ap2RoleVerifier::new(Ap2RoleVerifierConfig {
            role_id: "arkhe-ap2-role-1".into(),
            role_signing_key: keys.role.clone(),
            trusted_issuer_keys: short_ttl_issuers,
            trusted_checkout_keys: short_ttl_checkouts,
        })
        .unwrap()
        .with_challenge_ttl(1)
        .unwrap(),
    );
    let short_ttl_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let short_ttl_addr = short_ttl_listener.local_addr().unwrap();
    let short_ttl_app = ap2_role_service_router(short_ttl_verifier, test_ap2_auth_config());
    let short_ttl_task = tokio::spawn(async move {
        let _ = axum::serve(short_ttl_listener, short_ttl_app).await;
    });
    let short_ttl_connector = HttpAp2RoleConnector::new(
        format!("http://{short_ttl_addr}"),
        TEST_AP2_DELEGATION_KEY.to_vec(),
    )
    .unwrap();
    let expiring_challenge = short_ttl_connector
        .request_challenge("tenant-test")
        .await
        .unwrap();
    let expiring_sd_jwt = build_signed_sd_jwt(
        &keys.issuer,
        &keys.holder,
        "https://cp.arkhe.test",
        "cred-neg-expired-nonce",
        now - 10,
        now + 10_000,
        &disclosures,
        "arkhe-ap2-role-1",
        &expiring_challenge.nonce,
        now - 1,
    )
    .unwrap();
    tokio::time::sleep(std::time::Duration::from_secs(2)).await;
    let mut expired_nonce_req = base_req.clone();
    expired_nonce_req.closed_sd_jwt = expiring_sd_jwt;
    let expired_err = short_ttl_connector
        .request_attestation("tenant-test", &expired_nonce_req)
        .await
        .expect_err("expired kb+jwt challenge nonce must be rejected");
    assert!(
        expired_err.contains("422") && expired_err.contains("AP2_ATTESTATION_REJECTED"),
        "unexpected error: {expired_err}"
    );
    short_ttl_task.abort();

    // Case 4: Tampered SD-JWT, tampered checkout_jwt, and missing KB-JWT are rejected.
    let mut bad_sig = base_req.clone();
    bad_sig.closed_sd_jwt.push('A');
    assert!(connector
        .request_attestation("tenant-test", &bad_sig)
        .await
        .is_err());

    let mut bad_checkout = base_req.clone();
    bad_checkout.checkout_jwt.push('A');
    assert!(connector
        .request_attestation("tenant-test", &bad_checkout)
        .await
        .is_err());

    let mut no_kb = base_req.clone();
    let last_tilde = no_kb.closed_sd_jwt.rfind('~').unwrap();
    no_kb.closed_sd_jwt.truncate(last_tilde + 1);
    assert!(connector
        .request_attestation("tenant-test", &no_kb)
        .await
        .is_err());

    // Case 5: Runtime proxy router (`ap2_role_client_router`) delegates /v1/ap2/challenge and
    // /v1/ap2/attest to `arkhe-ap2-role` via `HttpAp2RoleConnector` (authenticated with delegated token).
    let runtime_token = "runtime-api-token-test-0123456789";
    let proxy_app = ap2_role_client_router(
        HttpAp2RoleConnector::new(&role_url, TEST_AP2_DELEGATION_KEY.to_vec()).unwrap(),
        runtime_token.into(),
    );
    let proxy_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_addr = proxy_listener.local_addr().unwrap();
    let proxy_task = tokio::spawn(async move {
        let _ = axum::serve(proxy_listener, proxy_app).await;
    });
    let http = reqwest::Client::new();
    let mint_proxy_token = |tenant: &str, scope: &str| {
        let ts = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64;
        arkhe_runtime_client::sign_delegated_runtime_token(
            &arkhe_runtime_client::DelegatedRuntimeTokenClaims {
                tenant_id: tenant.to_owned(),
                iss: "arkhe-test-client".to_owned(),
                aud: arkhe_runtime_client::RUNTIME_TOKEN_AUDIENCE.to_owned(),
                scope: scope.to_owned(),
                iat: ts,
                exp: ts + 60,
                jti: uuid::Uuid::new_v4().to_string(),
            },
            TEST_AP2_DELEGATION_KEY,
        )
        .unwrap()
    };
    let challenge: Ap2ChallengeResponse = http
        .post(format!("http://{proxy_addr}/v1/ap2/challenge"))
        .bearer_auth(mint_proxy_token(
            "tenant-test",
            arkhe_runtime::ap2_role_connector::AP2_SCOPE_ATTEST,
        ))
        .header(arkhe_runtime::http_auth::HEADER_FENCING_EPOCH, "1")
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    let proxied_sd_jwt = build_signed_sd_jwt(
        &keys.issuer,
        &keys.holder,
        "https://cp.arkhe.test",
        "cred-via-runtime-proxy",
        now - 10,
        now + 300,
        &disclosures,
        "arkhe-ap2-role-1",
        &challenge.nonce,
        now - 1,
    )
    .unwrap();
    let proxy_attest_req = Ap2AttestRequest {
        flow: Ap2Flow::Direct,
        principal: "sandbox-agent-01".into(),
        operation_id: Digest32([99; 32]),
        policy_digest: policy_binding().policy_digest,
        closed_sd_jwt: proxied_sd_jwt,
        open_sd_jwt: None,
        checkout_jwt: proof.checkout_jwt.clone(),
        now,
    };
    let proxy_attest: Ap2AttestResponse = http
        .post(format!("http://{proxy_addr}/v1/ap2/attest"))
        .bearer_auth(mint_proxy_token(
            "tenant-test",
            arkhe_runtime::ap2_role_connector::AP2_SCOPE_ATTEST,
        ))
        .header(arkhe_runtime::http_auth::HEADER_FENCING_EPOCH, "2")
        .json(&proxy_attest_req)
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(proxy_attest.role.role_id, "arkhe-ap2-role-1");

    proxy_task.abort();
    role_task.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ap2_role_http_rejects_unauthenticated_and_forged_tenant_header() {
    use arkhe_runtime::ap2_role_connector::{AP2_MAX_BODY_BYTES, AP2_SCOPE_ATTEST};
    use arkhe_runtime_client::{
        sign_delegated_runtime_token, DelegatedRuntimeTokenClaims, RUNTIME_SCOPE_WORK_SUBMIT,
        RUNTIME_TOKEN_AUDIENCE,
    };

    let keys = TestKeys::deterministic();
    let (role_url, role_task) = spawn_local_ap2_role_service(&keys).await;
    let http = reqwest::Client::new();

    let mint_token = |tenant: &str, scope: &str, jti: &str| {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64;
        sign_delegated_runtime_token(
            &DelegatedRuntimeTokenClaims {
                tenant_id: tenant.to_owned(),
                iss: "arkhe-runtime-test".to_owned(),
                aud: RUNTIME_TOKEN_AUDIENCE.to_owned(),
                scope: scope.to_owned(),
                iat: now,
                exp: now + 60,
                jti: jti.to_owned(),
            },
            TEST_AP2_DELEGATION_KEY,
        )
        .unwrap()
    };

    // 1. Sem Authorization (mesmo com x-tenant-id livre) -> 401 AUTH_REQUIRED.
    let unauth_challenge = http
        .post(format!("{role_url}/v1/ap2/challenge"))
        .header("x-tenant-id", "tenant-victim")
        .send()
        .await
        .unwrap();
    assert_eq!(unauth_challenge.status(), reqwest::StatusCode::UNAUTHORIZED);
    let unauth_body: serde_json::Value = unauth_challenge.json().await.unwrap();
    assert_eq!(unauth_body["code"], "AUTH_REQUIRED");

    let unauth_attest = http
        .post(format!("{role_url}/v1/ap2/attest"))
        .header("x-tenant-id", "tenant-victim")
        .json(&json!({}))
        .send()
        .await
        .unwrap();
    assert_eq!(unauth_attest.status(), reqwest::StatusCode::UNAUTHORIZED);

    // 2. Token delegado sem escopo `ap2:attest` -> 403 INSUFFICIENT_SCOPE.
    let wrong_scope_token = mint_token("tenant-a", RUNTIME_SCOPE_WORK_SUBMIT, "jti-wrong-scope");
    let wrong_scope_resp = http
        .post(format!("{role_url}/v1/ap2/challenge"))
        .bearer_auth(&wrong_scope_token)
        .header(arkhe_runtime::http_auth::HEADER_FENCING_EPOCH, "1")
        .send()
        .await
        .unwrap();
    assert_eq!(wrong_scope_resp.status(), reqwest::StatusCode::FORBIDDEN);
    let wrong_scope_body: serde_json::Value = wrong_scope_resp.json().await.unwrap();
    assert_eq!(wrong_scope_body["code"], "INSUFFICIENT_SCOPE");

    // 3. Token delegado válido para `tenant-a` + cabeçalho `x-tenant-id` forjado (`tenant-victim`) -> 403 TENANT_MISMATCH.
    let forged_header_token = mint_token("tenant-a", AP2_SCOPE_ATTEST, "jti-forged-tenant");
    let forged_resp = http
        .post(format!("{role_url}/v1/ap2/challenge"))
        .bearer_auth(&forged_header_token)
        .header(arkhe_runtime::http_auth::HEADER_FENCING_EPOCH, "2")
        .header("x-tenant-id", "tenant-victim")
        .send()
        .await
        .unwrap();
    assert_eq!(forged_resp.status(), reqwest::StatusCode::FORBIDDEN);
    let forged_body: serde_json::Value = forged_resp.json().await.unwrap();
    assert_eq!(forged_body["code"], "TENANT_MISMATCH");

    // 4. Token delegado válido sem cabeçalho `x-tenant-id` deriva `tenant_id` do ator autenticado.
    let valid_token = mint_token("tenant-a", AP2_SCOPE_ATTEST, "jti-valid-challenge");
    let ok_resp = http
        .post(format!("{role_url}/v1/ap2/challenge"))
        .bearer_auth(&valid_token)
        .header(arkhe_runtime::http_auth::HEADER_FENCING_EPOCH, "3")
        .send()
        .await
        .unwrap();
    assert_eq!(ok_resp.status(), reqwest::StatusCode::OK);
    let _challenge: Ap2ChallengeResponse = ok_resp.json().await.unwrap();

    // 5. Replay do mesmo token delegado (mesmo `jti`) -> 401 AUTH_REQUIRED.
    let replay_resp = http
        .post(format!("{role_url}/v1/ap2/challenge"))
        .bearer_auth(&valid_token)
        .header(arkhe_runtime::http_auth::HEADER_FENCING_EPOCH, "4")
        .send()
        .await
        .unwrap();
    assert_eq!(replay_resp.status(), reqwest::StatusCode::UNAUTHORIZED);

    // 6. Payload acima de `AP2_MAX_BODY_BYTES` -> 413 Payload Too Large.
    let oversized_token = mint_token("tenant-a", AP2_SCOPE_ATTEST, "jti-oversized-body");
    let oversized_resp = http
        .post(format!("{role_url}/v1/ap2/attest"))
        .bearer_auth(&oversized_token)
        .header(arkhe_runtime::http_auth::HEADER_FENCING_EPOCH, "5")
        .header(reqwest::header::CONTENT_TYPE, "application/json")
        .body(vec![b' '; AP2_MAX_BODY_BYTES + 1024])
        .send()
        .await
        .unwrap();
    assert_eq!(
        oversized_resp.status(),
        reqwest::StatusCode::PAYLOAD_TOO_LARGE
    );

    role_task.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ap2_role_attest_ignores_backdated_client_now_for_expired_sd_jwt() {
    use arkhe_runtime::ap2_role_connector::AP2_SCOPE_ATTEST;
    use arkhe_runtime_client::{
        sign_delegated_runtime_token, DelegatedRuntimeTokenClaims, RUNTIME_TOKEN_AUDIENCE,
    };

    let keys = TestKeys::deterministic();
    let (role_url, role_task) = spawn_local_ap2_role_service(&keys).await;
    let connector = HttpAp2RoleConnector::new(&role_url, TEST_AP2_DELEGATION_KEY.to_vec()).unwrap();
    let http = reqwest::Client::new();

    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;

    let challenge = connector
        .request_challenge("tenant-clock-test")
        .await
        .expect("challenge must succeed");

    let instrument_digest = Digest32([0x42; 32]);
    let checkout_jwt = sign_eddsa_jws(
        Some("jwt"),
        &json!({
            "iss": "https://merchant.arkhe.test",
            "payee": "merchant-acquirer-01",
            "currency": "BRL",
            "amount_minor": 12500,
            "network": "pix-sandbox",
            "iat": now - 600
        }),
        &keys.merchant,
    )
    .unwrap();
    let checkout_sha256 = sha256(checkout_jwt.as_bytes());
    let disclosures = vec![
        make_sd_disclosure("s1", "network", json!("pix-sandbox")).unwrap(),
        make_sd_disclosure("s2", "payee", json!("merchant-acquirer-01")).unwrap(),
        make_sd_disclosure("s3", "currency", json!("BRL")).unwrap(),
        make_sd_disclosure("s4", "amount_minor", json!(12500)).unwrap(),
        make_sd_disclosure(
            "s5",
            "instrument_digest",
            json!(hex::encode(instrument_digest.0)),
        )
        .unwrap(),
        make_sd_disclosure("s6", "checkout_sha256", json!(hex::encode(checkout_sha256))).unwrap(),
    ];

    // SD-JWT já expirado em relação ao relógio UTC do servidor (`exp = now - 60`),
    // mas o cliente envia `"now": now - 120` retrodatado no JSON.
    let expired_sd_jwt = build_signed_sd_jwt(
        &keys.issuer,
        &keys.holder,
        "https://cp.arkhe.test",
        "cred-expired-backdated",
        now - 600,
        now - 60,
        &disclosures,
        "arkhe-ap2-role-1",
        &challenge.nonce,
        now - 120,
    )
    .unwrap();

    let backdated_req = Ap2AttestRequest {
        flow: Ap2Flow::Direct,
        principal: "sandbox-agent-01".into(),
        operation_id: Digest32([77; 32]),
        policy_digest: policy_binding().policy_digest,
        closed_sd_jwt: expired_sd_jwt,
        open_sd_jwt: None,
        checkout_jwt: checkout_jwt.clone(),
        now: now - 120,
    };

    let token = sign_delegated_runtime_token(
        &DelegatedRuntimeTokenClaims {
            tenant_id: "tenant-clock-test".to_owned(),
            iss: "arkhe-runtime-test".to_owned(),
            aud: RUNTIME_TOKEN_AUDIENCE.to_owned(),
            scope: AP2_SCOPE_ATTEST.to_owned(),
            iat: now,
            exp: now + 60,
            jti: uuid::Uuid::new_v4().to_string(),
        },
        TEST_AP2_DELEGATION_KEY,
    )
    .unwrap();

    let expired_epoch = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_micros()
        .max(1) as u64;
    let expired_resp = http
        .post(format!("{role_url}/v1/ap2/attest"))
        .bearer_auth(&token)
        .header(
            arkhe_runtime::http_auth::HEADER_FENCING_EPOCH,
            expired_epoch.to_string(),
        )
        .json(&backdated_req)
        .send()
        .await
        .unwrap();
    assert_eq!(
        expired_resp.status(),
        reqwest::StatusCode::UNPROCESSABLE_ENTITY,
        "SD-JWT expirado deve ser rejeitado mesmo com req.now retrodatado"
    );
    let err_body: serde_json::Value = expired_resp.json().await.unwrap();
    assert_eq!(err_body["code"], "AP2_ATTESTATION_REJECTED");

    // Também comprova que uma atestação válida com `req.now` retrodatado (`1`)
    // carimba `validated_at` com o relógio UTC do servidor, e não com o valor do cliente.
    let fresh_challenge = connector
        .request_challenge("tenant-clock-test")
        .await
        .expect("fresh challenge must succeed");
    let valid_sd_jwt = build_signed_sd_jwt(
        &keys.issuer,
        &keys.holder,
        "https://cp.arkhe.test",
        "cred-valid-server-clock",
        now - 10,
        now + 300,
        &disclosures,
        "arkhe-ap2-role-1",
        &fresh_challenge.nonce,
        now - 1,
    )
    .unwrap();
    let valid_req_with_backdated_now = Ap2AttestRequest {
        flow: Ap2Flow::Direct,
        principal: "sandbox-agent-01".into(),
        operation_id: Digest32([78; 32]),
        policy_digest: policy_binding().policy_digest,
        closed_sd_jwt: valid_sd_jwt,
        open_sd_jwt: None,
        checkout_jwt,
        now: 1,
    };
    let attested = connector
        .request_attestation("tenant-clock-test", &valid_req_with_backdated_now)
        .await
        .expect("valid SD-JWT must succeed under server clock");
    assert!(
        attested.role.validated_at >= now - 5,
        "validated_at ({}) deve refletir o relógio do servidor (~{now}), não req.now=1",
        attested.role.validated_at
    );

    role_task.abort();
}

#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn fail_closed_startup_l1_uid_separation_so_peercred_and_uncertain_transport_error() {
    use arkhe_runtime::capability_broker_daemon::unix_sockets::{
        bind_admin_listener, bind_dispatch_listener, send_admin_command, send_dispatch_request,
        serve_admin_listener, serve_dispatch_listener,
    };

    let keys = TestKeys::deterministic();

    // 1. Fail-closed startup checks on HostPaymentExecutor configuration.
    let mut bad_http = BTreeMap::new();
    bad_http.insert(
        "pix-sandbox".into(),
        HostPaymentChannel {
            channel_id: "ch-1".into(),
            settlement_rail: "http://rail.example.com/settle".into(),
            credential_secret: TEST_RAIL_SECRET.into(),
            allowed_currencies: vec!["BRL".into()],
            max_amount_minor: 500_000,
        },
    );
    assert!(
        HostPaymentExecutor::new(
            HostPaymentChannelConfig { channels: bad_http },
            keys.broker_receipt.clone()
        )
        .is_err(),
        "non-HTTPS settlement rail must fail closed"
    );

    let mut short_secret = BTreeMap::new();
    short_secret.insert(
        "pix-sandbox".into(),
        HostPaymentChannel {
            channel_id: "ch-1".into(),
            settlement_rail: "https://rail.example.com/settle".into(),
            credential_secret: "too-short".into(),
            allowed_currencies: vec!["BRL".into()],
            max_amount_minor: 500_000,
        },
    );
    assert!(
        HostPaymentExecutor::new(
            HostPaymentChannelConfig {
                channels: short_secret
            },
            keys.broker_receipt.clone()
        )
        .is_err(),
        "short rail credential must fail closed"
    );

    // 2. L1 UID separation rejects running under the sandbox agent UID.
    let my_uid = current_effective_uid().unwrap();
    assert!(
        enforce_l1_uid_separation(my_uid).is_err(),
        "broker must refuse to start when EUID matches sandbox agent UID"
    );
    assert!(enforce_l1_uid_separation(my_uid.wrapping_add(1)).is_ok());

    // 3. SO_PEERCRED rejects unauthorized admin UID and transport error preserves UNCERTAIN state.
    let (role_url, role_task) = spawn_local_ap2_role_service(&keys).await;
    let rail = MockHttpsRail::start().await;
    rail.fail_transport.store(true, Ordering::SeqCst);
    let connector = HttpAp2RoleConnector::new(&role_url, TEST_AP2_DELEGATION_KEY.to_vec()).unwrap();
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;

    let (intent, worker, payment_policy, proof) = build_real_ap2_payment_bundle(
        &connector,
        &keys,
        Ap2Flow::Direct,
        "cred-uncertain-01",
        policy_binding().policy_digest,
        b"op-uncertain-1",
        None,
        now,
    )
    .await;

    let tmp = std::env::temp_dir().join(format!("arkhe-broker-uncertain-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&tmp).unwrap();
    let db_path = tmp.join("journal.sqlite");
    let admin_sock = tmp.join("admin.sock");
    let dispatch_sock = tmp.join("dispatch.sock");

    // Start with an admin allowlist that does NOT include my_uid -> SO_PEERCRED rejects pre-spawn.
    let unauthorized_state = Arc::new(
        BrokerDaemonState::open_halted(
            &db_path,
            HostPaymentPolicyResolver {
                payment_policy: payment_policy.clone(),
                allowed_modules: vec!["ap2-payment-worker".into()],
            },
            rail.executor(keys.broker_receipt.clone()),
            vec![my_uid.wrapping_add(999)],
        )
        .unwrap(),
    );
    let unauth_listener = bind_admin_listener(&admin_sock, &unauthorized_state).unwrap();
    let unauth_task = tokio::spawn(serve_admin_listener(
        unauth_listener,
        Arc::clone(&unauthorized_state),
    ));
    let unauth_err = send_admin_command(&admin_sock, &BrokerAdminRequest::Status)
        .await
        .expect_err("HardenedUnixListener deve rejeitar UID não autorizado pré-spawn");
    assert!(!unauth_err.is_empty());
    let unauth_direct = unauthorized_state
        .handle_admin_request(my_uid, None, BrokerAdminRequest::Status)
        .await;
    assert!(!unauth_direct.ok);
    assert!(unauth_direct
        .error
        .as_deref()
        .unwrap_or("")
        .contains("unauthorized admin peer UID"));
    unauth_task.abort();
    let _ = std::fs::remove_file(&admin_sock);

    // Restart with authorized admin UID and verify transport error preserves UNCERTAIN state.
    let state = Arc::new(
        BrokerDaemonState::open_halted_with_gate(
            &db_path,
            HostPaymentPolicyResolver {
                payment_policy,
                allowed_modules: vec!["ap2-payment-worker".into()],
            },
            arkhe_gate::Gate {
                capabilities: vec![arkhe_kernel::capability_for_intent(
                    &intent,
                    &policy_binding(),
                    u64::MAX,
                )],
            },
            rail.executor(keys.broker_receipt.clone()),
            vec![my_uid],
        )
        .unwrap()
        .with_allowed_dispatch_uids(vec![my_uid])
        .unwrap(),
    );
    let admin_listener = bind_admin_listener(&admin_sock, &state).unwrap();
    let dispatch_listener = bind_dispatch_listener(&dispatch_sock, &state).unwrap();
    let admin_task = tokio::spawn(serve_admin_listener(admin_listener, Arc::clone(&state)));
    let dispatch_task = tokio::spawn(serve_dispatch_listener(
        dispatch_listener,
        Arc::clone(&state),
    ));

    let disengage = send_admin_command(
        &admin_sock,
        &BrokerAdminRequest::Disengage {
            reason: "activate-for-uncertain-test".into(),
        },
    )
    .await
    .unwrap();
    assert!(disengage.ok);

    let req = BrokerDispatchRequest {
        intent,
        worker,
        policy: policy_binding().into(),
        proof: ProofCarryingOutput::PaymentMandate(Box::new(proof)),
        authenticated_policy_request: None,
    };

    // First attempt reserves journal slot, calls HTTPS rail, and hits transport drop.
    let first = send_dispatch_request(&dispatch_sock, &req).await.unwrap();
    assert!(!first.ok);
    assert_eq!(rail.call_count(), 1);

    // Second attempt MUST NOT blindly retry the rail: slot remains UNCERTAIN for reconciliation.
    rail.fail_transport.store(false, Ordering::SeqCst);
    let second = send_dispatch_request(&dispatch_sock, &req).await.unwrap();
    assert!(!second.ok);
    assert_eq!(
        rail.call_count(),
        1,
        "broker must never blindly retry an UNCERTAIN payment slot"
    );

    admin_task.abort();
    dispatch_task.abort();
    role_task.abort();
    let _ = std::fs::remove_dir_all(&tmp);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn capability_broker_non_blocking_health_during_sqlite_lock() {
    use arkhe_kernel::broker::{AsyncDispatchJournal, Reservation};
    use arkhe_kernel::broker_sqlite::AuthenticatedOperator;
    use arkhe_runtime::capability_broker_daemon::BrokerJournal;
    use axum::{routing::get, Router};
    use std::time::{Duration, Instant};

    let tmp = std::env::temp_dir().join(format!(
        "arkhe-broker-non-blocking-health-{}",
        uuid::Uuid::new_v4()
    ));
    std::fs::create_dir_all(&tmp).unwrap();
    let db_path = tmp.join("journal.sqlite");

    // 1. Open BrokerJournal::Sqlite (backed by dedicated SQLite actor thread)
    //    and disengage the global kill switch so reservations can execute.
    let journal = Arc::new(BrokerJournal::sqlite(
        SqliteDispatchJournal::open_halted(&db_path).unwrap(),
    ));
    let operator = AuthenticatedOperator::from_os_peer(0, None);
    journal
        .disengage_global_kill_switch_as(&operator, "non-blocking-health-test", 1_760_000_000)
        .await
        .expect("disengage global kill switch");

    // 2. Start a lightweight /health HTTP listener on the SAME 1-worker Tokio runtime.
    let health_app = Router::new().route("/health", get(|| async { "ok" }));
    let health_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let health_addr = health_listener.local_addr().unwrap();
    let health_task = tokio::spawn(async move {
        let _ = axum::serve(health_listener, health_app).await;
    });

    // 3. Acquire an active SQLite write lock (`BEGIN IMMEDIATE`) on a separate OS thread
    //    using `SqliteDispatchJournal::transact_authenticated` and hold it until signaled.
    let (lock_acquired_tx, lock_acquired_rx) = tokio::sync::oneshot::channel::<()>();
    let (release_lock_tx, release_lock_rx) = std::sync::mpsc::channel::<()>();
    let db_path_for_lock = db_path.clone();
    let lock_thread = std::thread::spawn(move || {
        let mut ext_journal = SqliteDispatchJournal::open(&db_path_for_lock).unwrap();
        let _ = ext_journal.transact_authenticated(
            "lock-holder",
            Digest32([0xAA; 32]),
            Digest32([0xBB; 32]),
            Digest32([0xCC; 32]),
            |_tx| {
                let _ = lock_acquired_tx.send(());
                let _ = release_lock_rx.recv_timeout(Duration::from_secs(2));
                Err("intentional rollback to release BEGIN IMMEDIATE lock".to_owned())
            },
        );
    });
    lock_acquired_rx
        .await
        .expect("external connection must acquire BEGIN IMMEDIATE lock");

    // 4. Fire a concurrent SQLite dispatch write against BrokerJournal on the 1-worker runtime.
    //    With inline rusqlite + std::sync::Mutex, this blocks the single Tokio worker thread
    //    inside busy_timeout until the 2s lock-holder timeout expires.
    let journal_for_dispatch = Arc::clone(&journal);
    let dispatch_task = tokio::spawn(async move {
        journal_for_dispatch
            .reserve(
                "concurrent-agent",
                Digest32([0x11; 32]),
                Digest32([0x22; 32]),
            )
            .await
    });

    // Give the spawned dispatch task time to enter SQLite and contend on the write lock.
    tokio::time::sleep(Duration::from_millis(25)).await;

    // 5. Probe /health and assert it responds within <50ms despite the active SQLite lock.
    let start = Instant::now();
    let mut stream = tokio::net::TcpStream::connect(health_addr)
        .await
        .expect("connect to /health");
    stream
        .write_all(b"GET /health HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        .await
        .expect("write /health request");
    let mut resp_bytes = Vec::new();
    stream
        .read_to_end(&mut resp_bytes)
        .await
        .expect("read /health response");
    let elapsed = start.elapsed();

    let resp_text = String::from_utf8_lossy(&resp_bytes);
    assert!(
        resp_text.starts_with("HTTP/1.1 200 OK"),
        "expected HTTP 200 OK from /health, got: {resp_text}"
    );
    assert!(
        elapsed < Duration::from_millis(50),
        "/health took {:?} while SQLite write lock was held (expected <50ms); Tokio worker was blocked!",
        elapsed
    );

    // 6. Release the SQLite write lock and verify the queued dispatch reservation completes cleanly.
    let _ = release_lock_tx.send(());
    lock_thread.join().expect("lock holder thread must exit");

    let reserve_outcome = dispatch_task
        .await
        .expect("dispatch task must not panic")
        .expect("queued SQLite reservation must succeed once write lock is released");
    assert!(matches!(reserve_outcome, Reservation::Acquired));

    journal.shutdown().await;
    health_task.abort();
    let _ = std::fs::remove_dir_all(&tmp);
}
