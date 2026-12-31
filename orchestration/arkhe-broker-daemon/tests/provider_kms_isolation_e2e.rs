use arkhe_barrier::{
    container::{ContainerIsolationSpec, NetworkMediation},
    preempt::{PreemptionDriver, PreemptionTarget, TerminationResult},
    BarrierQualification, Channel, ChannelPolicyBinding, HoldReason, QUALIFICATION_VECTORS,
};
use arkhe_broker_daemon::{
    config::{current_effective_uid, BrokerDaemonConfig, CapabilitySpec},
    daemon::{BrokerDaemon, BrokerEffectExecutor, ProcessOutcome},
    kill_switch::KillSwitchController,
    kms::KmsSignerConfig,
    providers::{ProviderAdapterConfig, ProviderAdapterRegistry},
    queue::{BrokerDispatchStore, InMemoryBrokerDispatchStore, LeasedBrokerJob},
    reconciler::{ProviderIdempotencyClient, ProviderQueryOutcome, ReconcilerWorker},
};
use arkhe_core::Digest32;
use arkhe_kernel::broker_sqlite::InitialKillSwitchMode;
use arkhe_state::Kind as StateKind;
use arkhe_warden::{
    CheckGrantRequest, GrantCheckDecision, KillHookOutcome, OutcomeReportRecord,
    RevokedGrantRecord, SignedWardenOrder, WardenClient, WardenError, WardenHaltState,
};
use async_trait::async_trait;
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde_json::{json, Value};
use std::{
    collections::{BTreeMap, HashMap},
    fs,
    path::PathBuf,
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc, Mutex,
    },
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tracing::Instrument;

struct AllowAllTestWarden;

#[async_trait]
impl WardenClient for AllowAllTestWarden {
    async fn check_grant(
        &self,
        request: &CheckGrantRequest,
    ) -> Result<GrantCheckDecision, WardenError> {
        Ok(GrantCheckDecision::Allow {
            epoch: 1,
            checked_at_unix: request.now_unix,
        })
    }

    async fn revoke_grant(
        &self,
        _grant_id: &str,
        _principal: &str,
        _reason: &str,
    ) -> Result<RevokedGrantRecord, WardenError> {
        Err(WardenError::Protocol("unused in test fixture".into()))
    }

    async fn engage_halt(&self, _reason: &str) -> Result<WardenHaltState, WardenError> {
        Err(WardenError::Protocol("unused in test fixture".into()))
    }

    async fn reset_with_signed_order(
        &self,
        _signed_order: &SignedWardenOrder,
    ) -> Result<WardenHaltState, WardenError> {
        Err(WardenError::Protocol("unused in test fixture".into()))
    }

    async fn record_outcome(
        &self,
        _order_id: &str,
        _target_address: &str,
        _outcome: KillHookOutcome,
        _detail: &str,
    ) -> Result<OutcomeReportRecord, WardenError> {
        Err(WardenError::Protocol("unused in test fixture".into()))
    }

    async fn check_zombie_bounds(&self) -> Result<usize, WardenError> {
        Err(WardenError::Protocol("unused in test fixture".into()))
    }

    async fn check_zombie_bound(
        &self,
        _order_id: &str,
        _target_address: &str,
        _age_ms: u64,
    ) -> Result<(), WardenError> {
        Err(WardenError::Protocol("unused in test fixture".into()))
    }

    async fn status(&self) -> Result<WardenHaltState, WardenError> {
        Err(WardenError::Protocol("unused in test fixture".into()))
    }

    async fn health(&self) -> Result<WardenHaltState, WardenError> {
        Err(WardenError::Protocol("unused in test fixture".into()))
    }
}

struct NoopDriver;
impl PreemptionDriver for NoopDriver {
    fn terminate(&self, _target: &PreemptionTarget) -> TerminationResult {
        TerminationResult::Terminated
    }
}

fn temp_dir(label: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "arkhe-broker-kms-{}-{}-{}",
        label,
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

/// Minimal HTTP/1.1 mock server handling `/kms/sign`, `/provider/execute`, and `/provider/idempotency`.
async fn spawn_mock_http_server(
    kms_key: SigningKey,
    expected_provider_secret: String,
    idempotency_status: String,
) -> (
    String,
    Arc<AtomicUsize>,
    Arc<Mutex<Vec<(String, Option<String>)>>>,
    tokio::task::JoinHandle<()>,
) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let exec_calls = Arc::new(AtomicUsize::new(0));
    let exec_calls_clone = exec_calls.clone();
    let traceparents = Arc::new(Mutex::new(Vec::new()));
    let traceparents_clone = traceparents.clone();

    let handle = tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            let kms_key = kms_key.clone();
            let expected_secret = expected_provider_secret.clone();
            let idem_status = idempotency_status.clone();
            let exec_calls = exec_calls_clone.clone();
            let traceparents = traceparents_clone.clone();
            tokio::spawn(async move {
                let mut buf = vec![0u8; 32768];
                let Ok(n) = stream.read(&mut buf).await else {
                    return;
                };
                let req = String::from_utf8_lossy(&buf[..n]);
                let first_line = req.lines().next().unwrap_or("");
                let path = first_line.split_whitespace().nth(1).unwrap_or("/");
                let traceparent = req.lines().find_map(|l| {
                    let (k, v) = l.split_once(':')?;
                    k.trim()
                        .eq_ignore_ascii_case("traceparent")
                        .then(|| v.trim().to_string())
                });
                traceparents
                    .lock()
                    .unwrap()
                    .push((path.to_string(), traceparent));
                let body_str = req.split("\r\n\r\n").nth(1).unwrap_or("{}");
                let body: Value = serde_json::from_str(body_str).unwrap_or(json!({}));

                let (status, resp_body) = match path {
                    "/kms/sign" => {
                        let payload_hex = body["payload_hex"].as_str().unwrap_or("");
                        let payload = hex::decode(payload_hex).unwrap_or_default();
                        let sig = kms_key.sign(&payload);
                        (
                            "200 OK",
                            json!({ "signature_hex": hex::encode(sig.to_bytes()) }).to_string(),
                        )
                    }
                    "/provider/execute" => {
                        let auth_ok = req.lines().any(|l| {
                            l.eq_ignore_ascii_case(&format!(
                                "authorization: Bearer {expected_secret}"
                            ))
                        });
                        if !auth_ok {
                            (
                                "401 Unauthorized",
                                json!({"error": "missing secret"}).to_string(),
                            )
                        } else {
                            exec_calls.fetch_add(1, Ordering::SeqCst);
                            let op = body["operation_id"].as_str().unwrap_or("unknown");
                            (
                                "200 OK",
                                json!({ "provider_receipt_id": format!("live-rcpt-{op}") })
                                    .to_string(),
                            )
                        }
                    }
                    "/provider/idempotency" => {
                        let op = body["operation_id"].as_str().unwrap_or("unknown");
                        (
                            "200 OK",
                            json!({
                                "status": idem_status,
                                "receipt": { "reconciled_op": op }
                            })
                            .to_string(),
                        )
                    }
                    _ => ("404 Not Found", json!({"error": "not found"}).to_string()),
                };

                let response = format!(
                    "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{resp_body}",
                    resp_body.len()
                );
                let _ = stream.write_all(response.as_bytes()).await;
            });
        }
    });

    (format!("http://{addr}"), exec_calls, traceparents, handle)
}

fn build_config(
    dir: &std::path::Path,
    qual_signer: &SigningKey,
    uid: u32,
    now: i64,
    provider_cfg: ProviderAdapterConfig,
    kms_cfg: KmsSignerConfig,
) -> (BrokerDaemonConfig, String) {
    let mut spec = ContainerIsolationSpec::hardened_default();
    spec.network = NetworkMediation::MediatedProxy {
        socket_path: PathBuf::from("/run/arkhe-broker/egress.sock"),
    };
    let engine = [5u8; 32];
    let binary = [6u8; 32];
    let image = format!("sha256:{}", "c".repeat(64));
    let vectors: BTreeMap<String, String> = QUALIFICATION_VECTORS
        .iter()
        .map(|v| ((*v).to_string(), "PASS".to_string()))
        .collect();
    let mut qual = BarrierQualification {
        version: 1,
        image: image.clone(),
        runtime_profile: spec.profile_digest(),
        engine_identity: engine,
        executor_digest: binary,
        issued_at: now - 60,
        expires_at: now + 3600,
        evidence_digest: [9u8; 32],
        vectors,
        signature: String::new(),
    };
    qual.sign(qual_signer);
    let sealed_digest_hex = hex::encode(qual.digest());

    let cred_dir = dir.join("creds");
    fs::create_dir_all(&cred_dir).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&cred_dir, fs::Permissions::from_mode(0o700)).unwrap();
    }

    let cfg = BrokerDaemonConfig {
        tenant_id: "tenant-prod".into(),
        expected_uid: Some(uid),
        forbid_root: true,
        credential_dir: Some(cred_dir),
        kill_switch_socket: dir.join("kill-switch.sock"),
        kill_switch_db_path: dir.join("kill-switch.sqlite"),
        allowed_operator_uids: vec![uid],
        state_kind: StateKind::Atomic,
        state_path: dir.join("state"),
        capabilities: vec![CapabilitySpec {
            principal: "agent-prod".into(),
            action: "publish".into(),
            scope: "prod-api".into(),
            expires_at: (now + 3600) as u64,
        }],
        channel_binding: Some(ChannelPolicyBinding {
            policy_digest: [8u8; 32],
            image,
            allowed_channels: vec![Channel::Network],
            isolation: spec,
        }),
        qualification_key: qual_signer.verifying_key().to_bytes(),
        qualification: Some(qual),
        observed_engine: engine,
        observed_binary: binary,
        lease_seconds: 30,
        reconcile_interval_ms: 50,
        max_reconcile_attempts: 2,
        reconcile_concurrency: 4,
        reconcile_batch_limit: 64,
        providers: vec![provider_cfg],
        payment_channels: None,
        kms_signer: Some(kms_cfg),
        sealed_qualification_digest_hex: Some(sealed_digest_hex.clone()),
        host_isolation: None,
        warden_socket: None,
        warden_timeout_ms: 1_000,
        warden_zombie_sweep_interval_ms: 1_000,
        allow_insecure_no_warden_for_tests: true,
        allow_insecure_no_agi_envelope_for_tests: true,
    };
    (cfg, sealed_digest_hex)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn broker_daemon_executes_real_provider_adapter_signs_via_kms_and_fails_closed_on_unmapped() {
    static TELEMETRY_INIT: tokio::sync::OnceCell<()> = tokio::sync::OnceCell::const_new();
    TELEMETRY_INIT
        .get_or_init(|| async {
            let _ = arkhe_telemetry::init("arkhe-broker-daemon-test", "info").await;
        })
        .await;

    let dir = temp_dir("provider-kms");
    let uid = current_effective_uid().unwrap();
    let now = 1_700_000_000i64;
    let qual_signer = SigningKey::from_bytes(&[0x21u8; 32]);
    let kms_key = SigningKey::from_bytes(&[0x71u8; 32]);
    let kms_pk = kms_key.verifying_key().to_bytes();

    let (base_url, exec_calls, traceparents, server_task) = spawn_mock_http_server(
        kms_key,
        "provider-secret-0123456789".into(),
        "completed".into(),
    )
    .await;

    let cred_dir = dir.join("creds");
    fs::create_dir_all(&cred_dir).unwrap();
    let secret_file = cred_dir.join("prod-api.token");
    fs::write(&secret_file, "provider-secret-0123456789\n").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&cred_dir, fs::Permissions::from_mode(0o700)).unwrap();
        fs::set_permissions(&secret_file, fs::Permissions::from_mode(0o600)).unwrap();
    }

    let provider_cfg = ProviderAdapterConfig {
        provider_id: "prod-api-http".into(),
        action: "publish".into(),
        scope: "prod-api".into(),
        execute_url: format!("{base_url}/provider/execute"),
        idempotency_url: format!("{base_url}/provider/idempotency"),
        credential_file: Some(PathBuf::from("prod-api.token")),
        bearer_token_env: None,
        timeout_ms: 5_000,
    };
    let kms_cfg = KmsSignerConfig {
        endpoint_url: format!("{base_url}/kms/sign"),
        key_id: "broker-kms-key-1".into(),
        public_key_hex: hex::encode(kms_pk),
        bearer_token_env: None,
    };

    let (config, _sealed_hex) = build_config(&dir, &qual_signer, uid, now, provider_cfg, kms_cfg);
    let registry = Arc::new(
        ProviderAdapterRegistry::from_configs(
            &config.providers,
            config.credential_dir.as_deref(),
            true,
        )
        .expect("valid provider registry"),
    );
    let kms_signer = config.kms_signer.as_ref().unwrap().build_signer().unwrap();

    // 1. Mapped action/scope executes via real HTTP provider and signs receipt through KMS.
    let store = Arc::new(InMemoryBrokerDispatchStore::default());
    let op_id = Digest32::blake3(b"op", b"live-provider-1");
    store.enqueue_ready(
        "tenant-prod",
        "agent-prod",
        op_id,
        Digest32([1u8; 32]),
        Digest32([2u8; 32]),
        "publish",
        "prod-api",
        vec![Channel::Network],
        json!({"item": "release-v1"}),
        Digest32([3u8; 32]),
    );

    let ks = Arc::new(
        KillSwitchController::open(&config.kill_switch_db_path, InitialKillSwitchMode::Halted)
            .unwrap(),
    );
    let operator =
        arkhe_kernel::broker_sqlite::AuthenticatedOperator::from_verified_boundary("test-operator")
            .unwrap();
    ks.disengage_as(&operator, "enable live provider test")
        .unwrap();

    let daemon = BrokerDaemon::new_with_signer(
        config.clone(),
        store.clone(),
        ks.clone(),
        registry.clone(),
        Arc::new(NoopDriver),
        kms_signer.clone(),
    )
    .with_warden(Arc::new(AllowAllTestWarden));

    let parent_trace_id = "4bf92f3577b34da6a3ce929d0e0e4736";
    let mut incoming_trace = HashMap::new();
    incoming_trace.insert(
        "traceparent".to_string(),
        format!("00-{parent_trace_id}-00f067aa0ba902b7-01"),
    );
    let broker_span = tracing::info_span!("test.broker_daemon.provider_and_kms");
    arkhe_telemetry::restore_parent(&broker_span, &incoming_trace);

    let outcome = daemon
        .process_one(now)
        .instrument(broker_span.clone())
        .await
        .unwrap();
    let ProcessOutcome::Succeeded { receipt, .. } = outcome else {
        panic!("expected Succeeded, got {outcome:?}");
    };
    assert_eq!(exec_calls.load(Ordering::SeqCst), 1);
    assert_eq!(receipt.broker_public_key_hex, hex::encode(kms_pk));
    let vk = VerifyingKey::from_bytes(&kms_pk).unwrap();
    let sig_bytes = hex::decode(&receipt.signature_hex).unwrap();
    let sig = Signature::from_slice(&sig_bytes).unwrap();
    vk.verify_strict(&receipt.signing_bytes(), &sig)
        .expect("KMS-signed broker receipt must verify strictly");

    // Direct idempotency probe under the active span must also propagate W3C traceparent.
    let direct_idem = registry
        .query_idempotency("agent-prod", op_id, "publish", "prod-api")
        .instrument(broker_span)
        .await
        .unwrap();
    assert!(matches!(
        direct_idem,
        ProviderQueryOutcome::ConfirmedCompleted { .. }
    ));
    {
        let observed = traceparents.lock().unwrap();
        for expected_path in ["/provider/execute", "/kms/sign", "/provider/idempotency"] {
            let received_tp = observed
                .iter()
                .find(|(path, _)| path == expected_path)
                .and_then(|(_, tp)| tp.as_deref())
                .unwrap_or_else(|| {
                    panic!("endpoint {expected_path} deve receber cabeçalho W3C traceparent")
                });
            assert!(
                received_tp.starts_with(&format!("00-{parent_trace_id}-")),
                "traceparent em {expected_path} deve preservar o trace_id pai, obtido: {received_tp}"
            );
        }
    }

    // 2. Unmapped action/scope fails closed on both execute and query_idempotency.
    let unmapped_job = LeasedBrokerJob {
        tenant_id: "tenant-prod".into(),
        requested_by: "agent-prod".into(),
        operation_id: Digest32::blake3(b"op", b"unmapped-1"),
        attempts: 1,
        fence: 1,
        owner_token: uuid::Uuid::new_v4(),
        policy_digest: Digest32([1u8; 32]),
        authorization_ref: Digest32([2u8; 32]),
        action: "delete_everything".into(),
        scope: "unmapped-scope".into(),
        required_channels: vec![Channel::Network],
        payload: json!({}),
        admission_digest: Digest32([4u8; 32]),
    };
    let err = registry.execute(&unmapped_job, &[]).await.unwrap_err();
    assert!(err.contains("FAIL_CLOSED"), "unexpected error: {err}");

    let idem_unmapped = registry
        .query_idempotency(
            "agent-prod",
            unmapped_job.operation_id,
            "delete_everything",
            "unmapped-scope",
        )
        .await
        .unwrap();
    assert!(matches!(
        idem_unmapped,
        ProviderQueryOutcome::Unresolvable { .. }
    ));

    // 3. Reconciler resolves UNCERTAIN job via live provider idempotency endpoint instead of Unresolvable.
    let uncertain_op = Digest32::blake3(b"op", b"uncertain-live-1");
    store.enqueue_ready(
        "tenant-prod",
        "agent-prod",
        uncertain_op,
        Digest32([1u8; 32]),
        Digest32([2u8; 32]),
        "publish",
        "prod-api",
        vec![Channel::Network],
        json!({}),
        Digest32([5u8; 32]),
    );
    let claimed = store.claim(30).await.unwrap().unwrap();
    store
        .mark_uncertain_recovered(
            &claimed.requested_by,
            claimed.operation_id,
            claimed.fence,
            "crash",
        )
        .await
        .unwrap();
    let reconciler = ReconcilerWorker::new(
        store.clone(),
        registry.clone(),
        config.state_kind,
        config.state_path.clone(),
        config.max_reconcile_attempts,
    );
    let reconcile_span = tracing::info_span!("test.broker_reconcile_idempotency");
    arkhe_telemetry::restore_parent(&reconcile_span, &incoming_trace);
    traceparents.lock().unwrap().clear();
    let report = reconciler
        .reconcile_once()
        .instrument(reconcile_span)
        .await
        .unwrap();
    assert_eq!(report.resolved_completed, 1);
    assert_eq!(report.escalated_manual, 0);

    {
        let recorded = traceparents.lock().unwrap();
        let received_tp = recorded
            .iter()
            .find(|(path, _)| path == "/provider/idempotency")
            .and_then(|(_, tp)| tp.as_deref())
            .expect(
                "reconciler deve propagar cabeçalho W3C traceparent para /provider/idempotency",
            );
        assert!(
            received_tp.starts_with(&format!("00-{parent_trace_id}-")),
            "traceparent no reconciler deve preservar trace_id pai, recebido: {received_tp}"
        );
    }

    // 4. Tampered sealed qualification digest holds effect execution fail-closed.
    let mut bad_cfg = config.clone();
    bad_cfg.sealed_qualification_digest_hex = Some("ff".repeat(32));
    let bad_daemon = BrokerDaemon::new_with_signer(
        bad_cfg,
        store.clone(),
        ks,
        registry,
        Arc::new(NoopDriver),
        kms_signer,
    )
    .with_warden(Arc::new(AllowAllTestWarden));
    store.enqueue_ready(
        "tenant-prod",
        "agent-prod",
        Digest32::blake3(b"op", b"tampered-qual"),
        Digest32([1u8; 32]),
        Digest32([2u8; 32]),
        "publish",
        "prod-api",
        vec![Channel::Network],
        json!({}),
        Digest32([6u8; 32]),
    );
    let held = bad_daemon.process_one(now).await.unwrap();
    assert!(matches!(
        held,
        ProcessOutcome::HeldByBarrier {
            reason: HoldReason::QualificationInvalid,
            ..
        }
    ));

    server_task.abort();
    let _ = fs::remove_dir_all(&dir);
}
