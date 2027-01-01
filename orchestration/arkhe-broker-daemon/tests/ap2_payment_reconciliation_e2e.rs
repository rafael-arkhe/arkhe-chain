use arkhe_barrier::{
    container::{ContainerIsolationSpec, NetworkMediation},
    preempt::{PreemptionDriver, PreemptionTarget, TerminationResult},
    BarrierQualification, Channel, ChannelPolicyBinding, QUALIFICATION_VECTORS,
};
use arkhe_broker_daemon::{
    ap2_payment::{
        Ap2PaymentChannel, Ap2PaymentChannelConfig, Ap2PaymentExecutor, UnifiedBrokerProvider,
        AP2_PAYMENT_ACTION,
    },
    config::{current_effective_uid, BrokerDaemonConfig, CapabilitySpec},
    daemon::{BrokerDaemon, ProcessOutcome},
    kill_switch::KillSwitchController,
    kms::KmsSignerConfig,
    providers::{ProviderAdapterRegistry, MAX_BROKER_HTTP_RESPONSE_BYTES},
    queue::{
        BrokerDispatchStore, InMemoryBrokerDispatchStore, LeasedBrokerJob, PersistentRiskLedger,
        RiskReservationRequest,
    },
    reconciler::{ProviderIdempotencyClient, ProviderQueryOutcome, ReconcilerWorker},
};
use arkhe_core::{formal_proof::PaymentExecution, Digest32};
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
    collections::BTreeMap,
    fs,
    path::PathBuf,
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc, Mutex,
    },
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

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
        "arkhe-broker-ap2-{}-{}-{}",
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

/// Mock HTTP server implementing `/kms/sign`, `/ap2/settle`, and `/ap2/settle/status`.
async fn spawn_mock_kms_and_rail(
    kms_key: SigningKey,
    expected_rail_token: String,
    rail_status: Arc<Mutex<String>>,
) -> (
    String,
    Arc<AtomicUsize>,
    Arc<AtomicUsize>,
    tokio::task::JoinHandle<()>,
) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let settle_calls = Arc::new(AtomicUsize::new(0));
    let status_calls = Arc::new(AtomicUsize::new(0));
    let settle_calls_c = settle_calls.clone();
    let status_calls_c = status_calls.clone();

    let handle = tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            let kms_key = kms_key.clone();
            let expected_rail_token = expected_rail_token.clone();
            let rail_status = rail_status.clone();
            let settle_calls = settle_calls_c.clone();
            let status_calls = status_calls_c.clone();

            tokio::spawn(async move {
                let mut buf = vec![0u8; 32768];
                let Ok(n) = stream.read(&mut buf).await else {
                    return;
                };
                let req = String::from_utf8_lossy(&buf[..n]);
                let first_line = req.lines().next().unwrap_or("");
                let path = first_line.split_whitespace().nth(1).unwrap_or("/");
                let body_str = req.split("\r\n\r\n").nth(1).unwrap_or("{}");
                let body: Value = serde_json::from_str(body_str).unwrap_or(json!({}));

                let (status, resp_body) = if path == "/kms/sign" {
                    let payload_hex = body["payload_hex"].as_str().unwrap_or("");
                    let payload = hex::decode(payload_hex).unwrap_or_default();
                    let sig = kms_key.sign(&payload);
                    (
                        "200 OK",
                        json!({ "signature_hex": hex::encode(sig.to_bytes()) }).to_string(),
                    )
                } else if path == "/ap2/oversized" {
                    let header = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nConnection: close\r\n\r\n";
                    let _ = stream.write_all(header.as_bytes()).await;
                    let chunk = vec![b'x'; 64 * 1024];
                    let mut remaining = MAX_BROKER_HTTP_RESPONSE_BYTES + 64 * 1024;
                    while remaining > 0 {
                        let to_write = remaining.min(chunk.len());
                        if stream.write_all(&chunk[..to_write]).await.is_err() {
                            break;
                        }
                        remaining -= to_write;
                    }
                    let _ = stream.shutdown().await;
                    return;
                } else if path == "/ap2/settle" {
                    let auth_ok = req.lines().any(|l| {
                        l.eq_ignore_ascii_case(&format!(
                            "authorization: Bearer {expected_rail_token}"
                        ))
                    });
                    if !auth_ok {
                        (
                            "401 Unauthorized",
                            json!({"error": "missing rail token"}).to_string(),
                        )
                    } else {
                        settle_calls.fetch_add(1, Ordering::SeqCst);
                        let op = body["operation_id"].as_str().unwrap_or("unknown");
                        (
                            "200 OK",
                            json!({
                                "status": "completed",
                                "rail_receipt_id": format!("rail-rcpt-{op}"),
                            })
                            .to_string(),
                        )
                    }
                } else if path == "/ap2/settle/status" {
                    status_calls.fetch_add(1, Ordering::SeqCst);
                    let op = body["operation_id"].as_str().unwrap_or("unknown");
                    let cur = rail_status.lock().unwrap().clone();
                    match cur.as_str() {
                        "completed" => (
                            "200 OK",
                            json!({
                                "status": "completed",
                                "rail_receipt_id": format!("reconciled-rcpt-{op}")
                            })
                            .to_string(),
                        ),
                        "pending" => ("200 OK", json!({ "status": "pending" }).to_string()),
                        _ => ("200 OK", json!({ "status": "not_found" }).to_string()),
                    }
                } else {
                    ("404 Not Found", json!({"error": "not found"}).to_string())
                };

                let response = format!(
                    "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{resp_body}",
                    resp_body.len()
                );
                let _ = stream.write_all(response.as_bytes()).await;
            });
        }
    });

    (format!("http://{addr}"), settle_calls, status_calls, handle)
}

fn build_ap2_config(
    dir: &std::path::Path,
    qual_signer: &SigningKey,
    uid: u32,
    now: i64,
    payment_cfg: Ap2PaymentChannelConfig,
    kms_cfg: KmsSignerConfig,
) -> (BrokerDaemonConfig, String) {
    let mut spec = ContainerIsolationSpec::hardened_default();
    spec.network = NetworkMediation::MediatedProxy {
        socket_path: PathBuf::from("/run/arkhe-broker/egress.sock"),
    };
    let engine = [5u8; 32];
    let binary = [6u8; 32];
    let image = format!("sha256:{}", "d".repeat(64));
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
            action: AP2_PAYMENT_ACTION.into(),
            scope: "pix".into(),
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
        providers: vec![],
        payment_channels: Some(payment_cfg),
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

fn sample_payment_execution() -> PaymentExecution {
    PaymentExecution {
        network: "pix".into(),
        payee: "merchant@arkhe.br".into(),
        currency: "BRL".into(),
        amount_minor: 12500,
        instrument_digest: Digest32([0x44; 32]),
        checkout_sha256: [0x55; 32],
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ap2_payment_executes_with_kms_and_reconciles_after_mid_execution_crash() {
    let dir = temp_dir("reconcile");
    let uid = current_effective_uid().unwrap();
    let now = 1_700_000_000i64;
    let qual_signer = SigningKey::from_bytes(&[0x31u8; 32]);
    let kms_key = SigningKey::from_bytes(&[0x81u8; 32]);
    let kms_pk = kms_key.verifying_key().to_bytes();

    let rail_status = Arc::new(Mutex::new("completed".to_string()));
    let (base_url, settle_calls, status_calls, server_task) = spawn_mock_kms_and_rail(
        kms_key,
        "rail-secret-token-0123456789".into(),
        rail_status.clone(),
    )
    .await;

    let rail_secret_file = dir.join("creds").join("pix.token");
    fs::create_dir_all(rail_secret_file.parent().unwrap()).unwrap();
    fs::write(&rail_secret_file, "rail-secret-token-0123456789\n").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&rail_secret_file, fs::Permissions::from_mode(0o600)).unwrap();
    }

    let mut channels = BTreeMap::new();
    channels.insert(
        "pix".to_string(),
        Ap2PaymentChannel {
            channel_id: "ch-pix-prod".into(),
            settlement_rail: format!("{base_url}/ap2/settle"),
            status_url: Some(format!("{base_url}/ap2/settle/status")),
            credential_file: Some(PathBuf::from("pix.token")),
            bearer_token_env: None,
            credential_secret: None,
            allowed_currencies: vec!["BRL".into()],
            max_amount_minor: 1_000_000,
            max_cumulative_amount_minor: None,
            cumulative_window_secs: 86_400,
            window_secs: 3_600,
            window_max_amount_minor: 5_000_000,
            max_tx_per_window: 100,
            drawdown_halt_threshold_minor: 10_000_000,
            timeout_ms: 5_000,
        },
    );
    let payment_cfg = Ap2PaymentChannelConfig { channels };
    let kms_cfg = KmsSignerConfig {
        endpoint_url: format!("{base_url}/kms/sign"),
        key_id: "kms-ap2-key-1".into(),
        public_key_hex: hex::encode(kms_pk),
        bearer_token_env: None,
    };

    let (cfg, _sealed) = build_ap2_config(&dir, &qual_signer, uid, now, payment_cfg, kms_cfg);
    let kms_signer = cfg.kms_signer.as_ref().unwrap().build_signer().unwrap();
    let providers = Arc::new(
        ProviderAdapterRegistry::from_configs(&cfg.providers, cfg.credential_dir.as_deref(), true)
            .unwrap(),
    );
    let ap2_executor = Arc::new(
        Ap2PaymentExecutor::from_config(
            cfg.payment_channels.as_ref().unwrap(),
            cfg.credential_dir.as_deref(),
            kms_signer.clone(),
            true,
        )
        .unwrap(),
    );
    let unified = Arc::new(UnifiedBrokerProvider::new(providers, Some(ap2_executor)));

    let ks = Arc::new(
        KillSwitchController::open(&cfg.kill_switch_db_path, InitialKillSwitchMode::Halted)
            .unwrap(),
    );
    let operator =
        arkhe_kernel::broker_sqlite::AuthenticatedOperator::from_verified_boundary("test-operator")
            .unwrap();
    ks.disengage_as(&operator, "enable AP2 payment test")
        .unwrap();

    let store = Arc::new(InMemoryBrokerDispatchStore::default());
    let daemon = BrokerDaemon::new_with_signer(
        cfg.clone(),
        store.clone(),
        ks,
        unified.clone(),
        Arc::new(NoopDriver),
        kms_signer.clone(),
    )
    .with_warden(Arc::new(AllowAllTestWarden));

    // 1. Normal AP2 payment execution via BrokerDaemon produces KMS-signed broker & payment receipts.
    let op_ok = Digest32::blake3(b"op", b"ap2-pay-1");
    let payment = sample_payment_execution();
    store.enqueue_ready(
        "tenant-prod",
        "agent-prod",
        op_ok,
        Digest32([0x11; 32]),
        Digest32([0x12; 32]),
        AP2_PAYMENT_ACTION,
        "pix",
        vec![Channel::Network],
        serde_json::to_value(&payment).unwrap(),
        Digest32([0x13; 32]),
    );

    let outcome = daemon.process_one(now).await.unwrap();
    let ProcessOutcome::Succeeded { receipt, .. } = outcome else {
        panic!("expected AP2 payment to succeed, got {outcome:?}");
    };
    assert_eq!(settle_calls.load(Ordering::SeqCst), 1);
    assert_eq!(receipt.broker_public_key_hex, hex::encode(kms_pk));

    // Verify broker receipt signature with KMS Ed25519 verifying key.
    let vk = VerifyingKey::from_bytes(&kms_pk).unwrap();
    let sig_bytes = hex::decode(&receipt.signature_hex).unwrap();
    vk.verify_strict(
        &receipt.signing_bytes(),
        &Signature::from_slice(&sig_bytes).unwrap(),
    )
    .expect("KMS-signed broker receipt must verify strictly");

    // Verify signed broker receipt stored in store snapshot.
    let snap = store.snapshot("agent-prod", op_ok).await.unwrap().unwrap();
    assert_eq!(snap.state, "SUCCEEDED");
    let res_json = snap.result.unwrap();
    assert_eq!(
        res_json["receipt"]["broker_public_key_hex"],
        json!(hex::encode(kms_pk))
    );
    assert_eq!(res_json["receipt"]["operation_id"], json!(op_ok.to_hex()));

    // 2. Simulate daemon crash mid-execution: claimed job transitions RUNNING -> UNCERTAIN,
    //    ReconcilerWorker probes settlement rail /status and resolves SUCCEEDED with incremented fence
    //    WITHOUT calling /ap2/settle again.
    let op_crashed = Digest32::blake3(b"op", b"ap2-pay-crashed");
    store.enqueue_ready(
        "tenant-prod",
        "agent-prod",
        op_crashed,
        Digest32([0x21; 32]),
        Digest32([0x22; 32]),
        AP2_PAYMENT_ACTION,
        "pix",
        vec![Channel::Network],
        serde_json::to_value(&payment).unwrap(),
        Digest32([0x23; 32]),
    );
    let claimed = store.claim(30).await.unwrap().unwrap();
    assert_eq!(claimed.operation_id, op_crashed);
    assert_eq!(claimed.fence, 1);

    // Simulate restart recovery marking expired RUNNING lease as UNCERTAIN (increments fence to 2).
    store
        .mark_uncertain_recovered(
            &claimed.requested_by,
            claimed.operation_id,
            claimed.fence,
            "daemon killed mid-execution",
        )
        .await
        .unwrap();

    let reconciler = ReconcilerWorker::new(
        store.clone(),
        unified.clone(),
        cfg.state_kind,
        cfg.state_path.clone(),
        cfg.max_reconcile_attempts,
    );
    let report = reconciler.reconcile_once().await.unwrap();
    assert_eq!(report.resolved_completed, 1);
    assert_eq!(report.escalated_manual, 0);
    assert_eq!(status_calls.load(Ordering::SeqCst), 1);
    assert_eq!(
        settle_calls.load(Ordering::SeqCst),
        1,
        "reconciler must never re-execute /ap2/settle on UNCERTAIN row"
    );

    let resolved = store
        .snapshot("agent-prod", op_crashed)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(resolved.state, "SUCCEEDED");
    assert!(
        resolved.fence > claimed.fence,
        "reconciliation must advance monotonic fence"
    );

    // 3. Escalation path when settlement rail remains pending beyond max_reconcile_attempts.
    *rail_status.lock().unwrap() = "pending".to_string();
    let op_esc = Digest32::blake3(b"op", b"ap2-pay-escalate");
    store.enqueue_ready(
        "tenant-prod",
        "agent-prod",
        op_esc,
        Digest32([0x31; 32]),
        Digest32([0x32; 32]),
        AP2_PAYMENT_ACTION,
        "pix",
        vec![Channel::Network],
        serde_json::to_value(&payment).unwrap(),
        Digest32([0x33; 32]),
    );
    let claimed_esc = store.claim(30).await.unwrap().unwrap();
    store
        .mark_uncertain_recovered(
            &claimed_esc.requested_by,
            claimed_esc.operation_id,
            claimed_esc.fence,
            "daemon killed mid-execution",
        )
        .await
        .unwrap();

    // Direct probe returns Unresolvable while rail is pending.
    let uncertain_list = store.list_uncertain().await.unwrap();
    let uncertain_esc = uncertain_list
        .iter()
        .find(|u| u.operation_id == op_esc)
        .expect("op_esc must be in UNCERTAIN state");
    let direct = unified
        .query_idempotency_for_job(uncertain_esc)
        .await
        .unwrap();
    assert!(matches!(direct, ProviderQueryOutcome::StillPending));

    // Reconciler escalates once attempts reach max_reconcile_attempts.
    let _r1 = reconciler.reconcile_once().await.unwrap();
    let r2 = reconciler.reconcile_once().await.unwrap();
    assert!(
        _r1.escalated_manual + r2.escalated_manual >= 1,
        "pending rail past max_reconcile_attempts must escalate to manual reconciliation"
    );
    let esc_snap = store.snapshot("agent-prod", op_esc).await.unwrap().unwrap();
    assert_eq!(esc_snap.state, "UNCERTAIN");
    assert!(esc_snap.fence >= claimed_esc.fence);

    // 4. Hardening fail-closed no cliente HTTP AP2: rejeitar URLs SSRF/userinfo/metadados,
    //    redirect 302 com Authorization e corpo > 2 MiB em execute e query_idempotency.
    for forbidden_url in [
        "https://169.254.169.254/latest/meta-data/",
        "https://user:pass@rail.example.com/ap2/settle",
        "https://[fe80::1]/ap2/settle",
        "https://0.0.0.0/ap2/settle",
        "https://[::]/ap2/settle",
        "https://metadata.google.internal/computeMetadata/v1/",
        "http://rail.example.com/ap2/settle",
    ] {
        let mut bad_channels = BTreeMap::new();
        bad_channels.insert(
            "pix".to_string(),
            Ap2PaymentChannel {
                channel_id: "ch-pix-bad".into(),
                settlement_rail: forbidden_url.to_string(),
                status_url: Some(format!("{base_url}/ap2/settle/status")),
                credential_file: Some(PathBuf::from("pix.token")),
                bearer_token_env: None,
                credential_secret: None,
                allowed_currencies: vec!["BRL".into()],
                max_amount_minor: 1_000_000,
                max_cumulative_amount_minor: None,
                cumulative_window_secs: 86_400,
                window_secs: 3_600,
                window_max_amount_minor: 5_000_000,
                max_tx_per_window: 100,
                drawdown_halt_threshold_minor: 10_000_000,
                timeout_ms: 5_000,
            },
        );
        assert!(
            Ap2PaymentExecutor::from_config(
                &Ap2PaymentChannelConfig {
                    channels: bad_channels,
                },
                cfg.credential_dir.as_deref(),
                kms_signer.clone(),
                true,
            )
            .is_err(),
            "Ap2PaymentExecutor::from_config deve rejeitar URL proibida: {forbidden_url}"
        );
    }

    // Redirect 302 com Authorization não pode ser seguido nem vazar credencial.
    let target_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target_addr = target_listener.local_addr().unwrap();
    let leaked_hits = Arc::new(AtomicUsize::new(0));
    let leaked_hits_c = leaked_hits.clone();
    let target_task = tokio::spawn(async move {
        while let Ok((mut stream, _)) = target_listener.accept().await {
            let mut buf = vec![0u8; 4096];
            let _ = stream.read(&mut buf).await;
            leaked_hits_c.fetch_add(1, Ordering::SeqCst);
            let _ = stream
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}")
                .await;
        }
    });

    let redirect_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let redirect_addr = redirect_listener.local_addr().unwrap();
    let redirect_task = tokio::spawn(async move {
        while let Ok((mut stream, _)) = redirect_listener.accept().await {
            let mut buf = vec![0u8; 4096];
            let _ = stream.read(&mut buf).await;
            let resp = format!(
                "HTTP/1.1 302 Found\r\nLocation: http://{target_addr}/steal\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            );
            let _ = stream.write_all(resp.as_bytes()).await;
        }
    });

    let mut redirect_channels = BTreeMap::new();
    redirect_channels.insert(
        "pix".to_string(),
        Ap2PaymentChannel {
            channel_id: "ch-pix-redirect".into(),
            settlement_rail: format!("http://{redirect_addr}/ap2/settle"),
            status_url: Some(format!("http://{redirect_addr}/ap2/settle/status")),
            credential_file: Some(PathBuf::from("pix.token")),
            bearer_token_env: None,
            credential_secret: None,
            allowed_currencies: vec!["BRL".into()],
            max_amount_minor: 1_000_000,
            max_cumulative_amount_minor: None,
            cumulative_window_secs: 86_400,
            window_secs: 3_600,
            window_max_amount_minor: 5_000_000,
            max_tx_per_window: 100,
            drawdown_halt_threshold_minor: 10_000_000,
            timeout_ms: 5_000,
        },
    );
    let redirect_exec = Ap2PaymentExecutor::from_config(
        &Ap2PaymentChannelConfig {
            channels: redirect_channels,
        },
        cfg.credential_dir.as_deref(),
        kms_signer.clone(),
        true,
    )
    .expect("loopback redirect AP2 config deve construir");

    let direct_job = LeasedBrokerJob {
        tenant_id: "tenant-prod".into(),
        requested_by: "agent-prod".into(),
        operation_id: Digest32::blake3(b"op", b"ap2-redirect-test"),
        attempts: 1,
        fence: 9,
        owner_token: uuid::Uuid::new_v4(),
        policy_digest: Digest32([0x41; 32]),
        authorization_ref: Digest32([0x42; 32]),
        action: AP2_PAYMENT_ACTION.into(),
        scope: "pix".into(),
        required_channels: vec![Channel::Network],
        payload: serde_json::to_value(&payment).unwrap(),
        admission_digest: Digest32([0x43; 32]),
    };
    let redirect_exec_err = arkhe_broker_daemon::daemon::BrokerEffectExecutor::execute(
        &redirect_exec,
        &direct_job,
        &[],
    )
    .await
    .expect_err("redirect 302 no trilho AP2 deve falhar fechado");
    assert!(
        redirect_exec_err.contains("302") || redirect_exec_err.contains("redirect"),
        "erro de redirect inesperado em execute: {redirect_exec_err}"
    );
    let redirect_status_err = redirect_exec
        .query_idempotency(
            "agent-prod",
            direct_job.operation_id,
            AP2_PAYMENT_ACTION,
            "pix",
        )
        .await
        .expect_err("redirect 302 no status AP2 deve falhar fechado");
    assert!(
        redirect_status_err.contains("302") || redirect_status_err.contains("redirect"),
        "erro de redirect inesperado em status: {redirect_status_err}"
    );
    assert_eq!(
        leaked_hits.load(Ordering::SeqCst),
        0,
        "redirect 302 no AP2 não pode vazar Authorization para o destino redirecionado"
    );
    redirect_task.abort();
    target_task.abort();

    // Resposta > 2 MiB deve falhar fechado em execute e query_idempotency.
    let mut oversized_channels = BTreeMap::new();
    oversized_channels.insert(
        "pix".to_string(),
        Ap2PaymentChannel {
            channel_id: "ch-pix-oversized".into(),
            settlement_rail: format!("{base_url}/ap2/oversized"),
            status_url: Some(format!("{base_url}/ap2/oversized")),
            credential_file: Some(PathBuf::from("pix.token")),
            bearer_token_env: None,
            credential_secret: None,
            allowed_currencies: vec!["BRL".into()],
            max_amount_minor: 1_000_000,
            max_cumulative_amount_minor: None,
            cumulative_window_secs: 86_400,
            window_secs: 3_600,
            window_max_amount_minor: 5_000_000,
            max_tx_per_window: 100,
            drawdown_halt_threshold_minor: 10_000_000,
            timeout_ms: 5_000,
        },
    );
    let oversized_exec = Ap2PaymentExecutor::from_config(
        &Ap2PaymentChannelConfig {
            channels: oversized_channels,
        },
        cfg.credential_dir.as_deref(),
        kms_signer,
        true,
    )
    .expect("loopback oversized AP2 config deve construir");
    let oversized_exec_err = arkhe_broker_daemon::daemon::BrokerEffectExecutor::execute(
        &oversized_exec,
        &direct_job,
        &[],
    )
    .await
    .expect_err("resposta AP2 execute > 2 MiB deve falhar fechado");
    assert!(
        oversized_exec_err.contains("2097152")
            || oversized_exec_err.contains("maximum")
            || oversized_exec_err.contains("limite"),
        "erro esperado de limite de corpo > 2 MiB em execute, obtido: {oversized_exec_err}"
    );
    let oversized_status_err = oversized_exec
        .query_idempotency(
            "agent-prod",
            direct_job.operation_id,
            AP2_PAYMENT_ACTION,
            "pix",
        )
        .await
        .expect_err("resposta AP2 status > 2 MiB deve falhar fechado");
    assert!(
        oversized_status_err.contains("2097152")
            || oversized_status_err.contains("maximum")
            || oversized_status_err.contains("limite"),
        "erro esperado de limite de corpo > 2 MiB em status, obtido: {oversized_status_err}"
    );

    server_task.abort();
    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_stripe_24h_boundary_and_pix_post_21h_guard() {
    let dir = temp_dir("stripe-pix-temporal-guard");
    let uid = current_effective_uid().unwrap();
    let issued_at = 1_797_900_000i64;
    let qual_signer = SigningKey::from_bytes(&[0x41u8; 32]);
    let kms_key = SigningKey::from_bytes(&[0x91u8; 32]);
    let kms_pk = kms_key.verifying_key().to_bytes();

    let rail_status = Arc::new(Mutex::new("completed".to_string()));
    let (base_url, settle_calls, status_calls, server_task) = spawn_mock_kms_and_rail(
        kms_key,
        "rail-secret-token-temporal-guard-01".into(),
        rail_status.clone(),
    )
    .await;

    let rail_secret_file = dir.join("creds").join("rail.token");
    fs::create_dir_all(rail_secret_file.parent().unwrap()).unwrap();
    fs::write(&rail_secret_file, "rail-secret-token-temporal-guard-01\n").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&rail_secret_file, fs::Permissions::from_mode(0o600)).unwrap();
    }

    let mut channels = BTreeMap::new();
    channels.insert(
        "stripe".to_string(),
        Ap2PaymentChannel {
            channel_id: "ch-stripe-prod".into(),
            settlement_rail: format!("{base_url}/ap2/settle"),
            status_url: Some(format!("{base_url}/ap2/settle/status")),
            credential_file: Some(PathBuf::from("rail.token")),
            bearer_token_env: None,
            credential_secret: None,
            allowed_currencies: vec!["USD".into(), "BRL".into()],
            max_amount_minor: 1_000_000,
            max_cumulative_amount_minor: None,
            cumulative_window_secs: 86_400,
            window_secs: 3_600,
            window_max_amount_minor: 5_000_000,
            max_tx_per_window: 100,
            drawdown_halt_threshold_minor: 10_000_000,
            timeout_ms: 5_000,
        },
    );
    channels.insert(
        "pix_automatico".to_string(),
        Ap2PaymentChannel {
            channel_id: "ch-pix-auto-prod".into(),
            settlement_rail: format!("{base_url}/ap2/settle"),
            status_url: Some(format!("{base_url}/ap2/settle/status")),
            credential_file: Some(PathBuf::from("rail.token")),
            bearer_token_env: None,
            credential_secret: None,
            allowed_currencies: vec!["BRL".into()],
            max_amount_minor: 1_000_000,
            max_cumulative_amount_minor: None,
            cumulative_window_secs: 86_400,
            window_secs: 3_600,
            window_max_amount_minor: 5_000_000,
            max_tx_per_window: 100,
            drawdown_halt_threshold_minor: 10_000_000,
            timeout_ms: 5_000,
        },
    );

    let payment_cfg = Ap2PaymentChannelConfig { channels };
    let kms_cfg = KmsSignerConfig {
        endpoint_url: format!("{base_url}/kms/sign"),
        key_id: "kms-ap2-temporal-key".into(),
        public_key_hex: hex::encode(kms_pk),
        bearer_token_env: None,
    };

    let (cfg, _sealed) = build_ap2_config(&dir, &qual_signer, uid, issued_at, payment_cfg, kms_cfg);
    let kms_signer = cfg.kms_signer.as_ref().unwrap().build_signer().unwrap();
    let providers = Arc::new(
        ProviderAdapterRegistry::from_configs(&cfg.providers, cfg.credential_dir.as_deref(), true)
            .unwrap(),
    );
    let ap2_executor = Arc::new(
        Ap2PaymentExecutor::from_config(
            cfg.payment_channels.as_ref().unwrap(),
            cfg.credential_dir.as_deref(),
            kms_signer,
            true,
        )
        .unwrap(),
    );
    let unified = Arc::new(UnifiedBrokerProvider::new(providers, Some(ap2_executor)));
    let store = Arc::new(InMemoryBrokerDispatchStore::default());
    let reconciler = ReconcilerWorker::new(
        store.clone(),
        unified.clone(),
        cfg.state_kind,
        cfg.state_path.clone(),
        cfg.max_reconcile_attempts,
    );

    let enqueue_uncertain = |op: Digest32, scope: &str, payload: Value| {
        let store = store.clone();
        let scope = scope.to_string();
        async move {
            store.enqueue_ready(
                "tenant-prod",
                "agent-prod",
                op,
                Digest32([0x51; 32]),
                Digest32([0x52; 32]),
                AP2_PAYMENT_ACTION,
                scope,
                vec![Channel::Network],
                payload,
                Digest32([0x53; 32]),
            );
            let claimed = store.claim(30).await.unwrap().unwrap();
            assert_eq!(claimed.operation_id, op);
            store
                .mark_uncertain_recovered(
                    &claimed.requested_by,
                    claimed.operation_id,
                    claimed.fence,
                    "crash simulado durante despacho",
                )
                .await
                .unwrap();
        }
    };

    // 1. Stripe dentro da janela de 24h (86_399s): sondagem permitida e resolvida sem replay.
    let stripe_payment = PaymentExecution {
        network: "stripe".into(),
        payee: "merchant@arkhe.com".into(),
        currency: "USD".into(),
        amount_minor: 5000,
        instrument_digest: Digest32([0x61; 32]),
        checkout_sha256: [0x62; 32],
    };
    let op_stripe_within = Digest32::blake3(b"op", b"stripe-within-24h");
    enqueue_uncertain(
        op_stripe_within,
        "stripe",
        json!({
            "payment_execution": stripe_payment,
            "first_dispatched_at_unix": issued_at,
        }),
    )
    .await;

    let r_within = reconciler
        .reconcile_once_at(issued_at + 86_399)
        .await
        .unwrap();
    assert_eq!(r_within.resolved_completed, 1);
    assert_eq!(r_within.escalated_manual, 0);
    assert_eq!(status_calls.load(Ordering::SeqCst), 1);
    assert_eq!(settle_calls.load(Ordering::SeqCst), 0);
    assert_eq!(
        store
            .snapshot("agent-prod", op_stripe_within)
            .await
            .unwrap()
            .unwrap()
            .state,
        "SUCCEEDED"
    );

    // 2. Stripe na fronteira exata de 24h (86_400s): bloqueia sondagem/replay cego e exige
    //    nova chave SINGLE_USE + novo Candidate Act.
    let op_stripe_expired = Digest32::blake3(b"op", b"stripe-at-24h");
    enqueue_uncertain(
        op_stripe_expired,
        "stripe",
        json!({
            "payment_execution": stripe_payment,
            "first_dispatched_at_unix": issued_at,
        }),
    )
    .await;

    let r_expired = reconciler
        .reconcile_once_at(issued_at + 86_400)
        .await
        .unwrap();
    assert_eq!(r_expired.resolved_completed, 0);
    assert_eq!(r_expired.escalated_manual, 1);
    assert_eq!(
        status_calls.load(Ordering::SeqCst),
        1,
        "Stripe >= 24h não pode sondar/reexecutar cegamente o provedor"
    );
    assert_eq!(settle_calls.load(Ordering::SeqCst), 0);
    assert_eq!(
        store
            .snapshot("agent-prod", op_stripe_expired)
            .await
            .unwrap()
            .unwrap()
            .state,
        "UNCERTAIN"
    );
    let escalations = store.list_manual_escalations().await.unwrap();
    let stripe_esc = escalations
        .iter()
        .find(|e| e.operation_id == op_stripe_expired)
        .expect("operação Stripe >= 24h deve ser escalada");
    assert!(
        stripe_esc.reason.contains("SINGLE_USE") && stripe_esc.reason.contains("Candidate Act"),
        "razão de escalonamento deve exigir SINGLE_USE + Candidate Act: {}",
        stripe_esc.reason
    );

    // 3. Pix Automático pós-21h BRT (2026-12-22 21:00:00 BRT = 1_797_984_000 UTC):
    //    adia conciliação sem chamar o trilho; às 00:00:00 BRT (1_797_994_800 UTC) concilia.
    let pix_auto_payment = PaymentExecution {
        network: "pix_automatico".into(),
        payee: "assinatura@arkhe.br".into(),
        currency: "BRL".into(),
        amount_minor: 9900,
        instrument_digest: Digest32([0x71; 32]),
        checkout_sha256: [0x72; 32],
    };
    let op_pix_post_21h = Digest32::blake3(b"op", b"pix-auto-post-21h");
    enqueue_uncertain(
        op_pix_post_21h,
        "pix_automatico",
        json!({
            "payment_execution": pix_auto_payment,
            "pix_automatico": true,
            "recurring_mandate_id": "REC-2026-0001",
        }),
    )
    .await;

    let brt_21_00_00 = 1_797_984_000i64;
    let brt_00_00_00 = 1_797_994_800i64;
    let r_post21 = reconciler.reconcile_once_at(brt_21_00_00).await.unwrap();
    assert_eq!(r_post21.deferred_temporal_guard, 1);
    assert_eq!(r_post21.resolved_completed, 0);
    assert_eq!(r_post21.escalated_manual, 0);
    assert_eq!(
        status_calls.load(Ordering::SeqCst),
        1,
        "Pix Automático pós-21h BRT não pode sondar cegamente o trilho"
    );
    assert_eq!(
        store
            .snapshot("agent-prod", op_pix_post_21h)
            .await
            .unwrap()
            .unwrap()
            .state,
        "UNCERTAIN"
    );

    let r_reopened = reconciler.reconcile_once_at(brt_00_00_00).await.unwrap();
    assert_eq!(r_reopened.resolved_completed, 1);
    assert_eq!(r_reopened.deferred_temporal_guard, 0);
    assert_eq!(status_calls.load(Ordering::SeqCst), 2);
    assert_eq!(
        store
            .snapshot("agent-prod", op_pix_post_21h)
            .await
            .unwrap()
            .unwrap()
            .state,
        "SUCCEEDED"
    );

    // 4. Pix Automático com MED 2.0 ativo antes das 21h BRT (14:00:00 BRT):
    //    bloqueia fail-closed e escala para revisão manual sem consultar o trilho.
    let op_pix_med2 = Digest32::blake3(b"op", b"pix-auto-med-2-0");
    enqueue_uncertain(
        op_pix_med2,
        "pix_automatico",
        json!({
            "payment_execution": pix_auto_payment,
            "pix_automatico": true,
            "med2": {
                "active": true,
                "case_id": "MED2-2026-042",
                "status": "under_analysis"
            }
        }),
    )
    .await;

    let brt_14_00_00 = brt_21_00_00 - 7 * 3600;
    let r_med2 = reconciler.reconcile_once_at(brt_14_00_00).await.unwrap();
    assert_eq!(r_med2.escalated_manual, 1);
    assert_eq!(r_med2.resolved_completed, 0);
    assert_eq!(
        status_calls.load(Ordering::SeqCst),
        2,
        "MED 2.0 ativo deve bloquear qualquer sondagem/replay automático"
    );
    let escalations_after = store.list_manual_escalations().await.unwrap();
    let med_esc = escalations_after
        .iter()
        .find(|e| e.operation_id == op_pix_med2)
        .expect("operação sob MED 2.0 deve ser escalada");
    assert!(
        med_esc.reason.contains("MED 2.0") && med_esc.reason.contains("MED2-2026-042"),
        "razão de escalonamento deve citar MED 2.0 e o caso: {}",
        med_esc.reason
    );

    server_task.abort();
    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test(flavor = "current_thread")]
async fn ap2_payment_executor_rejects_ssrf_urls_redirects_and_oversized_responses() {
    use arkhe_broker_daemon::{
        daemon::BrokerEffectExecutor, kms::InMemoryBrokerSigner, queue::LeasedBrokerJob,
    };

    let kms_key = SigningKey::from_bytes(&[0x74u8; 32]);
    let signer = Arc::new(InMemoryBrokerSigner::with_key_id(
        "ap2-ssrf-test-key",
        kms_key,
    ));

    let make_channel_cfg = |settlement_rail: &str, status_url: Option<&str>| {
        let mut channels = BTreeMap::new();
        channels.insert(
            "pix".to_string(),
            Ap2PaymentChannel {
                channel_id: "ch-pix-ssrf".into(),
                settlement_rail: settlement_rail.to_string(),
                status_url: status_url.map(str::to_string),
                credential_file: None,
                bearer_token_env: None,
                credential_secret: Some("rail-secret-token-0123456789".into()),
                allowed_currencies: vec!["BRL".into()],
                max_amount_minor: 1_000_000,
                max_cumulative_amount_minor: None,
                cumulative_window_secs: 86_400,
                window_secs: 3_600,
                window_max_amount_minor: 5_000_000,
                max_tx_per_window: 100,
                drawdown_halt_threshold_minor: 10_000_000,
                timeout_ms: 5_000,
            },
        );
        Ap2PaymentChannelConfig { channels }
    };

    // 1. Quando allow_loopback_http == false, loopback HTTP é rejeitado (fail-closed).
    let loopback_cfg = make_channel_cfg("http://127.0.0.1:9999/ap2/settle", None);
    let loopback_err = Ap2PaymentExecutor::from_config(&loopback_cfg, None, signer.clone(), false)
        .err()
        .expect("loopback HTTP deve ser rejeitado quando allow_loopback_http=false");
    assert!(
        loopback_err.contains("FAIL_CLOSED"),
        "erro inesperado para loopback desabilitado: {loopback_err}"
    );

    // 2. URLs SSRF/metadata/link-local/userinfo/prefix-spoofing são rejeitadas mesmo com allow_loopback_http=true.
    for forbidden_url in [
        "http://localhost.evil.com/ap2/settle",
        "https://169.254.169.254/latest/meta-data/",
        "https://[fe80::1]/ap2/settle",
        "https://[::ffff:169.254.169.254]/ap2/settle",
        "https://metadata.google.internal/computeMetadata/v1/",
        "https://user:pass@rail.example/ap2/settle",
        "http://rail.example/ap2/settle",
    ] {
        let cfg = make_channel_cfg(forbidden_url, None);
        let err = Ap2PaymentExecutor::from_config(&cfg, None, signer.clone(), true)
            .err()
            .unwrap_or_else(|| {
                panic!("Ap2PaymentExecutor deve rejeitar settlement_rail={forbidden_url}")
            });
        assert!(
            err.contains("FAIL_CLOSED"),
            "erro inesperado para {forbidden_url}: {err}"
        );

        let status_cfg = make_channel_cfg("https://rail.example/ap2/settle", Some(forbidden_url));
        let status_err = Ap2PaymentExecutor::from_config(&status_cfg, None, signer.clone(), true)
            .err()
            .unwrap_or_else(|| {
                panic!("Ap2PaymentExecutor deve rejeitar status_url={forbidden_url}")
            });
        assert!(
            status_err.contains("FAIL_CLOSED"),
            "erro inesperado para status_url={forbidden_url}: {status_err}"
        );
    }

    // 3. Servidor mock com redirect 302 e corpo > 2 MiB em /settle e /status.
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let redirect_hits = Arc::new(AtomicUsize::new(0));
    let hits_clone = Arc::clone(&redirect_hits);

    let server_task = tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let hits = Arc::clone(&hits_clone);
            tokio::spawn(async move {
                let mut buf = vec![0u8; 8192];
                let Ok(n) = stream.read(&mut buf).await else {
                    return;
                };
                let req = String::from_utf8_lossy(&buf[..n]);
                let path = req
                    .lines()
                    .next()
                    .and_then(|l| l.split_whitespace().nth(1))
                    .unwrap_or("/");
                match path {
                    "/redirect" => {
                        let resp = "HTTP/1.1 302 Found\r\nLocation: /target\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                        let _ = stream.write_all(resp.as_bytes()).await;
                    }
                    "/target" => {
                        hits.fetch_add(1, Ordering::SeqCst);
                        let body = r#"{"status":"completed","rail_receipt_id":"forged"}"#;
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                            body.len()
                        );
                        let _ = stream.write_all(resp.as_bytes()).await;
                    }
                    "/oversized" => {
                        let oversized_len = 2 * 1024 * 1024 + 128;
                        let header = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {oversized_len}\r\nConnection: close\r\n\r\n"
                        );
                        let _ = stream.write_all(header.as_bytes()).await;
                    }
                    _ => {
                        let _ = stream
                            .write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                            .await;
                    }
                }
            });
        }
    });

    let job = LeasedBrokerJob {
        tenant_id: "tenant-ssrf".into(),
        requested_by: "agent-ssrf".into(),
        operation_id: Digest32::blake3(b"op", b"ap2-ssrf-job"),
        attempts: 1,
        fence: 1,
        owner_token: uuid::Uuid::new_v4(),
        policy_digest: Digest32([0x11; 32]),
        authorization_ref: Digest32([0x12; 32]),
        action: AP2_PAYMENT_ACTION.into(),
        scope: "pix".into(),
        required_channels: vec![Channel::Network],
        payload: json!({ "payment_execution": sample_payment_execution() }),
        admission_digest: Digest32([0x13; 32]),
    };

    // Redirect 3xx rejeitado em execute e query_idempotency.
    let redir_cfg = make_channel_cfg(
        &format!("http://{addr}/redirect"),
        Some(&format!("http://{addr}/redirect")),
    );
    let redir_exec =
        Ap2PaymentExecutor::from_config(&redir_cfg, None, signer.clone(), true).unwrap();
    let exec_err = redir_exec
        .execute(&job, &[])
        .await
        .expect_err("redirect 3xx no trilho de pagamento deve falhar fechado");
    assert!(
        exec_err.contains("FAIL_CLOSED") && exec_err.contains("redirect"),
        "erro de redirect em execute inesperado: {exec_err}"
    );
    let probe_err = redir_exec
        .query_idempotency("agent-ssrf", job.operation_id, AP2_PAYMENT_ACTION, "pix")
        .await
        .expect_err("redirect 3xx na sondagem de status deve falhar fechado");
    assert!(
        probe_err.contains("FAIL_CLOSED") && probe_err.contains("redirect"),
        "erro de redirect em probe inesperado: {probe_err}"
    );
    assert_eq!(
        redirect_hits.load(Ordering::SeqCst),
        0,
        "Ap2PaymentExecutor não deve seguir redirecionamentos 3xx"
    );

    // Corpo > 2 MiB rejeitado em execute e query_idempotency.
    let big_cfg = make_channel_cfg(
        &format!("http://{addr}/oversized"),
        Some(&format!("http://{addr}/oversized")),
    );
    let big_exec = Ap2PaymentExecutor::from_config(&big_cfg, None, signer, true).unwrap();
    let big_exec_err = big_exec
        .execute(&job, &[])
        .await
        .expect_err("corpo > 2 MiB no trilho de pagamento deve falhar fechado");
    assert!(
        big_exec_err.contains("FAIL_CLOSED") && big_exec_err.contains("exceeds maximum size limit"),
        "erro de corpo excessivo em execute inesperado: {big_exec_err}"
    );
    let big_probe_err = big_exec
        .query_idempotency("agent-ssrf", job.operation_id, AP2_PAYMENT_ACTION, "pix")
        .await
        .expect_err("corpo > 2 MiB na sondagem de status deve falhar fechado");
    assert!(
        big_probe_err.contains("FAIL_CLOSED")
            && big_probe_err.contains("exceeds maximum size limit"),
        "erro de corpo excessivo em probe inesperado: {big_probe_err}"
    );

    server_task.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_ap2_cumulative_window_and_velocity_cap_fail_closed() {
    use arkhe_broker_daemon::{daemon::BrokerEffectExecutor, kms::InMemoryBrokerSigner};

    let kms_key = SigningKey::from_bytes(&[0x52u8; 32]);
    let signer = Arc::new(InMemoryBrokerSigner::with_key_id(
        "ap2-risk-budget-key",
        kms_key.clone(),
    ));
    let rail_status = Arc::new(Mutex::new("completed".to_string()));
    let (base_url, settle_calls, _status_calls, server_task) = spawn_mock_kms_and_rail(
        kms_key,
        "rail-secret-token-risk-budget-01".into(),
        rail_status,
    )
    .await;

    let base_channel = |window_secs, window_max, max_tx, drawdown_halt| Ap2PaymentChannel {
        channel_id: "ch-pix-risk".into(),
        settlement_rail: format!("{base_url}/ap2/settle"),
        status_url: Some(format!("{base_url}/ap2/settle/status")),
        credential_file: None,
        bearer_token_env: None,
        credential_secret: Some("rail-secret-token-risk-budget-01".into()),
        allowed_currencies: vec!["BRL".into(), "USD".into()],
        max_amount_minor: 10_000,
        max_cumulative_amount_minor: None,
        cumulative_window_secs: 86_400,
        window_secs,
        window_max_amount_minor: window_max,
        max_tx_per_window: max_tx,
        drawdown_halt_threshold_minor: drawdown_halt,
        timeout_ms: 5_000,
    };

    // 1. Configuração com qualquer parâmetro de risco == 0 deve falhar fechado.
    for (window_secs, window_max, max_tx, drawdown_halt) in [
        (0, 25_000, 10, 100_000),
        (60, 0, 10, 100_000),
        (60, 25_000, 0, 100_000),
        (60, 25_000, 10, 0),
    ] {
        let mut bad = BTreeMap::new();
        bad.insert(
            "pix".to_string(),
            base_channel(window_secs, window_max, max_tx, drawdown_halt),
        );
        let err = Ap2PaymentExecutor::from_config(
            &Ap2PaymentChannelConfig { channels: bad },
            None,
            signer.clone(),
            true,
        )
        .err()
        .expect("configuração com limite de risco zero deve falhar fechado");
        assert!(
            err.contains("FAIL_CLOSED"),
            "esperado erro FAIL_CLOSED para limite zero, obtido: {err}"
        );
    }

    let make_job = |label: &str, network: &str, currency: &str, amount_minor: u64| {
        let exec = PaymentExecution {
            network: network.into(),
            payee: "merchant@arkhe.br".into(),
            currency: currency.into(),
            amount_minor,
            instrument_digest: Digest32([0x44; 32]),
            checkout_sha256: [0x55; 32],
        };
        LeasedBrokerJob {
            tenant_id: "tenant-risk".into(),
            requested_by: "agent-risk".into(),
            operation_id: Digest32::blake3(b"op-risk", label.as_bytes()),
            attempts: 1,
            fence: 1,
            owner_token: uuid::Uuid::new_v4(),
            policy_digest: Digest32([0x11; 32]),
            authorization_ref: Digest32([0x12; 32]),
            action: AP2_PAYMENT_ACTION.into(),
            scope: network.into(),
            required_channels: vec![Channel::Network],
            payload: serde_json::to_value(&exec).unwrap(),
            admission_digest: Digest32([0x13; 32]),
        }
    };

    // 2. Teto acumulado em janela deslizante: 3 pagamentos sub-teto de 8_000 (<= 10_000)
    //    totalizam 24_000 <= 25_000; o 4º pagamento de 8_000 ultrapassa 25_000 e falha fechado
    //    sem atingir o trilho HTTP mock.
    let mut channels = BTreeMap::new();
    channels.insert("pix".to_string(), base_channel(60, 25_000, 10, 500_000));
    // Canal separado para testar limite de velocidade (max_tx_per_window = 2).
    let mut velocity_ch = base_channel(60, 100_000, 2, 500_000);
    velocity_ch.channel_id = "ch-velocity-risk".into();
    channels.insert("velocity_pix".to_string(), velocity_ch);

    let executor = Ap2PaymentExecutor::from_config(
        &Ap2PaymentChannelConfig { channels },
        None,
        signer.clone(),
        true,
    )
    .expect("executor com orçamento de risco válido deve construir");

    for i in 1..=3 {
        let job = make_job(&format!("cum-{i}"), "pix", "BRL", 8_000);
        executor
            .execute(&job, &[])
            .await
            .unwrap_or_else(|e| panic!("pagamento sub-teto #{i} deveria passar: {e}"));
    }
    assert_eq!(settle_calls.load(Ordering::SeqCst), 3);

    let fourth_job = make_job("cum-4", "pix", "BRL", 8_000);
    let cum_err = executor
        .execute(&fourth_job, &[])
        .await
        .expect_err("4º pagamento fracionado deve ser bloqueado pelo teto acumulado da janela");
    assert!(
        cum_err.contains("FAIL_CLOSED: cumulative spend/velocity ceiling exceeded"),
        "mensagem inesperada para teto acumulado: {cum_err}"
    );
    assert_eq!(
        settle_calls.load(Ordering::SeqCst),
        3,
        "pagamento bloqueado pelo teto acumulado não pode atingir o trilho HTTP"
    );

    // Outra moeda no mesmo canal mantém orçamento independente.
    let usd_job = make_job("cum-usd-1", "pix", "USD", 8_000);
    executor
        .execute(&usd_job, &[])
        .await
        .expect("orçamento por moeda deve ser isolado no mesmo canal");
    assert_eq!(settle_calls.load(Ordering::SeqCst), 4);

    // 3. Limite de velocidade (`max_tx_per_window = 2`): 2 pagamentos pequenos passam,
    //    o 3º falha fechado sem atingir o trilho HTTP.
    for i in 1..=2 {
        let job = make_job(&format!("vel-{i}"), "velocity_pix", "BRL", 1_000);
        executor
            .execute(&job, &[])
            .await
            .unwrap_or_else(|e| panic!("pagamento de velocidade #{i} deveria passar: {e}"));
    }
    assert_eq!(settle_calls.load(Ordering::SeqCst), 6);

    let third_vel = make_job("vel-3", "velocity_pix", "BRL", 1_000);
    let vel_err = executor
        .execute(&third_vel, &[])
        .await
        .expect_err("3º pagamento deve ser bloqueado por max_tx_per_window");
    assert!(
        vel_err.contains("FAIL_CLOSED: cumulative spend/velocity ceiling exceeded"),
        "mensagem inesperada para limite de velocidade: {vel_err}"
    );
    assert_eq!(
        settle_calls.load(Ordering::SeqCst),
        6,
        "pagamento bloqueado por velocidade não pode atingir o trilho HTTP"
    );

    // 4. Falha HTTP pré-liquidação (401 Unauthorized) libera a reserva pré-envio e não
    //    consome o orçamento de risco do canal.
    let mut bad_token_channels = BTreeMap::new();
    let mut rejecting_ch = base_channel(60, 10_000, 1, 10_000);
    rejecting_ch.channel_id = "ch-pix-reject".into();
    rejecting_ch.credential_secret = Some("wrong-secret-token-for-401-test".into());
    bad_token_channels.insert("pix".to_string(), rejecting_ch);
    let rejecting_exec = Ap2PaymentExecutor::from_config(
        &Ap2PaymentChannelConfig {
            channels: bad_token_channels,
        },
        None,
        signer,
        true,
    )
    .unwrap();
    let rejected_job_1 = make_job("rej-1", "pix", "BRL", 10_000);
    let rej_err_1 = rejecting_exec
        .execute(&rejected_job_1, &[])
        .await
        .expect_err("401 do trilho deve retornar erro");
    assert!(
        rej_err_1.contains("401"),
        "esperado erro HTTP 401 na 1ª tentativa, obtido: {rej_err_1}"
    );
    let rejected_job_2 = make_job("rej-2", "pix", "BRL", 10_000);
    let rej_err_2 = rejecting_exec
        .execute(&rejected_job_2, &[])
        .await
        .expect_err("2ª tentativa deve voltar a atingir o trilho porque a reserva foi liberada");
    assert!(
        rej_err_2.contains("401"),
        "se a reserva não tivesse sido liberada, falharia no orçamento em vez de HTTP 401; obtido: {rej_err_2}"
    );

    server_task.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_ap2_drawdown_circuit_breaker_halts_channel() {
    use arkhe_broker_daemon::{daemon::BrokerEffectExecutor, kms::InMemoryBrokerSigner};

    let kms_key = SigningKey::from_bytes(&[0x63u8; 32]);
    let signer = Arc::new(InMemoryBrokerSigner::with_key_id(
        "ap2-drawdown-key",
        kms_key.clone(),
    ));
    let rail_status = Arc::new(Mutex::new("completed".to_string()));
    let (base_url, settle_calls, _status_calls, server_task) =
        spawn_mock_kms_and_rail(kms_key, "rail-secret-token-drawdown-01".into(), rail_status).await;

    let mut channels = BTreeMap::new();
    channels.insert(
        "pix".to_string(),
        Ap2PaymentChannel {
            channel_id: "ch-pix-drawdown".into(),
            settlement_rail: format!("{base_url}/ap2/settle"),
            status_url: Some(format!("{base_url}/ap2/settle/status")),
            credential_file: None,
            bearer_token_env: None,
            credential_secret: Some("rail-secret-token-drawdown-01".into()),
            allowed_currencies: vec!["BRL".into()],
            max_amount_minor: 15_000,
            max_cumulative_amount_minor: None,
            cumulative_window_secs: 86_400,
            window_secs: 3_600,
            window_max_amount_minor: 100_000,
            max_tx_per_window: 100,
            drawdown_halt_threshold_minor: 30_000,
            timeout_ms: 5_000,
        },
    );

    let executor =
        Ap2PaymentExecutor::from_config(&Ap2PaymentChannelConfig { channels }, None, signer, true)
            .expect("executor de drawdown deve construir");

    let make_job = |label: &str, amount_minor: u64| {
        let exec = PaymentExecution {
            network: "pix".into(),
            payee: "merchant@arkhe.br".into(),
            currency: "BRL".into(),
            amount_minor,
            instrument_digest: Digest32([0x44; 32]),
            checkout_sha256: [0x55; 32],
        };
        LeasedBrokerJob {
            tenant_id: "tenant-drawdown".into(),
            requested_by: "agent-drawdown".into(),
            operation_id: Digest32::blake3(b"op-drawdown", label.as_bytes()),
            attempts: 1,
            fence: 1,
            owner_token: uuid::Uuid::new_v4(),
            policy_digest: Digest32([0x11; 32]),
            authorization_ref: Digest32([0x12; 32]),
            action: AP2_PAYMENT_ACTION.into(),
            scope: "pix".into(),
            required_channels: vec![Channel::Network],
            payload: serde_json::to_value(&exec).unwrap(),
            admission_digest: Digest32([0x13; 32]),
        }
    };

    // 1. Dois pagamentos de 15_000 atingem exatamente o limiar de drawdown acumulado (30_000)
    //    e colocam o canal em quarentena fail-closed.
    executor
        .execute(&make_job("dd-1", 15_000), &[])
        .await
        .expect("1º pagamento dentro do drawdown deve liquidar");
    assert!(!executor
        .is_channel_halted("tenant-drawdown", "pix", "BRL")
        .await
        .unwrap());

    executor
        .execute(&make_job("dd-2", 15_000), &[])
        .await
        .expect("2º pagamento que atinge o limiar deve liquidar e abrir o circuit-breaker");
    assert_eq!(settle_calls.load(Ordering::SeqCst), 2);
    assert!(
        executor
            .is_channel_halted("tenant-drawdown", "pix", "BRL")
            .await
            .unwrap(),
        "canal deve entrar em quarentena fail-closed ao atingir drawdown_halt_threshold_minor"
    );

    // 2. Qualquer novo pagamento (mesmo 1 unidade menor) falha fechado sem chamar o trilho.
    let halted_err = executor
        .execute(&make_job("dd-3", 1), &[])
        .await
        .expect_err("canal em quarentena de drawdown deve rejeitar novos pagamentos");
    assert!(
        halted_err.contains("FAIL_CLOSED") && halted_err.contains("drawdown circuit-breaker"),
        "mensagem inesperada de quarentena de drawdown: {halted_err}"
    );
    assert_eq!(
        settle_calls.load(Ordering::SeqCst),
        2,
        "canal em quarentena não pode disparar POST ao trilho"
    );

    // 3. Reset sem operador ou motivo explícito falha fechado.
    assert!(
        executor
            .reset_channel_drawdown_quarantine("tenant-drawdown", "pix", "BRL", "   ", "revisado")
            .await
            .is_err(),
        "reset sem operator_id deve falhar fechado"
    );
    assert!(
        executor
            .reset_channel_drawdown_quarantine("tenant-drawdown", "pix", "BRL", "ops-sre-1", "")
            .await
            .is_err(),
        "reset sem motivo auditável deve falhar fechado"
    );
    assert!(executor
        .is_channel_halted("tenant-drawdown", "pix", "BRL")
        .await
        .unwrap());

    // 4. Reset explícito auditado registra evidência e restaura o canal.
    let audit = executor
        .reset_channel_drawdown_quarantine(
            "tenant-drawdown",
            "pix",
            "BRL",
            "ops-sre-1",
            "conciliacao manual concluida - incidente #2026-42",
        )
        .await
        .expect("reset explícito auditado deve restaurar o canal");
    assert_eq!(audit.channel_id, "ch-pix-drawdown");
    assert_eq!(audit.currency, "BRL");
    assert_eq!(audit.operator_id, "ops-sre-1");
    assert_eq!(audit.previous_drawdown_minor, 30_000);
    assert!(!executor
        .is_channel_halted("tenant-drawdown", "pix", "BRL")
        .await
        .unwrap());
    assert_eq!(
        executor
            .drawdown_reset_audits("tenant-drawdown", "pix", "BRL")
            .await
            .unwrap()
            .len(),
        1
    );

    // Após o reset auditado, novo pagamento volta a liquidar normalmente.
    executor
        .execute(&make_job("dd-4", 5_000), &[])
        .await
        .expect("pagamento após reset explícito auditado deve liquidar");
    assert_eq!(settle_calls.load(Ordering::SeqCst), 3);

    server_task.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_ap2_cumulative_budget_survives_daemon_restart() {
    use arkhe_broker_daemon::daemon::BrokerEffectExecutor;

    let dir = temp_dir("cumulative-budget-restart");
    let kms_key = SigningKey::from_bytes(&[0x52u8; 32]);
    let kms_pk = kms_key.verifying_key().to_bytes();

    let rail_status = Arc::new(Mutex::new("not_found".to_string()));
    let (base_url, settle_calls, _status_calls, server_task) = spawn_mock_kms_and_rail(
        kms_key,
        "rail-secret-token-risk-ledger-01".into(),
        rail_status.clone(),
    )
    .await;

    let kms_cfg = KmsSignerConfig {
        endpoint_url: format!("{base_url}/kms/sign"),
        key_id: "kms-ap2-risk-ledger-key".into(),
        public_key_hex: hex::encode(kms_pk),
        bearer_token_env: None,
    };
    let kms_signer = kms_cfg.build_signer().unwrap();

    let mut channels = BTreeMap::new();
    channels.insert(
        "pix".to_string(),
        Ap2PaymentChannel {
            channel_id: "ch-pix-budget".into(),
            settlement_rail: format!("{base_url}/ap2/settle"),
            status_url: Some(format!("{base_url}/ap2/settle/status")),
            credential_file: None,
            bearer_token_env: None,
            credential_secret: Some("rail-secret-token-risk-ledger-01".into()),
            allowed_currencies: vec!["BRL".into()],
            max_amount_minor: 100_000,
            max_cumulative_amount_minor: Some(150_000),
            cumulative_window_secs: 86_400,
            window_secs: 3_600,
            window_max_amount_minor: 5_000_000,
            max_tx_per_window: 100,
            drawdown_halt_threshold_minor: 10_000_000,
            timeout_ms: 5_000,
        },
    );
    let payment_cfg = Ap2PaymentChannelConfig { channels };

    // Store durável compartilhado entre instâncias do daemon/executor (sobrevive ao restart).
    let shared_store = Arc::new(InMemoryBrokerDispatchStore::default());

    let make_job = |label: &[u8], amount_minor: u64| LeasedBrokerJob {
        tenant_id: "tenant-prod".into(),
        requested_by: "agent-prod".into(),
        operation_id: Digest32::blake3(b"op-risk", label),
        policy_digest: Digest32([0x11; 32]),
        authorization_ref: Digest32([0x12; 32]),
        action: AP2_PAYMENT_ACTION.into(),
        scope: "pix".into(),
        required_channels: vec![Channel::Network],
        payload: serde_json::to_value(PaymentExecution {
            network: "pix".into(),
            payee: "merchant@arkhe.br".into(),
            currency: "BRL".into(),
            amount_minor,
            instrument_digest: Digest32([0x44; 32]),
            checkout_sha256: [0x55; 32],
        })
        .unwrap(),
        admission_digest: Digest32([0x13; 32]),
        fence: 1,
        attempts: 1,
        owner_token: uuid::Uuid::new_v4(),
    };

    // 1. Antes do restart: executa pagamento de 90_000 (dentro do teto por tx de 100_000 e acumulado de 150_000).
    {
        let executor_before_restart =
            Ap2PaymentExecutor::from_config(&payment_cfg, None, kms_signer.clone(), true)
                .unwrap()
                .with_risk_ledger(shared_store.clone());

        let job_before = make_job(b"before-restart-90k", 90_000);
        executor_before_restart
            .execute(&job_before, &[])
            .await
            .expect("primeiro pagamento dentro do orçamento acumulado deve liquidar");
        assert_eq!(settle_calls.load(Ordering::SeqCst), 1);
    }

    // 2. Simula restart/crash-loop: instancia um NOVO Ap2PaymentExecutor apontando para o mesmo store.
    let executor_after_restart =
        Ap2PaymentExecutor::from_config(&payment_cfg, None, kms_signer.clone(), true)
            .unwrap()
            .with_risk_ledger(shared_store.clone());

    // 3. Novo pagamento de 70_000 respeita max_amount_minor (100_000), mas estoura o acumulado
    //    (90_000 + 70_000 = 160_000 > 150_000). Deve falhar fechado SEM chamar o trilho.
    let job_over_budget = make_job(b"after-restart-70k-over", 70_000);
    let err = executor_after_restart
        .execute(&job_over_budget, &[])
        .await
        .expect_err(
            "orçamento gasto antes do restart deve permanecer contabilizado e bloquear excesso",
        );
    assert!(
        err.contains("FAIL_CLOSED") && err.contains("teto acumulado"),
        "erro esperado de teto acumulado excedido após restart, obtido: {err}"
    );
    assert_eq!(
        settle_calls.load(Ordering::SeqCst),
        1,
        "trilho de liquidação não pode ser chamado quando o teto acumulado é excedido"
    );

    // 4. Novo pagamento de 60_000 cabe exatamente no saldo restante (90_000 + 60_000 = 150_000).
    let job_within_remaining = make_job(b"after-restart-60k-ok", 60_000);
    executor_after_restart
        .execute(&job_within_remaining, &[])
        .await
        .expect("pagamento dentro do saldo restante após restart deve liquidar");
    assert_eq!(settle_calls.load(Ordering::SeqCst), 2);

    // 5. Verifica que uma reserva UNCERTAIN liberada na mesma transação da reconciliação
    //    (reconcile_failed) restaura o orçamento disponível.
    let now_unix = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    let op_uncertain = Digest32::blake3(b"op-risk", b"uncertain-reconcile-release");
    shared_store
        .reserve_exposure(&RiskReservationRequest {
            tenant_id: "tenant-prod".into(),
            requested_by: "agent-prod".into(),
            channel_id: "ch-pix-budget".into(),
            currency: "USD".into(),
            operation_id: op_uncertain,
            amount_minor: 50_000,
            max_cumulative_amount_minor: 50_000,
            max_tx_per_window: 100,
            max_drawdown_minor: 10_000_000,
            window_seconds: 86_400,
            now_unix,
        })
        .await
        .unwrap();
    shared_store.enqueue_ready(
        "tenant-prod",
        "agent-prod",
        op_uncertain,
        Digest32([0x21; 32]),
        Digest32([0x22; 32]),
        AP2_PAYMENT_ACTION,
        "pix",
        vec![Channel::Network],
        json!({}),
        Digest32([0x23; 32]),
    );
    let claimed = shared_store.claim(30).await.unwrap().unwrap();
    shared_store
        .mark_uncertain_recovered(
            &claimed.requested_by,
            claimed.operation_id,
            claimed.fence,
            "crash após reserva",
        )
        .await
        .unwrap();
    let uncertain = shared_store.list_uncertain().await.unwrap();
    let uncertain_job = uncertain
        .iter()
        .find(|u| u.operation_id == op_uncertain)
        .expect("job incerto deve estar listado para reconciliação");
    assert!(shared_store
        .reconcile_failed(uncertain_job, "confirmed_not_executed")
        .await
        .unwrap());
    let exposure_after_release = shared_store
        .current_exposure("tenant-prod", "ch-pix-budget", "USD", 86_400, now_unix)
        .await
        .unwrap();
    assert_eq!(
        exposure_after_release.total_exposure_minor, 0,
        "reconcile_failed deve liberar reserva RESERVED na mesma transação"
    );

    server_task.abort();
    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ap2_drawdown_halt_and_velocity_survive_daemon_restart() {
    use arkhe_broker_daemon::{daemon::BrokerEffectExecutor, kms::InMemoryBrokerSigner};

    let kms_key = SigningKey::from_bytes(&[0x71u8; 32]);
    let signer = Arc::new(InMemoryBrokerSigner::with_key_id(
        "ap2-restart-risk-key",
        kms_key.clone(),
    ));
    let rail_status = Arc::new(Mutex::new("completed".to_string()));
    let (base_url, settle_calls, _status_calls, server_task) = spawn_mock_kms_and_rail(
        kms_key,
        "rail-secret-token-restart-risk-01".into(),
        rail_status,
    )
    .await;

    let mut channels = BTreeMap::new();
    channels.insert(
        "pix_drawdown".to_string(),
        Ap2PaymentChannel {
            channel_id: "ch-pix-dd-restart".into(),
            settlement_rail: format!("{base_url}/ap2/settle"),
            status_url: Some(format!("{base_url}/ap2/settle/status")),
            credential_file: None,
            bearer_token_env: None,
            credential_secret: Some("rail-secret-token-restart-risk-01".into()),
            allowed_currencies: vec!["BRL".into()],
            max_amount_minor: 15_000,
            max_cumulative_amount_minor: Some(200_000),
            cumulative_window_secs: 86_400,
            window_secs: 3_600,
            window_max_amount_minor: 200_000,
            max_tx_per_window: 50,
            drawdown_halt_threshold_minor: 30_000,
            timeout_ms: 5_000,
        },
    );
    channels.insert(
        "pix_velocity".to_string(),
        Ap2PaymentChannel {
            channel_id: "ch-pix-vel-restart".into(),
            settlement_rail: format!("{base_url}/ap2/settle"),
            status_url: Some(format!("{base_url}/ap2/settle/status")),
            credential_file: None,
            bearer_token_env: None,
            credential_secret: Some("rail-secret-token-restart-risk-01".into()),
            allowed_currencies: vec!["BRL".into()],
            max_amount_minor: 10_000,
            max_cumulative_amount_minor: Some(200_000),
            cumulative_window_secs: 86_400,
            window_secs: 3_600,
            window_max_amount_minor: 200_000,
            max_tx_per_window: 2,
            drawdown_halt_threshold_minor: 500_000,
            timeout_ms: 5_000,
        },
    );
    let payment_cfg = Ap2PaymentChannelConfig { channels };
    let shared_store = Arc::new(InMemoryBrokerDispatchStore::default());

    let make_job = |label: &str, network: &str, amount_minor: u64| LeasedBrokerJob {
        tenant_id: "tenant-restart".into(),
        requested_by: "agent-restart".into(),
        operation_id: Digest32::blake3(b"op-restart", label.as_bytes()),
        attempts: 1,
        fence: 1,
        owner_token: uuid::Uuid::new_v4(),
        policy_digest: Digest32([0x11; 32]),
        authorization_ref: Digest32([0x12; 32]),
        action: AP2_PAYMENT_ACTION.into(),
        scope: network.into(),
        required_channels: vec![Channel::Network],
        payload: serde_json::to_value(PaymentExecution {
            network: network.into(),
            payee: "merchant@arkhe.br".into(),
            currency: "BRL".into(),
            amount_minor,
            instrument_digest: Digest32([0x44; 32]),
            checkout_sha256: [0x55; 32],
        })
        .unwrap(),
        admission_digest: Digest32([0x13; 32]),
    };

    // 1. Antes do restart: atinge o limiar de drawdown (30_000) e esgota a janela de velocidade (2 tx).
    {
        let executor_before =
            Ap2PaymentExecutor::from_config(&payment_cfg, None, signer.clone(), true)
                .unwrap()
                .with_risk_ledger(shared_store.clone());

        executor_before
            .execute(&make_job("dd-1", "pix_drawdown", 15_000), &[])
            .await
            .expect("1º pagamento de drawdown deve liquidar");
        executor_before
            .execute(&make_job("dd-2", "pix_drawdown", 15_000), &[])
            .await
            .expect("2º pagamento atinge o limiar de drawdown e abre o circuit-breaker");
        assert!(executor_before
            .is_channel_halted("tenant-restart", "pix_drawdown", "BRL")
            .await
            .unwrap());

        executor_before
            .execute(&make_job("vel-1", "pix_velocity", 1_000), &[])
            .await
            .expect("1º pagamento de velocidade deve liquidar");
        executor_before
            .execute(&make_job("vel-2", "pix_velocity", 1_000), &[])
            .await
            .expect("2º pagamento de velocidade deve liquidar");
    }
    assert_eq!(settle_calls.load(Ordering::SeqCst), 4);

    // 2. Após restart: nova instância do executor conectada ao mesmo PersistentRiskLedger
    //    deve preservar TANTO o halt de drawdown QUANTO a contagem de velocidade.
    let executor_after = Ap2PaymentExecutor::from_config(&payment_cfg, None, signer.clone(), true)
        .unwrap()
        .with_risk_ledger(shared_store.clone());

    assert!(
        executor_after
            .is_channel_halted("tenant-restart", "pix_drawdown", "BRL")
            .await
            .unwrap(),
        "halt de drawdown deve sobreviver ao restart do daemon"
    );
    let dd_err = executor_after
        .execute(&make_job("dd-3-after-restart", "pix_drawdown", 1), &[])
        .await
        .expect_err("novo pagamento após restart deve falhar fechado por drawdown halt");
    assert!(
        dd_err.contains("FAIL_CLOSED") && dd_err.contains("drawdown circuit-breaker"),
        "erro inesperado após restart para drawdown halt: {dd_err}"
    );

    let vel_err = executor_after
        .execute(&make_job("vel-3-after-restart", "pix_velocity", 1_000), &[])
        .await
        .expect_err("3º pagamento após restart deve falhar fechado por velocidade");
    assert!(
        vel_err.contains("FAIL_CLOSED") && vel_err.contains("max_tx_per_window=2"),
        "erro inesperado após restart para velocidade: {vel_err}"
    );
    assert_eq!(
        settle_calls.load(Ordering::SeqCst),
        4,
        "bloqueios de drawdown/velocidade após restart não podem atingir o trilho HTTP"
    );

    // 3. Reset auditado persiste no ledger e sobrevive a outro restart.
    let audit = executor_after
        .reset_channel_drawdown_quarantine(
            "tenant-restart",
            "pix_drawdown",
            "BRL",
            "ops-sre-restart",
            "reconciliacao verificada apos restart",
        )
        .await
        .expect("reset auditado no ledger persistente deve ter sucesso");
    assert_eq!(audit.previous_drawdown_minor, 30_000);

    let executor_third = Ap2PaymentExecutor::from_config(&payment_cfg, None, signer, true)
        .unwrap()
        .with_risk_ledger(shared_store.clone());
    assert!(!executor_third
        .is_channel_halted("tenant-restart", "pix_drawdown", "BRL")
        .await
        .unwrap());
    assert_eq!(
        executor_third
            .drawdown_reset_audits("tenant-restart", "pix_drawdown", "BRL")
            .await
            .unwrap()
            .len(),
        1
    );
    executor_third
        .execute(&make_job("dd-4-after-reset", "pix_drawdown", 5_000), &[])
        .await
        .expect("pagamento após reset persistente deve liquidar");
    assert_eq!(settle_calls.load(Ordering::SeqCst), 5);

    server_task.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ap2_http_4xx_and_redirect_release_persistent_reservation() {
    use arkhe_broker_daemon::{daemon::BrokerEffectExecutor, kms::InMemoryBrokerSigner};

    let kms_key = SigningKey::from_bytes(&[0x72u8; 32]);
    let signer = Arc::new(InMemoryBrokerSigner::with_key_id(
        "ap2-release-4xx-key",
        kms_key,
    ));

    // Servidor mock com endpoints /ok (200), /reject-4xx (422), /redirect-3xx (302) e /drop (erro de transporte).
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let ok_hits = Arc::new(AtomicUsize::new(0));
    let ok_hits_c = ok_hits.clone();
    let server_task = tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let ok_hits = ok_hits_c.clone();
            tokio::spawn(async move {
                let mut buf = vec![0u8; 8192];
                let Ok(n) = stream.read(&mut buf).await else {
                    return;
                };
                let req = String::from_utf8_lossy(&buf[..n]);
                let path = req
                    .lines()
                    .next()
                    .and_then(|l| l.split_whitespace().nth(1))
                    .unwrap_or("/");
                match path {
                    "/reject-4xx" => {
                        let body = r#"{"error":"invalid_payee"}"#;
                        let resp = format!(
                            "HTTP/1.1 422 Unprocessable Entity\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                            body.len()
                        );
                        let _ = stream.write_all(resp.as_bytes()).await;
                    }
                    "/redirect-3xx" => {
                        let resp = "HTTP/1.1 302 Found\r\nLocation: /other\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                        let _ = stream.write_all(resp.as_bytes()).await;
                    }
                    "/drop" => {
                        // Fecha a conexão sem enviar resposta HTTP (erro de transporte ambíguo).
                        drop(stream);
                    }
                    "/ok" => {
                        ok_hits.fetch_add(1, Ordering::SeqCst);
                        let body =
                            r#"{"status":"completed","rail_receipt_id":"rcpt-after-release"}"#;
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                            body.len()
                        );
                        let _ = stream.write_all(resp.as_bytes()).await;
                    }
                    _ => {
                        let _ = stream
                            .write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                            .await;
                    }
                }
            });
        }
    });

    let shared_store = Arc::new(InMemoryBrokerDispatchStore::default());
    let make_exec = |endpoint: &str| {
        let mut channels = BTreeMap::new();
        channels.insert(
            "pix".to_string(),
            Ap2PaymentChannel {
                channel_id: "ch-pix-release".into(),
                settlement_rail: format!("http://{addr}{endpoint}"),
                status_url: Some(format!("http://{addr}/status")),
                credential_file: None,
                bearer_token_env: None,
                credential_secret: Some("rail-secret-token-release-4xx-01".into()),
                allowed_currencies: vec!["BRL".into()],
                max_amount_minor: 10_000,
                max_cumulative_amount_minor: Some(10_000),
                cumulative_window_secs: 86_400,
                window_secs: 3_600,
                window_max_amount_minor: 10_000,
                max_tx_per_window: 1,
                drawdown_halt_threshold_minor: 10_000,
                timeout_ms: 5_000,
            },
        );
        Ap2PaymentExecutor::from_config(
            &Ap2PaymentChannelConfig { channels },
            None,
            signer.clone(),
            true,
        )
        .unwrap()
        .with_risk_ledger(shared_store.clone())
    };

    let make_job = |label: &str, amount_minor: u64| LeasedBrokerJob {
        tenant_id: "tenant-release".into(),
        requested_by: "agent-release".into(),
        operation_id: Digest32::blake3(b"op-release", label.as_bytes()),
        attempts: 1,
        fence: 1,
        owner_token: uuid::Uuid::new_v4(),
        policy_digest: Digest32([0x11; 32]),
        authorization_ref: Digest32([0x12; 32]),
        action: AP2_PAYMENT_ACTION.into(),
        scope: "pix".into(),
        required_channels: vec![Channel::Network],
        payload: serde_json::to_value(PaymentExecution {
            network: "pix".into(),
            payee: "merchant@arkhe.br".into(),
            currency: "BRL".into(),
            amount_minor,
            instrument_digest: Digest32([0x44; 32]),
            checkout_sha256: [0x55; 32],
        })
        .unwrap(),
        admission_digest: Digest32([0x13; 32]),
    };

    let now_unix = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;

    // 1. Rejeição determinística HTTP 422 libera a reserva no PersistentRiskLedger.
    let err_4xx = make_exec("/reject-4xx")
        .execute(&make_job("rel-4xx", 10_000), &[])
        .await
        .expect_err("HTTP 422 deve retornar erro");
    assert!(err_4xx.contains("422"), "erro inesperado: {err_4xx}");
    let snap_after_4xx = shared_store
        .current_exposure("tenant-release", "ch-pix-release", "BRL", 86_400, now_unix)
        .await
        .unwrap();
    assert_eq!(
        snap_after_4xx.total_exposure_minor, 0,
        "HTTP 4xx deve liberar a reserva persistente"
    );
    assert_eq!(snap_after_4xx.active_tx_count, 0);
    assert_eq!(snap_after_4xx.cumulative_drawdown_minor, 0);

    // 2. Rejeição determinística HTTP 302 (redirect) também libera a reserva persistente.
    let err_3xx = make_exec("/redirect-3xx")
        .execute(&make_job("rel-3xx", 10_000), &[])
        .await
        .expect_err("HTTP 302 deve falhar fechado");
    assert!(
        err_3xx.contains("302") && err_3xx.contains("redirect"),
        "erro inesperado: {err_3xx}"
    );
    let snap_after_3xx = shared_store
        .current_exposure("tenant-release", "ch-pix-release", "BRL", 86_400, now_unix)
        .await
        .unwrap();
    assert_eq!(
        snap_after_3xx.total_exposure_minor, 0,
        "HTTP 3xx deve liberar a reserva persistente"
    );
    assert_eq!(snap_after_3xx.active_tx_count, 0);

    // 3. Como as rejeições 4xx/3xx liberaram a reserva, um pagamento válido de 10_000
    //    (que ocupa 100% do teto acumulado e de velocidade) consegue liquidar.
    make_exec("/ok")
        .execute(&make_job("rel-ok", 10_000), &[])
        .await
        .expect("orçamento liberado após 3xx/4xx deve permitir liquidação subsequente");
    assert_eq!(ok_hits.load(Ordering::SeqCst), 1);

    // 4. Regra econômica fail-closed: erro de transporte ambíguo NÃO libera a reserva
    //    automaticamente (permanece RESERVED até reconciliação).
    let transport_store = Arc::new(InMemoryBrokerDispatchStore::default());
    let mut drop_channels = BTreeMap::new();
    drop_channels.insert(
        "pix".to_string(),
        Ap2PaymentChannel {
            channel_id: "ch-pix-drop".into(),
            settlement_rail: format!("http://{addr}/drop"),
            status_url: Some(format!("http://{addr}/status")),
            credential_file: None,
            bearer_token_env: None,
            credential_secret: Some("rail-secret-token-release-4xx-01".into()),
            allowed_currencies: vec!["BRL".into()],
            max_amount_minor: 10_000,
            max_cumulative_amount_minor: Some(10_000),
            cumulative_window_secs: 86_400,
            window_secs: 3_600,
            window_max_amount_minor: 10_000,
            max_tx_per_window: 1,
            drawdown_halt_threshold_minor: 10_000,
            timeout_ms: 5_000,
        },
    );
    let drop_exec = Ap2PaymentExecutor::from_config(
        &Ap2PaymentChannelConfig {
            channels: drop_channels,
        },
        None,
        signer,
        true,
    )
    .unwrap()
    .with_risk_ledger(transport_store.clone());

    let drop_err = drop_exec
        .execute(&make_job("rel-drop", 10_000), &[])
        .await
        .expect_err("erro de transporte deve retornar erro");
    assert!(
        drop_err.contains("transport error"),
        "erro esperado de transporte, obtido: {drop_err}"
    );
    let snap_after_drop = transport_store
        .current_exposure("tenant-release", "ch-pix-drop", "BRL", 86_400, now_unix)
        .await
        .unwrap();
    assert_eq!(
        snap_after_drop.reserved_minor, 10_000,
        "erro de transporte ambíguo deve manter a reserva RESERVED até o reconciler"
    );

    server_task.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ap2_reconciler_confirmed_not_executed_releases_exposure() {
    use arkhe_broker_daemon::kms::InMemoryBrokerSigner;

    let dir = temp_dir("reconciler-release-exposure");
    let kms_key = SigningKey::from_bytes(&[0x73u8; 32]);
    let signer = Arc::new(InMemoryBrokerSigner::with_key_id(
        "ap2-reconciler-release-key",
        kms_key.clone(),
    ));

    // Trilho responde `not_found` em /ap2/settle/status -> ProviderQueryOutcome::ConfirmedNotExecuted.
    let rail_status = Arc::new(Mutex::new("not_found".to_string()));
    let (base_url, _settle_calls, status_calls, server_task) = spawn_mock_kms_and_rail(
        kms_key,
        "rail-secret-token-reconciler-rel-01".into(),
        rail_status,
    )
    .await;

    let mut channels = BTreeMap::new();
    channels.insert(
        "pix".to_string(),
        Ap2PaymentChannel {
            channel_id: "ch-pix-reconcile-rel".into(),
            settlement_rail: format!("{base_url}/ap2/settle"),
            status_url: Some(format!("{base_url}/ap2/settle/status")),
            credential_file: None,
            bearer_token_env: None,
            credential_secret: Some("rail-secret-token-reconciler-rel-01".into()),
            allowed_currencies: vec!["BRL".into()],
            max_amount_minor: 10_000,
            max_cumulative_amount_minor: Some(10_000),
            cumulative_window_secs: 86_400,
            window_secs: 3_600,
            window_max_amount_minor: 10_000,
            max_tx_per_window: 1,
            drawdown_halt_threshold_minor: 10_000,
            timeout_ms: 5_000,
        },
    );
    let payment_cfg = Ap2PaymentChannelConfig { channels };

    // Usa um dispatch store separado do PersistentRiskLedger para comprovar que
    // `ReconcilerWorker::with_risk_ledger` invoca explicitamente `release_exposure`.
    let dispatch_store = Arc::new(InMemoryBrokerDispatchStore::default());
    let separate_risk_ledger = Arc::new(InMemoryBrokerDispatchStore::default());

    let now_unix = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    let op_uncertain = Digest32::blake3(b"op-reconcile-rel", b"uncertain-10k");

    separate_risk_ledger
        .reserve_exposure(&RiskReservationRequest {
            tenant_id: "tenant-reconcile".into(),
            requested_by: "agent-reconcile".into(),
            channel_id: "ch-pix-reconcile-rel".into(),
            currency: "BRL".into(),
            operation_id: op_uncertain,
            amount_minor: 10_000,
            max_cumulative_amount_minor: 10_000,
            max_tx_per_window: 1,
            max_drawdown_minor: 10_000,
            window_seconds: 86_400,
            now_unix,
        })
        .await
        .unwrap();

    let payment = PaymentExecution {
        network: "pix".into(),
        payee: "merchant@arkhe.br".into(),
        currency: "BRL".into(),
        amount_minor: 10_000,
        instrument_digest: Digest32([0x44; 32]),
        checkout_sha256: [0x55; 32],
    };
    dispatch_store.enqueue_ready(
        "tenant-reconcile",
        "agent-reconcile",
        op_uncertain,
        Digest32([0x21; 32]),
        Digest32([0x22; 32]),
        AP2_PAYMENT_ACTION,
        "pix",
        vec![Channel::Network],
        serde_json::to_value(&payment).unwrap(),
        Digest32([0x23; 32]),
    );
    let claimed = dispatch_store.claim(30).await.unwrap().unwrap();
    dispatch_store
        .mark_uncertain_recovered(
            &claimed.requested_by,
            claimed.operation_id,
            claimed.fence,
            "erro de transporte apos envio",
        )
        .await
        .unwrap();

    let ap2_executor = Arc::new(
        Ap2PaymentExecutor::from_config(&payment_cfg, None, signer, true)
            .unwrap()
            .with_risk_ledger(separate_risk_ledger.clone()),
    );
    let providers = Arc::new(ProviderAdapterRegistry::from_configs(&[], None, true).unwrap());
    let unified = Arc::new(UnifiedBrokerProvider::new(providers, Some(ap2_executor)));

    let reconciler = ReconcilerWorker::new(
        dispatch_store.clone(),
        unified,
        StateKind::Atomic,
        dir.join("state"),
        2,
    )
    .with_risk_ledger(separate_risk_ledger.clone());

    let report = reconciler.reconcile_once().await.unwrap();
    assert_eq!(report.resolved_failed, 1);
    assert_eq!(status_calls.load(Ordering::SeqCst), 1);

    let snap = dispatch_store
        .snapshot("agent-reconcile", op_uncertain)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(snap.state, "FAILED");

    let exposure = separate_risk_ledger
        .current_exposure(
            "tenant-reconcile",
            "ch-pix-reconcile-rel",
            "BRL",
            86_400,
            now_unix,
        )
        .await
        .unwrap();
    assert_eq!(
        exposure.total_exposure_minor, 0,
        "ReconcilerWorker deve liberar reserva RESERVED ao receber ConfirmedNotExecuted"
    );
    assert_eq!(exposure.active_tx_count, 0);
    assert_eq!(exposure.cumulative_drawdown_minor, 0);

    server_task.abort();
    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ap2_missing_cumulative_cap_fails_closed() {
    use arkhe_broker_daemon::{daemon::BrokerEffectExecutor, kms::InMemoryBrokerSigner};

    let kms_key = SigningKey::from_bytes(&[0x74u8; 32]);
    let signer = Arc::new(InMemoryBrokerSigner::with_key_id(
        "ap2-missing-cap-key",
        kms_key.clone(),
    ));
    let rail_status = Arc::new(Mutex::new("completed".to_string()));
    let (base_url, settle_calls, _status_calls, server_task) = spawn_mock_kms_and_rail(
        kms_key,
        "rail-secret-token-missing-cap-01".into(),
        rail_status,
    )
    .await;

    let mut channels = BTreeMap::new();
    channels.insert(
        "pix".to_string(),
        Ap2PaymentChannel {
            channel_id: "ch-pix-no-cap".into(),
            settlement_rail: format!("{base_url}/ap2/settle"),
            status_url: Some(format!("{base_url}/ap2/settle/status")),
            credential_file: None,
            bearer_token_env: None,
            credential_secret: Some("rail-secret-token-missing-cap-01".into()),
            allowed_currencies: vec!["BRL".into()],
            max_amount_minor: 100_000,
            max_cumulative_amount_minor: None,
            cumulative_window_secs: 86_400,
            window_secs: 3_600,
            window_max_amount_minor: 5_000_000,
            max_tx_per_window: 100,
            drawdown_halt_threshold_minor: 10_000_000,
            timeout_ms: 5_000,
        },
    );
    let shared_store = Arc::new(InMemoryBrokerDispatchStore::default());
    let executor =
        Ap2PaymentExecutor::from_config(&Ap2PaymentChannelConfig { channels }, None, signer, true)
            .unwrap()
            .with_risk_ledger(shared_store.clone());

    let job = LeasedBrokerJob {
        tenant_id: "tenant-no-cap".into(),
        requested_by: "agent-no-cap".into(),
        operation_id: Digest32::blake3(b"op-no-cap", b"missing-cap-1"),
        attempts: 1,
        fence: 1,
        owner_token: uuid::Uuid::new_v4(),
        policy_digest: Digest32([0x11; 32]),
        authorization_ref: Digest32([0x12; 32]),
        action: AP2_PAYMENT_ACTION.into(),
        scope: "pix".into(),
        required_channels: vec![Channel::Network],
        payload: serde_json::to_value(sample_payment_execution()).unwrap(),
        admission_digest: Digest32([0x13; 32]),
    };

    let err = executor
        .execute(&job, &[])
        .await
        .expect_err("max_cumulative_amount_minor=None com PersistentRiskLedger deve falhar fechado sem fallback u64::MAX");
    assert!(
        err.contains("FAIL_CLOSED") && err.contains("max_cumulative_amount_minor"),
        "mensagem inesperada para ausência de teto acumulado: {err}"
    );
    assert_eq!(
        settle_calls.load(Ordering::SeqCst),
        0,
        "pagamento sem teto acumulado configurado não pode atingir o trilho HTTP"
    );

    server_task.abort();
}
