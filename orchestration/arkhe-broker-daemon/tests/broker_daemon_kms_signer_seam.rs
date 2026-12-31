use arkhe_barrier::{
    container::{ContainerIsolationSpec, NetworkMediation},
    preempt::{PreemptionDriver, PreemptionTarget, TerminationResult},
    BarrierQualification, Channel, ChannelPolicyBinding, MediatedGrant, QUALIFICATION_VECTORS,
};
use arkhe_broker_daemon::{
    config::{current_effective_uid, BrokerDaemonConfig, CapabilitySpec},
    daemon::{BrokerDaemon, BrokerEffectExecutor, ProcessOutcome, SignedBrokerReceipt},
    kill_switch::KillSwitchController,
    kms::{
        EphemeralTokenBroker, EphemeralTokenError, HttpKmsBackend, KmsEphemeralTokenBroker,
        KmsSignerConfig, KmsSigningBackend, TokenScope, MAX_EPHEMERAL_TOKEN_TTL_SECS,
    },
    providers::MAX_BROKER_HTTP_RESPONSE_BYTES,
    queue::{BrokerDispatchStore, InMemoryBrokerDispatchStore, LeasedBrokerJob},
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
        atomic::{AtomicBool, AtomicUsize, Ordering},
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

struct StaticExecutor;

#[async_trait]
impl BrokerEffectExecutor for StaticExecutor {
    async fn execute(
        &self,
        job: &LeasedBrokerJob,
        _grants: &[MediatedGrant],
    ) -> Result<Vec<u8>, String> {
        Ok(format!("seam-provider-receipt:{}", job.operation_id.to_hex()).into_bytes())
    }
}

fn temp_dir(label: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "arkhe-broker-kms-seam-{}-{}-{}",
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

/// Loopback HTTP/1.1 mock KMS server supporting valid Ed25519 signing and
/// optional forged-signature fault injection to verify fail-closed checks.
async fn spawn_mock_kms_server(
    kms_key: SigningKey,
) -> (
    String,
    Arc<AtomicUsize>,
    Arc<AtomicBool>,
    Arc<Mutex<Vec<Option<String>>>>,
    tokio::task::JoinHandle<()>,
) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let sign_calls = Arc::new(AtomicUsize::new(0));
    let corrupt_signature = Arc::new(AtomicBool::new(false));
    let traceparents = Arc::new(Mutex::new(Vec::new()));

    let calls_clone = sign_calls.clone();
    let corrupt_clone = corrupt_signature.clone();
    let traceparents_clone = traceparents.clone();

    let handle = tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            let kms_key = kms_key.clone();
            let calls = calls_clone.clone();
            let corrupt = corrupt_clone.clone();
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
                let body_str = req.split("\r\n\r\n").nth(1).unwrap_or("{}");
                let body: Value = serde_json::from_str(body_str).unwrap_or(json!({}));

                let (status, resp_body) = match path {
                    "/kms/sign" => {
                        calls.fetch_add(1, Ordering::SeqCst);
                        traceparents.lock().unwrap().push(traceparent);
                        let payload_hex = body["payload_hex"].as_str().unwrap_or("");
                        let payload = hex::decode(payload_hex).unwrap_or_default();
                        let mut sig_bytes = kms_key.sign(&payload).to_bytes();
                        if corrupt.load(Ordering::SeqCst) {
                            sig_bytes[0] ^= 0xFF;
                        }
                        (
                            "200 OK",
                            json!({ "signature_hex": hex::encode(sig_bytes) }).to_string(),
                        )
                    }
                    "/kms/oversized" => {
                        let header = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nConnection: close\r\n\r\n";
                        let _ = stream.write_all(header.as_bytes()).await;
                        let chunk = vec![b'a'; 64 * 1024];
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

    (
        format!("http://{addr}/kms/sign"),
        sign_calls,
        corrupt_signature,
        traceparents,
        handle,
    )
}

fn build_config(
    dir: &std::path::Path,
    qual_signer: &SigningKey,
    uid: u32,
    now: i64,
    kms_cfg: KmsSignerConfig,
) -> BrokerDaemonConfig {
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

    BrokerDaemonConfig {
        tenant_id: "tenant-seam".into(),
        expected_uid: Some(uid),
        forbid_root: true,
        credential_dir: Some(cred_dir),
        kill_switch_socket: dir.join("kill-switch.sock"),
        kill_switch_db_path: dir.join("kill-switch.sqlite"),
        allowed_operator_uids: vec![uid],
        state_kind: StateKind::Atomic,
        state_path: dir.join("state"),
        capabilities: vec![CapabilitySpec {
            principal: "agent-seam".into(),
            action: "publish".into(),
            scope: "seam-api".into(),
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
        payment_channels: None,
        kms_signer: Some(kms_cfg),
        sealed_qualification_digest_hex: Some(sealed_digest_hex),
        host_isolation: None,
        warden_socket: None,
        warden_timeout_ms: 1_000,
        warden_zombie_sweep_interval_ms: 1_000,
        allow_insecure_no_warden_for_tests: true,
        allow_insecure_no_agi_envelope_for_tests: true,
    }
}

fn verify_receipt_strict(receipt: &SignedBrokerReceipt, expected_pk: &[u8; 32]) {
    assert_eq!(receipt.broker_public_key_hex, hex::encode(expected_pk));
    let vk = VerifyingKey::from_bytes(expected_pk).expect("valid KMS verifying key");
    let sig_bytes = hex::decode(&receipt.signature_hex).expect("hex-encoded signature");
    let sig = Signature::from_slice(&sig_bytes).expect("64-byte Ed25519 signature");
    vk.verify_strict(&receipt.signing_bytes(), &sig)
        .expect("SignedBrokerReceipt signature must verify strictly against pinned KMS key");
}

#[tokio::test(flavor = "current_thread")]
async fn seam_signed_broker_receipt_and_daemon_with_kms_signer() {
    static TELEMETRY_INIT: tokio::sync::OnceCell<()> = tokio::sync::OnceCell::const_new();
    TELEMETRY_INIT
        .get_or_init(|| async {
            let _ = arkhe_telemetry::init("arkhe-broker-kms-seam-test", "info").await;
        })
        .await;

    let dir = temp_dir("kms-seam");
    let uid = current_effective_uid().unwrap();
    let now = 1_700_000_100i64;
    let qual_signer = SigningKey::from_bytes(&[0x41u8; 32]);
    let kms_key = SigningKey::from_bytes(&[0x81u8; 32]);
    let kms_pk = kms_key.verifying_key().to_bytes();

    let (endpoint_url, sign_calls, corrupt_signature, traceparents, server_task) =
        spawn_mock_kms_server(kms_key).await;

    let kms_cfg = KmsSignerConfig {
        endpoint_url: endpoint_url.clone(),
        key_id: "broker-seam-kms-key-1".into(),
        public_key_hex: hex::encode(kms_pk),
        bearer_token_env: None,
    };
    let kms_signer = kms_cfg
        .build_signer()
        .expect("KmsSignerConfig must build a KMS BrokerReceiptSigner");
    assert_eq!(kms_signer.key_id(), Some("broker-seam-kms-key-1"));
    assert_eq!(kms_signer.public_key(), kms_pk);

    // 1. Direct SignedBrokerReceipt seam with KMS signer.
    let direct_job = LeasedBrokerJob {
        tenant_id: "tenant-seam".into(),
        requested_by: "agent-seam".into(),
        operation_id: Digest32::blake3(b"seam-op", b"direct-receipt"),
        attempts: 1,
        fence: 7,
        owner_token: uuid::Uuid::new_v4(),
        policy_digest: Digest32([1u8; 32]),
        authorization_ref: Digest32([2u8; 32]),
        action: "publish".into(),
        scope: "seam-api".into(),
        required_channels: vec![Channel::Network],
        payload: json!({"direct": true}),
        admission_digest: Digest32([3u8; 32]),
    };
    let parent_trace_id = "4bf92f3577b34da6a3ce929d0e0e4736";
    let mut incoming_trace = HashMap::new();
    incoming_trace.insert(
        "traceparent".to_string(),
        format!("00-{parent_trace_id}-00f067aa0ba902b7-01"),
    );
    let kms_span = tracing::info_span!("test.kms_signer.direct_receipt");
    arkhe_telemetry::restore_parent(&kms_span, &incoming_trace);

    let direct_receipt = SignedBrokerReceipt::sign(
        &direct_job,
        b"direct-provider-receipt",
        now,
        kms_signer.as_ref(),
    )
    .instrument(kms_span)
    .await
    .expect("KMS receipt signing must succeed");
    verify_receipt_strict(&direct_receipt, &kms_pk);
    assert_eq!(sign_calls.load(Ordering::SeqCst), 1);
    {
        let recorded = traceparents.lock().unwrap();
        let received_tp = recorded[0]
            .as_deref()
            .expect("servidor mock de KMS deve receber cabeçalho W3C traceparent");
        assert!(
            received_tp.starts_with(&format!("00-{parent_trace_id}-")),
            "traceparent no KMS deve preservar o trace_id pai, obtido: {received_tp}"
        );
    }

    // 2. End-to-end BrokerDaemon seam with KMS signer over loopback HTTP.
    let config = build_config(&dir, &qual_signer, uid, now, kms_cfg);
    let store = Arc::new(InMemoryBrokerDispatchStore::default());
    let ks = Arc::new(
        KillSwitchController::open(&config.kill_switch_db_path, InitialKillSwitchMode::Open)
            .unwrap(),
    );

    let op_id = Digest32::blake3(b"seam-op", b"daemon-receipt");
    store.enqueue_ready(
        "tenant-seam",
        "agent-seam",
        op_id,
        Digest32([8u8; 32]),
        Digest32([1u8; 32]),
        "publish",
        "seam-api",
        vec![Channel::Network],
        json!({"release": "v2"}),
        Digest32([4u8; 32]),
    );

    let daemon = BrokerDaemon::new(
        config,
        store.clone(),
        ks,
        Arc::new(StaticExecutor),
        Arc::new(NoopDriver),
        kms_signer.clone(),
    )
    .with_warden(Arc::new(AllowAllTestWarden));

    let outcome = daemon.process_one(now).await.unwrap();
    let ProcessOutcome::Succeeded {
        operation_id,
        fence,
        receipt,
    } = outcome
    else {
        panic!("expected ProcessOutcome::Succeeded, got {outcome:?}");
    };
    assert_eq!(operation_id, op_id.to_hex());
    assert_eq!(fence, 1);
    verify_receipt_strict(&receipt, &kms_pk);
    assert_eq!(sign_calls.load(Ordering::SeqCst), 2);

    // Verify persisted receipt in dispatch store matches and verifies strictly.
    let snap = store.snapshot("agent-seam", op_id).await.unwrap().unwrap();
    assert_eq!(snap.state, "SUCCEEDED");
    let persisted: SignedBrokerReceipt =
        serde_json::from_slice(snap.receipt.as_deref().expect("persisted receipt bytes"))
            .expect("valid SignedBrokerReceipt JSON");
    assert_eq!(persisted, receipt);
    verify_receipt_strict(&persisted, &kms_pk);

    // 3. Fail-closed verification: corrupted KMS signature must fail daemon processing.
    corrupt_signature.store(true, Ordering::SeqCst);
    let bad_op = Digest32::blake3(b"seam-op", b"corrupt-kms-sig");
    store.enqueue_ready(
        "tenant-seam",
        "agent-seam",
        bad_op,
        Digest32([8u8; 32]),
        Digest32([1u8; 32]),
        "publish",
        "seam-api",
        vec![Channel::Network],
        json!({}),
        Digest32([5u8; 32]),
    );
    let err = daemon
        .process_one(now)
        .await
        .expect_err("corrupted KMS signature must fail closed");
    assert!(
        err.contains("FAIL_CLOSED"),
        "expected FAIL_CLOSED error, got: {err}"
    );
    assert_eq!(sign_calls.load(Ordering::SeqCst), 3);

    // 4. Hardening fail-closed: rejeitar URLs SSRF/userinfo/metadados, redirect 302 com
    //    Authorization e corpo de resposta > 2 MiB.
    for forbidden_url in [
        "https://169.254.169.254/latest/meta-data/",
        "https://user:pass@kms.example.com/kms/sign",
        "https://[fe80::1]/kms/sign",
        "https://0.0.0.0/kms/sign",
        "https://[::]/kms/sign",
        "https://metadata.google.internal/computeMetadata/v1/",
        "http://kms.example.com/kms/sign",
    ] {
        assert!(
            HttpKmsBackend::new(forbidden_url, None).is_err(),
            "HttpKmsBackend::new deve rejeitar URL proibida: {forbidden_url}"
        );
    }

    // Redirect 302 com cabeçalho Authorization não pode ser seguido nem vazar credencial.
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

    let token_env = "ARKHE_TEST_KMS_REDIRECT_TOKEN_SEAM";
    std::env::set_var(token_env, "kms-super-secret-redirect-token");
    let redirect_backend = HttpKmsBackend::new(
        format!("http://{redirect_addr}/kms/sign"),
        Some(token_env.to_string()),
    )
    .expect("loopback redirect URL deve construir backend");
    let redirect_err = redirect_backend
        .sign_payload("broker-seam-kms-key-1", b"redirect-test")
        .await
        .expect_err("redirect 302 no KMS deve falhar fechado");
    assert!(
        redirect_err.contains("302") || redirect_err.contains("redirect"),
        "erro de redirect inesperado: {redirect_err}"
    );
    assert_eq!(
        leaked_hits.load(Ordering::SeqCst),
        0,
        "redirect 302 não pode vazar Authorization para o destino redirecionado"
    );
    std::env::remove_var(token_env);
    redirect_task.abort();
    target_task.abort();

    // Resposta > 2 MiB deve falhar fechado antes de alocar memória ilimitada.
    let base_url = endpoint_url.trim_end_matches("/kms/sign");
    let oversized_backend = HttpKmsBackend::new(format!("{base_url}/kms/oversized"), None)
        .expect("loopback oversized URL deve construir backend");
    let oversized_err = oversized_backend
        .sign_payload("broker-seam-kms-key-1", b"oversized-test")
        .await
        .expect_err("resposta KMS > 2 MiB deve falhar fechado");
    assert!(
        oversized_err.contains("2097152")
            || oversized_err.contains("maximum")
            || oversized_err.contains("limite"),
        "erro esperado de limite de corpo > 2 MiB, obtido: {oversized_err}"
    );

    server_task.abort();
    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test(flavor = "current_thread")]
async fn ephemeral_agent_token_rejects_expired_replayed_or_out_of_scope_tool() {
    let now = 1_700_000_500i64;
    let kms_key = SigningKey::from_bytes(&[0x92u8; 32]);
    let kms_pk = kms_key.verifying_key().to_bytes();
    let (endpoint_url, sign_calls, corrupt_signature, _traceparents, server_task) =
        spawn_mock_kms_server(kms_key).await;

    let kms_cfg = KmsSignerConfig {
        endpoint_url,
        key_id: "broker-ephemeral-token-key-1".into(),
        public_key_hex: hex::encode(kms_pk),
        bearer_token_env: None,
    };
    let kms_signer = kms_cfg
        .build_signer()
        .expect("KmsSignerConfig deve construir assinador KMS");
    let broker = KmsEphemeralTokenBroker::new(kms_signer);

    let scope = TokenScope {
        workload_id: "spiffe://arkhe.internal/ns/prod/sa/agent-runner".into(),
        tool_allowlist: vec!["sql.read".into(), "search.index".into()],
        action_scope: "read:catalog".into(),
    };

    // 1. TTL > 300s e TTL == 0 devem falhar fechado.
    assert_eq!(
        broker
            .issue_token(scope.clone(), MAX_EPHEMERAL_TOKEN_TTL_SECS + 1, now)
            .await
            .unwrap_err(),
        EphemeralTokenError::InvalidTtl {
            requested_secs: MAX_EPHEMERAL_TOKEN_TTL_SECS + 1,
            max_secs: MAX_EPHEMERAL_TOKEN_TTL_SECS,
        }
    );
    assert_eq!(
        broker.issue_token(scope.clone(), 0, now).await.unwrap_err(),
        EphemeralTokenError::InvalidTtl {
            requested_secs: 0,
            max_secs: MAX_EPHEMERAL_TOKEN_TTL_SECS,
        }
    );
    assert_eq!(sign_calls.load(Ordering::SeqCst), 0);

    // 2. Emissão de token válido com TTL <= 300s assinada via KMS.
    let token = broker
        .issue_token(scope.clone(), 120, now)
        .await
        .expect("emissão de token efêmero válido deve ter sucesso");
    assert_eq!(sign_calls.load(Ordering::SeqCst), 1);
    assert_eq!(token.issued_at_unix, now);
    assert_eq!(token.expires_at_unix, now + 120);
    assert_eq!(token.broker_public_key_hex, hex::encode(kms_pk));
    assert_eq!(
        token.key_id.as_deref(),
        Some("broker-ephemeral-token-key-1")
    );
    assert!(!token.nonce.is_empty());

    // 3. Ferramenta fora da tool_allowlist, workload_id divergente, action_scope divergente e
    //    token adulterado devem ser rejeitados sem consumir o nonce.
    assert_eq!(
        broker
            .verify_and_consume(
                &token,
                &scope.workload_id,
                "shell.exec",
                &scope.action_scope,
                now + 10,
            )
            .await
            .unwrap_err(),
        EphemeralTokenError::ToolOutOfScope {
            tool: "shell.exec".into(),
        }
    );
    assert_eq!(
        broker
            .verify_and_consume(
                &token,
                "spiffe://arkhe.internal/ns/prod/sa/other-agent",
                "sql.read",
                &scope.action_scope,
                now + 10,
            )
            .await
            .unwrap_err(),
        EphemeralTokenError::WorkloadMismatch {
            expected: "spiffe://arkhe.internal/ns/prod/sa/other-agent".into(),
            actual: scope.workload_id.clone(),
        }
    );
    assert_eq!(
        broker
            .verify_and_consume(
                &token,
                &scope.workload_id,
                "sql.read",
                "write:catalog",
                now + 10,
            )
            .await
            .unwrap_err(),
        EphemeralTokenError::ActionOutOfScope {
            expected: "write:catalog".into(),
            actual: scope.action_scope.clone(),
        }
    );

    let mut tampered = token.clone();
    tampered.scope.tool_allowlist.push("shell.exec".into());
    assert!(matches!(
        broker
            .verify_and_consume(
                &tampered,
                &scope.workload_id,
                "shell.exec",
                &scope.action_scope,
                now + 10,
            )
            .await
            .unwrap_err(),
        EphemeralTokenError::InvalidSignature(_)
    ));

    // 4. Token válido dentro do TTL e escopo deve ser aceito exatamente uma vez.
    broker
        .verify_and_consume(
            &token,
            &scope.workload_id,
            "sql.read",
            &scope.action_scope,
            now + 10,
        )
        .await
        .expect("primeiro uso válido do token efêmero deve ser aceito");

    // 5. Replay imediato do mesmo token (mesmo nonce) deve ser rejeitado.
    assert_eq!(
        broker
            .verify_and_consume(
                &token,
                &scope.workload_id,
                "sql.read",
                &scope.action_scope,
                now + 11,
            )
            .await
            .unwrap_err(),
        EphemeralTokenError::ReplayedNonce {
            nonce: token.nonce.clone(),
        }
    );

    // 6. Token expirado (inclusive no limite exato now == expires_at) deve ser rejeitado.
    let exp_token = broker
        .issue_token(scope.clone(), 60, now)
        .await
        .expect("emissão do segundo token deve ter sucesso");
    assert_eq!(
        broker
            .verify_and_consume(
                &exp_token,
                &scope.workload_id,
                "search.index",
                &scope.action_scope,
                now + 60,
            )
            .await
            .unwrap_err(),
        EphemeralTokenError::Expired {
            now_unix: now + 60,
            expires_at_unix: now + 60,
        }
    );

    // 7. Assinatura corrompida retornada pelo KMS deve falhar fechado na emissão.
    corrupt_signature.store(true, Ordering::SeqCst);
    assert!(matches!(
        broker.issue_token(scope, 60, now).await.unwrap_err(),
        EphemeralTokenError::SigningFailed(_)
    ));

    server_task.abort();
}

#[tokio::test(flavor = "current_thread")]
async fn kms_signer_rejects_ssrf_urls_redirects_and_oversized_responses() {
    let kms_key = SigningKey::from_bytes(&[0x73u8; 32]);
    let kms_pk = kms_key.verifying_key().to_bytes();

    // 1. Rejeita URLs SSRF, prefix-spoofing, link-local, metadados cloud, userinfo e HTTP não-loopback.
    for forbidden_url in [
        "http://localhost.evil.com/kms/sign",
        "http://127.0.0.2:8080/kms/sign",
        "https://169.254.169.254/latest/meta-data/",
        "http://169.254.169.254/latest/meta-data/",
        "https://[fe80::1]/kms/sign",
        "https://[::ffff:169.254.169.254]/kms/sign",
        "https://metadata.google.internal/computeMetadata/v1/",
        "https://user:pass@kms.example/sign",
        "http://kms.example/sign",
        "",
    ] {
        let cfg = KmsSignerConfig {
            endpoint_url: forbidden_url.to_string(),
            key_id: "kms-ssrf-test".into(),
            public_key_hex: hex::encode(kms_pk),
            bearer_token_env: None,
        };
        let err = cfg
            .build_signer()
            .err()
            .unwrap_or_else(|| panic!("KmsSignerConfig deve rejeitar {forbidden_url}"));
        assert!(
            err.contains("FAIL_CLOSED"),
            "erro para {forbidden_url} deve ser FAIL_CLOSED, obtido: {err}"
        );
    }

    // 2. Servidor mock que responde 302 em /redirect e > 2 MiB em /oversized.
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let redirect_target_hits = Arc::new(AtomicUsize::new(0));
    let hits_clone = Arc::clone(&redirect_target_hits);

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
                        let body = r#"{"signature_hex":"00"}"#;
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

    let redirect_signer = KmsSignerConfig {
        endpoint_url: format!("http://{addr}/redirect"),
        key_id: "kms-redirect-test".into(),
        public_key_hex: hex::encode(kms_pk),
        bearer_token_env: None,
    }
    .build_signer()
    .expect("loopback redirect URL deve construir signer");
    let redir_err = redirect_signer
        .sign(b"payload")
        .await
        .expect_err("redirect 3xx no KMS deve falhar fechado");
    assert!(
        redir_err.contains("FAIL_CLOSED") && redir_err.contains("redirect"),
        "erro de redirect inesperado: {redir_err}"
    );
    assert_eq!(
        redirect_target_hits.load(Ordering::SeqCst),
        0,
        "cliente KMS não deve seguir redirecionamento 3xx"
    );

    let oversized_signer = KmsSignerConfig {
        endpoint_url: format!("http://{addr}/oversized"),
        key_id: "kms-oversized-test".into(),
        public_key_hex: hex::encode(kms_pk),
        bearer_token_env: None,
    }
    .build_signer()
    .expect("loopback oversized URL deve construir signer");
    let big_err = oversized_signer
        .sign(b"payload")
        .await
        .expect_err("corpo > 2 MiB no KMS deve falhar fechado");
    assert!(
        big_err.contains("FAIL_CLOSED") && big_err.contains("exceeds maximum size limit"),
        "erro de corpo excessivo inesperado: {big_err}"
    );

    server_task.abort();
}
