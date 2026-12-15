use arkhe_barrier::{
    container::{ContainerIsolationSpec, NetworkMediation},
    preempt::{PreemptionDriver, PreemptionTarget, TerminationResult},
    BarrierQualification, Channel, ChannelPolicyBinding, MediatedGrant, QUALIFICATION_VECTORS,
};
use arkhe_broker_daemon::{
    config::{current_effective_uid, BrokerDaemonConfig, CapabilitySpec},
    daemon::{BrokerDaemon, BrokerEffectExecutor, ProcessOutcome, SignedBrokerReceipt},
    kill_switch::KillSwitchController,
    kms::KmsSignerConfig,
    queue::{BrokerDispatchStore, InMemoryBrokerDispatchStore, LeasedBrokerJob},
};
use arkhe_core::Digest32;
use arkhe_kernel::broker_sqlite::InitialKillSwitchMode;
use arkhe_state::Kind as StateKind;
use async_trait::async_trait;
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde_json::{json, Value};
use std::{
    collections::BTreeMap,
    fs,
    path::PathBuf,
    sync::{
        atomic::{AtomicBool, AtomicUsize, Ordering},
        Arc,
    },
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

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
    tokio::task::JoinHandle<()>,
) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let sign_calls = Arc::new(AtomicUsize::new(0));
    let corrupt_signature = Arc::new(AtomicBool::new(false));

    let calls_clone = sign_calls.clone();
    let corrupt_clone = corrupt_signature.clone();

    let handle = tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            let kms_key = kms_key.clone();
            let calls = calls_clone.clone();
            let corrupt = corrupt_clone.clone();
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

                let (status, resp_body) = match path {
                    "/kms/sign" => {
                        calls.fetch_add(1, Ordering::SeqCst);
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
        providers: vec![],
        payment_channels: None,
        kms_signer: Some(kms_cfg),
        sealed_qualification_digest_hex: Some(sealed_digest_hex),
        host_isolation: None,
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
    let dir = temp_dir("kms-seam");
    let uid = current_effective_uid().unwrap();
    let now = 1_700_000_100i64;
    let qual_signer = SigningKey::from_bytes(&[0x41u8; 32]);
    let kms_key = SigningKey::from_bytes(&[0x81u8; 32]);
    let kms_pk = kms_key.verifying_key().to_bytes();

    let (endpoint_url, sign_calls, corrupt_signature, server_task) =
        spawn_mock_kms_server(kms_key).await;

    let kms_cfg = KmsSignerConfig {
        endpoint_url,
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
    let direct_signer = kms_signer.clone();
    let direct_job_for_sign = direct_job.clone();
    let direct_receipt = tokio::task::spawn_blocking(move || {
        SignedBrokerReceipt::sign(
            &direct_job_for_sign,
            b"direct-provider-receipt",
            now,
            direct_signer.as_ref(),
        )
    })
    .await
    .expect("blocking task must not panic")
    .expect("KMS receipt signing must succeed");
    verify_receipt_strict(&direct_receipt, &kms_pk);
    assert_eq!(sign_calls.load(Ordering::SeqCst), 1);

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
    );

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

    server_task.abort();
    let _ = fs::remove_dir_all(&dir);
}
