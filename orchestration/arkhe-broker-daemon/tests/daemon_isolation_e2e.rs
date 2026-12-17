use arkhe_barrier::{
    container::{ContainerIsolationSpec, NetworkMediation},
    preempt::{PreemptionDriver, PreemptionTarget, TerminationResult},
    BarrierQualification, Channel, ChannelPolicyBinding, HoldReason, MediatedGrant,
    QUALIFICATION_VECTORS,
};
use arkhe_broker_daemon::{
    config::{current_effective_uid, BrokerDaemonConfig, CapabilitySpec},
    daemon::{BrokerDaemon, BrokerEffectExecutor, ProcessOutcome},
    kill_switch::{send_unix_command, serve_unix_socket, KillSwitchCommand, KillSwitchController},
    kms::InMemoryBrokerSigner,
    queue::{BrokerDispatchStore, InMemoryBrokerDispatchStore, LeasedBrokerJob},
    reconciler::{ProviderIdempotencyClient, ProviderQueryOutcome, ReconcilerWorker},
};
use arkhe_core::Digest32;
use arkhe_gate::DenyReason;
use arkhe_kernel::broker_sqlite::InitialKillSwitchMode;
use arkhe_state::{
    atomic::Step, persist_checkpoint, resume_uncertain, CheckpointStatus, FencedCheckpoint,
    Kind as StateKind,
};
use async_trait::async_trait;
use ed25519_dalek::{Signature, SigningKey, VerifyingKey};
use serde_json::json;
use std::{
    collections::BTreeMap,
    fs,
    path::PathBuf,
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc, Mutex,
    },
    time::Duration,
};
use tokio::sync::Notify;

fn temp_dir(label: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "arkhe-broker-e2e-{}-{}-{}",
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

fn test_image() -> String {
    format!("sha256:{}", "b".repeat(64))
}

fn build_qualified_config(
    dir: &std::path::Path,
    state_kind: StateKind,
    qual_signer: &SigningKey,
    uid: u32,
    now: i64,
) -> BrokerDaemonConfig {
    let mut spec = ContainerIsolationSpec::hardened_default();
    spec.network = NetworkMediation::MediatedProxy {
        socket_path: PathBuf::from("/run/arkhe-broker/egress.sock"),
    };
    let engine = [5u8; 32];
    let binary = [6u8; 32];
    let vectors: BTreeMap<String, String> = QUALIFICATION_VECTORS
        .iter()
        .map(|v| ((*v).to_string(), "PASS".to_string()))
        .collect();
    let mut qual = BarrierQualification {
        version: 1,
        image: test_image(),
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

    let cred_dir = dir.join("creds");
    fs::create_dir_all(&cred_dir).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&cred_dir, fs::Permissions::from_mode(0o700)).unwrap();
    }

    BrokerDaemonConfig {
        tenant_id: "tenant-prod".into(),
        expected_uid: Some(uid),
        forbid_root: true,
        credential_dir: Some(cred_dir),
        kill_switch_socket: dir.join("kill-switch.sock"),
        kill_switch_db_path: dir.join("kill-switch.sqlite"),
        allowed_operator_uids: vec![uid],
        state_kind,
        state_path: dir.join("state"),
        capabilities: vec![CapabilitySpec {
            principal: "agent-prod".into(),
            action: "publish".into(),
            scope: "prod-api".into(),
            expires_at: (now + 3600) as u64,
        }],
        channel_binding: Some(ChannelPolicyBinding {
            policy_digest: [8u8; 32],
            image: test_image(),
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
        kms_signer: None,
        sealed_qualification_digest_hex: None,
        host_isolation: None,
    }
}

struct CountingExecutor {
    calls: AtomicUsize,
}

#[async_trait]
impl BrokerEffectExecutor for CountingExecutor {
    async fn execute(
        &self,
        job: &LeasedBrokerJob,
        _grants: &[MediatedGrant],
    ) -> Result<Vec<u8>, String> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        Ok(format!("provider-ok:{}", job.operation_id.to_hex()).into_bytes())
    }
}

struct BlockingExecutor {
    calls: AtomicUsize,
    started: Arc<Notify>,
    release: Arc<Notify>,
}

#[async_trait]
impl BrokerEffectExecutor for BlockingExecutor {
    async fn execute(
        &self,
        _job: &LeasedBrokerJob,
        _grants: &[MediatedGrant],
    ) -> Result<Vec<u8>, String> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        self.started.notify_waiters();
        self.release.notified().await;
        Ok(b"late-provider-response".to_vec())
    }
}

struct RecordingPreemptionDriver {
    terminated: Mutex<Vec<String>>,
}

impl PreemptionDriver for RecordingPreemptionDriver {
    fn terminate(&self, target: &PreemptionTarget) -> TerminationResult {
        self.terminated.lock().unwrap().push(target.id());
        TerminationResult::Terminated
    }
}

struct MockProviderClient {
    outcome: Mutex<ProviderQueryOutcome>,
}

#[async_trait]
impl ProviderIdempotencyClient for MockProviderClient {
    async fn query_idempotency(
        &self,
        _caller: &str,
        _operation_id: Digest32,
        _action: &str,
        _scope: &str,
    ) -> Result<ProviderQueryOutcome, String> {
        Ok(self.outcome.lock().unwrap().clone())
    }
}

#[tokio::test]
async fn daemon_enforces_uid_isolation_gate_barrier_and_signs_receipt() {
    let dir = temp_dir("happy-and-refusals");
    let uid = current_effective_uid().unwrap();
    let now = 1_700_000_000i64;
    let qual_signer = SigningKey::from_bytes(&[12u8; 32]);
    let broker_signer = SigningKey::from_bytes(&[21u8; 32]);

    let cfg = build_qualified_config(&dir, StateKind::Atomic, &qual_signer, uid, now);
    assert_eq!(cfg.verify_process_isolation().unwrap(), uid);

    // Wrong UID fails closed
    let mut bad_uid_cfg = cfg.clone();
    bad_uid_cfg.expected_uid = Some(uid.saturating_add(1));
    assert!(bad_uid_cfg.verify_process_isolation().is_err());

    let store = Arc::new(InMemoryBrokerDispatchStore::default());
    let ks = Arc::new(
        KillSwitchController::open(&cfg.kill_switch_db_path, InitialKillSwitchMode::Open).unwrap(),
    );
    let exec = Arc::new(CountingExecutor {
        calls: AtomicUsize::new(0),
    });
    let driver = Arc::new(RecordingPreemptionDriver {
        terminated: Mutex::new(Vec::new()),
    });

    // 1. Authorized job succeeds and produces a verifiable Ed25519 receipt.
    let op1 = Digest32::blake3(b"test-op", b"op-1");
    store.enqueue_ready(
        "tenant-prod",
        "agent-prod",
        op1,
        Digest32([8u8; 32]),
        Digest32([1u8; 32]),
        "publish",
        "prod-api",
        vec![Channel::Network],
        json!({"item": 1}),
        Digest32([2u8; 32]),
    );
    let daemon = BrokerDaemon::new(
        cfg.clone(),
        store.clone(),
        ks.clone(),
        exec.clone(),
        driver.clone(),
        Arc::new(InMemoryBrokerSigner::new(broker_signer.clone())),
    );
    let outcome = daemon.process_one(now).await.unwrap();
    match outcome {
        ProcessOutcome::Succeeded {
            operation_id,
            fence,
            receipt,
        } => {
            assert_eq!(operation_id, op1.to_hex());
            assert_eq!(fence, 1);
            let vk = VerifyingKey::from_bytes(&broker_signer.verifying_key().to_bytes()).unwrap();
            let sig_bytes = hex::decode(&receipt.signature_hex).unwrap();
            let sig = Signature::from_slice(&sig_bytes).unwrap();
            vk.verify_strict(&receipt.signing_bytes(), &sig).unwrap();
        }
        other => panic!("expected Succeeded, got {other:?}"),
    }
    assert_eq!(exec.calls.load(Ordering::SeqCst), 1);

    // 2. Denied by arkhe-gate (wrong scope -> NoCapability)
    let op2 = Digest32::blake3(b"test-op", b"op-2");
    store.enqueue_ready(
        "tenant-prod",
        "agent-prod",
        op2,
        Digest32([8u8; 32]),
        Digest32([1u8; 32]),
        "publish",
        "forbidden-scope",
        vec![Channel::Network],
        json!({}),
        Digest32([2u8; 32]),
    );
    let outcome2 = daemon.process_one(now).await.unwrap();
    assert_eq!(
        outcome2,
        ProcessOutcome::DeniedByGate {
            operation_id: op2.to_hex(),
            reason: DenyReason::NoCapability,
        }
    );
    assert_eq!(exec.calls.load(Ordering::SeqCst), 1);

    // 3. Held by arkhe-barrier (unbound Filesystem channel)
    let op3 = Digest32::blake3(b"test-op", b"op-3");
    store.enqueue_ready(
        "tenant-prod",
        "agent-prod",
        op3,
        Digest32([8u8; 32]),
        Digest32([1u8; 32]),
        "publish",
        "prod-api",
        vec![Channel::Filesystem],
        json!({}),
        Digest32([2u8; 32]),
    );
    let outcome3 = daemon.process_one(now).await.unwrap();
    assert_eq!(
        outcome3,
        ProcessOutcome::HeldByBarrier {
            operation_id: op3.to_hex(),
            channel: Channel::Filesystem,
            reason: HoldReason::ChannelNotBound,
        }
    );
    assert_eq!(exec.calls.load(Ordering::SeqCst), 1);

    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn unix_socket_peercred_kill_switch_preempts_in_flight_to_uncertain() {
    let dir = temp_dir("kill-switch-preempt");
    let uid = current_effective_uid().unwrap();
    let now = 1_700_000_000i64;
    let qual_signer = SigningKey::from_bytes(&[13u8; 32]);
    let broker_signer = SigningKey::from_bytes(&[22u8; 32]);

    let cfg = build_qualified_config(&dir, StateKind::Journal, &qual_signer, uid, now);
    let store = Arc::new(InMemoryBrokerDispatchStore::default());
    let ks = Arc::new(
        KillSwitchController::open(&cfg.kill_switch_db_path, InitialKillSwitchMode::Open).unwrap(),
    );
    let driver = Arc::new(RecordingPreemptionDriver {
        terminated: Mutex::new(Vec::new()),
    });

    // First verify unauthorized UID is rejected over SO_PEERCRED
    let unauth_sock = dir.join("unauth.sock");
    let (unauth_tx, unauth_rx) = tokio::sync::watch::channel(false);
    let unauth_handle = serve_unix_socket(
        &unauth_sock,
        vec![uid.saturating_add(999)],
        ks.clone(),
        driver.clone(),
        unauth_rx,
    )
    .await
    .unwrap();
    let denied = send_unix_command(
        &unauth_sock,
        &KillSwitchCommand::Engage {
            reason: "should fail".into(),
        },
    )
    .await
    .unwrap();
    assert!(!denied.ok);
    assert!(denied
        .error
        .as_deref()
        .unwrap_or("")
        .contains("unauthorized_os_peer_uid"));
    assert!(!ks.is_engaged());
    let _ = unauth_tx.send(true);
    unauth_handle.await.unwrap();

    // Now start authorized Unix socket
    let (ks_tx, ks_rx) = tokio::sync::watch::channel(false);
    let ks_handle = serve_unix_socket(
        &cfg.kill_switch_socket,
        vec![uid],
        ks.clone(),
        driver.clone(),
        ks_rx,
    )
    .await
    .unwrap();

    let started = Arc::new(Notify::new());
    let release = Arc::new(Notify::new());
    let exec = Arc::new(BlockingExecutor {
        calls: AtomicUsize::new(0),
        started: started.clone(),
        release: release.clone(),
    });

    let op = Digest32::blake3(b"test-op", b"op-preempt");
    store.enqueue_ready(
        "tenant-prod",
        "agent-prod",
        op,
        Digest32([8u8; 32]),
        Digest32([1u8; 32]),
        "publish",
        "prod-api",
        vec![Channel::Network],
        json!({"in_flight": true}),
        Digest32([2u8; 32]),
    );

    let daemon = Arc::new(BrokerDaemon::new(
        cfg.clone(),
        store.clone(),
        ks.clone(),
        exec.clone(),
        driver.clone(),
        Arc::new(InMemoryBrokerSigner::new(broker_signer)),
    ));

    let daemon_task = {
        let d = daemon.clone();
        tokio::spawn(async move { d.process_one(now).await })
    };

    // Wait until execution has started (post-dispatch)
    started.notified().await;

    // Operator engages kill switch via restricted SO_PEERCRED Unix socket
    let resp = send_unix_command(
        &cfg.kill_switch_socket,
        &KillSwitchCommand::Engage {
            reason: "emergency stop drill".into(),
        },
    )
    .await
    .unwrap();
    assert!(resp.ok);
    assert!(resp.engaged);
    assert!(resp
        .operator
        .as_deref()
        .unwrap_or("")
        .starts_with(&format!("os-uid:{uid}")));
    assert_eq!(resp.preempted_operations, vec![op.to_hex()]);

    let outcome = daemon_task.await.unwrap().unwrap();
    assert!(matches!(outcome, ProcessOutcome::Uncertain { .. }));

    // Verify dispatch store is UNCERTAIN and arkhe-state persisted Preempted/Uncertain
    let snap = store.snapshot("agent-prod", op).await.unwrap().unwrap();
    assert_eq!(snap.state, "UNCERTAIN");
    let uncertain_cps = resume_uncertain(StateKind::Journal, &cfg.state_path).unwrap();
    assert_eq!(uncertain_cps.len(), 1);
    assert_eq!(uncertain_cps[0].status, CheckpointStatus::Preempted);

    // Subsequent job is blocked by kill switch
    let op_next = Digest32::blake3(b"test-op", b"op-blocked");
    store.enqueue_ready(
        "tenant-prod",
        "agent-prod",
        op_next,
        Digest32([8u8; 32]),
        Digest32([1u8; 32]),
        "publish",
        "prod-api",
        vec![Channel::Network],
        json!({}),
        Digest32([2u8; 32]),
    );
    let blocked = daemon.process_one(now).await.unwrap();
    assert!(matches!(blocked, ProcessOutcome::BlockedByKillSwitch(_)));
    assert_eq!(exec.calls.load(Ordering::SeqCst), 1);

    let _ = ks_tx.send(true);
    ks_handle.await.unwrap();
    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn crash_recovery_resumes_state_and_reconciles_without_duplicate_dispatch() {
    for kind in [StateKind::Atomic, StateKind::Journal] {
        let dir = temp_dir(&format!("crash-recover-{kind:?}"));
        let state_path = dir.join("state");
        let store = Arc::new(InMemoryBrokerDispatchStore::default());

        let op_resolved = Digest32::blake3(b"crash-op", b"resolved-by-provider");
        let op_escalated = Digest32::blake3(b"crash-op", b"escalated-manual");

        // Simulate crash mid-execution: jobs are RUNNING in store and Dispatched in arkhe-state.
        for op in [op_resolved, op_escalated] {
            store.enqueue_ready(
                "tenant-prod",
                "agent-prod",
                op,
                Digest32([8u8; 32]),
                Digest32([1u8; 32]),
                "publish",
                "prod-api",
                vec![Channel::Network],
                json!({}),
                Digest32([2u8; 32]),
            );
            let leased = store.claim(30).await.unwrap().unwrap();
            assert!(store.mark_running(&leased).await.unwrap());
            let cp = FencedCheckpoint::new(
                leased.operation_id.to_hex(),
                &leased.requested_by,
                leased.fence as u64,
                Step(2),
                CheckpointStatus::Dispatched,
                leased.admission_digest.to_hex(),
                None,
                Some("in-flight before daemon crash".into()),
                1_700_000_000,
            );
            persist_checkpoint(kind, &state_path, &cp).unwrap();
        }

        // Daemon restarts: startup recovery transitions both jobs to UNCERTAIN (never re-dispatched!).
        let provider = Arc::new(MockProviderClient {
            outcome: Mutex::new(ProviderQueryOutcome::ConfirmedCompleted {
                receipt: b"upstream-confirmed-receipt".to_vec(),
            }),
        });
        let reconciler = Arc::new(ReconcilerWorker::new(
            store.clone(),
            provider.clone(),
            kind,
            state_path.clone(),
            2,
        ));
        let recovered = reconciler.recover_on_startup().await.unwrap();
        assert_eq!(recovered.len(), 2);

        // Claiming now returns None because neither UNCERTAIN job may be re-dispatched!
        assert!(store.claim(30).await.unwrap().is_none());

        // Resolve op_resolved via provider idempotency query, then simulate unresolvable for op_escalated
        // by running a targeted provider that differentiates the two operations.
        struct SplitProvider {
            resolved_op: Digest32,
        }
        #[async_trait]
        impl ProviderIdempotencyClient for SplitProvider {
            async fn query_idempotency(
                &self,
                _caller: &str,
                operation_id: Digest32,
                _action: &str,
                _scope: &str,
            ) -> Result<ProviderQueryOutcome, String> {
                if operation_id == self.resolved_op {
                    Ok(ProviderQueryOutcome::ConfirmedCompleted {
                        receipt: b"upstream-receipt-once".to_vec(),
                    })
                } else {
                    Ok(ProviderQueryOutcome::StillPending)
                }
            }
        }

        let split_reconciler = Arc::new(ReconcilerWorker::new(
            store.clone(),
            Arc::new(SplitProvider {
                resolved_op: op_resolved,
            }),
            kind,
            state_path.clone(),
            2,
        ));

        // Sweep 1: op_resolved -> SUCCEEDED (fence incremented 1 -> 2); op_escalated -> still_pending (1/2)
        let r1 = split_reconciler.reconcile_once().await.unwrap();
        assert_eq!(r1.resolved_completed, 1);
        assert_eq!(r1.still_pending, 1);
        assert_eq!(r1.escalated_manual, 0);

        let snap1 = store
            .snapshot("agent-prod", op_resolved)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(snap1.state, "SUCCEEDED");
        assert_eq!(snap1.fence, 2);
        assert_eq!(
            snap1.receipt.as_deref(),
            Some(&b"upstream-receipt-once"[..])
        );

        // Sweep 2: op_escalated hits max_attempts=2 -> escalated to manual_reconciliation_requests!
        let r2 = split_reconciler.reconcile_once().await.unwrap();
        assert_eq!(r2.escalated_manual, 1);
        let escalations = store.list_manual_escalations().await.unwrap();
        assert_eq!(escalations.len(), 1);
        assert_eq!(escalations[0].operation_id, op_escalated);

        // Background async loop starts and shuts down cleanly
        let (tx, rx) = tokio::sync::watch::channel(false);
        let handle = split_reconciler.spawn_loop(Duration::from_millis(20), rx);
        tokio::time::sleep(Duration::from_millis(45)).await;
        let _ = tx.send(true);
        handle.await.unwrap();

        let _ = fs::remove_dir_all(&dir);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn bounded_concurrent_reconciliation_limits_inflight_and_preserves_journal_monotonicity() {
    struct DelayedTrackingProvider {
        delay: Duration,
        in_flight: AtomicUsize,
        peak_in_flight: AtomicUsize,
    }

    #[async_trait]
    impl ProviderIdempotencyClient for DelayedTrackingProvider {
        async fn query_idempotency(
            &self,
            _caller: &str,
            operation_id: Digest32,
            _action: &str,
            _scope: &str,
        ) -> Result<ProviderQueryOutcome, String> {
            let current = self.in_flight.fetch_add(1, Ordering::SeqCst) + 1;
            self.peak_in_flight.fetch_max(current, Ordering::SeqCst);
            tokio::time::sleep(self.delay).await;
            self.in_flight.fetch_sub(1, Ordering::SeqCst);
            Ok(ProviderQueryOutcome::ConfirmedCompleted {
                receipt: format!("confirmed:{}", operation_id.to_hex()).into_bytes(),
            })
        }
    }

    for kind in [StateKind::Atomic, StateKind::Journal] {
        let dir = temp_dir(&format!("concurrent-reconcile-{kind:?}"));
        let state_path = dir.join("state");
        let store = Arc::new(InMemoryBrokerDispatchStore::default());

        let mut ops = Vec::with_capacity(8);
        for i in 0..8u8 {
            let op = Digest32::blake3(b"concurrent-op", &[i]);
            ops.push(op);
            store.enqueue_ready(
                "tenant-prod",
                "agent-prod",
                op,
                Digest32([8u8; 32]),
                Digest32([1u8; 32]),
                "publish",
                "prod-api",
                vec![Channel::Network],
                json!({"idx": i}),
                Digest32([2u8; 32]),
            );
            let leased = store.claim(30).await.unwrap().unwrap();
            assert!(store.mark_running(&leased).await.unwrap());
            let cp = FencedCheckpoint::new(
                leased.operation_id.to_hex(),
                &leased.requested_by,
                leased.fence as u64,
                Step(2),
                CheckpointStatus::Dispatched,
                leased.admission_digest.to_hex(),
                None,
                Some("in-flight before daemon crash".into()),
                1_700_000_000,
            );
            persist_checkpoint(kind, &state_path, &cp).unwrap();
        }

        let provider = Arc::new(DelayedTrackingProvider {
            delay: Duration::from_millis(100),
            in_flight: AtomicUsize::new(0),
            peak_in_flight: AtomicUsize::new(0),
        });
        let reconciler =
            ReconcilerWorker::new(store.clone(), provider.clone(), kind, state_path.clone(), 2)
                .with_concurrency(4);

        let recovered = reconciler.recover_on_startup().await.unwrap();
        assert_eq!(recovered.len(), 8);

        let start = std::time::Instant::now();
        let report = reconciler.reconcile_once().await.unwrap();
        let elapsed = start.elapsed();

        assert_eq!(report.resolved_completed, 8);
        assert_eq!(report.resolved_failed, 0);
        assert_eq!(report.escalated_manual, 0);
        assert_eq!(report.still_pending, 0);

        let peak = provider.peak_in_flight.load(Ordering::SeqCst);
        assert!(
            (2..=4).contains(&peak),
            "expected bounded concurrency in 2..=4, got peak {peak} for {kind:?}"
        );
        assert!(
            elapsed < Duration::from_millis(600),
            "expected concurrent sweep well below 800 ms serial time, took {elapsed:?} for {kind:?}"
        );

        // Verify arkhe-state replays cleanly without StateError::Corrupted and no uncertain ops remain.
        let remaining = resume_uncertain(kind, &state_path).unwrap();
        assert!(
            remaining.is_empty(),
            "expected all checkpoints resolved cleanly, found {} remaining for {kind:?}",
            remaining.len()
        );

        for op in ops {
            let snap = store.snapshot("agent-prod", op).await.unwrap().unwrap();
            assert_eq!(snap.state, "SUCCEEDED");
            assert_eq!(snap.fence, 2);
            assert_eq!(
                snap.receipt.as_deref(),
                Some(format!("confirmed:{}", op.to_hex()).as_bytes())
            );
        }

        let _ = fs::remove_dir_all(&dir);
    }
}

#[tokio::test]
async fn reconciler_respects_batch_limit_across_sweeps() {
    let dir = temp_dir("reconcile-batch-limit");
    let state_path = dir.join("state");
    let store = Arc::new(InMemoryBrokerDispatchStore::default());

    for i in 0..5u8 {
        let op = Digest32::blake3(b"batch-op", &[i]);
        store.enqueue_ready(
            "tenant-prod",
            "agent-prod",
            op,
            Digest32([8u8; 32]),
            Digest32([1u8; 32]),
            "publish",
            "prod-api",
            vec![Channel::Network],
            json!({"idx": i}),
            Digest32([2u8; 32]),
        );
        let leased = store.claim(30).await.unwrap().unwrap();
        assert!(store.mark_running(&leased).await.unwrap());
        assert!(store
            .mark_uncertain_recovered("agent-prod", op, leased.fence, "test")
            .await
            .unwrap());
    }

    let provider = Arc::new(MockProviderClient {
        outcome: Mutex::new(ProviderQueryOutcome::ConfirmedCompleted {
            receipt: b"ok".to_vec(),
        }),
    });
    let reconciler =
        ReconcilerWorker::new(store.clone(), provider, StateKind::Journal, state_path, 2)
            .with_concurrency(2)
            .with_batch_limit(3);

    let r1 = reconciler.reconcile_once().await.unwrap();
    assert_eq!(r1.resolved_completed, 3);
    assert_eq!(store.list_uncertain().await.unwrap().len(), 2);

    let r2 = reconciler.reconcile_once().await.unwrap();
    assert_eq!(r2.resolved_completed, 2);
    assert!(store.list_uncertain().await.unwrap().is_empty());

    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn kill_switch_socket_exits_cleanly_on_shutdown_and_drains_active_peer() {
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    use tokio::net::UnixStream;

    let dir = temp_dir("ks-graceful-drain");
    let uid = current_effective_uid().unwrap();
    let ks = Arc::new(
        KillSwitchController::open(&dir.join("ks.db"), InitialKillSwitchMode::Open).unwrap(),
    );
    let driver = Arc::new(RecordingPreemptionDriver {
        terminated: Mutex::new(Vec::new()),
    });
    let sock = dir.join("ks.sock");
    let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
    let ks_task = serve_unix_socket(&sock, vec![uid], ks.clone(), driver, shutdown_rx)
        .await
        .unwrap();

    // Connect a peer before shutdown and keep the request in-flight across the shutdown signal.
    let mut active_peer = UnixStream::connect(&sock).await.unwrap();
    tokio::time::sleep(Duration::from_millis(30)).await;

    // Trigger shutdown while the peer is still connected.
    let _ = shutdown_tx.send(true);
    tokio::time::sleep(Duration::from_millis(30)).await;

    // Listener must stop accepting new connections once shutdown is signaled.
    assert!(
        UnixStream::connect(&sock).await.is_err(),
        "accept loop should not accept new connections after shutdown"
    );

    // Finish the in-flight peer command; ks_task should serve it and then exit cleanly.
    let mut payload = serde_json::to_vec(&KillSwitchCommand::Status).unwrap();
    payload.push(b'\n');
    active_peer.write_all(&payload).await.unwrap();
    let mut reader = BufReader::new(active_peer);
    let mut line = String::new();
    reader.read_line(&mut line).await.unwrap();
    let resp: arkhe_broker_daemon::kill_switch::KillSwitchResponse =
        serde_json::from_str(line.trim()).unwrap();
    assert!(resp.ok);

    tokio::time::timeout(Duration::from_secs(2), ks_task)
        .await
        .expect("ks_task should exit once active peer finishes")
        .unwrap();

    let _ = fs::remove_dir_all(&dir);
}

#[cfg(unix)]
#[tokio::test]
async fn sigterm_triggers_shutdown_and_drains_reconcile_and_kill_switch_tasks() {
    let dir = temp_dir("sigterm-drain");
    let uid = current_effective_uid().unwrap();
    let store = Arc::new(InMemoryBrokerDispatchStore::default());
    let ks = Arc::new(
        KillSwitchController::open(&dir.join("ks.db"), InitialKillSwitchMode::Open).unwrap(),
    );
    let driver = Arc::new(RecordingPreemptionDriver {
        terminated: Mutex::new(Vec::new()),
    });
    let sock = dir.join("ks.sock");
    let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);

    let ks_task = serve_unix_socket(&sock, vec![uid], ks, driver, shutdown_rx.clone())
        .await
        .unwrap();
    let provider = Arc::new(MockProviderClient {
        outcome: Mutex::new(ProviderQueryOutcome::StillPending),
    });
    let reconciler = Arc::new(ReconcilerWorker::new(
        store,
        provider,
        StateKind::Journal,
        dir.join("state"),
        2,
    ));
    let reconcile_task = reconciler.spawn_loop(Duration::from_secs(30), shutdown_rx);

    // Register SIGTERM listener before sending SIGTERM to self.
    let sig_fut = arkhe_broker_daemon::shutdown_signal();
    tokio::pin!(sig_fut);

    let signal_sender = tokio::spawn(async {
        tokio::time::sleep(Duration::from_millis(30)).await;
        let status = std::process::Command::new("kill")
            .args(["-TERM", &std::process::id().to_string()])
            .status()
            .expect("send SIGTERM");
        assert!(status.success());
    });

    tokio::time::timeout(Duration::from_secs(2), &mut sig_fut)
        .await
        .expect("shutdown_signal should resolve on SIGTERM");
    signal_sender.await.unwrap();

    let _ = shutdown_tx.send(true);
    let drained = arkhe_broker_daemon::drain_background_tasks(
        reconcile_task,
        ks_task,
        Duration::from_secs(2),
    )
    .await;
    assert!(drained, "reconcile_task and ks_task must drain cleanly");

    // No hanging accept loop should remain.
    assert!(
        tokio::net::UnixStream::connect(&sock).await.is_err(),
        "kill-switch socket should be closed after drain"
    );

    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn drain_background_tasks_bounds_wedged_peer_with_timeout() {
    let dir = temp_dir("bounded-drain-timeout");
    let uid = current_effective_uid().unwrap();
    let ks = Arc::new(
        KillSwitchController::open(&dir.join("ks.db"), InitialKillSwitchMode::Open).unwrap(),
    );
    let driver = Arc::new(RecordingPreemptionDriver {
        terminated: Mutex::new(Vec::new()),
    });
    let sock = dir.join("ks.sock");
    let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);

    let ks_task = serve_unix_socket(&sock, vec![uid], ks, driver, shutdown_rx)
        .await
        .unwrap();
    let reconcile_task = tokio::spawn(async {});

    // Keep an idle peer open so handle_peer blocks waiting for a newline.
    let _wedged_peer = tokio::net::UnixStream::connect(&sock).await.unwrap();
    tokio::time::sleep(Duration::from_millis(30)).await;

    let _ = shutdown_tx.send(true);
    let start = std::time::Instant::now();
    let drained = arkhe_broker_daemon::drain_background_tasks(
        reconcile_task,
        ks_task,
        Duration::from_millis(80),
    )
    .await;
    assert!(!drained, "wedged peer must trigger bounded timeout");
    assert!(
        start.elapsed() < Duration::from_secs(1),
        "drain did not respect timeout: {:?}",
        start.elapsed()
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn daemon_rejects_unimplemented_firecracker_and_enforces_landlock_net() {
    use arkhe_barrier::{
        host_isolation::probe_landlock_abi, validate_landlock_abi, FirecrackerPolicy,
        HostIsolationPolicy, LandlockPolicy, MIN_LANDLOCK_NET_ABI_VERSION,
    };
    use std::net::TcpListener;
    use std::process::Command;

    const CHILD_ENV: &str = "ARKHE_DAEMON_LANDLOCK_NET_CHILD";
    const CHILD_DIR_ENV: &str = "ARKHE_DAEMON_LANDLOCK_NET_DIR";

    if std::env::var_os(CHILD_ENV).is_some() {
        let dir = PathBuf::from(std::env::var(CHILD_DIR_ENV).expect("child dir env"));
        let uid = current_effective_uid().unwrap();
        let now = 1_700_000_000i64;
        let qual_signer = SigningKey::from_bytes(&[44u8; 32]);
        let mut cfg = build_qualified_config(&dir, StateKind::Atomic, &qual_signer, uid, now);
        cfg.host_isolation = Some(HostIsolationPolicy::LandlockLsm(LandlockPolicy {
            min_abi_version: MIN_LANDLOCK_NET_ABI_VERSION,
            allowed_read_paths: vec![PathBuf::from("/etc")],
            allowed_rw_paths: vec![dir],
            restrict_network: true,
        }));
        let att = cfg
            .enforce_host_isolation()
            .expect("Landlock v4 enforcement in broker daemon child");
        assert!(att.enforced);
        assert!(att.network_restricted);
        let bind_err = TcpListener::bind("127.0.0.1:0").expect_err(
            "TCP bind MUST fail with EACCES after broker daemon Landlock v4 confinement",
        );
        assert_eq!(bind_err.kind(), std::io::ErrorKind::PermissionDenied);
        return;
    }

    let dir = temp_dir("daemon-host-isolation");
    let uid = current_effective_uid().unwrap();
    let now = 1_700_000_000i64;
    let qual_signer = SigningKey::from_bytes(&[43u8; 32]);
    let mut cfg = build_qualified_config(&dir, StateKind::Atomic, &qual_signer, uid, now);
    let qual_digest_hex = hex::encode(cfg.qualification.as_ref().unwrap().digest());
    cfg.sealed_qualification_digest_hex = Some(qual_digest_hex);

    // 1. FirecrackerMicroVm MUST fail closed in BrokerDaemonConfig and daemon startup
    //    even when dummy jailer and firecracker binaries exist on disk.
    let jailer = dir.join("jailer");
    let vmm = dir.join("firecracker");
    fs::write(&jailer, b"#!/bin/sh\n").unwrap();
    fs::write(&vmm, b"#!/bin/sh\n").unwrap();
    cfg.host_isolation = Some(HostIsolationPolicy::FirecrackerMicroVm(FirecrackerPolicy {
        jailer_binary: jailer,
        firecracker_binary: vmm,
        kernel_image_sha256: format!("sha256:{}", "1".repeat(64)),
        rootfs_sha256: format!("sha256:{}", "2".repeat(64)),
        uid: 10001,
        gid: 10001,
        vcpu_count: 2,
        mem_size_mib: 256,
        seccomp_strict: true,
    }));

    let fc_err = cfg
        .enforce_host_isolation()
        .expect_err("BrokerDaemonConfig must reject unimplemented FirecrackerMicroVm");
    assert!(
        fc_err.contains("FAIL_CLOSED") && fc_err.contains("Firecracker"),
        "unexpected Firecracker error: {fc_err}"
    );

    // Invoke the real arkhe-broker-daemon binary with this Firecracker config and verify
    // it aborts at host isolation enforcement before reaching KMS/DB setup.
    let cfg_path = dir.join("firecracker-daemon-config.json");
    fs::write(&cfg_path, serde_json::to_vec_pretty(&cfg).unwrap()).unwrap();
    let daemon_bin = env!("CARGO_BIN_EXE_arkhe-broker-daemon");
    let out = Command::new(daemon_bin)
        .args(["--config", cfg_path.to_str().unwrap()])
        .env_remove("ARKHE_BROKER_KMS_URL")
        .env_remove("ARKHE_BROKER_DATABASE_URL")
        .output()
        .expect("spawn arkhe-broker-daemon binary");
    assert!(
        !out.status.success(),
        "arkhe-broker-daemon must exit non-zero on unimplemented FirecrackerMicroVm"
    );
    let combined = format!(
        "{}\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        combined.contains("FAIL_CLOSED") && combined.contains("Firecracker"),
        "daemon must fail closed at Firecracker isolation check, output:\n{combined}"
    );

    // 2. Landlock ABI v4 check MUST reject ABI 1..=3 when restrict_network is true.
    let ll_policy = LandlockPolicy {
        min_abi_version: 1,
        allowed_read_paths: vec![PathBuf::from("/etc")],
        allowed_rw_paths: vec![dir.clone()],
        restrict_network: true,
    };
    for abi in 1..MIN_LANDLOCK_NET_ABI_VERSION {
        let err = validate_landlock_abi(&ll_policy, abi).unwrap_err();
        assert!(
            err.contains("FAIL_CLOSED"),
            "expected FAIL_CLOSED for Landlock ABI {abi}, got: {err}"
        );
    }

    cfg.host_isolation = Some(HostIsolationPolicy::LandlockLsm(ll_policy));
    match probe_landlock_abi() {
        Some(abi) if abi >= MIN_LANDLOCK_NET_ABI_VERSION => {
            let exe = std::env::current_exe().expect("current test binary");
            let child_out = Command::new(exe)
                .args([
                    "--exact",
                    "daemon_rejects_unimplemented_firecracker_and_enforces_landlock_net",
                    "--nocapture",
                ])
                .env(CHILD_ENV, "1")
                .env(CHILD_DIR_ENV, &dir)
                .output()
                .expect("spawn child test process");
            assert!(
                child_out.status.success(),
                "Landlock v4 daemon child failed:\nstdout:\n{}\nstderr:\n{}",
                String::from_utf8_lossy(&child_out.stdout),
                String::from_utf8_lossy(&child_out.stderr)
            );
        }
        _ => {
            let err = cfg.enforce_host_isolation().expect_err(
                "Landlock with restrict_network=true must fail closed without ABI >= 4",
            );
            assert!(err.contains("FAIL_CLOSED"), "unexpected error: {err}");
        }
    }

    let _ = fs::remove_dir_all(&dir);
}
