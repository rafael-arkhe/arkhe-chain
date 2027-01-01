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
use arkhe_warden::{
    CheckGrantRequest, GrantCheckDecision, KillHookOutcome, OutcomeReportRecord,
    RevokedGrantRecord, SignedWardenOrder, WardenClient, WardenError, WardenHaltState,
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
        warden_socket: None,
        warden_timeout_ms: 1_000,
        warden_zombie_sweep_interval_ms: 1_000,
        allow_insecure_no_warden_for_tests: true,
        allow_insecure_no_agi_envelope_for_tests: true,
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
    )
    .with_warden(Arc::new(AllowAllTestWarden));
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

    let daemon = Arc::new(
        BrokerDaemon::new(
            cfg.clone(),
            store.clone(),
            ks.clone(),
            exec.clone(),
            driver.clone(),
            Arc::new(InMemoryBrokerSigner::new(broker_signer)),
        )
        .with_warden(Arc::new(AllowAllTestWarden)),
    );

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

#[tokio::test]
async fn daemon_boots_verified_firecracker_and_enforces_landlock_net() {
    use arkhe_barrier::{
        enforce_firecracker_with_kvm_path, enforce_host_isolation,
        host_isolation::probe_landlock_abi, validate_landlock_abi,
        validate_landlock_abi_for_policy, FirecrackerPolicy, HostIsolationPolicy, LandlockPolicy,
        DEFAULT_KVM_DEVICE_PATH, LANDLOCK_ACCESS_NET_TCP_ALL, MIN_LANDLOCK_NET_ABI_VERSION,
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

    let dir = temp_dir("daemon-fc-landlock-net");
    let uid = current_effective_uid().unwrap();
    let qual_signer = SigningKey::from_bytes(&[0x33u8; 32]);
    let now = 1_700_000_000;

    let args_log = dir.join("jailer-args.log");
    let jailer_bin = dir.join("jailer");
    let vmm_bin = dir.join("firecracker");
    fs::write(
        &jailer_bin,
        format!(
            "#!/bin/sh\nprintf '%s\\n' \"$@\" > \"{}\"\nexit 0\n",
            args_log.display()
        ),
    )
    .unwrap();
    fs::write(&vmm_bin, b"#!/bin/sh\nexit 0\n").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&jailer_bin, fs::Permissions::from_mode(0o755)).unwrap();
        fs::set_permissions(&vmm_bin, fs::Permissions::from_mode(0o755)).unwrap();
    }

    let kernel_img = dir.join("vmlinux.bin");
    let rootfs_img = dir.join("rootfs.ext4");
    fs::write(&kernel_img, b"arkhe-broker-daemon-vmlinux-v1").unwrap();
    fs::write(&rootfs_img, b"arkhe-broker-daemon-rootfs-v1").unwrap();
    let kernel_sha = "sha256:7bdbdf809dd7c1b0cc6f65f5a5dda755017dcb236809ff9faa9dc65a0da1909f";
    let rootfs_sha = "sha256:e8f591cd83c965250c2867f94266fc2b8c9e45797943f8a17ab4cc5393402d62";

    let mock_kvm = dir.join("mock-kvm");
    fs::write(&mock_kvm, b"kvm-ready").unwrap();

    let fc_policy = FirecrackerPolicy {
        jailer_binary: jailer_bin,
        firecracker_binary: vmm_bin,
        kernel_image_path: kernel_img.clone(),
        kernel_image_sha256: kernel_sha.to_owned(),
        rootfs_path: rootfs_img,
        rootfs_sha256: rootfs_sha.to_owned(),
        uid: 10001,
        gid: 10001,
        vcpu_count: 1,
        mem_size_mib: 128,
        seccomp_strict: true,
    };

    let mut cfg = build_qualified_config(&dir, StateKind::Journal, &qual_signer, uid, now);
    let qual_digest = cfg.qualification.as_ref().unwrap().digest();
    cfg.sealed_qualification_digest_hex = Some(hex::encode(qual_digest));
    cfg.host_isolation = Some(HostIsolationPolicy::FirecrackerMicroVm(fc_policy.clone()));

    // Verify daemon config startup preconditions (UID, sealed qualification).
    cfg.verify_process_isolation().unwrap();
    cfg.verify_sealed_qualification().unwrap();

    let host_policy = cfg.host_isolation.as_ref().unwrap();
    let policy_digest = host_policy.digest();

    // 1. Kernel digest verification must fail closed when kernel image is tampered,
    //    both directly and when invoked via the real arkhe-broker-daemon binary.
    fs::write(&kernel_img, b"tampered-kernel-bytes").unwrap();
    let tamper_err =
        enforce_firecracker_with_kvm_path(&fc_policy, &mock_kvm, vec![], policy_digest)
            .unwrap_err();
    assert!(
        tamper_err.contains("FAIL_CLOSED") && tamper_err.contains("SHA-256 digest mismatch"),
        "tampered kernel must fail closed, got: {tamper_err}"
    );
    let cfg_path = dir.join("firecracker-tampered-daemon-config.json");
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
        "arkhe-broker-daemon must exit non-zero on tampered Firecracker kernel"
    );
    let combined = format!(
        "{}\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        combined.contains("FAIL_CLOSED") && combined.contains("SHA-256 digest mismatch"),
        "daemon must fail closed at Firecracker digest check, output:\n{combined}"
    );
    fs::write(&kernel_img, b"arkhe-broker-daemon-vmlinux-v1").unwrap();

    // 2. /dev/kvm probing must fail closed when KVM device is absent.
    let missing_kvm = dir.join("missing-kvm");
    let kvm_err =
        enforce_firecracker_with_kvm_path(&fc_policy, &missing_kvm, vec![], policy_digest)
            .unwrap_err();
    assert!(
        kvm_err.contains("FAIL_CLOSED") && kvm_err.contains("KVM device"),
        "missing KVM device must fail closed, got: {kvm_err}"
    );
    if !std::path::Path::new(DEFAULT_KVM_DEVICE_PATH).exists() {
        let host_err = enforce_host_isolation(host_policy).unwrap_err();
        assert!(
            host_err.contains("FAIL_CLOSED") && host_err.contains("/dev/kvm"),
            "enforce_host_isolation must fail closed without /dev/kvm, got: {host_err}"
        );
    }

    // 3. Valid Firecracker policy with verified digests + KVM launches jailer with strict flags.
    let fc_att =
        enforce_firecracker_with_kvm_path(&fc_policy, &mock_kvm, vec![], policy_digest).unwrap();
    assert!(fc_att.enforced);
    assert!(fc_att.kvm_verified);
    assert!(fc_att.jailer_pid.is_some());
    assert_eq!(fc_att.verified_kernel_sha256.as_deref(), Some(kernel_sha));
    assert_eq!(fc_att.verified_rootfs_sha256.as_deref(), Some(rootfs_sha));
    let recorded_args = fs::read_to_string(&args_log).unwrap();
    assert!(recorded_args.contains("--seccomp-level\n2"));
    assert!(recorded_args.contains("memory.max=134217728"));
    assert!(recorded_args.contains("pids.max=16"));

    // 4. Landlock ABI v4 TCP enforcement must fail closed below ABI 4 and bind handled_access_net at ABI >= 4.
    let ll_policy = LandlockPolicy {
        min_abi_version: 1,
        allowed_read_paths: vec![PathBuf::from("/etc")],
        allowed_rw_paths: vec![dir.clone()],
        restrict_network: true,
    };
    for abi in 1..MIN_LANDLOCK_NET_ABI_VERSION {
        let err = validate_landlock_abi(&ll_policy, abi).unwrap_err();
        assert!(
            err.contains("FAIL_CLOSED") && err.contains("ABI 4"),
            "expected FAIL_CLOSED for Landlock ABI {abi}, got: {err}"
        );
        assert!(validate_landlock_abi_for_policy(&ll_policy, abi).is_err());
    }
    #[cfg(target_os = "linux")]
    {
        let (attr, size) =
            arkhe_barrier::host_isolation::build_landlock_ruleset_attr(&ll_policy, 4).unwrap();
        assert_eq!(attr.handled_access_net, LANDLOCK_ACCESS_NET_TCP_ALL);
        assert_eq!(
            size,
            std::mem::size_of::<arkhe_barrier::host_isolation::LandlockRulesetAttr>()
        );
    }

    cfg.host_isolation = Some(HostIsolationPolicy::LandlockLsm(ll_policy));
    match probe_landlock_abi() {
        Some(abi) if abi >= MIN_LANDLOCK_NET_ABI_VERSION => {
            let exe = std::env::current_exe().expect("current test binary");
            let child_out = Command::new(exe)
                .args([
                    "--exact",
                    "daemon_boots_verified_firecracker_and_enforces_landlock_net",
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

#[test]
fn test_broker_daemon_production_rejects_permissive_sandbox_fallback() {
    use arkhe_barrier::{HostIsolationPolicy, LandlockPolicy, MIN_LANDLOCK_NET_ABI_VERSION};
    use std::process::Command;

    let dir = temp_dir("daemon-prod-no-permissive-fallback");
    let uid = current_effective_uid().unwrap();
    let qual_signer = SigningKey::from_bytes(&[0x55u8; 32]);
    let now = 1_700_000_000i64;
    let daemon_bin = env!("CARGO_BIN_EXE_arkhe-broker-daemon");

    let mut base_cfg = build_qualified_config(&dir, StateKind::Journal, &qual_signer, uid, now);
    let qual_digest = base_cfg.qualification.as_ref().unwrap().digest();
    base_cfg.sealed_qualification_digest_hex = Some(hex::encode(qual_digest));

    // 1. `host_isolation: None` deve falhar fechado na config e no binário real.
    base_cfg.host_isolation = None;
    let err_none = base_cfg.enforce_host_isolation().unwrap_err();
    assert!(
        err_none.contains("FAIL_CLOSED"),
        "erro inesperado: {err_none}"
    );
    let cfg_none_path = dir.join("cfg-none.json");
    fs::write(
        &cfg_none_path,
        serde_json::to_vec_pretty(&base_cfg).unwrap(),
    )
    .unwrap();
    let out_none = Command::new(daemon_bin)
        .args(["--config", cfg_none_path.to_str().unwrap()])
        .env_remove("ARKHE_BROKER_KMS_URL")
        .env_remove("ARKHE_BROKER_DATABASE_URL")
        .output()
        .expect("spawn arkhe-broker-daemon (host_isolation=None)");
    assert!(
        !out_none.status.success(),
        "arkhe-broker-daemon deve rejeitar host_isolation=None em produção"
    );
    let combined_none = format!(
        "{}\n{}",
        String::from_utf8_lossy(&out_none.stdout),
        String::from_utf8_lossy(&out_none.stderr)
    );
    assert!(
        combined_none.contains("FAIL_CLOSED"),
        "saída:\n{combined_none}"
    );

    // 2. Landlock com `restrict_network: false` deve falhar fechado em produção (sem degradação silenciosa).
    let mut no_net_cfg = base_cfg.clone();
    no_net_cfg.host_isolation = Some(HostIsolationPolicy::LandlockLsm(LandlockPolicy {
        min_abi_version: MIN_LANDLOCK_NET_ABI_VERSION,
        allowed_read_paths: vec![PathBuf::from("/etc")],
        allowed_rw_paths: vec![dir.clone()],
        restrict_network: false,
    }));
    let err_no_net = no_net_cfg.enforce_host_isolation().unwrap_err();
    assert!(
        err_no_net.contains("FAIL_CLOSED") && err_no_net.contains("restrict_network=true"),
        "erro inesperado: {err_no_net}"
    );
    let cfg_no_net_path = dir.join("cfg-landlock-no-net.json");
    fs::write(
        &cfg_no_net_path,
        serde_json::to_vec_pretty(&no_net_cfg).unwrap(),
    )
    .unwrap();
    let out_no_net = Command::new(daemon_bin)
        .args(["--config", cfg_no_net_path.to_str().unwrap()])
        .env_remove("ARKHE_BROKER_KMS_URL")
        .env_remove("ARKHE_BROKER_DATABASE_URL")
        .output()
        .expect("spawn arkhe-broker-daemon (restrict_network=false)");
    assert!(!out_no_net.status.success());
    let combined_no_net = format!(
        "{}\n{}",
        String::from_utf8_lossy(&out_no_net.stdout),
        String::from_utf8_lossy(&out_no_net.stderr)
    );
    assert!(
        combined_no_net.contains("FAIL_CLOSED")
            && combined_no_net.contains("restrict_network=true"),
        "saída:\n{combined_no_net}"
    );

    // 3. Flag de ambiente permissiva (`ARKHE_SANDBOX_PERMISSIVE_FALLBACK=1`) deve abortar fail-closed.
    let mut valid_ll_cfg = base_cfg.clone();
    valid_ll_cfg.host_isolation = Some(HostIsolationPolicy::LandlockLsm(LandlockPolicy {
        min_abi_version: MIN_LANDLOCK_NET_ABI_VERSION,
        allowed_read_paths: vec![PathBuf::from("/etc")],
        allowed_rw_paths: vec![dir.clone()],
        restrict_network: true,
    }));
    let cfg_ll_path = dir.join("cfg-landlock-v4.json");
    fs::write(
        &cfg_ll_path,
        serde_json::to_vec_pretty(&valid_ll_cfg).unwrap(),
    )
    .unwrap();
    let out_env = Command::new(daemon_bin)
        .args(["--config", cfg_ll_path.to_str().unwrap()])
        .env("ARKHE_SANDBOX_PERMISSIVE_FALLBACK", "1")
        .env_remove("ARKHE_BROKER_KMS_URL")
        .env_remove("ARKHE_BROKER_DATABASE_URL")
        .output()
        .expect("spawn arkhe-broker-daemon (ARKHE_SANDBOX_PERMISSIVE_FALLBACK=1)");
    assert!(!out_env.status.success());
    let combined_env = format!(
        "{}\n{}",
        String::from_utf8_lossy(&out_env.stdout),
        String::from_utf8_lossy(&out_env.stderr)
    );
    assert!(
        combined_env.contains("FAIL_CLOSED")
            && combined_env.contains("ARKHE_SANDBOX_PERMISSIVE_FALLBACK"),
        "saída:\n{combined_env}"
    );

    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn process_once_fails_closed_when_finish_loses_fencing_lease() {
    use arkhe_broker_daemon::queue::{
        BrokerJobOutcome, JobSnapshot, ManualEscalation, UncertainJob,
    };

    /// Store wrapper que delega operações ao [`InMemoryBrokerDispatchStore`],
    /// mas simula expiração ou roubo do *lease*/*fencing token* (`owner_token`/`fence`)
    /// entre `mark_running` e `finish` fazendo `finish` retornar `Ok(false)`.
    struct LeaseStealingStore {
        inner: InMemoryBrokerDispatchStore,
        mark_running_succeeded: AtomicUsize,
        finish_rejected: AtomicUsize,
    }

    #[async_trait]
    impl BrokerDispatchStore for LeaseStealingStore {
        async fn claim(&self, lease_seconds: i32) -> Result<Option<LeasedBrokerJob>, String> {
            self.inner.claim(lease_seconds).await
        }

        async fn mark_running(&self, job: &LeasedBrokerJob) -> Result<bool, String> {
            let ok = self.inner.mark_running(job).await?;
            if ok {
                self.mark_running_succeeded.fetch_add(1, Ordering::SeqCst);
            }
            Ok(ok)
        }

        async fn finish(
            &self,
            _job: &LeasedBrokerJob,
            _outcome: BrokerJobOutcome,
        ) -> Result<bool, String> {
            self.finish_rejected.fetch_add(1, Ordering::SeqCst);
            Ok(false)
        }

        async fn mark_uncertain_recovered(
            &self,
            requested_by: &str,
            operation_id: Digest32,
            fence: i64,
            reason: &str,
        ) -> Result<bool, String> {
            self.inner
                .mark_uncertain_recovered(requested_by, operation_id, fence, reason)
                .await
        }

        async fn list_uncertain(&self) -> Result<Vec<UncertainJob>, String> {
            self.inner.list_uncertain().await
        }

        async fn reconcile_succeeded(
            &self,
            job: &UncertainJob,
            receipt: &[u8],
        ) -> Result<bool, String> {
            self.inner.reconcile_succeeded(job, receipt).await
        }

        async fn reconcile_failed(&self, job: &UncertainJob, reason: &str) -> Result<bool, String> {
            self.inner.reconcile_failed(job, reason).await
        }

        async fn escalate_manual_reconciliation(
            &self,
            job: &UncertainJob,
            reason: &str,
        ) -> Result<(), String> {
            self.inner.escalate_manual_reconciliation(job, reason).await
        }

        async fn list_manual_escalations(&self) -> Result<Vec<ManualEscalation>, String> {
            self.inner.list_manual_escalations().await
        }

        async fn snapshot(
            &self,
            requested_by: &str,
            operation_id: Digest32,
        ) -> Result<Option<JobSnapshot>, String> {
            self.inner.snapshot(requested_by, operation_id).await
        }
    }

    struct FailingExecutor;

    #[async_trait]
    impl BrokerEffectExecutor for FailingExecutor {
        async fn execute(
            &self,
            _job: &LeasedBrokerJob,
            _grants: &[MediatedGrant],
        ) -> Result<Vec<u8>, String> {
            Err("upstream timeout".into())
        }
    }

    let dir = temp_dir("finish-loses-fencing-lease");
    let uid = current_effective_uid().unwrap();
    let now = 1_700_000_000i64;
    let qual_signer = SigningKey::from_bytes(&[31u8; 32]);
    let broker_signer = SigningKey::from_bytes(&[32u8; 32]);
    let cfg = build_qualified_config(&dir, StateKind::Atomic, &qual_signer, uid, now);

    let store = Arc::new(LeaseStealingStore {
        inner: InMemoryBrokerDispatchStore::default(),
        mark_running_succeeded: AtomicUsize::new(0),
        finish_rejected: AtomicUsize::new(0),
    });
    let ks = Arc::new(
        KillSwitchController::open(&cfg.kill_switch_db_path, InitialKillSwitchMode::Open).unwrap(),
    );
    let exec = Arc::new(CountingExecutor {
        calls: AtomicUsize::new(0),
    });
    let driver = Arc::new(RecordingPreemptionDriver {
        terminated: Mutex::new(Vec::new()),
    });

    // 1. Caminho Succeeded: lease expira/é roubado entre mark_running e finish -> Err fail-closed.
    let op_ok = Digest32::blake3(b"fencing-loss", b"op-succeeded");
    store.inner.enqueue_ready(
        "tenant-prod",
        "agent-prod",
        op_ok,
        Digest32([8u8; 32]),
        Digest32([1u8; 32]),
        "publish",
        "prod-api",
        vec![Channel::Network],
        json!({"case": "succeeded"}),
        Digest32([2u8; 32]),
    );
    let daemon = BrokerDaemon::new(
        cfg.clone(),
        store.clone(),
        ks.clone(),
        exec.clone(),
        driver.clone(),
        Arc::new(InMemoryBrokerSigner::new(broker_signer.clone())),
    )
    .with_warden(Arc::new(AllowAllTestWarden));
    let err_ok = daemon
        .process_one(now)
        .await
        .expect_err("process_one deve falhar fechado quando finish retorna Ok(false) em Succeeded");
    assert!(
        err_ok.contains("lease/fencing lost") && err_ok.contains("succeeded"),
        "erro inesperado ao perder fencing em Succeeded: {err_ok}"
    );
    assert_eq!(store.mark_running_succeeded.load(Ordering::SeqCst), 1);
    assert_eq!(store.finish_rejected.load(Ordering::SeqCst), 1);

    // 2. Caminho Uncertain (erro pós-dispatch): finish retorna Ok(false) -> Err fail-closed.
    let op_uncertain = Digest32::blake3(b"fencing-loss", b"op-uncertain");
    store.inner.enqueue_ready(
        "tenant-prod",
        "agent-prod",
        op_uncertain,
        Digest32([8u8; 32]),
        Digest32([1u8; 32]),
        "publish",
        "prod-api",
        vec![Channel::Network],
        json!({"case": "uncertain"}),
        Digest32([2u8; 32]),
    );
    let failing_daemon = BrokerDaemon::new(
        cfg.clone(),
        store.clone(),
        ks.clone(),
        Arc::new(FailingExecutor),
        driver.clone(),
        Arc::new(InMemoryBrokerSigner::new(broker_signer.clone())),
    )
    .with_warden(Arc::new(AllowAllTestWarden));
    let err_uncertain = failing_daemon
        .process_one(now)
        .await
        .expect_err("process_one deve falhar fechado quando finish retorna Ok(false) em Uncertain");
    assert!(
        err_uncertain.contains("lease/fencing lost")
            && err_uncertain.contains("post_dispatch_error"),
        "erro inesperado ao perder fencing em Uncertain: {err_uncertain}"
    );
    assert_eq!(store.mark_running_succeeded.load(Ordering::SeqCst), 2);
    assert_eq!(store.finish_rejected.load(Ordering::SeqCst), 2);

    // 3. Caminho Failed (DeniedByGate): finish retorna Ok(false) -> Err fail-closed.
    let op_denied = Digest32::blake3(b"fencing-loss", b"op-denied");
    store.inner.enqueue_ready(
        "tenant-prod",
        "agent-prod",
        op_denied,
        Digest32([8u8; 32]),
        Digest32([1u8; 32]),
        "publish",
        "forbidden-scope",
        vec![Channel::Network],
        json!({"case": "denied"}),
        Digest32([2u8; 32]),
    );
    let err_denied = daemon
        .process_one(now)
        .await
        .expect_err("process_one deve falhar fechado quando finish retorna Ok(false) em Failed");
    assert!(
        err_denied.contains("lease/fencing lost") && err_denied.contains("gate_denied"),
        "erro inesperado ao perder fencing em Failed: {err_denied}"
    );
    assert_eq!(store.finish_rejected.load(Ordering::SeqCst), 3);

    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn broker_daemon_rejects_external_effect_without_verified_p8_p7_p6_envelope() {
    use arkhe_runtime_client::agi_protocol::{
        build_scoped_dispatch_envelope, AgiProtocolRejectionCode, IdentityLifecycleState,
    };

    let dir = temp_dir("agi-protocol-envelope-fail-closed");
    let uid = current_effective_uid().unwrap();
    let now = 1_700_000_000i64;
    let qual_signer = SigningKey::from_bytes(&[31u8; 32]);
    let broker_signer = SigningKey::from_bytes(&[32u8; 32]);

    let mut cfg = build_qualified_config(&dir, StateKind::Atomic, &qual_signer, uid, now);
    // Produção fail-closed: nenhum bypass de envelope permitido.
    cfg.allow_insecure_no_agi_envelope_for_tests = false;

    let store = Arc::new(InMemoryBrokerDispatchStore::default());
    let ks = Arc::new(
        KillSwitchController::open(&cfg.kill_switch_db_path, InitialKillSwitchMode::Open)
            .expect("abrir kill-switch"),
    );
    let executor = Arc::new(CountingExecutor {
        calls: AtomicUsize::new(0),
    });
    let driver = Arc::new(RecordingPreemptionDriver {
        terminated: Mutex::new(Vec::new()),
    });
    let daemon = BrokerDaemon::new(
        cfg,
        store.clone(),
        ks,
        executor.clone(),
        driver,
        Arc::new(InMemoryBrokerSigner::new(broker_signer)),
    )
    .with_warden(Arc::new(AllowAllTestWarden));

    // 1. Efeito externo SEM envelope P8->P7-HLC->P6 deve ser bloqueado fail-closed.
    let op_missing = Digest32::blake3(b"agi-env-e2e", b"missing-envelope");
    store.enqueue_ready(
        "tenant-prod",
        "agent-prod",
        op_missing,
        Digest32([8u8; 32]),
        Digest32([1u8; 32]),
        "publish",
        "prod-api",
        vec![Channel::Network],
        json!({"amount_cents": 1500}),
        Digest32([2u8; 32]),
    );
    let outcome = daemon
        .process_one(now)
        .await
        .expect("process_one deve retornar rejeição estruturada");
    match outcome {
        ProcessOutcome::RejectedByAgiProtocol { code, .. } => {
            assert_eq!(code, AgiProtocolRejectionCode::UnverifiedIdentityScope);
        }
        other => {
            panic!("esperado RejectedByAgiProtocol(UnverifiedIdentityScope), obtido: {other:?}")
        }
    }
    assert_eq!(
        executor.calls.load(Ordering::SeqCst),
        0,
        "efeito externo jamais pode executar sem envelope verificado"
    );

    // 2. Envelope com P8 fora de VERIFIED_IN_SCOPE deve ser rejeitado com UNVERIFIED_IDENTITY_SCOPE.
    let now_ms = (now as u64) * 1_000;
    let mut unverified_env = build_scoped_dispatch_envelope(
        "agent-prod",
        "auth-dec-001",
        "prod-api",
        "publish",
        "tenant-prod",
        now_ms,
        1,
        3,
    );
    unverified_env.identity_binding.binding_lifecycle_state = IdentityLifecycleState::Authenticated;
    let op_unverified = Digest32::blake3(b"agi-env-e2e", b"unverified-p8");
    store.enqueue_ready(
        "tenant-prod",
        "agent-prod",
        op_unverified,
        Digest32([8u8; 32]),
        Digest32([1u8; 32]),
        "publish",
        "prod-api",
        vec![Channel::Network],
        json!({
            "amount_cents": 1500,
            "agi_protocol_envelope": unverified_env,
        }),
        Digest32([2u8; 32]),
    );
    let outcome = daemon
        .process_one(now)
        .await
        .expect("process_one deve rejeitar P8 não verificado");
    match outcome {
        ProcessOutcome::RejectedByAgiProtocol { code, .. } => {
            assert_eq!(code, AgiProtocolRejectionCode::UnverifiedIdentityScope);
        }
        other => panic!("esperado UNVERIFIED_IDENTITY_SCOPE, obtido: {other:?}"),
    }
    assert_eq!(executor.calls.load(Ordering::SeqCst), 0);

    // 2b. Envelope válido mas com canonical_agent_id != job.requested_by deve ser rejeitado com UNVERIFIED_IDENTITY_SCOPE.
    let wrong_actor_env = build_scoped_dispatch_envelope(
        "impostor-agent",
        "auth-dec-wrong-actor",
        "prod-api",
        "publish",
        "tenant-prod",
        now_ms,
        1,
        3,
    );
    let op_wrong_actor = Digest32::blake3(b"agi-env-e2e", b"wrong-actor");
    store.enqueue_ready(
        "tenant-prod",
        "agent-prod",
        op_wrong_actor,
        Digest32([8u8; 32]),
        Digest32([1u8; 32]),
        "publish",
        "prod-api",
        vec![Channel::Network],
        json!({
            "amount_cents": 1500,
            "agi_protocol_envelope": wrong_actor_env,
        }),
        Digest32([2u8; 32]),
    );
    let outcome = daemon
        .process_one(now)
        .await
        .expect("process_one deve rejeitar ator divergente");
    match outcome {
        ProcessOutcome::RejectedByAgiProtocol { code, .. } => {
            assert_eq!(code, AgiProtocolRejectionCode::UnverifiedIdentityScope);
        }
        other => {
            panic!("esperado UNVERIFIED_IDENTITY_SCOPE para ator divergente, obtido: {other:?}")
        }
    }
    assert_eq!(executor.calls.load(Ordering::SeqCst), 0);

    // 3. Envelope canônico válido (P8 VERIFIED_IN_SCOPE + P7 HLC monotônico + P6 generation_epoch=3)
    //    deve ser aceito e executado exatamente uma vez.
    let valid_env = build_scoped_dispatch_envelope(
        "agent-prod",
        "auth-dec-002",
        "prod-api",
        "publish",
        "tenant-prod",
        now_ms,
        2,
        3,
    );
    let op_valid = Digest32::blake3(b"agi-env-e2e", b"valid-envelope");
    store.enqueue_ready(
        "tenant-prod",
        "agent-prod",
        op_valid,
        Digest32([8u8; 32]),
        Digest32([1u8; 32]),
        "publish",
        "prod-api",
        vec![Channel::Network],
        json!({
            "amount_cents": 1500,
            "agi_protocol_envelope": valid_env,
        }),
        Digest32([2u8; 32]),
    );
    let outcome = daemon
        .process_one(now)
        .await
        .expect("envelope válido deve executar com sucesso");
    assert!(
        matches!(outcome, ProcessOutcome::Succeeded { .. }),
        "esperado Succeeded para envelope válido, obtido: {outcome:?}"
    );
    assert_eq!(executor.calls.load(Ordering::SeqCst), 1);

    // 4. Envelope com HLC regressivo deve ser rejeitado com CAUSAL_FRONTIER_BROKEN.
    let regressive_hlc_env = build_scoped_dispatch_envelope(
        "agent-prod",
        "auth-dec-003",
        "prod-api",
        "publish",
        "tenant-prod",
        now_ms,
        1,
        3,
    );
    let op_regressive = Digest32::blake3(b"agi-env-e2e", b"regressive-hlc");
    store.enqueue_ready(
        "tenant-prod",
        "agent-prod",
        op_regressive,
        Digest32([8u8; 32]),
        Digest32([1u8; 32]),
        "publish",
        "prod-api",
        vec![Channel::Network],
        json!({
            "amount_cents": 1500,
            "agi_protocol_envelope": regressive_hlc_env,
        }),
        Digest32([2u8; 32]),
    );
    let outcome = daemon
        .process_one(now)
        .await
        .expect("HLC regressivo deve falhar fechado");
    match outcome {
        ProcessOutcome::RejectedByAgiProtocol { code, .. } => {
            assert_eq!(code, AgiProtocolRejectionCode::CausalFrontierBroken);
        }
        other => panic!("esperado CAUSAL_FRONTIER_BROKEN, obtido: {other:?}"),
    }
    assert_eq!(executor.calls.load(Ordering::SeqCst), 1);

    // 5. Envelope com generation_epoch antigo (2 < 3) deve ser rejeitado com INTENT_FENCE_STALE.
    let stale_gen_env = build_scoped_dispatch_envelope(
        "agent-prod",
        "auth-dec-004",
        "prod-api",
        "publish",
        "tenant-prod",
        now_ms,
        5,
        2,
    );
    let op_stale = Digest32::blake3(b"agi-env-e2e", b"stale-generation");
    store.enqueue_ready(
        "tenant-prod",
        "agent-prod",
        op_stale,
        Digest32([8u8; 32]),
        Digest32([1u8; 32]),
        "publish",
        "prod-api",
        vec![Channel::Network],
        json!({
            "amount_cents": 1500,
            "agi_protocol_envelope": stale_gen_env,
        }),
        Digest32([2u8; 32]),
    );
    let outcome = daemon
        .process_one(now)
        .await
        .expect("generation_epoch obsoleto deve falhar fechado");
    match outcome {
        ProcessOutcome::RejectedByAgiProtocol { code, .. } => {
            assert_eq!(code, AgiProtocolRejectionCode::IntentFenceStale);
        }
        other => panic!("esperado INTENT_FENCE_STALE, obtido: {other:?}"),
    }
    assert_eq!(
        executor.calls.load(Ordering::SeqCst),
        1,
        "nenhum efeito externo adicional pode executar após rejeições P8/P7/P6"
    );

    let _ = fs::remove_dir_all(&dir);
}
