//! Testes de integração end-to-end do gateway federado de E-stop (`arkhe-safety-gateway`).
//!
//! Cobre:
//! 1. Fluxo nominal `arkhe-jules` -> `arkhe-safety-gateway` -> `arkhe-safety-daemon` + `SafetyPlaneSidecar`.
//! 2. E-stop no `arkhe-safety-daemon` bloqueia `arkhe-jules` com `SafetyRejectionReceipt` assinado
//!    sem encaminhar ao sidecar e bloqueia `arkhe` (endpoint admin `SO_PEERCRED`).
//! 3. Encerramento abrupto do `SafetyPlaneSidecar` ou do próprio `arkhe-safety-gateway` falha fechado.
//! 4. Relayer embutido sincroniza `xclock-heartbeat-supervisor` -> `SafetyPlane.sol` -> `arkhe-safety-daemon`
//!    e aciona `trigger_e_stop` ao expirar TTL ou disparar disjuntor on-chain, bloqueando `arkhe-kernel`,
//!    `arkhe-jules` e `arkhe`.
//! 5. Endpoint Unix autenticado (`SO_PEERCRED`) rejeita UIDs não autorizados e propaga `trigger_e_stop`.

use arkhe_kernel::{
    kill_switch_model::EStopState,
    safety_client::{SafetyPlaneClient, UnixSocketSafetyPlaneClient},
};
use arkhe_safety_daemon::{
    active_stop::ActiveStopConfig,
    ipc::{serve_unix_socket, SafetyPlaneConfig, SafetyPlaneEngine},
    watchdog::{MockMonotonicClock, WatchdogThresholds},
};
use arkhe_safety_gateway::{
    admin_socket::{
        send_admin_command, serve_admin_socket, AdminEndpoint, GatewayAdminCommand,
        DEFAULT_ADMIN_DRAIN_TIMEOUT, DEFAULT_ADMIN_READ_TIMEOUT,
    },
    daemon_client::SafetyDaemonClient,
    jules_bridge::{serve_jules_bridge, JulesBridge, DEFAULT_BRIDGE_DRAIN_TIMEOUT},
    jules_wire::{
        read_frame, write_frame, ContentHash, Did, JulesWorkIntent, RequestIdentity,
        SafetyClearance, SidecarEvalRequest, SidecarEvalResponse, Timestamp, WorkIntentType,
        MAX_IPC_FRAME_BYTES,
    },
    relayer::{
        derive_evm_proof_hash, encode_approve_recovery_action_calldata,
        encode_disarm_circuit_breaker_calldata, encode_place_proposal_hold_calldata,
        encode_release_proposal_hold_calldata, DistributorError, EvmJsonRpcSafetyPlaneClient,
        EvmSafetyPlaneState, HeartbeatRelayer, OnChainEnvelopeRecoveryProof, RelayerConfig,
        RelayerTickOutcome, SafetyPlaneEvmClient, XClockHeartbeatState, XClockObserver,
    },
};
use async_trait::async_trait;
use ed25519_dalek::{Signer, SigningKey};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{
    atomic::{AtomicUsize, Ordering},
    Arc, Mutex,
};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::net::{UnixListener, UnixStream};

fn unique_dir(label: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "arkhe-gateway-test-{label}-{}-{nanos}",
        std::process::id()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn current_uid() -> u32 {
    unsafe { libc::geteuid() }
}

fn sample_jules_request(prompt: &str) -> SidecarEvalRequest {
    SidecarEvalRequest {
        intent: JulesWorkIntent {
            requested_by: Did("did:arkhe:jules-agent".into()),
            intent_type: WorkIntentType::RunJulesSession,
            target: ContentHash::hash(b"rafael-arkhe/quadratic-agi"),
            parameters: prompt.as_bytes().to_vec(),
            context: vec![],
            request_identity: RequestIdentity(ContentHash::hash(prompt.as_bytes())),
            created_at: Timestamp::now(),
        },
        policy_digest: ContentHash::hash(b"policy-v1"),
    }
}

async fn send_jules_frame_request(
    socket_path: &Path,
    req: &SidecarEvalRequest,
) -> Result<SidecarEvalResponse, String> {
    let mut stream = UnixStream::connect(socket_path)
        .await
        .map_err(|e| format!("connect failed: {e}"))?;
    let encoded = serde_json::to_vec(req).map_err(|e| e.to_string())?;
    write_frame(
        &mut stream,
        &encoded,
        MAX_IPC_FRAME_BYTES,
        Duration::from_secs(2),
    )
    .await
    .map_err(|e| e.to_string())?;
    let raw = read_frame(&mut stream, MAX_IPC_FRAME_BYTES, Duration::from_secs(2))
        .await
        .map_err(|e| e.to_string())?;
    serde_json::from_slice(&raw).map_err(|e| e.to_string())
}

async fn spawn_mock_jules_sidecar(
    socket_path: &Path,
    sidecar_key: SigningKey,
) -> (Arc<AtomicUsize>, tokio::task::JoinHandle<()>) {
    let _ = std::fs::remove_file(socket_path);
    let listener = UnixListener::bind(socket_path).expect("bind mock sidecar");
    let calls = Arc::new(AtomicUsize::new(0));
    let calls_bg = Arc::clone(&calls);

    let handle = tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            let calls_conn = Arc::clone(&calls_bg);
            let key = sidecar_key.clone();
            tokio::spawn(async move {
                let Ok(raw) =
                    read_frame(&mut stream, MAX_IPC_FRAME_BYTES, Duration::from_secs(2)).await
                else {
                    return;
                };
                let Ok(req) = serde_json::from_slice::<SidecarEvalRequest>(&raw) else {
                    return;
                };
                calls_conn.fetch_add(1, Ordering::SeqCst);
                let now = Timestamp::now();
                let sig = key
                    .sign(req.intent.operation_id().as_bytes())
                    .to_bytes()
                    .to_vec();
                let resp = SidecarEvalResponse::Cleared(SafetyClearance {
                    operation_id: req.intent.operation_id(),
                    parameters_digest: req.intent.parameters_digest(),
                    policy_digest: req.policy_digest,
                    model_weights_hash: ContentHash::hash(b"pinned-model-v1"),
                    issued_at: now,
                    expires_at: Timestamp(now.0 + 60),
                    signer_key_id: "sidecar-1".into(),
                    signature: sig,
                });
                let encoded = serde_json::to_vec(&resp).unwrap();
                let _ = write_frame(
                    &mut stream,
                    &encoded,
                    MAX_IPC_FRAME_BYTES,
                    Duration::from_secs(2),
                )
                .await;
            });
        }
    });

    (calls, handle)
}

struct MockXClockSupervisor {
    state: Mutex<Result<XClockHeartbeatState, String>>,
}

#[async_trait]
impl XClockObserver for MockXClockSupervisor {
    async fn fetch_heartbeat_state(&self) -> Result<XClockHeartbeatState, DistributorError> {
        self.state
            .lock()
            .unwrap()
            .clone()
            .map_err(DistributorError::XClock)
    }
}

struct MockSafetyPlaneOnChain {
    status: Mutex<EvmSafetyPlaneState>,
    recorded: Mutex<Vec<(u64, u64, [u8; 32])>>,
}

#[async_trait]
impl SafetyPlaneEvmClient for MockSafetyPlaneOnChain {
    async fn fetch_safety_state(&self) -> Result<EvmSafetyPlaneState, DistributorError> {
        Ok(self.status.lock().unwrap().clone())
    }

    async fn record_heartbeat(
        &self,
        juno_height: u64,
        juno_timestamp: u64,
        proof_hash: [u8; 32],
    ) -> Result<String, DistributorError> {
        self.recorded
            .lock()
            .unwrap()
            .push((juno_height, juno_timestamp, proof_hash));
        let mut st = self.status.lock().unwrap();
        st.last_heartbeat_block_height = juno_height;
        st.is_heartbeat_fresh = true;
        Ok(format!("0xtx-{juno_height}"))
    }

    async fn place_proposal_hold(
        &self,
        _proposal_hash: [u8; 32],
        _reason_code: [u8; 32],
    ) -> Result<String, DistributorError> {
        Ok("0xtx-hold".into())
    }

    async fn approve_recovery_action(
        &self,
        _action_hash: [u8; 32],
    ) -> Result<String, DistributorError> {
        Ok("0xtx-approve".into())
    }

    async fn release_proposal_hold(
        &self,
        _proposal_hash: [u8; 32],
        _proof: &OnChainEnvelopeRecoveryProof,
    ) -> Result<String, DistributorError> {
        Ok("0xtx-release".into())
    }

    async fn disarm_circuit_breaker(
        &self,
        _proof: &OnChainEnvelopeRecoveryProof,
    ) -> Result<String, DistributorError> {
        Ok("0xtx-disarm".into())
    }
}

#[tokio::test]
async fn federated_gateway_enforces_nominal_estop_and_fail_closed_crash_behavior() {
    let dir = unique_dir("bridge");
    let daemon_sock = dir.join("daemon.sock");
    let sidecar_sock = dir.join("sidecar.sock");
    let gateway_sock = dir.join("gateway.sock");
    let admin_sock = dir.join("admin.sock");

    let uid = current_uid();
    let clock = Arc::new(MockMonotonicClock::new(1_000_000_000));
    let daemon_key = SigningKey::from_bytes(&[0x61u8; 32]);
    let (daemon_journal, _daemon_writer) = arkhe_safety_daemon::audit::AuditJournalHandle::spawn(
        dir.join("daemon-audit.ndjson"),
        daemon_key.clone(),
        arkhe_safety_daemon::audit::DEFAULT_AUDIT_QUEUE_CAPACITY,
    )
    .unwrap();
    let engine = Arc::new(
        SafetyPlaneEngine::new(
            SafetyPlaneConfig {
                arkhe_uids: vec![uid],
                operator_uids: vec![uid],
                limits: HashMap::new(),
                initial_joints: vec![],
                verifying_key: None,
                watchdog_thresholds: WatchdogThresholds::default(),
                active_stop_config: ActiveStopConfig::default(),
                pinned_cpu: None,
                capabilities: vec![],
            },
            clock.clone(),
            daemon_key,
            daemon_journal,
        )
        .unwrap(),
    );
    let daemon_handle = serve_unix_socket(&daemon_sock, engine.clone())
        .await
        .unwrap();

    let sidecar_key = SigningKey::from_bytes(&[0x11u8; 32]);
    let (sidecar_calls, sidecar_handle) =
        spawn_mock_jules_sidecar(&sidecar_sock, sidecar_key).await;

    let gateway_key = SigningKey::from_bytes(&[0x22u8; 32]);
    let gateway_vk = gateway_key.verifying_key();
    let daemon_client = SafetyDaemonClient::new(&daemon_sock, Duration::from_millis(300));
    let bridge = Arc::new(JulesBridge::new(
        daemon_client.clone(),
        &sidecar_sock,
        Duration::from_millis(300),
        gateway_key,
        "gateway-1",
        ContentHash::hash(b"gateway-model"),
    ));
    let (_shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
    let gateway_handle = serve_jules_bridge(
        &gateway_sock,
        bridge,
        vec![uid],
        arkhe_safety_transport::DEFAULT_UDS_MAX_CONCURRENT_CLIENTS,
        shutdown_rx.clone(),
        DEFAULT_BRIDGE_DRAIN_TIMEOUT,
    )
    .await
    .unwrap();

    let admin_ep = Arc::new(AdminEndpoint::new(daemon_client.clone(), vec![uid]));
    let admin_handle = serve_admin_socket(
        &admin_sock,
        admin_ep.clone(),
        vec![uid],
        arkhe_safety_transport::DEFAULT_UDS_MAX_CONCURRENT_CLIENTS,
        shutdown_rx,
        DEFAULT_ADMIN_READ_TIMEOUT,
        DEFAULT_ADMIN_DRAIN_TIMEOUT,
    )
    .await
    .unwrap();

    // 1. Nominal: daemon nominal + sidecar aprova -> Cleared.
    let req = sample_jules_request("fix bug in parser");
    let resp = send_jules_frame_request(&gateway_sock, &req)
        .await
        .expect("nominal gateway response");
    assert!(
        matches!(resp, SidecarEvalResponse::Cleared(_)),
        "expected Cleared when nominal, got {resp:?}"
    );
    assert_eq!(sidecar_calls.load(Ordering::SeqCst), 1);

    // Admin status nominal.
    let admin_status = send_admin_command(&admin_sock, &GatewayAdminCommand::Status)
        .await
        .unwrap();
    assert!(admin_status.ok);
    assert!(!admin_status.estop_active);
    assert_eq!(admin_status.safety_state, EStopState::Nominal);

    // UID não autorizado deve ser rejeitado no endpoint admin.
    let unauth_resp = admin_ep
        .handle_command(uid.saturating_add(999), GatewayAdminCommand::Status)
        .await;
    assert!(!unauth_resp.ok);
    assert!(unauth_resp.estop_active);
    assert_eq!(unauth_resp.code, "REJECTED_AUTHORITY_VIOLATION");

    // 2. Queda abrupta do SafetyPlaneSidecar com daemon nominal -> gateway falha fechado
    //    com SafetyRejectionReceipt assinado!
    sidecar_handle.abort();
    let _ = std::fs::remove_file(&sidecar_sock);

    let sidecar_down_resp = send_jules_frame_request(&gateway_sock, &req)
        .await
        .expect("gateway must fail-closed with signed rejection when sidecar dies");
    match sidecar_down_resp {
        SidecarEvalResponse::Rejected(receipt) => {
            receipt
                .verify(&gateway_vk)
                .expect("SafetyRejectionReceipt signature must verify on sidecar crash");
            assert!(receipt.reason.contains("safety_sidecar_unavailable"));
        }
        other => panic!("expected signed Rejection on sidecar crash, got {other:?}"),
    }

    // 3. Acionar E-stop via endpoint admin (como arkhe Python) -> bloqueia Jules com
    //    SafetyRejectionReceipt assinado SEM tentar encaminhar ao sidecar.
    let estop_resp = send_admin_command(
        &admin_sock,
        &GatewayAdminCommand::TriggerEStop {
            reason: "python_kill_switch_triggered".into(),
        },
    )
    .await
    .unwrap();
    assert!(estop_resp.estop_active);
    assert_ne!(estop_resp.safety_state, EStopState::Nominal);

    let rejected = send_jules_frame_request(&gateway_sock, &req)
        .await
        .expect("gateway must return signed rejection receipt during E-stop");
    match rejected {
        SidecarEvalResponse::Rejected(receipt) => {
            receipt
                .verify(&gateway_vk)
                .expect("SafetyRejectionReceipt signature must verify");
            assert!(receipt.reason.contains("federated_estop_veto"));
        }
        other => panic!("expected signed Rejection during E-stop, got {other:?}"),
    }
    // Sidecar NÃO deve ter sido invocado após o primeiro request nominal!
    assert_eq!(sidecar_calls.load(Ordering::SeqCst), 1);

    // 4. Encerramento abrupto do próprio gateway -> cliente falha fechado.
    gateway_handle.abort();
    let _ = std::fs::remove_file(&gateway_sock);
    assert!(
        send_jules_frame_request(&gateway_sock, &req).await.is_err(),
        "client must fail-closed when gateway terminates abruptly"
    );

    admin_handle.abort();
    daemon_handle.abort();
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn relayer_syncs_heartbeat_and_triggers_global_estop_on_ttl_expiry() {
    let dir = unique_dir("relayer");
    let daemon_sock = dir.join("daemon.sock");
    let sidecar_sock = dir.join("sidecar.sock");
    let gateway_sock = dir.join("gateway.sock");
    let admin_sock = dir.join("admin.sock");

    let uid = current_uid();
    let clock = Arc::new(MockMonotonicClock::new(10_000_000_000));
    let daemon_key = SigningKey::from_bytes(&[0x62u8; 32]);
    let daemon_vk = daemon_key.verifying_key();
    let (daemon_journal, _daemon_writer) = arkhe_safety_daemon::audit::AuditJournalHandle::spawn(
        dir.join("daemon-relayer-audit.ndjson"),
        daemon_key.clone(),
        arkhe_safety_daemon::audit::DEFAULT_AUDIT_QUEUE_CAPACITY,
    )
    .unwrap();
    let engine = Arc::new(
        SafetyPlaneEngine::new(
            SafetyPlaneConfig {
                arkhe_uids: vec![uid],
                operator_uids: vec![uid],
                limits: HashMap::new(),
                initial_joints: vec![],
                verifying_key: None,
                watchdog_thresholds: WatchdogThresholds::default(),
                active_stop_config: ActiveStopConfig::default(),
                pinned_cpu: None,
                capabilities: vec![],
            },
            clock.clone(),
            daemon_key,
            daemon_journal,
        )
        .unwrap(),
    );
    let daemon_handle = serve_unix_socket(&daemon_sock, engine.clone())
        .await
        .unwrap();

    let sidecar_key = SigningKey::from_bytes(&[0x33u8; 32]);
    let (_calls, sidecar_handle) = spawn_mock_jules_sidecar(&sidecar_sock, sidecar_key).await;

    let daemon_client = SafetyDaemonClient::new(&daemon_sock, Duration::from_millis(300));
    let gateway_key = SigningKey::from_bytes(&[0x44u8; 32]);
    let gateway_vk = gateway_key.verifying_key();
    let bridge = Arc::new(JulesBridge::new(
        daemon_client.clone(),
        &sidecar_sock,
        Duration::from_millis(300),
        gateway_key,
        "gateway-relayer",
        ContentHash::hash(b"gateway-model"),
    ));
    let (_shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
    let gateway_handle = serve_jules_bridge(
        &gateway_sock,
        bridge,
        vec![uid],
        arkhe_safety_transport::DEFAULT_UDS_MAX_CONCURRENT_CLIENTS,
        shutdown_rx.clone(),
        DEFAULT_BRIDGE_DRAIN_TIMEOUT,
    )
    .await
    .unwrap();
    let admin_ep = Arc::new(AdminEndpoint::new(daemon_client.clone(), vec![uid]));
    let admin_handle = serve_admin_socket(
        &admin_sock,
        admin_ep,
        vec![uid],
        arkhe_safety_transport::DEFAULT_UDS_MAX_CONCURRENT_CLIENTS,
        shutdown_rx,
        DEFAULT_ADMIN_READ_TIMEOUT,
        DEFAULT_ADMIN_DRAIN_TIMEOUT,
    )
    .await
    .unwrap();

    let supervisor = Arc::new(MockXClockSupervisor {
        state: Mutex::new(Ok(XClockHeartbeatState {
            tick_count: 1,
            last_block_height: 100,
            last_block_time: 1_700_000_000,
            last_hash: "block-hash-100".into(),
            unjail_count: 0,
            last_unjail_height: 0,
            last_unjail_time: 0,
        })),
    });
    let onchain = Arc::new(MockSafetyPlaneOnChain {
        status: Mutex::new(EvmSafetyPlaneState {
            circuit_breaker_tripped: false,
            safety_veto_active: false,
            heartbeat_enforced: true,
            heartbeat_ttl_seconds: 30,
            last_heartbeat_block_height: 99,
            is_heartbeat_fresh: true,
        }),
        recorded: Mutex::new(Vec::new()),
    });

    let relayer = HeartbeatRelayer::new(
        supervisor.clone(),
        onchain.clone(),
        daemon_client.clone(),
        RelayerConfig {
            heartbeat_ttl_secs: 30,
            poll_interval: Duration::from_secs(5),
        },
    );

    // 1. Ciclo nominal: lê xclock-heartbeat-supervisor, chama recordHeartbeat em SafetyPlane.sol,
    //    sincroniza TTL com arkhe-safety-daemon usando proof_hash SHA-256 canônico.
    let outcome = relayer.sync_once_at(1_700_000_005).await;
    assert!(matches!(
        outcome,
        RelayerTickOutcome::Synced {
            juno_height: 100,
            ..
        }
    ));
    let expected_proof = derive_evm_proof_hash(100, 1_700_000_000, "block-hash-100");
    {
        let recorded = onchain.recorded.lock().unwrap();
        assert_eq!(recorded.len(), 1);
        assert_eq!(recorded[0], (100, 1_700_000_000, expected_proof));
    }

    let kernel_client =
        UnixSocketSafetyPlaneClient::new(daemon_sock.clone(), Duration::from_millis(300))
            .with_verifying_key(daemon_vk);
    let kernel_status = kernel_client.fetch_status().await.unwrap();
    assert!(kernel_status.is_nominal_for_actuation());
    assert!(kernel_status.external_heartbeat_fresh);

    // 2. Expiração de TTL (passam 40s > TTL de 30s) -> relayer dispara trigger_e_stop global!
    let expired = relayer.sync_once_at(1_700_000_040).await;
    assert!(matches!(expired, RelayerTickOutcome::EStopTriggered { .. }));

    // Bloqueia arkhe-kernel:
    let kernel_status_after = kernel_client.fetch_status().await.unwrap();
    assert!(!kernel_status_after.is_nominal_for_actuation());
    assert!(kernel_client
        .pre_dispatch("digest-1", "publish", "agent-1")
        .await
        .is_err());

    // Bloqueia arkhe-jules com SafetyRejectionReceipt assinado:
    let req = sample_jules_request("deploy");
    let jules_after = send_jules_frame_request(&gateway_sock, &req).await.unwrap();
    match jules_after {
        SidecarEvalResponse::Rejected(r) => r.verify(&gateway_vk).unwrap(),
        other => panic!("expected Rejected after TTL expiry, got {other:?}"),
    }

    // Bloqueia arkhe Python via endpoint admin:
    let admin_after = send_admin_command(&admin_sock, &GatewayAdminCommand::Status)
        .await
        .unwrap();
    assert!(admin_after.estop_active);
    assert!(!admin_after.ok);

    gateway_handle.abort();
    admin_handle.abort();
    sidecar_handle.abort();
    daemon_handle.abort();
    let _ = std::fs::remove_dir_all(&dir);
}

fn parse_labeled_prometheus_counter_gateway(
    rendered: &str,
    metric_name: &str,
    label_key: &str,
    label_val: &str,
) -> u64 {
    let prefix = format!("{metric_name}{{{label_key}=\"{label_val}\"}} ");
    rendered
        .lines()
        .find_map(|line| {
            line.strip_prefix(&prefix)
                .and_then(|val| val.trim().parse::<u64>().ok())
        })
        .unwrap_or(0)
}

fn parse_unlabeled_prometheus_counter_gateway(rendered: &str, metric_name: &str) -> u64 {
    let prefix = format!("{metric_name} ");
    rendered
        .lines()
        .find_map(|line| {
            line.strip_prefix(&prefix)
                .and_then(|val| val.trim().parse::<u64>().ok())
        })
        .unwrap_or(0)
}

#[tokio::test]
async fn relayer_distinguishes_estop_latched_degraded_from_ipc_transport_failure() {
    use arkhe_safety_daemon::hardware::EtherCatHardwareEStopAdapter;
    use std::sync::atomic::AtomicBool;

    let _ = arkhe_observability::prometheus_handle();

    let dir = unique_dir("relayer-degraded");
    let daemon_sock = dir.join("daemon.sock");
    let uid = current_uid();

    // Relógio em 10s (10_000_000 us) com driver FSoE simulado fixado em 0 us força amostra stale
    // (`FAIL_CLOSED_ACTIVE_STOP_STALE_SAMPLE`), onde o daemon retorna `ok = false` mas trava
    // `safety_state != Nominal` localmente.
    let clock = Arc::new(MockMonotonicClock::new(10_000_000_000));
    let daemon_key = SigningKey::from_bytes(&[0x63u8; 32]);
    let (daemon_journal, _daemon_writer) = arkhe_safety_daemon::audit::AuditJournalHandle::spawn(
        dir.join("daemon-degraded-audit.ndjson"),
        daemon_key.clone(),
        arkhe_safety_daemon::audit::DEFAULT_AUDIT_QUEUE_CAPACITY,
    )
    .unwrap();
    let engine = Arc::new(
        SafetyPlaneEngine::new(
            SafetyPlaneConfig {
                arkhe_uids: vec![uid],
                operator_uids: vec![uid],
                limits: HashMap::new(),
                initial_joints: vec![],
                verifying_key: None,
                watchdog_thresholds: WatchdogThresholds::default(),
                active_stop_config: ActiveStopConfig::default(),
                pinned_cpu: None,
                capabilities: vec![],
            },
            clock,
            daemon_key,
            daemon_journal,
        )
        .unwrap()
        .with_hardware_driver(Arc::new(EtherCatHardwareEStopAdapter::new_at_us(0))),
    );
    let daemon_handle = serve_unix_socket(&daemon_sock, engine).await.unwrap();

    let supervisor = Arc::new(MockXClockSupervisor {
        state: Mutex::new(Ok(XClockHeartbeatState {
            tick_count: 1,
            last_block_height: 100,
            last_block_time: 1_700_000_000,
            last_hash: "block-hash-100".into(),
            unjail_count: 0,
            last_unjail_height: 0,
            last_unjail_time: 0,
        })),
    });
    let onchain = Arc::new(MockSafetyPlaneOnChain {
        status: Mutex::new(EvmSafetyPlaneState {
            circuit_breaker_tripped: false,
            safety_veto_active: false,
            heartbeat_enforced: true,
            heartbeat_ttl_seconds: 30,
            last_heartbeat_block_height: 99,
            is_heartbeat_fresh: true,
        }),
        recorded: Mutex::new(Vec::new()),
    });

    let ready_degraded = Arc::new(AtomicBool::new(true));
    let relayer_degraded = HeartbeatRelayer::new(
        supervisor.clone(),
        onchain.clone(),
        SafetyDaemonClient::new(&daemon_sock, Duration::from_millis(300)),
        RelayerConfig {
            heartbeat_ttl_secs: 30,
            poll_interval: Duration::from_secs(5),
        },
    )
    .with_readiness_flag(Arc::clone(&ready_degraded));

    let metrics_before = arkhe_observability::render_metrics();
    let daemon_rejected_before = parse_labeled_prometheus_counter_gateway(
        &metrics_before,
        "arkhe_safety_gateway_relayer_estop_ipc_errors_total",
        "kind",
        "daemon_rejected",
    );
    let legacy_ipc_errors_before = parse_unlabeled_prometheus_counter_gateway(
        &metrics_before,
        "arkhe_safety_relayer_estop_ipc_errors_total",
    );
    let degraded_ticks_before = parse_labeled_prometheus_counter_gateway(
        &metrics_before,
        "arkhe_safety_relayer_ticks_total",
        "outcome",
        "estop_latched_degraded",
    );

    // 1. Daemon acessível, porém resposta de trigger_e_stop retorna ok=false com safety_state != Nominal.
    let outcome_degraded = relayer_degraded.sync_once_at(1_700_000_040).await;
    match outcome_degraded {
        RelayerTickOutcome::EStopLatchedDegraded {
            reason,
            safety_state,
            code,
        } => {
            assert!(
                reason.contains("xclock_heartbeat_ttl_expired"),
                "motivo inesperado: {reason}"
            );
            assert_ne!(
                safety_state,
                EStopState::Nominal,
                "safety_state deve permanecer travado fora de Nominal"
            );
            assert_eq!(code, "ACTIVE_STOP_SAFETY_LAYER_REJECTED");
        }
        other => panic!("esperava RelayerTickOutcome::EStopLatchedDegraded, obteve {other:?}"),
    }
    assert!(
        !relayer_degraded.is_ready(),
        "readiness do relayer deve degradar para false em EStopLatchedDegraded"
    );
    assert!(
        !ready_degraded.load(Ordering::SeqCst),
        "flag compartilhada de readiness deve ficar false em EStopLatchedDegraded"
    );
    assert_eq!(relayer_degraded.estop_ipc_error_count(), 1);

    let metrics_after_degraded = arkhe_observability::render_metrics();
    let daemon_rejected_after = parse_labeled_prometheus_counter_gateway(
        &metrics_after_degraded,
        "arkhe_safety_gateway_relayer_estop_ipc_errors_total",
        "kind",
        "daemon_rejected",
    );
    let legacy_ipc_errors_after = parse_unlabeled_prometheus_counter_gateway(
        &metrics_after_degraded,
        "arkhe_safety_relayer_estop_ipc_errors_total",
    );
    let degraded_ticks_after = parse_labeled_prometheus_counter_gateway(
        &metrics_after_degraded,
        "arkhe_safety_relayer_ticks_total",
        "outcome",
        "estop_latched_degraded",
    );
    assert!(
        daemon_rejected_after > daemon_rejected_before,
        "arkhe_safety_gateway_relayer_estop_ipc_errors_total{{kind=\"daemon_rejected\"}} deve incrementar (antes={daemon_rejected_before}, depois={daemon_rejected_after})"
    );
    assert!(
        legacy_ipc_errors_after > legacy_ipc_errors_before,
        "arkhe_safety_relayer_estop_ipc_errors_total deve incrementar (antes={legacy_ipc_errors_before}, depois={legacy_ipc_errors_after})"
    );
    assert!(
        degraded_ticks_after > degraded_ticks_before,
        "arkhe_safety_relayer_ticks_total{{outcome=\"estop_latched_degraded\"}} deve incrementar (antes={degraded_ticks_before}, depois={degraded_ticks_after})"
    );

    // 2. Falha de transporte IPC (socket inalcançável, estado do daemon desconhecido) -> EStopFailed.
    let missing_sock = dir.join("missing-daemon.sock");
    let ready_transport = Arc::new(AtomicBool::new(true));
    let relayer_transport = HeartbeatRelayer::new(
        supervisor,
        onchain,
        SafetyDaemonClient::new(&missing_sock, Duration::from_millis(100)),
        RelayerConfig {
            heartbeat_ttl_secs: 30,
            poll_interval: Duration::from_secs(5),
        },
    )
    .with_readiness_flag(Arc::clone(&ready_transport));

    let transport_before = parse_labeled_prometheus_counter_gateway(
        &metrics_after_degraded,
        "arkhe_safety_gateway_relayer_estop_ipc_errors_total",
        "kind",
        "transport_error",
    );

    let outcome_transport = relayer_transport.sync_once_at(1_700_000_040).await;
    match outcome_transport {
        RelayerTickOutcome::EStopFailed { reason, ipc_error } => {
            assert!(
                reason.contains("xclock_heartbeat_ttl_expired"),
                "motivo inesperado: {reason}"
            );
            assert!(
                !ipc_error.is_empty(),
                "ipc_error deve descrever a falha de transporte"
            );
        }
        other => panic!("esperava RelayerTickOutcome::EStopFailed, obteve {other:?}"),
    }
    assert!(!relayer_transport.is_ready());
    assert!(!ready_transport.load(Ordering::SeqCst));

    let metrics_after_transport = arkhe_observability::render_metrics();
    let transport_after = parse_labeled_prometheus_counter_gateway(
        &metrics_after_transport,
        "arkhe_safety_gateway_relayer_estop_ipc_errors_total",
        "kind",
        "transport_error",
    );
    assert!(
        transport_after > transport_before,
        "arkhe_safety_gateway_relayer_estop_ipc_errors_total{{kind=\"transport_error\"}} deve incrementar (antes={transport_before}, depois={transport_after})"
    );

    daemon_handle.abort();
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn relayer_reports_estop_failed_on_stale_fsoe_sample_toctou() {
    use std::sync::atomic::{AtomicBool, Ordering};

    let dir = unique_dir("relayer-stale-fsoe-toctou");
    let daemon_sock = dir.join("daemon.sock");

    let uid = current_uid();
    let clock = Arc::new(MockMonotonicClock::new(10_000_000_000));
    let daemon_key = SigningKey::from_bytes(&[0x63u8; 32]);
    let (daemon_journal, _daemon_writer) = arkhe_safety_daemon::audit::AuditJournalHandle::spawn(
        dir.join("daemon-stale-fsoe-audit.ndjson"),
        daemon_key.clone(),
        arkhe_safety_daemon::audit::DEFAULT_AUDIT_QUEUE_CAPACITY,
    )
    .unwrap();
    let engine = Arc::new(
        SafetyPlaneEngine::new(
            SafetyPlaneConfig {
                arkhe_uids: vec![uid],
                operator_uids: vec![uid],
                limits: HashMap::new(),
                initial_joints: vec![],
                verifying_key: None,
                watchdog_thresholds: WatchdogThresholds::default(),
                active_stop_config: ActiveStopConfig::default(),
                pinned_cpu: None,
                capabilities: vec![],
            },
            clock.clone(),
            daemon_key,
            daemon_journal,
        )
        .unwrap(),
    );
    let daemon_handle = serve_unix_socket(&daemon_sock, engine.clone())
        .await
        .unwrap();

    let daemon_client = SafetyDaemonClient::new(&daemon_sock, Duration::from_millis(300));
    let supervisor = Arc::new(MockXClockSupervisor {
        state: Mutex::new(Ok(XClockHeartbeatState {
            tick_count: 1,
            last_block_height: 100,
            last_block_time: 1_700_000_000,
            last_hash: "block-hash-100".into(),
            unjail_count: 0,
            last_unjail_height: 0,
            last_unjail_time: 0,
        })),
    });
    let onchain = Arc::new(MockSafetyPlaneOnChain {
        status: Mutex::new(EvmSafetyPlaneState {
            circuit_breaker_tripped: false,
            safety_veto_active: false,
            heartbeat_enforced: true,
            heartbeat_ttl_seconds: 30,
            last_heartbeat_block_height: 99,
            is_heartbeat_fresh: true,
        }),
        recorded: Mutex::new(Vec::new()),
    });

    let readiness = Arc::new(AtomicBool::new(true));
    let relayer = HeartbeatRelayer::new(
        supervisor,
        onchain,
        daemon_client,
        RelayerConfig {
            heartbeat_ttl_secs: 30,
            poll_interval: Duration::from_secs(5),
        },
    )
    .with_readiness_flag(Arc::clone(&readiness));

    // Ciclo nominal mantém readiness=true.
    let synced = relayer.sync_once_at(1_700_000_005).await;
    assert!(matches!(
        synced,
        RelayerTickOutcome::Synced {
            juno_height: 100,
            ..
        }
    ));
    assert!(relayer.is_ready());
    assert!(readiness.load(Ordering::SeqCst));

    // Avança o relógio monotônico em 1001 µs (> MAX_SAMPLE_AGE_US = 1000 µs) sem renovar o quadro
    // FSoE, garantindo que TriggerEStop rejeite por StaleSampleToctou (fail-closed) e que o
    // relayer degrade readiness=false retornando EStopLatchedDegraded.
    clock.advance_ns(1_001_000);
    let outcome = relayer.sync_once_at(1_700_000_040).await;
    match outcome {
        RelayerTickOutcome::EStopLatchedDegraded {
            reason,
            safety_state,
            code,
        } => {
            assert!(
                reason.contains("xclock_heartbeat_ttl_expired"),
                "motivo inesperado: {reason}"
            );
            assert_ne!(
                safety_state,
                EStopState::Nominal,
                "safety_state deve permanecer travado fora de Nominal em StaleSampleToctou"
            );
            assert_eq!(code, "ACTIVE_STOP_SAFETY_LAYER_REJECTED");
        }
        other => panic!(
            "esperado RelayerTickOutcome::EStopLatchedDegraded para quadro FSoE obsoleto, obtido: {other:?}"
        ),
    }
    assert!(
        !relayer.is_ready(),
        "relayer deve degradar readiness para false em StaleSampleToctou"
    );
    assert!(
        !readiness.load(Ordering::SeqCst),
        "flag compartilhada de readiness do gateway deve ficar false"
    );

    daemon_handle.abort();
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn coherence_drop_triggers_network_quarantine_across_peers() {
    use arkhe_federation_proto::{
        sign_coherence_report, sign_quarantine_ack, verify_quarantine_order, CoherenceReport,
        FederationQuarantineService, FederationQuarantineServiceServer, MtlsMaterials,
        NetworkQuarantineOrder, OodHoldState, QuarantineAck, PROTOCOL_VERSION,
    };
    use rcgen::{
        BasicConstraints, CertificateParams, DistinguishedName, DnType, IsCa, Issuer, KeyPair,
        SanType,
    };
    use std::sync::atomic::AtomicBool;
    use tokio::net::TcpListener;
    use tokio_stream::wrappers::TcpListenerStream;
    use tonic::{transport::Server, Request, Response, Status};

    struct PeerQuarantineServer {
        peer_id: String,
        region_id: String,
        peer_key: SigningKey,
        trusted_gateway: ed25519_dalek::VerifyingKey,
        quarantined: Arc<AtomicBool>,
        received_orders: Arc<Mutex<Vec<NetworkQuarantineOrder>>>,
    }

    #[tonic::async_trait]
    impl FederationQuarantineService for PeerQuarantineServer {
        async fn report_coherence(
            &self,
            _request: Request<CoherenceReport>,
        ) -> Result<Response<QuarantineAck>, Status> {
            Err(Status::unimplemented(
                "peer only receives quarantine orders",
            ))
        }

        async fn propagate_quarantine(
            &self,
            request: Request<NetworkQuarantineOrder>,
        ) -> Result<Response<QuarantineAck>, Status> {
            let order = request.into_inner();
            verify_quarantine_order(&order, &self.trusted_gateway)
                .map_err(|e| Status::permission_denied(format!("invalid quarantine order: {e}")))?;
            self.quarantined.store(true, Ordering::SeqCst);
            self.received_orders.lock().unwrap().push(order.clone());
            let mut ack = QuarantineAck {
                protocol_version: PROTOCOL_VERSION.into(),
                hub_id: self.peer_id.clone(),
                region_id: self.region_id.clone(),
                order_id: order.order_id,
                quarantine_active: true,
                acked_at_unix: 1_735_000_201,
                signer_public_key: Vec::new(),
                signature: Vec::new(),
                ood_hold_state: OodHoldState::Quarantined as i32,
            };
            sign_quarantine_ack(&mut ack, &self.peer_key);
            Ok(Response::new(ack))
        }
    }

    // Issue ephemeral mTLS PKI for gateway + 2 peer hubs.
    let mut ca_params = CertificateParams::default();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let mut ca_dn = DistinguishedName::new();
    ca_dn.push(DnType::CommonName, "arkhe-gateway-quarantine-ca");
    ca_params.distinguished_name = ca_dn;
    let ca_key = KeyPair::generate().unwrap();
    let ca_cert = ca_params.self_signed(&ca_key).unwrap();
    let ca_pem = ca_cert.pem().into_bytes();
    let issuer = Issuer::new(ca_params, ca_key);

    let issue_mtls = |dns: &str| -> MtlsMaterials {
        let mut p = CertificateParams::default();
        let mut dn = DistinguishedName::new();
        dn.push(DnType::CommonName, dns);
        p.distinguished_name = dn;
        p.subject_alt_names = vec![
            SanType::DnsName(dns.try_into().unwrap()),
            SanType::DnsName("localhost".try_into().unwrap()),
        ];
        let k = KeyPair::generate().unwrap();
        let c = p.signed_by(&k, &issuer).unwrap();
        MtlsMaterials {
            ca_cert_pem: ca_pem.clone(),
            cert_pem: c.pem().into_bytes(),
            key_pem: k.serialize_pem().into_bytes(),
        }
    };

    let dir = unique_dir("coherence-quarantine");
    let daemon_sock = dir.join("daemon.sock");
    let uid = current_uid();
    let clock = Arc::new(MockMonotonicClock::new(1_000_000_000));
    let daemon_key = SigningKey::from_bytes(&[0x62u8; 32]);
    let daemon_vk = daemon_key.verifying_key();
    let (daemon_journal, _daemon_writer) = arkhe_safety_daemon::audit::AuditJournalHandle::spawn(
        dir.join("daemon-audit.ndjson"),
        daemon_key.clone(),
        arkhe_safety_daemon::audit::DEFAULT_AUDIT_QUEUE_CAPACITY,
    )
    .unwrap();
    let engine = Arc::new(
        SafetyPlaneEngine::new(
            SafetyPlaneConfig {
                arkhe_uids: vec![uid],
                operator_uids: vec![uid],
                limits: HashMap::new(),
                initial_joints: vec![],
                verifying_key: None,
                watchdog_thresholds: WatchdogThresholds::default(),
                active_stop_config: ActiveStopConfig::default(),
                pinned_cpu: None,
                capabilities: vec![],
            },
            clock,
            daemon_key,
            daemon_journal,
        )
        .unwrap(),
    );
    let daemon_handle = serve_unix_socket(&daemon_sock, engine.clone())
        .await
        .unwrap();

    let gateway_key = SigningKey::from_bytes(&[0x44u8; 32]);
    let peer1_key = SigningKey::from_bytes(&[0x45u8; 32]);
    let peer2_key = SigningKey::from_bytes(&[0x46u8; 32]);
    let reporter_key = SigningKey::from_bytes(&[0x47u8; 32]);

    let peer1_quarantined = Arc::new(AtomicBool::new(false));
    let peer1_orders = Arc::new(Mutex::new(Vec::new()));
    let peer1_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let peer1_addr = peer1_listener.local_addr().unwrap();
    let peer1_tls = issue_mtls("peer-eu.arkhe.local");
    let peer1_svc = PeerQuarantineServer {
        peer_id: "hub-eu-west".into(),
        region_id: "eu-west-1".into(),
        peer_key: peer1_key.clone(),
        trusted_gateway: gateway_key.verifying_key(),
        quarantined: peer1_quarantined.clone(),
        received_orders: peer1_orders.clone(),
    };
    let peer1_handle = tokio::spawn(async move {
        Server::builder()
            .tls_config(peer1_tls.server_tls_config())
            .unwrap()
            .add_service(FederationQuarantineServiceServer::new(peer1_svc))
            .serve_with_incoming(TcpListenerStream::new(peer1_listener))
            .await
            .unwrap();
    });

    let peer2_quarantined = Arc::new(AtomicBool::new(false));
    let peer2_orders = Arc::new(Mutex::new(Vec::new()));
    let peer2_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let peer2_addr = peer2_listener.local_addr().unwrap();
    let peer2_tls = issue_mtls("peer-ap.arkhe.local");
    let peer2_svc = PeerQuarantineServer {
        peer_id: "hub-ap-south".into(),
        region_id: "ap-south-1".into(),
        peer_key: peer2_key.clone(),
        trusted_gateway: gateway_key.verifying_key(),
        quarantined: peer2_quarantined.clone(),
        received_orders: peer2_orders.clone(),
    };
    let peer2_handle = tokio::spawn(async move {
        Server::builder()
            .tls_config(peer2_tls.server_tls_config())
            .unwrap()
            .add_service(FederationQuarantineServiceServer::new(peer2_svc))
            .serve_with_incoming(TcpListenerStream::new(peer2_listener))
            .await
            .unwrap();
    });

    let supervisor = Arc::new(MockXClockSupervisor {
        state: Mutex::new(Ok(XClockHeartbeatState {
            tick_count: 1,
            last_block_height: 100,
            last_block_time: 1_700_000_000,
            last_hash: "block-hash-100".into(),
            unjail_count: 0,
            last_unjail_height: 0,
            last_unjail_time: 0,
        })),
    });
    let onchain = Arc::new(MockSafetyPlaneOnChain {
        status: Mutex::new(EvmSafetyPlaneState {
            circuit_breaker_tripped: false,
            safety_veto_active: false,
            heartbeat_enforced: true,
            heartbeat_ttl_seconds: 30,
            last_heartbeat_block_height: 99,
            is_heartbeat_fresh: true,
        }),
        recorded: Mutex::new(Vec::new()),
    });
    let daemon_client = SafetyDaemonClient::new(&daemon_sock, Duration::from_millis(300));
    let relayer = HeartbeatRelayer::new(
        supervisor,
        onchain,
        daemon_client,
        RelayerConfig {
            heartbeat_ttl_secs: 30,
            poll_interval: Duration::from_secs(5),
        },
    )
    .with_quarantine_mesh(arkhe_safety_gateway::relayer::QuarantineMeshConfig {
        issuer_hub_id: "gateway-us-east".into(),
        region_id: "us-east-1".into(),
        signing_key: gateway_key,
        trusted_coherence_signers: vec![reporter_key.verifying_key()],
        mtls: issue_mtls("gateway.arkhe.local"),
        peers: vec![
            arkhe_safety_gateway::relayer::QuarantinePeerEndpoint {
                hub_id: "hub-eu-west".into(),
                region_id: "eu-west-1".into(),
                url: format!("https://{peer1_addr}"),
                server_domain: "peer-eu.arkhe.local".into(),
                verifying_key: peer1_key.verifying_key(),
            },
            arkhe_safety_gateway::relayer::QuarantinePeerEndpoint {
                hub_id: "hub-ap-south".into(),
                region_id: "ap-south-1".into(),
                url: format!("https://{peer2_addr}"),
                server_domain: "peer-ap.arkhe.local".into(),
                verifying_key: peer2_key.verifying_key(),
            },
        ],
        quarantine_ttl_secs: 3600,
        rpc_timeout: Duration::from_secs(3),
        max_concurrent_peers:
            arkhe_safety_gateway::relayer::QuarantineMeshConfig::default_max_concurrent_peers(),
    });

    // Submit a signed CoherenceReport below threshold (420_000 < 750_000).
    let mut report = CoherenceReport {
        protocol_version: PROTOCOL_VERSION.into(),
        hub_id: "hub-us-east".into(),
        region_id: "us-east-1".into(),
        instance_id: "inst-us-east-1".into(),
        coherence_score_e6: 420_000,
        threshold_e6: 750_000,
        circuit_breaker_tripped: false,
        reported_at_unix: 1_735_000_200,
        reason: "epistemic coherence drop detected".into(),
        canonical_digest: Vec::new(),
        signer_public_key: Vec::new(),
        signature: Vec::new(),
        acal_attestation: None,
        ood_hold_state: OodHoldState::OodHold as i32,
    };
    sign_coherence_report(&mut report, &reporter_key);

    let acks = relayer
        .report_coherence(report)
        .await
        .expect("coherence drop must trigger quarantine broadcast");
    assert_eq!(acks.len(), 2);
    assert!(acks.iter().all(|a| a.quarantine_active));

    // Local safety daemon must be in E-stop.
    let kernel_client =
        UnixSocketSafetyPlaneClient::new(daemon_sock.clone(), Duration::from_millis(300))
            .with_verifying_key(daemon_vk);
    let local_status = kernel_client.fetch_status().await.unwrap();
    assert!(!local_status.is_nominal_for_actuation());

    // Both remote peers must have received signed NetworkQuarantineOrder and entered quarantine.
    assert!(peer1_quarantined.load(Ordering::SeqCst));
    assert!(peer2_quarantined.load(Ordering::SeqCst));
    assert_eq!(peer1_orders.lock().unwrap().len(), 1);
    assert_eq!(peer2_orders.lock().unwrap().len(), 1);

    peer1_handle.abort();
    peer2_handle.abort();
    daemon_handle.abort();
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn gateway_rejects_startup_without_signing_key() {
    let dir = unique_dir("missing-key");
    let bin = env!("CARGO_BIN_EXE_arkhe-safety-gateway");
    let output = std::process::Command::new(bin)
        .env_remove("ARKHE_SAFETY_GATEWAY_SIGNING_KEY_HEX")
        .env_remove("ARKHE_SAFETY_GATEWAY_SIGNING_KEY_FILE")
        .arg("--daemon-socket")
        .arg(dir.join("daemon.sock"))
        .arg("--gateway-socket")
        .arg(dir.join("gateway.sock"))
        .arg("--sidecar-socket")
        .arg(dir.join("sidecar.sock"))
        .arg("--admin-socket")
        .arg(dir.join("admin.sock"))
        .output()
        .expect("executar arkhe-safety-gateway sem chave");

    let _ = std::fs::remove_dir_all(&dir);
    assert!(
        !output.status.success(),
        "arkhe-safety-gateway deve falhar fechado quando nenhuma chave Ed25519 é configurada"
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("ARKHE_SAFETY_GATEWAY_SIGNING_KEY_HEX")
            || stderr.contains("chave")
            || stderr.contains("signing"),
        "mensagem de erro deve orientar sobre chave obrigatória, obtido: {stderr}"
    );
}

#[tokio::test]
async fn gateway_drains_inflight_estop_and_times_out_stalled_admin_peer() {
    use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};

    let dir = unique_dir("drain-timeout");
    let mock_daemon_sock = dir.join("slow-daemon.sock");
    let admin_sock = dir.join("admin.sock");
    let uid = current_uid();

    // Mock daemon that signals when it receives a TriggerEStop request and delays its reply.
    let inflight_started = Arc::new(tokio::sync::Notify::new());
    let inflight_started_bg = Arc::clone(&inflight_started);
    let release_reply = Arc::new(tokio::sync::Notify::new());
    let release_reply_bg = Arc::clone(&release_reply);
    let mock_listener = UnixListener::bind(&mock_daemon_sock).unwrap();
    let mock_daemon_handle = tokio::spawn(async move {
        if let Ok((stream, _)) = mock_listener.accept().await {
            let (reader, mut writer) = stream.into_split();
            let mut line = String::new();
            let mut br = BufReader::new(reader);
            let _ = br.read_line(&mut line).await;
            inflight_started_bg.notify_one();
            release_reply_bg.notified().await;
            let reply = arkhe_safety_daemon::ipc::SafetyIpcResponse {
                ok: true,
                allowed: true,
                code: "OK_ESTOP_TRIGGERED".into(),
                safety_state: EStopState::ActiveStop,
                watchdog_level: arkhe_safety_daemon::watchdog::WatchdogLevel::ActiveStopEscalated,
                watchdog_stage: Some("Stage1ActiveStop".into()),
                hardware_estop_active: true,
                sto_latched: true,
                quick_stop_latched: false,
                audit_healthy: true,
                clamps_active: true,
                onchain_heartbeat_fresh: true,
                onchain_heartbeat_ttl_remaining_ms: None,
                pinned_cpu: None,
                peer_uid: None,
                audit_events: 1,
                external_heartbeat_fresh: false,
                external_heartbeat_ttl_remaining_secs: None,
                command_evaluation: None,
                active_stop_telemetry: None,
                capability_decision: None,
                receipt: None,
                error: None,
            };
            let mut bytes = serde_json::to_vec(&reply).unwrap();
            bytes.push(b'\n');
            let _ = writer.write_all(&bytes).await;
            let _ = writer.flush().await;
        }
    });

    let daemon_client = SafetyDaemonClient::new(&mock_daemon_sock, Duration::from_secs(3));
    let admin_ep = Arc::new(AdminEndpoint::new(daemon_client, vec![uid]));
    let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
    let admin_handle = serve_admin_socket(
        &admin_sock,
        admin_ep,
        vec![uid],
        arkhe_safety_transport::DEFAULT_UDS_MAX_CONCURRENT_CLIENTS,
        shutdown_rx,
        Duration::from_millis(120),
        Duration::from_secs(2),
    )
    .await
    .unwrap();

    // 1. Stalled admin peer sends nothing -> server closes connection after read_timeout.
    let mut stalled_peer = UnixStream::connect(&admin_sock).await.unwrap();
    let mut buf = [0u8; 16];
    let read_res = tokio::time::timeout(Duration::from_secs(1), stalled_peer.read(&mut buf))
        .await
        .expect("stalled admin peer must be closed on read timeout, not hang forever")
        .expect("read from stalled peer");
    assert_eq!(
        read_res, 0,
        "stalled admin peer must observe EOF when read timeout expires"
    );

    // 2. Start an in-flight TriggerEStop, trigger shutdown while it is in progress, then release
    //    the mock daemon reply -> request completes and server drains cleanly without abort().
    let admin_sock_req = admin_sock.clone();
    let estop_task = tokio::spawn(async move {
        send_admin_command(
            &admin_sock_req,
            &GatewayAdminCommand::TriggerEStop {
                reason: "drain_test_estop".into(),
            },
        )
        .await
    });

    tokio::time::timeout(Duration::from_secs(2), inflight_started.notified())
        .await
        .expect("TriggerEStop request should reach mock daemon");

    // Signal graceful shutdown while TriggerEStop is still in-flight.
    let _ = shutdown_tx.send(true);
    tokio::time::sleep(Duration::from_millis(50)).await;
    release_reply.notify_one();

    let estop_resp = tokio::time::timeout(Duration::from_secs(2), estop_task)
        .await
        .expect("in-flight TriggerEStop must complete during drain")
        .expect("estop task join")
        .expect("TriggerEStop must return valid response during graceful drain");
    assert!(estop_resp.estop_active);
    assert_eq!(estop_resp.code, "OK_ESTOP_TRIGGERED");

    tokio::time::timeout(Duration::from_secs(2), admin_handle)
        .await
        .expect("serve_admin_socket must exit cleanly after draining")
        .expect("admin_handle join");
    assert!(
        !admin_sock.exists(),
        "admin_socket deve ser removido após drenagem"
    );

    let _ = mock_daemon_handle.await;
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn gateway_binary_relays_coherence_to_quarantine_mesh() {
    use arkhe_federation_proto::{
        sign_coherence_report, sign_quarantine_ack, validate_request_peer_identity,
        verify_quarantine_ack, verify_quarantine_order, CoherenceReport,
        FederationQuarantineService, FederationQuarantineServiceClient,
        FederationQuarantineServiceServer, MtlsMaterials, NetworkQuarantineOrder, OodHoldState,
        QuarantineAck, PROTOCOL_VERSION,
    };
    use ed25519_dalek::VerifyingKey;
    use rcgen::{BasicConstraints, CertificateParams, DnType, IsCa, Issuer, KeyPair, SanType};
    use std::sync::atomic::AtomicBool;
    use tokio_stream::wrappers::TcpListenerStream;
    use tonic::transport::{Endpoint, Server};

    struct PeerRecorder {
        hub_id: String,
        region_id: String,
        key: SigningKey,
        trusted_issuer: VerifyingKey,
        allowed_peers: Vec<String>,
        quarantined: Arc<AtomicBool>,
        orders: Arc<Mutex<Vec<NetworkQuarantineOrder>>>,
    }

    #[tonic::async_trait]
    impl FederationQuarantineService for PeerRecorder {
        async fn report_coherence(
            &self,
            _request: tonic::Request<CoherenceReport>,
        ) -> Result<tonic::Response<QuarantineAck>, tonic::Status> {
            Err(tonic::Status::unimplemented(
                "peer accepts propagate_quarantine",
            ))
        }

        async fn propagate_quarantine(
            &self,
            request: tonic::Request<NetworkQuarantineOrder>,
        ) -> Result<tonic::Response<QuarantineAck>, tonic::Status> {
            validate_request_peer_identity(&request, &self.allowed_peers)?;
            let order = request.into_inner();
            verify_quarantine_order(&order, &self.trusted_issuer)
                .map_err(|e| tonic::Status::permission_denied(e.to_string()))?;
            self.quarantined.store(true, Ordering::SeqCst);
            self.orders.lock().unwrap().push(order.clone());
            let mut ack = QuarantineAck {
                protocol_version: PROTOCOL_VERSION.into(),
                hub_id: self.hub_id.clone(),
                region_id: self.region_id.clone(),
                order_id: order.order_id,
                quarantine_active: true,
                acked_at_unix: 1_735_000_500,
                signer_public_key: Vec::new(),
                signature: Vec::new(),
                ood_hold_state: OodHoldState::Quarantined as i32,
            };
            sign_quarantine_ack(&mut ack, &self.key);
            Ok(tonic::Response::new(ack))
        }
    }

    let dir = unique_dir("gateway-bin-quarantine-mesh");

    // 1. Generate test CA and leaf mTLS certs on disk for the real gateway binary.
    let mut ca_params = CertificateParams::default();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params
        .distinguished_name
        .push(DnType::CommonName, "arkhe-test-ca");
    let ca_kp = KeyPair::generate().unwrap();
    let ca_cert = ca_params.self_signed(&ca_kp).unwrap();
    let ca_issuer = Issuer::from_params(&ca_params, &ca_kp);
    let ca_pem = ca_cert.pem().into_bytes();

    let issue_mtls = |dns: &str| -> MtlsMaterials {
        let mut p = CertificateParams::new(vec![dns.to_string()]).unwrap();
        p.distinguished_name.push(DnType::CommonName, dns);
        p.subject_alt_names
            .push(SanType::DnsName(dns.try_into().unwrap()));
        let kp = KeyPair::generate().unwrap();
        let cert = p.signed_by(&kp, &ca_issuer).unwrap();
        MtlsMaterials {
            ca_cert_pem: ca_pem.clone(),
            cert_pem: cert.pem().into_bytes(),
            key_pem: kp.serialize_pem().into_bytes(),
        }
    };

    let gw_mtls = issue_mtls("gateway.arkhe.local");
    let peer_mtls = issue_mtls("runtime.arkhe.local");
    let reporter_mtls = issue_mtls("reporter.arkhe.local");

    let ca_path = dir.join("ca.crt");
    let gw_cert_path = dir.join("gateway.crt");
    let gw_key_path = dir.join("gateway.key");
    std::fs::write(&ca_path, &gw_mtls.ca_cert_pem).unwrap();
    std::fs::write(&gw_cert_path, &gw_mtls.cert_pem).unwrap();
    std::fs::write(&gw_key_path, &gw_mtls.key_pem).unwrap();

    // 2. Start mock peer FederationQuarantineService over mTLS.
    let gateway_key = SigningKey::from_bytes(&[71u8; 32]);
    let reporter_key = SigningKey::from_bytes(&[72u8; 32]);
    let peer_key = SigningKey::from_bytes(&[73u8; 32]);

    let peer_quarantined = Arc::new(AtomicBool::new(false));
    let peer_orders = Arc::new(Mutex::new(Vec::new()));
    let peer_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let peer_addr = peer_listener.local_addr().unwrap();
    let peer_svc = PeerRecorder {
        hub_id: "runtime-hub-1".into(),
        region_id: "us-east-1".into(),
        key: peer_key.clone(),
        trusted_issuer: gateway_key.verifying_key(),
        allowed_peers: vec!["gateway.arkhe.local".into()],
        quarantined: Arc::clone(&peer_quarantined),
        orders: Arc::clone(&peer_orders),
    };
    let peer_handle = tokio::spawn(async move {
        Server::builder()
            .tls_config(peer_mtls.server_tls_config())
            .unwrap()
            .add_service(FederationQuarantineServiceServer::new(peer_svc))
            .serve_with_incoming(TcpListenerStream::new(peer_listener))
            .await
            .unwrap();
    });

    // Reserve a free loopback port for the gateway binary's quarantine listener.
    let probe = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let gw_q_addr = probe.local_addr().unwrap();
    drop(probe);

    // 3. Launch the real `arkhe-safety-gateway` binary with quarantine mesh env vars.
    let bin = env!("CARGO_BIN_EXE_arkhe-safety-gateway");
    let peer_spec = format!(
        "runtime-hub-1|us-east-1|https://{peer_addr}|runtime.arkhe.local|{}",
        hex::encode(peer_key.verifying_key().to_bytes())
    );
    let mut child = std::process::Command::new(bin)
        .env(
            "ARKHE_SAFETY_GATEWAY_SIGNING_KEY_HEX",
            hex::encode(gateway_key.to_bytes()),
        )
        .env("ARKHE_QUARANTINE_ISSUER_HUB_ID", "gateway-bin-1")
        .env("ARKHE_QUARANTINE_REGION_ID", "us-east-1")
        .env("ARKHE_QUARANTINE_MESH_PEERS", &peer_spec)
        .env(
            "ARKHE_QUARANTINE_TRUSTED_COHERENCE_KEYS_HEX",
            hex::encode(reporter_key.verifying_key().to_bytes()),
        )
        .env("ARKHE_QUARANTINE_MTLS_CA_CERT", &ca_path)
        .env("ARKHE_QUARANTINE_MTLS_CERT", &gw_cert_path)
        .env("ARKHE_QUARANTINE_MTLS_KEY", &gw_key_path)
        .env("ARKHE_QUARANTINE_LISTEN", gw_q_addr.to_string())
        .env("ARKHE_QUARANTINE_ALLOWED_PEERS", "reporter.arkhe.local")
        .arg("--daemon-socket")
        .arg(dir.join("daemon.sock"))
        .arg("--gateway-socket")
        .arg(dir.join("gateway.sock"))
        .arg("--sidecar-socket")
        .arg(dir.join("sidecar.sock"))
        .arg("--admin-socket")
        .arg(dir.join("admin.sock"))
        .spawn()
        .expect("spawn arkhe-safety-gateway binary");

    // Wait for the gateway mTLS quarantine listener to become ready.
    let mut connected_ch = None;
    for _ in 0..40 {
        if let Ok(ch) = Endpoint::from_shared(format!("https://{gw_q_addr}"))
            .unwrap()
            .tls_config(reporter_mtls.client_tls_config("gateway.arkhe.local"))
            .unwrap()
            .connect()
            .await
        {
            connected_ch = Some(ch);
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let ch =
        connected_ch.expect("arkhe-safety-gateway binary must listen on ARKHE_QUARANTINE_LISTEN");
    let mut client = FederationQuarantineServiceClient::new(ch);

    let mut report = CoherenceReport {
        protocol_version: PROTOCOL_VERSION.into(),
        hub_id: "hub-us-east".into(),
        region_id: "us-east-1".into(),
        instance_id: "inst-1".into(),
        coherence_score_e6: 300_000,
        threshold_e6: 750_000,
        circuit_breaker_tripped: false,
        reported_at_unix: 1_735_000_500,
        reason: "gateway binary relay test".into(),
        canonical_digest: Vec::new(),
        signer_public_key: Vec::new(),
        signature: Vec::new(),
        acal_attestation: None,
        ood_hold_state: OodHoldState::OodHold as i32,
    };
    sign_coherence_report(&mut report, &reporter_key);

    let ack = client
        .report_coherence(report)
        .await
        .expect(
            "gateway binary must relay CoherenceReport via HeartbeatRelayer::with_quarantine_mesh",
        )
        .into_inner();
    assert!(ack.quarantine_active);
    verify_quarantine_ack(&ack, &gateway_key.verifying_key()).unwrap();

    assert!(
        peer_quarantined.load(Ordering::SeqCst),
        "remote peer MUST be quarantined by arkhe-safety-gateway binary"
    );
    assert_eq!(peer_orders.lock().unwrap().len(), 1);

    let _ = child.kill();
    let _ = child.wait();
    peer_handle.abort();
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn federated_quarantine_broadcast_bounds_latency_under_stalled_peer() {
    use arkhe_federation_proto::{
        sign_quarantine_ack, verify_quarantine_order, CoherenceReport, FederationQuarantineService,
        FederationQuarantineServiceServer, MtlsMaterials, NetworkQuarantineOrder, OodHoldState,
        QuarantineAck, PROTOCOL_VERSION,
    };
    use rcgen::{
        BasicConstraints, CertificateParams, DistinguishedName, DnType, IsCa, Issuer, KeyPair,
        SanType,
    };
    use std::sync::atomic::AtomicBool;
    use std::time::Instant;
    use tokio::net::TcpListener;
    use tokio_stream::{wrappers::TcpListenerStream, StreamExt};
    use tonic::{transport::Server, Request, Response, Status};

    struct ConfigurablePeerHub {
        peer_id: String,
        region_id: String,
        peer_key: SigningKey,
        rogue_key: SigningKey,
        trusted_gateway: ed25519_dalek::VerifyingKey,
        stall_duration: Option<Duration>,
        corrupt_ack: Arc<AtomicBool>,
        received_at: Arc<Mutex<Vec<Instant>>>,
    }

    #[tonic::async_trait]
    impl FederationQuarantineService for ConfigurablePeerHub {
        async fn report_coherence(
            &self,
            _request: Request<CoherenceReport>,
        ) -> Result<Response<QuarantineAck>, Status> {
            Err(Status::unimplemented(
                "peer only receives quarantine orders",
            ))
        }

        async fn propagate_quarantine(
            &self,
            request: Request<NetworkQuarantineOrder>,
        ) -> Result<Response<QuarantineAck>, Status> {
            if let Some(delay) = self.stall_duration {
                tokio::time::sleep(delay).await;
            }
            let order = request.into_inner();
            verify_quarantine_order(&order, &self.trusted_gateway)
                .map_err(|e| Status::permission_denied(format!("invalid quarantine order: {e}")))?;
            self.received_at.lock().unwrap().push(Instant::now());
            let mut ack = QuarantineAck {
                protocol_version: PROTOCOL_VERSION.into(),
                hub_id: self.peer_id.clone(),
                region_id: self.region_id.clone(),
                order_id: order.order_id,
                quarantine_active: true,
                acked_at_unix: 1_735_000_900,
                signer_public_key: Vec::new(),
                signature: Vec::new(),
                ood_hold_state: OodHoldState::Quarantined as i32,
            };
            let signing_key = if self.corrupt_ack.load(Ordering::SeqCst) {
                &self.rogue_key
            } else {
                &self.peer_key
            };
            sign_quarantine_ack(&mut ack, signing_key);
            Ok(Response::new(ack))
        }
    }

    // Emite PKI mTLS efêmera para o gateway e os 3 hubs pares (1 travado + 2 saudáveis).
    let mut ca_params = CertificateParams::default();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let mut ca_dn = DistinguishedName::new();
    ca_dn.push(DnType::CommonName, "arkhe-stalled-peer-ca");
    ca_params.distinguished_name = ca_dn;
    let ca_key = KeyPair::generate().unwrap();
    let ca_cert = ca_params.self_signed(&ca_key).unwrap();
    let ca_pem = ca_cert.pem().into_bytes();
    let issuer = Issuer::new(ca_params, ca_key);

    let issue_mtls = |dns: &str| -> MtlsMaterials {
        let mut p = CertificateParams::default();
        let mut dn = DistinguishedName::new();
        dn.push(DnType::CommonName, dns);
        p.distinguished_name = dn;
        p.subject_alt_names = vec![
            SanType::DnsName(dns.try_into().unwrap()),
            SanType::DnsName("localhost".try_into().unwrap()),
        ];
        let k = KeyPair::generate().unwrap();
        let c = p.signed_by(&k, &issuer).unwrap();
        MtlsMaterials {
            ca_cert_pem: ca_pem.clone(),
            cert_pem: c.pem().into_bytes(),
            key_pem: k.serialize_pem().into_bytes(),
        }
    };

    let rpc_timeout = Duration::from_millis(400);
    let gateway_key = SigningKey::from_bytes(&[0x51u8; 32]);
    let stalled_key = SigningKey::from_bytes(&[0x52u8; 32]);
    let healthy1_key = SigningKey::from_bytes(&[0x53u8; 32]);
    let healthy2_key = SigningKey::from_bytes(&[0x54u8; 32]);
    let rogue_key = SigningKey::from_bytes(&[0x55u8; 32]);

    // 1. Hub travado (posicionado primeiro na lista de peers para detectar waterfall sequencial).
    let stalled_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let stalled_addr = stalled_listener.local_addr().unwrap();
    let stalled_tls = issue_mtls("peer-stalled.arkhe.local");
    let stalled_svc = ConfigurablePeerHub {
        peer_id: "hub-stalled".into(),
        region_id: "us-west-2".into(),
        peer_key: stalled_key.clone(),
        rogue_key: rogue_key.clone(),
        trusted_gateway: gateway_key.verifying_key(),
        stall_duration: Some(rpc_timeout * 5),
        corrupt_ack: Arc::new(AtomicBool::new(false)),
        received_at: Arc::new(Mutex::new(Vec::new())),
    };
    let stalled_handle = tokio::spawn(async move {
        let _ = Server::builder()
            .tls_config(stalled_tls.server_tls_config())
            .unwrap()
            .add_service(FederationQuarantineServiceServer::new(stalled_svc))
            .serve_with_incoming(TcpListenerStream::new(stalled_listener))
            .await;
    });

    // 2. Hub saudável 1 com contador de conexões TCP aceitas para validar reuso do pool.
    let healthy1_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let healthy1_addr = healthy1_listener.local_addr().unwrap();
    let healthy1_tls = issue_mtls("peer-healthy-1.arkhe.local");
    let healthy1_accepts = Arc::new(AtomicUsize::new(0));
    let healthy1_accepts_bg = Arc::clone(&healthy1_accepts);
    let healthy1_corrupt = Arc::new(AtomicBool::new(false));
    let healthy1_received = Arc::new(Mutex::new(Vec::new()));
    let healthy1_svc = ConfigurablePeerHub {
        peer_id: "hub-healthy-1".into(),
        region_id: "eu-west-1".into(),
        peer_key: healthy1_key.clone(),
        rogue_key: rogue_key.clone(),
        trusted_gateway: gateway_key.verifying_key(),
        stall_duration: None,
        corrupt_ack: Arc::clone(&healthy1_corrupt),
        received_at: Arc::clone(&healthy1_received),
    };
    let healthy1_incoming = TcpListenerStream::new(healthy1_listener).map(move |item| {
        if item.is_ok() {
            healthy1_accepts_bg.fetch_add(1, Ordering::SeqCst);
        }
        item
    });
    let healthy1_handle = tokio::spawn(async move {
        let _ = Server::builder()
            .tls_config(healthy1_tls.server_tls_config())
            .unwrap()
            .add_service(FederationQuarantineServiceServer::new(healthy1_svc))
            .serve_with_incoming(healthy1_incoming)
            .await;
    });

    // 3. Hub saudável 2 com contador de conexões TCP aceitas e flag para forjar QuarantineAck.
    let healthy2_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let healthy2_addr = healthy2_listener.local_addr().unwrap();
    let healthy2_tls = issue_mtls("peer-healthy-2.arkhe.local");
    let healthy2_accepts = Arc::new(AtomicUsize::new(0));
    let healthy2_accepts_bg = Arc::clone(&healthy2_accepts);
    let healthy2_corrupt = Arc::new(AtomicBool::new(false));
    let healthy2_received = Arc::new(Mutex::new(Vec::new()));
    let healthy2_svc = ConfigurablePeerHub {
        peer_id: "hub-healthy-2".into(),
        region_id: "ap-south-1".into(),
        peer_key: healthy2_key.clone(),
        rogue_key: rogue_key.clone(),
        trusted_gateway: gateway_key.verifying_key(),
        stall_duration: None,
        corrupt_ack: Arc::clone(&healthy2_corrupt),
        received_at: Arc::clone(&healthy2_received),
    };
    let healthy2_incoming = TcpListenerStream::new(healthy2_listener).map(move |item| {
        if item.is_ok() {
            healthy2_accepts_bg.fetch_add(1, Ordering::SeqCst);
        }
        item
    });
    let healthy2_handle = tokio::spawn(async move {
        let _ = Server::builder()
            .tls_config(healthy2_tls.server_tls_config())
            .unwrap()
            .add_service(FederationQuarantineServiceServer::new(healthy2_svc))
            .serve_with_incoming(healthy2_incoming)
            .await;
    });

    let dir = unique_dir("stalled-peer-fanout");
    let daemon_client =
        SafetyDaemonClient::new(dir.join("unused.sock"), Duration::from_millis(100));
    let relayer = HeartbeatRelayer::new(
        Arc::new(arkhe_safety_gateway::relayer::UnconfiguredXClockObserver),
        Arc::new(arkhe_safety_gateway::relayer::UnconfiguredSafetyPlaneClient),
        daemon_client,
        RelayerConfig::default(),
    )
    .with_quarantine_mesh(arkhe_safety_gateway::relayer::QuarantineMeshConfig {
        issuer_hub_id: "gateway-fanout-test".into(),
        region_id: "us-east-1".into(),
        signing_key: gateway_key,
        trusted_coherence_signers: Vec::new(),
        mtls: issue_mtls("gateway.arkhe.local"),
        peers: vec![
            arkhe_safety_gateway::relayer::QuarantinePeerEndpoint {
                hub_id: "hub-stalled".into(),
                region_id: "us-west-2".into(),
                url: format!("https://{stalled_addr}"),
                server_domain: "peer-stalled.arkhe.local".into(),
                verifying_key: stalled_key.verifying_key(),
            },
            arkhe_safety_gateway::relayer::QuarantinePeerEndpoint {
                hub_id: "hub-healthy-1".into(),
                region_id: "eu-west-1".into(),
                url: format!("https://{healthy1_addr}"),
                server_domain: "peer-healthy-1.arkhe.local".into(),
                verifying_key: healthy1_key.verifying_key(),
            },
            arkhe_safety_gateway::relayer::QuarantinePeerEndpoint {
                hub_id: "hub-healthy-2".into(),
                region_id: "ap-south-1".into(),
                url: format!("https://{healthy2_addr}"),
                server_domain: "peer-healthy-2.arkhe.local".into(),
                verifying_key: healthy2_key.verifying_key(),
            },
        ],
        quarantine_ttl_secs: 3600,
        rpc_timeout,
        max_concurrent_peers:
            arkhe_safety_gateway::relayer::QuarantineMeshConfig::default_max_concurrent_peers(),
    });

    // Rodada 1: 1 hub travado + 2 hubs saudáveis.
    // Os hubs saudáveis devem receber a ordem em tempo < 1 * rpc_timeout (sem bloqueio pelo peer travado).
    let start_round1 = Instant::now();
    let acks_round1 = relayer
        .broadcast_network_quarantine("stalled_peer_fanout_round1", 100_000, 750_000)
        .await
        .expect("broadcast deve confirmar nos 2 hubs saudáveis mesmo com 1 hub travado");
    let total_round1 = start_round1.elapsed();
    assert_eq!(acks_round1.len(), 2);
    assert!(acks_round1.iter().all(|a| a.quarantine_active));

    let healthy1_latency = healthy1_received.lock().unwrap()[0].duration_since(start_round1);
    let healthy2_latency = healthy2_received.lock().unwrap()[0].duration_since(start_round1);
    assert!(
        healthy1_latency < rpc_timeout,
        "propagação ao hub-healthy-1 ({healthy1_latency:?}) excedeu 1 * rpc_timeout ({rpc_timeout:?})"
    );
    assert!(
        healthy2_latency < rpc_timeout,
        "propagação ao hub-healthy-2 ({healthy2_latency:?}) excedeu 1 * rpc_timeout ({rpc_timeout:?})"
    );
    assert!(
        total_round1 < rpc_timeout * 2,
        "latência total da rodada 1 ({total_round1:?}) não ficou limitada pelo fan-out concorrente"
    );

    // Rodada 2: verifica reuso de canais mTLS em PeerChannelPool nos hubs saudáveis.
    let start_round2 = Instant::now();
    let acks_round2 = relayer
        .broadcast_network_quarantine("stalled_peer_fanout_round2", 100_000, 750_000)
        .await
        .expect("segunda rodada deve reutilizar canais mTLS saudáveis");
    assert_eq!(acks_round2.len(), 2);
    assert_eq!(healthy1_received.lock().unwrap().len(), 2);
    assert_eq!(healthy2_received.lock().unwrap().len(), 2);
    assert!(
        healthy1_received.lock().unwrap()[1].duration_since(start_round2) < rpc_timeout,
        "reuso de canal no hub-healthy-1 excedeu 1 * rpc_timeout"
    );
    assert!(
        healthy2_received.lock().unwrap()[1].duration_since(start_round2) < rpc_timeout,
        "reuso de canal no hub-healthy-2 excedeu 1 * rpc_timeout"
    );
    assert_eq!(
        healthy1_accepts.load(Ordering::SeqCst),
        1,
        "PeerChannelPool deve reutilizar a conexão mTLS existente no hub-healthy-1"
    );
    assert_eq!(
        healthy2_accepts.load(Ordering::SeqCst),
        1,
        "PeerChannelPool deve reutilizar a conexão mTLS existente no hub-healthy-2"
    );

    // Rodada 3: hub-healthy-2 retorna QuarantineAck assinado por chave inválida -> deve ser rejeitado.
    healthy2_corrupt.store(true, Ordering::SeqCst);
    let acks_round3 = relayer
        .broadcast_network_quarantine("invalid_ack_partial", 100_000, 750_000)
        .await
        .expect(
            "hub-healthy-1 válido deve manter quorum parcial enquanto ACK inválido é rejeitado",
        );
    assert_eq!(
        acks_round3.len(),
        1,
        "QuarantineAck inválido não pode ser aceito"
    );
    assert_eq!(acks_round3[0].hub_id, "hub-healthy-1");

    // Rodada 4: todos os hubs saudáveis retornam QuarantineAck inválido -> falha fechada (FAIL_CLOSED).
    healthy1_corrupt.store(true, Ordering::SeqCst);
    let err = relayer
        .broadcast_network_quarantine("invalid_ack_all", 100_000, 750_000)
        .await
        .expect_err("broadcast sem nenhum QuarantineAck válido deve falhar fechado");
    assert!(
        err.contains("FAIL_CLOSED:") && err.contains("invalid QuarantineAck"),
        "erro inesperado ao rejeitar QuarantineAck inválido: {err}"
    );

    stalled_handle.abort();
    healthy1_handle.abort();
    healthy2_handle.abort();
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn federated_quarantine_broadcast_enforces_max_concurrent_peers_cap() {
    use arkhe_federation_proto::{
        sign_quarantine_ack, verify_quarantine_order, CoherenceReport, FederationQuarantineService,
        FederationQuarantineServiceServer, MtlsMaterials, NetworkQuarantineOrder, OodHoldState,
        QuarantineAck, PROTOCOL_VERSION,
    };
    use arkhe_safety_gateway::relayer::{
        QuarantineMeshConfig, QuarantinePeerEndpoint, UnconfiguredSafetyPlaneClient,
        UnconfiguredXClockObserver,
    };
    use rcgen::{
        BasicConstraints, CertificateParams, DistinguishedName, DnType, IsCa, Issuer, KeyPair,
        SanType,
    };
    use std::sync::atomic::AtomicBool;
    use std::time::Instant;
    use tokio::net::TcpListener;
    use tokio_stream::wrappers::TcpListenerStream;
    use tonic::{transport::Server, Request, Response, Status};

    struct DelayingPeerServer {
        peer_id: String,
        region_id: String,
        peer_key: SigningKey,
        trusted_gateway: ed25519_dalek::VerifyingKey,
        delay: Duration,
        in_flight: Arc<AtomicUsize>,
        max_in_flight: Arc<AtomicUsize>,
        quarantined: Arc<AtomicBool>,
    }

    #[tonic::async_trait]
    impl FederationQuarantineService for DelayingPeerServer {
        async fn report_coherence(
            &self,
            _request: Request<CoherenceReport>,
        ) -> Result<Response<QuarantineAck>, Status> {
            Err(Status::unimplemented(
                "peer only receives quarantine orders",
            ))
        }

        async fn propagate_quarantine(
            &self,
            request: Request<NetworkQuarantineOrder>,
        ) -> Result<Response<QuarantineAck>, Status> {
            let current = self.in_flight.fetch_add(1, Ordering::SeqCst) + 1;
            self.max_in_flight.fetch_max(current, Ordering::SeqCst);

            struct InFlightGuard(Arc<AtomicUsize>);
            impl Drop for InFlightGuard {
                fn drop(&mut self) {
                    self.0.fetch_sub(1, Ordering::SeqCst);
                }
            }
            let _guard = InFlightGuard(Arc::clone(&self.in_flight));

            let order = request.into_inner();
            verify_quarantine_order(&order, &self.trusted_gateway)
                .map_err(|e| Status::permission_denied(format!("invalid quarantine order: {e}")))?;
            if !self.delay.is_zero() {
                tokio::time::sleep(self.delay).await;
            }
            self.quarantined.store(true, Ordering::SeqCst);
            let mut ack = QuarantineAck {
                protocol_version: PROTOCOL_VERSION.into(),
                hub_id: self.peer_id.clone(),
                region_id: self.region_id.clone(),
                order_id: order.order_id,
                quarantine_active: true,
                acked_at_unix: 1_735_000_900,
                signer_public_key: Vec::new(),
                signature: Vec::new(),
                ood_hold_state: OodHoldState::Quarantined as i32,
            };
            sign_quarantine_ack(&mut ack, &self.peer_key);
            Ok(Response::new(ack))
        }
    }

    // Emite PKI mTLS efêmera para o gateway e os peers simulados.
    let mut ca_params = CertificateParams::default();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let mut ca_dn = DistinguishedName::new();
    ca_dn.push(DnType::CommonName, "arkhe-stalled-peer-test-ca");
    ca_params.distinguished_name = ca_dn;
    let ca_key = KeyPair::generate().unwrap();
    let ca_cert = ca_params.self_signed(&ca_key).unwrap();
    let ca_pem = ca_cert.pem().into_bytes();
    let issuer = Issuer::new(ca_params, ca_key);

    let issue_mtls = |dns: &str| -> MtlsMaterials {
        let mut p = CertificateParams::default();
        let mut dn = DistinguishedName::new();
        dn.push(DnType::CommonName, dns);
        p.distinguished_name = dn;
        p.subject_alt_names = vec![
            SanType::DnsName(dns.try_into().unwrap()),
            SanType::DnsName("localhost".try_into().unwrap()),
        ];
        let k = KeyPair::generate().unwrap();
        let c = p.signed_by(&k, &issuer).unwrap();
        MtlsMaterials {
            ca_cert_pem: ca_pem.clone(),
            cert_pem: c.pem().into_bytes(),
            key_pem: k.serialize_pem().into_bytes(),
        }
    };

    let gateway_key = SigningKey::from_bytes(&[0x51u8; 32]);
    let gateway_mtls = issue_mtls("gateway.arkhe.local");
    let dir = unique_dir("stalled-peer-broadcast");
    let daemon_client = SafetyDaemonClient::new(dir.join("unused.sock"), Duration::from_millis(50));

    // Fase 1: 3 peers travados (delay 5s >> rpc_timeout 500ms) + 1 peer saudável.
    // Despacho sequencial levaria >= 3 * 500ms = 1500ms; despacho paralelo via
    // buffer_unordered(4) deve concluir em ~1 * rpc_timeout (< 1200ms) e entregar ao peer saudável.
    let rpc_timeout = Duration::from_millis(500);
    let in_flight_phase1 = Arc::new(AtomicUsize::new(0));
    let max_in_flight_phase1 = Arc::new(AtomicUsize::new(0));
    let mut handles = Vec::new();
    let mut peers_phase1 = Vec::new();
    let mut healthy_quarantined = Arc::new(AtomicBool::new(false));

    for idx in 0..4usize {
        let is_healthy = idx == 3;
        let peer_id = if is_healthy {
            "hub-healthy".to_string()
        } else {
            format!("hub-stalled-{idx}")
        };
        let domain = format!("{peer_id}.arkhe.local");
        let peer_key = SigningKey::from_bytes(&[0x60u8 + idx as u8; 32]);
        let quarantined = Arc::new(AtomicBool::new(false));
        if is_healthy {
            healthy_quarantined = Arc::clone(&quarantined);
        }
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let peer_tls = issue_mtls(&domain);
        let svc = DelayingPeerServer {
            peer_id: peer_id.clone(),
            region_id: format!("region-{idx}"),
            peer_key: peer_key.clone(),
            trusted_gateway: gateway_key.verifying_key(),
            delay: if is_healthy {
                Duration::ZERO
            } else {
                Duration::from_secs(5)
            },
            in_flight: Arc::clone(&in_flight_phase1),
            max_in_flight: Arc::clone(&max_in_flight_phase1),
            quarantined,
        };
        handles.push(tokio::spawn(async move {
            let _ = Server::builder()
                .tls_config(peer_tls.server_tls_config())
                .unwrap()
                .add_service(FederationQuarantineServiceServer::new(svc))
                .serve_with_incoming(TcpListenerStream::new(listener))
                .await;
        }));
        peers_phase1.push(QuarantinePeerEndpoint {
            hub_id: peer_id,
            region_id: format!("region-{idx}"),
            url: format!("https://{addr}"),
            server_domain: domain,
            verifying_key: peer_key.verifying_key(),
        });
    }

    let relayer_phase1 = HeartbeatRelayer::new(
        Arc::new(UnconfiguredXClockObserver),
        Arc::new(UnconfiguredSafetyPlaneClient),
        daemon_client.clone(),
        RelayerConfig::default(),
    )
    .with_quarantine_mesh(QuarantineMeshConfig {
        issuer_hub_id: "gateway-parallel-test".into(),
        region_id: "us-east-1".into(),
        signing_key: gateway_key.clone(),
        trusted_coherence_signers: vec![gateway_key.verifying_key()],
        mtls: gateway_mtls.clone(),
        peers: peers_phase1,
        quarantine_ttl_secs: 3600,
        rpc_timeout,
        max_concurrent_peers: 4,
    });

    let started = Instant::now();
    let acks = relayer_phase1
        .broadcast_network_quarantine("stalled_peer_latency_test", 100_000, 750_000)
        .await
        .expect("broadcast deve retornar ACK do peer saudável mesmo com 3 peers travados");
    let elapsed = started.elapsed();

    assert_eq!(acks.len(), 1);
    assert_eq!(acks[0].hub_id, "hub-healthy");
    assert!(acks[0].quarantine_active);
    assert!(
        healthy_quarantined.load(Ordering::SeqCst),
        "peer saudável deve ser colocado em quarentena"
    );
    assert!(
        elapsed < Duration::from_millis(1200),
        "latência do broadcast ({elapsed:?}) excedeu limite paralelo esperado (< 1200ms vs >= 1500ms sequencial)"
    );
    assert!(
        max_in_flight_phase1.load(Ordering::SeqCst) >= 2,
        "broadcast deve despachar peers concorrentemente (pico observado: {})",
        max_in_flight_phase1.load(Ordering::SeqCst)
    );

    // Fase 2: valida que `max_concurrent_peers = 2` limita estritamente a concorrência entre 4 peers.
    let in_flight_phase2 = Arc::new(AtomicUsize::new(0));
    let max_in_flight_phase2 = Arc::new(AtomicUsize::new(0));
    let mut peers_phase2 = Vec::new();
    for idx in 0..4usize {
        let peer_id = format!("hub-capped-{idx}");
        let domain = format!("{peer_id}.arkhe.local");
        let peer_key = SigningKey::from_bytes(&[0x70u8 + idx as u8; 32]);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let peer_tls = issue_mtls(&domain);
        let svc = DelayingPeerServer {
            peer_id: peer_id.clone(),
            region_id: format!("region-cap-{idx}"),
            peer_key: peer_key.clone(),
            trusted_gateway: gateway_key.verifying_key(),
            delay: Duration::from_millis(120),
            in_flight: Arc::clone(&in_flight_phase2),
            max_in_flight: Arc::clone(&max_in_flight_phase2),
            quarantined: Arc::new(AtomicBool::new(false)),
        };
        handles.push(tokio::spawn(async move {
            let _ = Server::builder()
                .tls_config(peer_tls.server_tls_config())
                .unwrap()
                .add_service(FederationQuarantineServiceServer::new(svc))
                .serve_with_incoming(TcpListenerStream::new(listener))
                .await;
        }));
        peers_phase2.push(QuarantinePeerEndpoint {
            hub_id: peer_id,
            region_id: format!("region-cap-{idx}"),
            url: format!("https://{addr}"),
            server_domain: domain,
            verifying_key: peer_key.verifying_key(),
        });
    }

    let relayer_phase2 = HeartbeatRelayer::new(
        Arc::new(UnconfiguredXClockObserver),
        Arc::new(UnconfiguredSafetyPlaneClient),
        daemon_client,
        RelayerConfig::default(),
    )
    .with_quarantine_mesh(QuarantineMeshConfig {
        issuer_hub_id: "gateway-cap-test".into(),
        region_id: "us-east-1".into(),
        signing_key: gateway_key.clone(),
        trusted_coherence_signers: vec![gateway_key.verifying_key()],
        mtls: gateway_mtls,
        peers: peers_phase2,
        quarantine_ttl_secs: 3600,
        rpc_timeout: Duration::from_secs(2),
        max_concurrent_peers: 2,
    });

    let capped_acks = relayer_phase2
        .broadcast_network_quarantine("concurrency_cap_test", 100_000, 750_000)
        .await
        .expect("todos os 4 peers saudáveis devem retornar ACK sob limite de concorrência 2");
    assert_eq!(capped_acks.len(), 4);
    let observed_cap = max_in_flight_phase2.load(Ordering::SeqCst);
    assert_eq!(
        observed_cap, 2,
        "buffer_unordered(2) deve limitar exatamente a 2 peers simultâneos (observado: {observed_cap})"
    );

    for handle in handles {
        handle.abort();
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// Garante que o gateway (`HeartbeatRelayer`) e o cliente JSON-RPC (`EvmJsonRpcSafetyPlaneClient`)
/// despacham corretamente as 4 operações L7 de contenção/recuperação (`placeProposalHold`,
/// `approveRecoveryAction`, `releaseProposalHold`, `disarmCircuitBreaker`) com calldata ABI canônico.
#[tokio::test]
async fn test_gateway_dispatches_l7_hold_and_recovery_via_safety_plane_client() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    let proposal_hash = [0x11u8; 32];
    let reason_code = [0x22u8; 32];
    let action_hash = [0x33u8; 32];
    let proof = OnChainEnvelopeRecoveryProof {
        envelope_digest: [0x44u8; 32],
        recovery_evidence_digest: [0x55u8; 32],
        measured_at: 1_700_000_123,
        signature: vec![0xAA; 65],
        pubkey: vec![0xBB; 20],
        signature_scheme: [0x66u8; 32],
    };

    // 1. Sobe servidor JSON-RPC mock local capturando as 4 chamadas eth_sendTransaction.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let rpc_addr = listener.local_addr().unwrap();
    let captured_txs: Arc<Mutex<Vec<serde_json::Value>>> = Arc::new(Mutex::new(Vec::new()));
    let captured_bg = Arc::clone(&captured_txs);

    let rpc_handle = tokio::spawn(async move {
        for idx in 0..4usize {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut buf = vec![0u8; 16384];
            let mut total = 0usize;
            loop {
                let n = socket.read(&mut buf[total..]).await.unwrap();
                if n == 0 {
                    break;
                }
                total += n;
                if let Some(pos) = buf[..total].windows(4).position(|w| w == b"\r\n\r\n") {
                    let headers = String::from_utf8_lossy(&buf[..pos]).to_lowercase();
                    let content_len = headers
                        .lines()
                        .find_map(|line| line.strip_prefix("content-length:"))
                        .and_then(|v| v.trim().parse::<usize>().ok())
                        .unwrap_or(0);
                    if total >= pos + 4 + content_len {
                        break;
                    }
                }
            }
            let raw = String::from_utf8_lossy(&buf[..total]);
            let body = raw.split_once("\r\n\r\n").map(|(_, b)| b).unwrap_or("");
            let req_json: serde_json::Value = serde_json::from_str(body).unwrap();
            captured_bg.lock().unwrap().push(req_json);

            let tx_hash = format!("0x{:064x}", idx + 1);
            let resp_body = format!(r#"{{"jsonrpc":"2.0","id":1,"result":"{tx_hash}"}}"#);
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                resp_body.len(),
                resp_body
            );
            socket.write_all(resp.as_bytes()).await.unwrap();
            let _ = socket.shutdown().await;
        }
    });

    // 2. Instancia EvmJsonRpcSafetyPlaneClient + HeartbeatRelayer e executa as 4 operações L7.
    let evm_client = Arc::new(
        EvmJsonRpcSafetyPlaneClient::new(
            format!("http://{rpc_addr}"),
            "0x1111111111111111111111111111111111111111",
            "0x2222222222222222222222222222222222222222",
        )
        .expect("construir cliente SafetyPlane"),
    );
    let dir = unique_dir("l7-dispatch");
    let daemon_client =
        SafetyDaemonClient::new(dir.join("unused.sock"), Duration::from_millis(200));
    let xclock = Arc::new(MockXClockSupervisor {
        state: Mutex::new(Err("unused".into())),
    });
    let relayer =
        HeartbeatRelayer::new(xclock, evm_client, daemon_client, RelayerConfig::default());

    let tx1 = relayer
        .place_proposal_hold(proposal_hash, reason_code)
        .await
        .expect("place_proposal_hold deve despachar via eth_sendTransaction");
    let tx2 = relayer
        .approve_recovery_action(action_hash)
        .await
        .expect("approve_recovery_action deve despachar via eth_sendTransaction");
    let tx3 = relayer
        .release_proposal_hold(proposal_hash, &proof)
        .await
        .expect("release_proposal_hold deve despachar via eth_sendTransaction");
    let tx4 = relayer
        .disarm_circuit_breaker(&proof)
        .await
        .expect("disarm_circuit_breaker deve despachar via eth_sendTransaction");

    assert_eq!(tx1, format!("0x{:064x}", 1));
    assert_eq!(tx2, format!("0x{:064x}", 2));
    assert_eq!(tx3, format!("0x{:064x}", 3));
    assert_eq!(tx4, format!("0x{:064x}", 4));

    rpc_handle.await.unwrap();

    // 3. Verifica método JSON-RPC, endereço destino/remetente e calldata exato de cada chamada.
    let captured = captured_txs.lock().unwrap();
    assert_eq!(captured.len(), 4);

    let expected_calldatas = [
        format!(
            "0x{}",
            hex::encode(encode_place_proposal_hold_calldata(
                proposal_hash,
                reason_code
            ))
        ),
        format!(
            "0x{}",
            hex::encode(encode_approve_recovery_action_calldata(action_hash))
        ),
        format!(
            "0x{}",
            hex::encode(encode_release_proposal_hold_calldata(proposal_hash, &proof))
        ),
        format!(
            "0x{}",
            hex::encode(encode_disarm_circuit_breaker_calldata(&proof))
        ),
    ];

    for (idx, (req, expected_data)) in captured.iter().zip(expected_calldatas.iter()).enumerate() {
        assert_eq!(
            req["method"].as_str(),
            Some("eth_sendTransaction"),
            "chamada {idx} deve usar eth_sendTransaction"
        );
        let tx_obj = &req["params"][0];
        assert_eq!(
            tx_obj["from"].as_str(),
            Some("0x2222222222222222222222222222222222222222")
        );
        assert_eq!(
            tx_obj["to"].as_str(),
            Some("0x1111111111111111111111111111111111111111")
        );
        assert_eq!(
            tx_obj["data"].as_str(),
            Some(expected_data.as_str()),
            "calldata L7 da chamada {idx} diverge do encoder canônico"
        );
    }

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn admin_socket_and_daemon_client_reject_oversized_ipc_lines_fail_closed() {
    use arkhe_kernel::safety_client::SafetyClientError;
    use arkhe_safety_daemon::ipc::SafetyIpcCommand;
    use arkhe_safety_gateway::admin_socket::{
        GatewayAdminResponse, FAIL_CLOSED_PAYLOAD_TOO_LARGE, MAX_SAFETY_IPC_LINE_BYTES,
    };
    use std::time::Instant;
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

    let dir = unique_dir("oversized-ipc-limits");
    let uid = current_uid();

    // 1. Socket admin (handle_admin_peer): peer enviando > MAX_SAFETY_IPC_LINE_BYTES sem '\n'
    //    deve receber GatewayAdminResponse fail-closed imediatamente, antes do timeout.
    let admin_sock = dir.join("admin.sock");
    let unused_daemon_sock = dir.join("unused-daemon.sock");
    let daemon_client = SafetyDaemonClient::new(&unused_daemon_sock, Duration::from_millis(300));
    let admin_ep = Arc::new(AdminEndpoint::new(daemon_client, vec![uid]));
    let (_shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
    let admin_read_timeout = Duration::from_secs(3);
    let admin_handle = serve_admin_socket(
        &admin_sock,
        admin_ep,
        vec![uid],
        arkhe_safety_transport::DEFAULT_UDS_MAX_CONCURRENT_CLIENTS,
        shutdown_rx,
        admin_read_timeout,
        DEFAULT_ADMIN_DRAIN_TIMEOUT,
    )
    .await
    .expect("iniciar socket admin");

    {
        let stream = UnixStream::connect(&admin_sock)
            .await
            .expect("conectar ao socket admin");
        let (read_half, mut write_half) = stream.into_split();
        let oversized = vec![b'A'; MAX_SAFETY_IPC_LINE_BYTES + 256];
        let writer_task = tokio::spawn(async move {
            let _ = write_half.write_all(&oversized).await;
            let _ = write_half.flush().await;
            // Mantém a metade de escrita aberta para comprovar que a rejeição ocorre
            // pelo limite de bytes e não por EOF.
            tokio::time::sleep(Duration::from_millis(500)).await;
        });

        let started = Instant::now();
        let mut reader = BufReader::new(read_half);
        let mut line = String::new();
        let n = tokio::time::timeout(admin_read_timeout, reader.read_line(&mut line))
            .await
            .expect("handle_admin_peer não respondeu antes do timeout")
            .expect("erro de leitura ao aguardar resposta fail-closed");
        let elapsed = started.elapsed();
        writer_task.abort();

        assert!(n > 0, "handle_admin_peer deve enviar resposta fail-closed");
        assert!(
            elapsed < admin_read_timeout,
            "rejeição de payload oversized deve ocorrer antes do timeout (elapsed={elapsed:?})"
        );
        let resp: GatewayAdminResponse =
            serde_json::from_str(line.trim()).expect("resposta JSON válida de handle_admin_peer");
        assert!(!resp.ok, "payload oversized deve retornar ok=false");
        assert_eq!(resp.code, FAIL_CLOSED_PAYLOAD_TOO_LARGE);
        assert!(
            resp.estop_active,
            "payload oversized deve manter estop_active=true"
        );
        assert_eq!(resp.safety_state, EStopState::ActiveStop);
        assert!(
            resp.error
                .as_deref()
                .unwrap_or("")
                .contains("ipc_payload_too_large"),
            "campo error deve sinalizar ipc_payload_too_large, obtido: {:?}",
            resp.error
        );
    }

    // 2. Cliente admin (send_admin_command): listener respondendo > MAX_SAFETY_IPC_LINE_BYTES
    //    sem '\n' deve falhar fechado sem leitura ilimitada.
    let mock_admin_sock = dir.join("mock-oversized-admin.sock");
    let mock_admin_listener =
        UnixListener::bind(&mock_admin_sock).expect("vincular mock admin listener");
    let mock_admin_task = tokio::spawn(async move {
        if let Ok((stream, _)) = mock_admin_listener.accept().await {
            let (read_half, mut write_half) = stream.into_split();
            let mut req_reader = BufReader::new(read_half);
            let mut req_line = String::new();
            let _ = req_reader.read_line(&mut req_line).await;
            let oversized = vec![b'B'; MAX_SAFETY_IPC_LINE_BYTES + 256];
            let _ = write_half.write_all(&oversized).await;
            let _ = write_half.flush().await;
            tokio::time::sleep(Duration::from_millis(500)).await;
        }
    });

    let started = Instant::now();
    let admin_client_err = send_admin_command(&mock_admin_sock, &GatewayAdminCommand::Status)
        .await
        .expect_err("send_admin_command deve rejeitar resposta oversized em modo fail-closed");
    let elapsed = started.elapsed();
    mock_admin_task.abort();
    assert!(
        admin_client_err.contains(FAIL_CLOSED_PAYLOAD_TOO_LARGE),
        "erro de send_admin_command deve conter {FAIL_CLOSED_PAYLOAD_TOO_LARGE}, obtido: {admin_client_err}"
    );
    assert!(
        elapsed < DEFAULT_ADMIN_READ_TIMEOUT,
        "rejeição em send_admin_command deve ocorrer antes de DEFAULT_ADMIN_READ_TIMEOUT (elapsed={elapsed:?})"
    );

    // 3. Cliente do daemon (SafetyDaemonClient::send_command): listener respondendo
    //    > MAX_SAFETY_IPC_LINE_BYTES sem '\n' deve retornar InvalidResponse("ipc_payload_too_large").
    let mock_daemon_sock = dir.join("mock-oversized-daemon.sock");
    let mock_daemon_listener =
        UnixListener::bind(&mock_daemon_sock).expect("vincular mock daemon listener");
    let mock_daemon_task = tokio::spawn(async move {
        if let Ok((stream, _)) = mock_daemon_listener.accept().await {
            let (read_half, mut write_half) = stream.into_split();
            let mut req_reader = BufReader::new(read_half);
            let mut req_line = String::new();
            let _ = req_reader.read_line(&mut req_line).await;
            let oversized = vec![b'C'; MAX_SAFETY_IPC_LINE_BYTES + 256];
            let _ = write_half.write_all(&oversized).await;
            let _ = write_half.flush().await;
            tokio::time::sleep(Duration::from_millis(500)).await;
        }
    });

    let client_timeout = Duration::from_secs(2);
    let oversized_daemon_client = SafetyDaemonClient::new(&mock_daemon_sock, client_timeout);
    let started = Instant::now();
    let daemon_err = oversized_daemon_client
        .send_command(&SafetyIpcCommand::Status)
        .await
        .expect_err("SafetyDaemonClient::send_command deve rejeitar resposta oversized");
    let elapsed = started.elapsed();
    mock_daemon_task.abort();

    assert!(
        matches!(
            daemon_err,
            SafetyClientError::InvalidResponse(ref msg) if msg == "ipc_payload_too_large"
        ),
        "esperado SafetyClientError::InvalidResponse(\"ipc_payload_too_large\"), obtido: {daemon_err:?}"
    );
    assert!(
        elapsed < client_timeout,
        "rejeição em SafetyDaemonClient::send_command deve ocorrer antes do timeout (elapsed={elapsed:?})"
    );

    admin_handle.abort();
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn jules_bridge_rejects_unauthorized_uid_and_duplicate_json() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let dir = unique_dir("jules-bridge-hardened-strict-json");
    let daemon_sock = dir.join("safety-daemon.sock");
    let sidecar_sock = dir.join("sidecar.sock");
    let unauth_gateway_sock = dir.join("gateway-unauth.sock");
    let gateway_sock = dir.join("gateway-auth.sock");

    let uid = current_uid();
    let other_uid = if uid == u32::MAX { uid - 1 } else { uid + 1 };

    let clock = Arc::new(MockMonotonicClock::new(1_000_000_000));
    let daemon_key = SigningKey::from_bytes(&[0x61u8; 32]);
    let (daemon_journal, _daemon_writer) = arkhe_safety_daemon::audit::AuditJournalHandle::spawn(
        dir.join("daemon-audit.ndjson"),
        daemon_key.clone(),
        arkhe_safety_daemon::audit::DEFAULT_AUDIT_QUEUE_CAPACITY,
    )
    .unwrap();
    let engine = Arc::new(
        SafetyPlaneEngine::new(
            SafetyPlaneConfig {
                arkhe_uids: vec![uid],
                operator_uids: vec![uid],
                limits: HashMap::new(),
                initial_joints: vec![],
                verifying_key: None,
                watchdog_thresholds: WatchdogThresholds::default(),
                active_stop_config: ActiveStopConfig::default(),
                pinned_cpu: None,
                capabilities: vec![],
            },
            clock,
            daemon_key,
            daemon_journal,
        )
        .expect("SafetyPlaneEngine válido"),
    );
    let daemon_handle = serve_unix_socket(&daemon_sock, engine.clone())
        .await
        .expect("iniciar safety-daemon");

    let sidecar_key = SigningKey::from_bytes(&[0x62u8; 32]);
    let (sidecar_calls, sidecar_task) = spawn_mock_jules_sidecar(&sidecar_sock, sidecar_key).await;

    let gateway_key = SigningKey::from_bytes(&[0x63u8; 32]);
    let daemon_client = SafetyDaemonClient::new(&daemon_sock, Duration::from_millis(300));
    let bridge = Arc::new(JulesBridge::new(
        daemon_client,
        &sidecar_sock,
        Duration::from_millis(300),
        gateway_key,
        "gateway-hardened-1",
        ContentHash::hash(b"gateway-model"),
    ));

    // 1. UID não autorizado em serve_jules_bridge deve ser rejeitado fail-closed via SO_PEERCRED.
    let (unauth_tx, unauth_rx) = tokio::sync::watch::channel(false);
    let unauth_handle = serve_jules_bridge(
        &unauth_gateway_sock,
        Arc::clone(&bridge),
        vec![other_uid],
        4,
        unauth_rx,
        DEFAULT_BRIDGE_DRAIN_TIMEOUT,
    )
    .await
    .expect("vincular jules_bridge com UID distinto");

    {
        let mut client = UnixStream::connect(&unauth_gateway_sock)
            .await
            .expect("conectar ao jules_bridge não autorizado");
        let req = sample_jules_request("unauthorized caller");
        let encoded = serde_json::to_vec(&req).unwrap();
        let _ = write_frame(
            &mut client,
            &encoded,
            MAX_IPC_FRAME_BYTES,
            Duration::from_millis(300),
        )
        .await;
        let mut resp_bytes = Vec::new();
        let read_res =
            tokio::time::timeout(Duration::from_secs(1), client.read_to_end(&mut resp_bytes))
                .await
                .expect("peer não autorizado em jules_bridge deve ser encerrado rapidamente");
        assert!(
            matches!(read_res, Ok(0))
                || matches!(
                    read_res.as_ref().err().map(std::io::Error::kind),
                    Some(std::io::ErrorKind::ConnectionReset | std::io::ErrorKind::BrokenPipe)
                ),
            "peer não autorizado em jules_bridge deve ser encerrado fail-closed, obtido: {read_res:?}"
        );
        assert!(
            resp_bytes.is_empty(),
            "peer não autorizado em jules_bridge não pode receber resposta"
        );
    }
    assert_eq!(
        sidecar_calls.load(Ordering::SeqCst),
        0,
        "sidecar não pode ser acionado por peer não autorizado"
    );
    let _ = unauth_tx.send(true);
    let _ = unauth_handle.await;

    // 2. Listener autorizado com max_concurrent_connections = 1: valida semáforo pré-spawn,
    //    rejeição F0.1 de chaves JSON duplicadas e campos desconhecidos (`deny_unknown_fields`).
    let (auth_tx, auth_rx) = tokio::sync::watch::channel(false);
    let auth_handle = serve_jules_bridge(
        &gateway_sock,
        Arc::clone(&bridge),
        vec![uid],
        1,
        auth_rx,
        DEFAULT_BRIDGE_DRAIN_TIMEOUT,
    )
    .await
    .expect("vincular jules_bridge autorizado com semáforo=1");

    // 2a. Saturação do semáforo: peer lento ocupa o único slot sem enviar o frame completo.
    {
        let mut slow_peer = UnixStream::connect(&gateway_sock)
            .await
            .expect("conectar peer lento");
        slow_peer
            .write_all(&[0u8, 0u8])
            .await
            .expect("enviar cabeçalho parcial");
        tokio::time::sleep(Duration::from_millis(30)).await;

        let mut overflow_peer = UnixStream::connect(&gateway_sock)
            .await
            .expect("conectar peer excedente");
        let valid_encoded = serde_json::to_vec(&sample_jules_request("overflow")).unwrap();
        let _ = write_frame(
            &mut overflow_peer,
            &valid_encoded,
            MAX_IPC_FRAME_BYTES,
            Duration::from_millis(200),
        )
        .await;
        let mut overflow_resp = Vec::new();
        let overflow_res = tokio::time::timeout(
            Duration::from_secs(1),
            overflow_peer.read_to_end(&mut overflow_resp),
        )
        .await
        .expect("peer excedente acima do semáforo deve ser encerrado sem travar");
        assert!(
            matches!(overflow_res, Ok(0))
                || matches!(
                    overflow_res.as_ref().err().map(std::io::Error::kind),
                    Some(std::io::ErrorKind::ConnectionReset | std::io::ErrorKind::BrokenPipe)
                ),
            "peer excedente deve ser rejeitado pelo semáforo pré-spawn, obtido: {overflow_res:?}"
        );
        assert!(overflow_resp.is_empty());

        // Encerra o peer lento para liberar o semáforo imediatamente.
        drop(slow_peer);
        tokio::time::sleep(Duration::from_millis(30)).await;
    }

    // 2b. Chaves JSON duplicadas (raiz e aninhada) e campos extras devem ser rejeitados fail-closed.
    let base_req = sample_jules_request("strict json check");
    let base_json = serde_json::to_string(&base_req).unwrap();
    let policy_digest_json = serde_json::to_string(&base_req.policy_digest).unwrap();

    // Chave duplicada na raiz (`policy_digest`).
    let dup_root_json = format!(
        "{},\"policy_digest\":{}}}",
        base_json.trim_end_matches('}'),
        policy_digest_json
    );
    // Chave duplicada aninhada (`requested_by` dentro de `intent`).
    let dup_nested_json = base_json.replacen(
        "\"requested_by\":",
        "\"requested_by\":\"did:arkhe:dup\",\"requested_by\":",
        1,
    );
    // Campo desconhecido (`deny_unknown_fields`).
    let extra_field_json = format!(
        "{},\"unexpected_field\":true}}",
        base_json.trim_end_matches('}')
    );

    for (label, raw_payload) in [
        ("duplicate_root_key", dup_root_json),
        ("duplicate_nested_key", dup_nested_json),
        ("unknown_field", extra_field_json),
    ] {
        let mut client = UnixStream::connect(&gateway_sock)
            .await
            .expect("conectar ao jules_bridge autorizado");
        write_frame(
            &mut client,
            raw_payload.as_bytes(),
            MAX_IPC_FRAME_BYTES,
            Duration::from_secs(1),
        )
        .await
        .expect("enviar frame malformado");
        let mut resp_bytes = Vec::new();
        let read_res =
            tokio::time::timeout(Duration::from_secs(1), client.read_to_end(&mut resp_bytes))
                .await
                .unwrap_or_else(|_| panic!("timeout aguardando fechamento para caso {label}"));
        assert!(
            matches!(read_res, Ok(0))
                || matches!(
                    read_res.as_ref().err().map(std::io::Error::kind),
                    Some(std::io::ErrorKind::ConnectionReset | std::io::ErrorKind::BrokenPipe)
                ),
            "caso {label} deve ser rejeitado fail-closed sem resposta, obtido: {read_res:?}"
        );
        assert!(
            resp_bytes.is_empty(),
            "caso {label} não pode retornar resposta"
        );
    }
    assert_eq!(
        sidecar_calls.load(Ordering::SeqCst),
        0,
        "payloads inválidos (duplicados/campos extras) não podem atingir o sidecar"
    );

    // 2c. Requisição válida após as rejeições deve ser processada normalmente.
    let valid_resp = send_jules_frame_request(&gateway_sock, &base_req)
        .await
        .expect("requisição válida deve passar após rejeições fail-closed");
    assert!(matches!(valid_resp, SidecarEvalResponse::Cleared(_)));
    assert_eq!(sidecar_calls.load(Ordering::SeqCst), 1);

    let _ = auth_tx.send(true);
    let _ = auth_handle.await;
    daemon_handle.abort();
    sidecar_task.abort();
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn admin_socket_enforces_hardened_listener_semaphore_and_strict_json() {
    use arkhe_safety_gateway::admin_socket::GatewayAdminResponse;
    use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};

    let dir = unique_dir("admin-socket-hardened-strict-json");
    let daemon_sock = dir.join("safety-daemon.sock");
    let unauth_admin_sock = dir.join("admin-unauth.sock");
    let admin_sock = dir.join("admin-auth.sock");

    let uid = current_uid();
    let other_uid = if uid == u32::MAX { uid - 1 } else { uid + 1 };

    let clock = Arc::new(MockMonotonicClock::new(1_000_000_000));
    let daemon_key = SigningKey::from_bytes(&[0x71u8; 32]);
    let (daemon_journal, _daemon_writer) = arkhe_safety_daemon::audit::AuditJournalHandle::spawn(
        dir.join("daemon-audit.ndjson"),
        daemon_key.clone(),
        arkhe_safety_daemon::audit::DEFAULT_AUDIT_QUEUE_CAPACITY,
    )
    .unwrap();
    let engine = Arc::new(
        SafetyPlaneEngine::new(
            SafetyPlaneConfig {
                arkhe_uids: vec![uid],
                operator_uids: vec![uid],
                limits: HashMap::new(),
                initial_joints: vec![],
                verifying_key: None,
                watchdog_thresholds: WatchdogThresholds::default(),
                active_stop_config: ActiveStopConfig::default(),
                pinned_cpu: None,
                capabilities: vec![],
            },
            clock,
            daemon_key,
            daemon_journal,
        )
        .expect("SafetyPlaneEngine válido"),
    );
    let daemon_handle = serve_unix_socket(&daemon_sock, engine)
        .await
        .expect("iniciar safety-daemon");

    let daemon_client = SafetyDaemonClient::new(&daemon_sock, Duration::from_millis(300));
    let admin_ep = Arc::new(AdminEndpoint::new(daemon_client, vec![uid]));

    // 1. UID não autorizado rejeitado pré-spawn pelo HardenedUnixListener.
    let (unauth_tx, unauth_rx) = tokio::sync::watch::channel(false);
    let unauth_handle = serve_admin_socket(
        &unauth_admin_sock,
        Arc::clone(&admin_ep),
        vec![other_uid],
        4,
        unauth_rx,
        Duration::from_millis(200),
        DEFAULT_ADMIN_DRAIN_TIMEOUT,
    )
    .await
    .expect("vincular admin_socket com UID distinto");

    {
        let mut client = UnixStream::connect(&unauth_admin_sock)
            .await
            .expect("conectar ao admin_socket não autorizado");
        let _ = client.write_all(b"{\"command\":\"status\"}\n").await;
        let mut resp_bytes = Vec::new();
        let read_res =
            tokio::time::timeout(Duration::from_secs(1), client.read_to_end(&mut resp_bytes))
                .await
                .expect("peer não autorizado em admin_socket deve encerrar rapidamente");
        assert!(
            matches!(read_res, Ok(0))
                || matches!(
                    read_res.as_ref().err().map(std::io::Error::kind),
                    Some(std::io::ErrorKind::ConnectionReset | std::io::ErrorKind::BrokenPipe)
                ),
            "peer não autorizado deve ser encerrado fail-closed, obtido: {read_res:?}"
        );
        assert!(resp_bytes.is_empty());
    }
    let _ = unauth_tx.send(true);
    let _ = unauth_handle.await;

    // 2. Semáforo = 1 + rejeição F0.1 de chaves duplicadas e campos desconhecidos.
    let (auth_tx, auth_rx) = tokio::sync::watch::channel(false);
    let auth_handle = serve_admin_socket(
        &admin_sock,
        Arc::clone(&admin_ep),
        vec![uid],
        1,
        auth_rx,
        Duration::from_millis(250),
        DEFAULT_ADMIN_DRAIN_TIMEOUT,
    )
    .await
    .expect("vincular admin_socket autorizado");

    // 2a. Saturação do semáforo.
    {
        let mut slow_peer = UnixStream::connect(&admin_sock)
            .await
            .expect("conectar peer lento");
        slow_peer
            .write_all(b"{\"command\":")
            .await
            .expect("enviar linha parcial");
        tokio::time::sleep(Duration::from_millis(30)).await;

        let mut overflow_peer = UnixStream::connect(&admin_sock)
            .await
            .expect("conectar peer excedente");
        let _ = overflow_peer.write_all(b"{\"command\":\"status\"}\n").await;
        let mut overflow_resp = Vec::new();
        let overflow_res = tokio::time::timeout(
            Duration::from_secs(1),
            overflow_peer.read_to_end(&mut overflow_resp),
        )
        .await
        .expect("peer excedente em admin_socket deve ser encerrado sem travar");
        assert!(
            matches!(overflow_res, Ok(0))
                || matches!(
                    overflow_res.as_ref().err().map(std::io::Error::kind),
                    Some(std::io::ErrorKind::ConnectionReset | std::io::ErrorKind::BrokenPipe)
                ),
            "peer excedente em admin_socket deve ser rejeitado pelo semáforo, obtido: {overflow_res:?}"
        );
        assert!(overflow_resp.is_empty());

        drop(slow_peer);
        tokio::time::sleep(Duration::from_millis(30)).await;
    }

    // 2b. Chaves duplicadas e campos extras em GatewayAdminCommand (`Status` e `TriggerEStop`).
    for (label, raw_cmd) in [
        (
            "duplicate_command_key",
            "{\"command\":\"status\",\"command\":\"trigger_e_stop\"}\n",
        ),
        (
            "duplicate_reason_key",
            "{\"command\":\"trigger_e_stop\",\"reason\":\"a\",\"reason\":\"b\"}\n",
        ),
        (
            "extra_field_on_status",
            "{\"command\":\"status\",\"extra\":1}\n",
        ),
        (
            "extra_field_on_trigger_estop",
            "{\"command\":\"trigger_e_stop\",\"reason\":\"test\",\"extra\":true}\n",
        ),
    ] {
        let mut stream = UnixStream::connect(&admin_sock)
            .await
            .expect("conectar ao admin_socket autorizado");
        stream
            .write_all(raw_cmd.as_bytes())
            .await
            .expect("enviar comando inválido");
        stream.flush().await.expect("flush comando inválido");
        let mut line = String::new();
        let mut reader = BufReader::new(stream);
        let n = tokio::time::timeout(Duration::from_secs(1), reader.read_line(&mut line))
            .await
            .unwrap_or_else(|_| panic!("timeout aguardando resposta fail-closed para {label}"))
            .expect("ler resposta fail-closed");
        assert!(n > 0, "caso {label} deve retornar resposta fail-closed");
        let resp: GatewayAdminResponse =
            serde_json::from_str(line.trim()).expect("decodificar GatewayAdminResponse");
        assert!(!resp.ok, "caso {label} deve falhar fechado");
        assert_eq!(
            resp.code, "FAIL_CLOSED_INVALID_COMMAND",
            "caso {label} deve retornar FAIL_CLOSED_INVALID_COMMAND, obtido: {resp:?}"
        );
    }

    // 2c. Comando válido continua funcionando normalmente.
    let status_resp = send_admin_command(&admin_sock, &GatewayAdminCommand::Status)
        .await
        .expect("Status válido deve responder normalmente");
    assert!(status_resp.ok);
    assert!(!status_resp.estop_active);

    let _ = auth_tx.send(true);
    let _ = auth_handle.await;
    daemon_handle.abort();
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn gateway_hardened_uds_and_strict_f01_json_reject_unknown_fields_duplicates_and_overflow() {
    use arkhe_safety_gateway::admin_socket::{
        parse_admin_command, serve_admin_socket_with_config, GatewayAdminResponse,
    };
    use arkhe_safety_gateway::jules_bridge::serve_jules_bridge_with_config;
    use arkhe_safety_transport::HardenedUnixListenerConfig;
    use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};

    let dir = unique_dir("hardened-uds-f01");
    let uid = current_uid();

    // 1. SidecarEvalRequest: rejeita campos desconhecidos (#[serde(deny_unknown_fields)])
    //    e chaves duplicadas (F0.1).
    let req = sample_jules_request("strict-f01");
    let mut req_val = serde_json::to_value(&req).unwrap();
    req_val
        .as_object_mut()
        .unwrap()
        .insert("unexpected_field".into(), serde_json::json!(true));
    let req_with_unknown = serde_json::to_vec(&req_val).unwrap();
    assert!(
        arkhe_core::canonical::from_strict_json_slice::<SidecarEvalRequest>(&req_with_unknown)
            .is_err(),
        "SidecarEvalRequest deve rejeitar campo desconhecido"
    );

    let req_json = serde_json::to_string(&req).unwrap();
    let req_with_dup = format!(
        "{},\"policy_digest\":{}}}",
        &req_json[..req_json.len() - 1],
        serde_json::to_string(&req.policy_digest).unwrap()
    );
    assert!(
        arkhe_core::canonical::from_strict_json_slice::<SidecarEvalRequest>(
            req_with_dup.as_bytes()
        )
        .is_err(),
        "SidecarEvalRequest deve rejeitar chave JSON duplicada (F0.1)"
    );

    // 2. GatewayAdminCommand: rejeita campos desconhecidos e chaves duplicadas (F0.1)
    //    em ambas as variantes (status e trigger_e_stop).
    assert!(
        parse_admin_command(r#"{"command":"status","extra":1}"#).is_err(),
        "GatewayAdminCommand::Status deve rejeitar campo desconhecido"
    );
    assert!(
        parse_admin_command(r#"{"command":"trigger_e_stop","reason":"x","extra":1}"#).is_err(),
        "GatewayAdminCommand::TriggerEStop deve rejeitar campo desconhecido"
    );
    assert!(
        parse_admin_command(r#"{"command":"trigger_e_stop","reason":"a","reason":"b"}"#).is_err(),
        "GatewayAdminCommand deve rejeitar chave duplicada (F0.1)"
    );
    assert!(
        parse_admin_command(r#"{"command":"status","com\u006dand":"status"}"#).is_err(),
        "GatewayAdminCommand deve rejeitar chave duplicada por escape Unicode (F0.1)"
    );

    // 3. HardenedUnixListener em serve_admin_socket_with_config:
    //    (a) rejeita payload com campo desconhecido/duplicado over-the-wire com FAIL_CLOSED_INVALID_COMMAND;
    //    (b) aplica semáforo max_concurrent_connections=1 (2ª conexão simultânea recebe EOF imediato).
    let admin_sock = dir.join("admin-hardened.sock");
    let unused_daemon_sock = dir.join("unused-daemon.sock");
    let daemon_client = SafetyDaemonClient::new(&unused_daemon_sock, Duration::from_millis(300));
    let admin_ep = Arc::new(AdminEndpoint::new(daemon_client.clone(), vec![uid]));
    let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
    let admin_cfg = HardenedUnixListenerConfig {
        allowed_peer_uids: vec![uid],
        max_concurrent_connections: 1,
        read_timeout: Duration::from_millis(500),
        ..HardenedUnixListenerConfig::default()
    };
    let admin_handle = serve_admin_socket_with_config(
        &admin_sock,
        admin_ep,
        admin_cfg,
        shutdown_rx.clone(),
        DEFAULT_ADMIN_DRAIN_TIMEOUT,
    )
    .await
    .expect("vincular socket admin endurecido");

    // 3a. Comando com chave duplicada recebe FAIL_CLOSED_INVALID_COMMAND.
    {
        let mut stream = UnixStream::connect(&admin_sock).await.unwrap();
        stream
            .write_all(b"{\"command\":\"status\",\"command\":\"status\"}\n")
            .await
            .unwrap();
        stream.flush().await.unwrap();
        let mut reader = BufReader::new(stream);
        let mut line = String::new();
        reader.read_line(&mut line).await.unwrap();
        let resp: GatewayAdminResponse = serde_json::from_str(line.trim()).unwrap();
        assert!(!resp.ok);
        assert_eq!(resp.code, "FAIL_CLOSED_INVALID_COMMAND");
        assert!(resp.estop_active);
    }

    // 3b. Saturação do semáforo (max_concurrent_connections = 1):
    //     1º peer ocioso ocupa o único slot; 2º peer é encerrado imediatamente (EOF).
    {
        let _holder = UnixStream::connect(&admin_sock).await.unwrap();
        tokio::time::sleep(Duration::from_millis(40)).await;
        let mut overflow = UnixStream::connect(&admin_sock).await.unwrap();
        let mut buf = [0u8; 8];
        let n = tokio::time::timeout(Duration::from_millis(200), overflow.read(&mut buf))
            .await
            .expect("conexão excedente no socket admin deve receber EOF imediato")
            .expect("leitura da conexão excedente");
        assert_eq!(n, 0, "semáforo saturado deve fechar conexão excedente");
    }

    // 4. HardenedUnixListener em serve_jules_bridge_with_config:
    //    (a) semáforo max_concurrent_connections=1 fecha conexão excedente;
    //    (b) rejeita UID não autorizado via SO_PEERCRED.
    let bridge_sock = dir.join("bridge-hardened.sock");
    let bridge = Arc::new(JulesBridge::new(
        daemon_client,
        dir.join("unused-sidecar.sock"),
        Duration::from_millis(300),
        SigningKey::from_bytes(&[0x55u8; 32]),
        "gw-hardened",
        ContentHash::hash(b"model-hardened"),
    ));
    let bridge_cfg = HardenedUnixListenerConfig {
        allowed_peer_uids: vec![uid.saturating_add(1)],
        max_concurrent_connections: 1,
        read_timeout: Duration::from_millis(500),
        ..HardenedUnixListenerConfig::default()
    };
    let bridge_handle = serve_jules_bridge_with_config(
        &bridge_sock,
        bridge,
        bridge_cfg,
        shutdown_rx,
        DEFAULT_BRIDGE_DRAIN_TIMEOUT,
    )
    .await
    .expect("vincular socket jules bridge endurecido");

    {
        let mut unauth = UnixStream::connect(&bridge_sock).await.unwrap();
        let mut buf = [0u8; 8];
        let n = tokio::time::timeout(Duration::from_millis(200), unauth.read(&mut buf))
            .await
            .expect("peer não autorizado no jules bridge deve ser desconectado")
            .expect("leitura de peer não autorizado");
        assert_eq!(n, 0, "UID não autorizado deve receber EOF fail-closed");
    }

    let _ = shutdown_tx.send(true);
    let _ = tokio::time::timeout(Duration::from_secs(2), admin_handle).await;
    let _ = tokio::time::timeout(Duration::from_secs(2), bridge_handle).await;
    let _ = std::fs::remove_dir_all(&dir);
}
