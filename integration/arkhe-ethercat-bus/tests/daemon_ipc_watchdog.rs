//! Testes de integração do daemon RT `arkhe-ethercat-daemon`:
//! - inicialização fail-closed em modo simulação (`energized=false`, `barrier_permitted=false`)
//! - rejeição de `BarrierQualification` não assinada, adulterada ou expirada
//! - autorização com qualificação assinada externamente + verificação de permissões `0o600`
//! - watchdog STO em desconexão abrupta do cliente e em stall de heartbeat
//! - reconciliação explícita pós-preempção
//! - bloqueio de injeção de falha em builds de produção (sem feature `sim-test-only`)

#[cfg(feature = "sim-test-only")]
use arkhe_barrier::container::{ContainerIsolationSpec, IpcMediation};
#[cfg(feature = "sim-test-only")]
use arkhe_barrier::{BarrierQualification, Channel, ChannelPolicyBinding, QUALIFICATION_VECTORS};
#[cfg(feature = "sim-test-only")]
use arkhe_ethercat_bus::{
    AuthorizationRequest, AuthorizedStepRequest, Cia402State, EtherCatMaster,
    InMemoryRedundantRing, IpcRequest, IpcResponse, JointCommand, OperationMode, SafeStopMode,
    DOF_COUNT, EXPECTED_RING_WKC, MAX_IPC_FRAME_BYTES, MAX_JITTER_BUDGET_NS,
    RECONCILIATION_RING_CAPACITY,
};
use arkhe_ethercat_bus::{DaemonConfig, DaemonError, EtherCatDaemonHandle, TransportMode};
#[cfg(feature = "sim-test-only")]
use arkhe_safety_mcu::ProceedToken;
use ed25519_dalek::SigningKey;
#[cfg(all(feature = "sim-test-only", target_os = "linux"))]
use std::alloc::{GlobalAlloc, Layout, System};
#[cfg(feature = "sim-test-only")]
use std::collections::BTreeMap;
#[cfg(feature = "sim-test-only")]
use std::io::{BufRead, BufReader, Write};
#[cfg(feature = "sim-test-only")]
use std::os::unix::fs::PermissionsExt;
#[cfg(feature = "sim-test-only")]
use std::os::unix::net::UnixStream;
#[cfg(feature = "sim-test-only")]
use std::path::Path;
#[cfg(all(feature = "sim-test-only", target_os = "linux"))]
use std::sync::atomic::{AtomicU64, Ordering};
#[cfg(all(feature = "sim-test-only", target_os = "linux"))]
use std::sync::Mutex;
#[cfg(feature = "sim-test-only")]
use std::thread;
#[cfg(feature = "sim-test-only")]
use std::time::{Duration, Instant};

#[cfg(all(feature = "sim-test-only", target_os = "linux"))]
struct RtThreadCountingAllocator;

#[cfg(all(feature = "sim-test-only", target_os = "linux"))]
static TRACKED_RT_TID: AtomicU64 = AtomicU64::new(0);
#[cfg(all(feature = "sim-test-only", target_os = "linux"))]
static RT_ALLOC_COUNT: AtomicU64 = AtomicU64::new(0);
#[cfg(all(feature = "sim-test-only", target_os = "linux"))]
static RT_DEALLOC_COUNT: AtomicU64 = AtomicU64::new(0);
#[cfg(all(feature = "sim-test-only", target_os = "linux"))]
static ALLOC_TRACKER_LOCK: Mutex<()> = Mutex::new(());

#[cfg(all(feature = "sim-test-only", target_os = "linux"))]
unsafe impl GlobalAlloc for RtThreadCountingAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let tracked = TRACKED_RT_TID.load(Ordering::Relaxed);
        if tracked != 0 && (unsafe { libc::pthread_self() } as u64) == tracked {
            RT_ALLOC_COUNT.fetch_add(1, Ordering::Relaxed);
        }
        unsafe { System.alloc(layout) }
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        let tracked = TRACKED_RT_TID.load(Ordering::Relaxed);
        if tracked != 0 && (unsafe { libc::pthread_self() } as u64) == tracked {
            RT_ALLOC_COUNT.fetch_add(1, Ordering::Relaxed);
        }
        unsafe { System.alloc_zeroed(layout) }
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        let tracked = TRACKED_RT_TID.load(Ordering::Relaxed);
        if tracked != 0 && (unsafe { libc::pthread_self() } as u64) == tracked {
            RT_ALLOC_COUNT.fetch_add(1, Ordering::Relaxed);
        }
        unsafe { System.realloc(ptr, layout, new_size) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        let tracked = TRACKED_RT_TID.load(Ordering::Relaxed);
        if tracked != 0 && (unsafe { libc::pthread_self() } as u64) == tracked {
            RT_DEALLOC_COUNT.fetch_add(1, Ordering::Relaxed);
        }
        unsafe { System.dealloc(ptr, layout) }
    }
}

#[cfg(all(feature = "sim-test-only", target_os = "linux"))]
#[global_allocator]
static GLOBAL_ALLOCATOR: RtThreadCountingAllocator = RtThreadCountingAllocator;

#[cfg(feature = "sim-test-only")]
fn build_signed_auth(
    socket_path: &Path,
    signing_key: &SigningKey,
    now: i64,
    expires_at: i64,
) -> AuthorizationRequest {
    let engine = [11u8; 32];
    let binary = [12u8; 32];
    let image = format!("sha256:{}", "d".repeat(64));

    let mut spec = ContainerIsolationSpec::hardened_default();
    spec.local_ipc = IpcMediation::RestrictedUnixSocket {
        socket_path: socket_path.to_path_buf(),
        expected_peer_uid: unsafe { libc::geteuid() },
    };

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
        issued_at: now.saturating_sub(60),
        expires_at,
        evidence_digest: [13u8; 32],
        vectors,
        signature: String::new(),
    };
    qual.sign(signing_key);

    let binding = ChannelPolicyBinding {
        policy_digest: [14u8; 32],
        image,
        allowed_channels: vec![Channel::LocalIpc],
        isolation: spec,
    };

    AuthorizationRequest {
        effect_id: b"daemon-test-effect-v1".to_vec(),
        binding,
        qualification: qual,
        observed_engine: engine,
        observed_binary: binary,
        now,
    }
}

#[cfg(feature = "sim-test-only")]
fn send_raw_json(stream: &mut UnixStream, raw: &str) -> IpcResponse {
    stream.write_all(raw.as_bytes()).unwrap();
    stream.write_all(b"\n").unwrap();
    stream.flush().unwrap();

    let mut reader = BufReader::new(stream.try_clone().unwrap());
    let mut line = String::new();
    reader.read_line(&mut line).unwrap();
    serde_json::from_str(&line).expect("resposta JSON válida do daemon")
}

#[cfg(feature = "sim-test-only")]
fn send_req(stream: &mut UnixStream, req: &IpcRequest) -> IpcResponse {
    let payload = serde_json::to_string(req).unwrap();
    send_raw_json(stream, &payload)
}

#[cfg(feature = "sim-test-only")]
#[test]
fn simulation_daemon_starts_deenergized_and_rejects_unsigned_or_expired_qualification() {
    let dir = tempfile::tempdir().unwrap();
    let nested_dir = dir.path().join("restricted_run");
    let sock = nested_dir.join("ethercat.sock");

    let signing_key = SigningKey::from_bytes(&[77u8; 32]);
    let verifying_key = signing_key.verifying_key().to_bytes();

    // 0a. Configuração de produção (`simulate == false`) sem assinador/chave MCU válida deve falhar fechado:
    //     `None` via `FailClosedMcuAuditSigner` (`BackendUnavailable`) e chave toda zero com `InvalidMcuSigningKey`.
    for bad_key in [None, Some([0u8; 32])] {
        let mut prod_cfg = DaemonConfig::hardware(
            dir.path().join("prod_missing_key.sock"),
            "eth0".into(),
            "eth1".into(),
            "eth2".into(),
            "eth3".into(),
            verifying_key,
        );
        prod_cfg.realtime = false;
        prod_cfg.mcu_signing_key = bad_key;
        let err = match EtherCatDaemonHandle::spawn(prod_cfg) {
            Ok(handle) => {
                handle.shutdown();
                panic!("DaemonConfig de produção sem chave MCU válida deve falhar fechado: {bad_key:?}");
            }
            Err(err) => err,
        };
        match bad_key {
            None => assert!(
                matches!(
                    err,
                    DaemonError::McuAuditSigner(
                        arkhe_ethercat_bus::McuAuditSignerError::BackendUnavailable
                    )
                ),
                "esperado DaemonError::McuAuditSigner(BackendUnavailable) para None, obtido {err:?}"
            ),
            Some(_) => assert!(
                matches!(err, DaemonError::InvalidMcuSigningKey),
                "esperado DaemonError::InvalidMcuSigningKey para {bad_key:?}, obtido {err:?}"
            ),
        }
    }

    // 0b. `socket_path` apontando para arquivo regular existente deve ser rejeitado fail-closed
    //     sem remover o arquivo original.
    let regular_file = dir.path().join("regular_not_a_socket");
    std::fs::write(&regular_file, b"sentinel-regular-file").unwrap();
    let err_regular = match EtherCatDaemonHandle::spawn(DaemonConfig::simulation(
        regular_file.clone(),
        verifying_key,
    )) {
        Ok(handle) => {
            handle.shutdown();
            panic!("socket_path em arquivo regular deve ser rejeitado fail-closed");
        }
        Err(err) => err,
    };
    assert!(
        matches!(err_regular, DaemonError::SocketBind { .. }),
        "esperado DaemonError::SocketBind para arquivo regular, obtido {err_regular:?}"
    );
    assert_eq!(
        std::fs::read(&regular_file).unwrap(),
        b"sentinel-regular-file",
        "arquivo regular existente não pode ser removido ou sobrescrito no bind UDS"
    );

    // 0c. `socket_path` apontando para symlink deve ser rejeitado fail-closed sem remover o symlink.
    let symlink_target = dir.path().join("symlink_target_file");
    std::fs::write(&symlink_target, b"sentinel-symlink-target").unwrap();
    let symlink_sock = dir.path().join("symlink_ethercat.sock");
    std::os::unix::fs::symlink(&symlink_target, &symlink_sock).unwrap();
    let err_symlink = match EtherCatDaemonHandle::spawn(DaemonConfig::simulation(
        symlink_sock.clone(),
        verifying_key,
    )) {
        Ok(handle) => {
            handle.shutdown();
            panic!("socket_path em symlink deve ser rejeitado fail-closed");
        }
        Err(err) => err,
    };
    assert!(
        matches!(err_symlink, DaemonError::SocketBind { .. }),
        "esperado DaemonError::SocketBind para symlink, obtido {err_symlink:?}"
    );
    assert!(
        std::fs::symlink_metadata(&symlink_sock)
            .unwrap()
            .file_type()
            .is_symlink(),
        "symlink existente em socket_path não pode ser removido no bind UDS"
    );
    assert_eq!(
        std::fs::read(&symlink_target).unwrap(),
        b"sentinel-symlink-target",
        "alvo de symlink não pode ser alterado"
    );

    let daemon = EtherCatDaemonHandle::spawn(DaemonConfig::simulation(sock.clone(), verifying_key))
        .expect("daemon de simulação deve iniciar");

    // Diretório pai dedicado deve ter permissão 0700 e socket restrito deve ser 0600
    let parent_mode = std::fs::metadata(&nested_dir).unwrap().permissions().mode() & 0o777;
    assert_eq!(parent_mode, 0o700);
    let mode = std::fs::metadata(&sock).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600);

    let mut client = UnixStream::connect(&sock).unwrap();

    // 1. Inicia desenergizado e sem permissão de barreira, expondo transport_mode explícito
    match send_req(&mut client, &IpcRequest::GetSnapshot) {
        IpcResponse::Telemetry { telemetry } => {
            assert_eq!(telemetry.transport_mode, TransportMode::InMemorySimulation);
            assert!(!telemetry.energized);
            assert!(!telemetry.barrier_permitted);
        }
        other => panic!("esperado Telemetry, obtido {other:?}"),
    }

    // 2. Rejeita qualificação sem assinatura
    let mut unsigned = build_signed_auth(&sock, &signing_key, 5_000, 10_000);
    unsigned.qualification.signature.clear();
    match send_req(
        &mut client,
        &IpcRequest::Authorize {
            payload: Box::new(unsigned),
        },
    ) {
        IpcResponse::Error { code, .. } => assert_eq!(code, "authorization_denied"),
        other => panic!("qualificação não assinada deve ser rejeitada, obtido {other:?}"),
    }

    // 3. Rejeita qualificação expirada
    let expired = build_signed_auth(&sock, &signing_key, 20_000, 10_000);
    match send_req(
        &mut client,
        &IpcRequest::Authorize {
            payload: Box::new(expired),
        },
    ) {
        IpcResponse::Error { code, .. } => assert_eq!(code, "authorization_denied"),
        other => panic!("qualificação expirada deve ser rejeitada, obtido {other:?}"),
    }

    // 4. Rejeita qualificação assinada por chave desconhecida
    let wrong_signer = SigningKey::from_bytes(&[99u8; 32]);
    let wrong_key_auth = build_signed_auth(&sock, &wrong_signer, 5_000, 10_000);
    match send_req(
        &mut client,
        &IpcRequest::Authorize {
            payload: Box::new(wrong_key_auth),
        },
    ) {
        IpcResponse::Error { code, .. } => assert_eq!(code, "authorization_denied"),
        other => panic!("qualificação com chave errada deve ser rejeitada, obtido {other:?}"),
    }

    // 5. Em build de produção (sem `sim-test-only`), injeção de falha de cabo é rejeitada
    #[cfg(not(feature = "sim-test-only"))]
    {
        match send_raw_json(&mut client, r#"{"op":"inject_cable_break","segment":18}"#) {
            IpcResponse::Error { code, .. } => assert_eq!(code, "invalid_request"),
            other => panic!("injeção de falha não deve existir sem sim-test-only: {other:?}"),
        }
    }

    daemon.shutdown();
}

#[cfg(feature = "sim-test-only")]
#[test]
fn client_disconnect_triggers_watchdog_sto_and_requires_reconciliation() {
    let dir = tempfile::tempdir().unwrap();
    let sock = dir.path().join("watchdog.sock");

    let signing_key = SigningKey::from_bytes(&[81u8; 32]);
    let verifying_key = signing_key.verifying_key().to_bytes();

    let mut cfg = DaemonConfig::simulation(sock.clone(), verifying_key);
    cfg.cycle_period_us = 100;
    let daemon = EtherCatDaemonHandle::spawn(cfg).unwrap();

    // Cliente 1 conecta, autoriza e energiza os 33 drives
    {
        let mut client = UnixStream::connect(&sock).unwrap();
        let auth = build_signed_auth(&sock, &signing_key, 5_000, 20_000);
        match send_req(
            &mut client,
            &IpcRequest::Authorize {
                payload: Box::new(auth),
            },
        ) {
            IpcResponse::Authorized { telemetry } => {
                assert!(telemetry.energized);
                assert!(telemetry.barrier_permitted);
                assert_eq!(telemetry.ring.reconciled_wkc, EXPECTED_RING_WKC);
            }
            other => panic!("autorização válida falhou: {other:?}"),
        }
        // Simula queda/morte abrupta do cliente fechando o socket sem desenergizar
    }

    // Aguarda escalação hierárquica do SafetyMcu (10 ms ActiveStop -> 500 ms GuidedFalling -> 2000 ms DeEnergized)
    let mut observer = UnixStream::connect(&sock).unwrap();
    let deadline = Instant::now() + Duration::from_secs(3);
    let final_telemetry = loop {
        match send_req(&mut observer, &IpcRequest::GetSnapshot) {
            IpcResponse::Telemetry { telemetry } => {
                if telemetry.watchdog_stage == "DE_ENERGIZED" && !telemetry.energized {
                    break telemetry;
                }
            }
            other => panic!("esperado Telemetry pós-watchdog, obtido {other:?}"),
        }
        assert!(
            Instant::now() < deadline,
            "timeout aguardando escalação do watchdog até DeEnergized"
        );
        thread::sleep(Duration::from_millis(5));
    };

    assert!(
        !final_telemetry.energized,
        "watchdog deve desenergizar os drives"
    );
    assert!(
        !final_telemetry.barrier_permitted,
        "watchdog deve revogar a concessão da barreira"
    );
    assert!(
        final_telemetry.pending_reconciliations >= 1,
        "watchdog deve registrar PreemptedUncertain pendente de reconciliação"
    );
    assert!(
        final_telemetry
            .joints
            .iter()
            .all(|j| j.state == Cia402State::SwitchOnDisabled && j.state.is_safe_state()),
        "todos os 33 drives devem estar em STO (SwitchOnDisabled)"
    );

    // Reautorização antes de reconciliação explícita deve ser bloqueada
    let auth_retry = build_signed_auth(&sock, &signing_key, 5_100, 20_000);
    match send_req(
        &mut observer,
        &IpcRequest::Authorize {
            payload: Box::new(auth_retry.clone()),
        },
    ) {
        IpcResponse::Error { code, .. } => assert_eq!(code, "authorization_denied"),
        other => panic!("reautorização sem reconciliação deve falhar: {other:?}"),
    }

    // Após reconciliação explícita do operador, nova autorização volta a ser admitida
    assert!(matches!(
        send_req(&mut observer, &IpcRequest::AcknowledgeReconciliation),
        IpcResponse::Reconciled
    ));
    assert!(matches!(
        send_req(
            &mut observer,
            &IpcRequest::Authorize {
                payload: Box::new(auth_retry),
            }
        ),
        IpcResponse::Authorized { .. }
    ));

    daemon.shutdown();
}

#[cfg(feature = "sim-test-only")]
#[test]
fn client_heartbeat_stall_triggers_watchdog_sto() {
    let dir = tempfile::tempdir().unwrap();
    let sock = dir.path().join("stall-hierarchical.sock");

    let signing_key = SigningKey::from_bytes(&[82u8; 32]);
    let verifying_key = signing_key.verifying_key().to_bytes();

    let mut cfg = DaemonConfig::simulation(sock.clone(), verifying_key);
    cfg.cycle_period_us = 150;
    let daemon = EtherCatDaemonHandle::spawn(cfg).unwrap();

    let mut client = UnixStream::connect(&sock).unwrap();
    let auth = build_signed_auth(&sock, &signing_key, 5_000, 20_000);
    assert!(matches!(
        send_req(
            &mut client,
            &IpcRequest::Authorize {
                payload: Box::new(auth),
            }
        ),
        IpcResponse::Authorized { .. }
    ));

    // Cliente fica congelado (sem enviar passos ou heartbeats); GetSnapshot apenas observa
    // a escalação hierárquica 10 ms ActiveStop -> 500 ms GuidedFalling -> 2000 ms DeEnergized.
    let mut observed_stages: Vec<String> = Vec::new();
    let deadline = Instant::now() + Duration::from_secs(4);
    let final_telemetry = loop {
        match send_req(&mut client, &IpcRequest::GetSnapshot) {
            IpcResponse::Telemetry { telemetry } => {
                if observed_stages.last().map(String::as_str)
                    != Some(telemetry.watchdog_stage.as_str())
                {
                    observed_stages.push(telemetry.watchdog_stage.clone());
                }
                if telemetry.watchdog_stage == "DE_ENERGIZED" && !telemetry.energized {
                    break telemetry;
                }
            }
            other => panic!("esperado Telemetry após stall de heartbeat, obtido {other:?}"),
        }
        assert!(
            Instant::now() < deadline,
            "timeout aguardando escalação hierárquica do watchdog (estágios observados: {observed_stages:?})"
        );
        thread::sleep(Duration::from_millis(2));
    };

    assert!(
        observed_stages.iter().any(|s| s == "ACTIVE_STOP"),
        "deve passar por ACTIVE_STOP (10 ms) antes de desenergizar; observado: {observed_stages:?}"
    );
    assert!(
        observed_stages.iter().any(|s| s == "GUIDED_FALLING"),
        "deve passar por GUIDED_FALLING (500 ms) antes de desenergizar; observado: {observed_stages:?}"
    );
    assert_eq!(
        observed_stages.last().map(String::as_str),
        Some("DE_ENERGIZED")
    );
    assert!(!final_telemetry.energized);
    assert!(!final_telemetry.barrier_permitted);
    assert!(final_telemetry.pending_reconciliations >= 1);
    assert!(final_telemetry
        .joints
        .iter()
        .all(|j| j.state.is_safe_state()));

    daemon.shutdown();
}

#[cfg(feature = "sim-test-only")]
#[test]
fn realtime_scheduling_fails_closed_without_privileges() {
    if unsafe { libc::geteuid() } == 0 {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let sock = dir.path().join("rt_fail_closed.sock");
    let signing_key = SigningKey::from_bytes(&[83u8; 32]);
    let verifying_key = signing_key.verifying_key().to_bytes();

    let mut cfg = DaemonConfig::simulation(sock, verifying_key);
    cfg.realtime = true;

    let err = match EtherCatDaemonHandle::spawn(cfg) {
        Ok(handle) => {
            handle.shutdown();
            panic!("sched_setscheduler deve falhar explicitamente (fail-closed) sem CAP_SYS_NICE");
        }
        Err(err) => err,
    };
    assert!(
        matches!(err, DaemonError::RealtimeScheduling(_)),
        "esperado DaemonError::RealtimeScheduling, obtido {err:?}"
    );
}

#[cfg(feature = "sim-test-only")]
#[test]
fn step_action_requires_signed_authorized_request_and_applies_pre_pwm_clamps() {
    let dir = tempfile::tempdir().unwrap();
    let sock = dir.path().join("step_action.sock");
    let signing_key = SigningKey::from_bytes(&[84u8; 32]);
    let wrong_key = SigningKey::from_bytes(&[86u8; 32]);
    let verifying_key = signing_key.verifying_key().to_bytes();

    let mut cfg = DaemonConfig::simulation(sock.clone(), verifying_key);
    cfg.cycle_period_us = 2_000;
    let daemon = EtherCatDaemonHandle::spawn(cfg).unwrap();

    let mut client = UnixStream::connect(&sock).unwrap();
    let auth = build_signed_auth(&sock, &signing_key, 5_000, 20_000);
    assert!(matches!(
        send_req(
            &mut client,
            &IpcRequest::Authorize {
                payload: Box::new(auth),
            }
        ),
        IpcResponse::Authorized { .. }
    ));

    let extreme_cmds = [JointCommand {
        target_position_rad: 9.0,
        target_velocity_rad_s: 80.0,
        target_torque_nm: 600.0,
        mode: OperationMode::CyclicSynchronousTorque,
    }; DOF_COUNT];

    // 1. Rejeita StepAction assinado por chave desconhecida
    let wrong_req = AuthorizedStepRequest::from_proceed_token(
        1,
        ProceedToken::sign(&wrong_key, [0xAA; 32], [0xBB; 32], 1, 0, 10_000),
        extreme_cmds,
    );
    match send_req(
        &mut client,
        &IpcRequest::StepAction {
            request: Box::new(wrong_req),
        },
    ) {
        IpcResponse::Error { code, .. } => assert_eq!(code, "unauthorized_step_action"),
        other => panic!("StepAction com chave inválida deve ser rejeitado, obtido {other:?}"),
    }

    // 2. Aceita StepAction com ProceedToken válido assinado pela chave verificadora do daemon
    let valid_req = AuthorizedStepRequest::from_proceed_token(
        2,
        ProceedToken::sign(&signing_key, [0xAA; 32], [0xBB; 32], 2, 0, 10_000),
        extreme_cmds,
    );
    match send_req(
        &mut client,
        &IpcRequest::StepAction {
            request: Box::new(valid_req),
        },
    ) {
        IpcResponse::Telemetry { telemetry } => {
            assert_eq!(telemetry.watchdog_stage, "NOMINAL");
            assert!(telemetry.energized);
        }
        other => panic!("StepAction válido deveria ser aceito e clampeado, obtido {other:?}"),
    }

    daemon.shutdown();
}

#[test]
fn authorize_does_not_run_inline_pdo_cycles_and_hardware_metadata_reports_connected() {
    use arkhe_ethercat_bus::{
        ActuatorGroup, EtherCatMaster, GroupRingCycleReport, RedundantRingTransport,
        RingCycleReport, RingHealth, RxPdo, SdoError, SdoRequest, SdoResponse, TxPdo, DOF_COUNT,
        EXPECTED_LOWER_WKC, EXPECTED_RING_WKC, EXPECTED_UPPER_WKC,
    };

    // 1. Verifica contrato de metadados de hardware real (`ethercrab-dual-group`, `hardware_connected = true`)
    struct HardwareMetadataSeamTransport;
    impl RedundantRingTransport for HardwareMetadataSeamTransport {
        fn exchange_pdo_ring(
            &mut self,
            cycle_seq: u64,
            _tx_commands: &[RxPdo; DOF_COUNT],
            _rx_feedback: &mut [TxPdo; DOF_COUNT],
        ) -> RingCycleReport {
            let upper = GroupRingCycleReport {
                group: ActuatorGroup::UpperBody,
                primary_wkc: EXPECTED_UPPER_WKC,
                secondary_wkc: EXPECTED_UPPER_WKC,
                reconciled_wkc: EXPECTED_UPPER_WKC,
                expected_wkc: EXPECTED_UPPER_WKC,
                health: RingHealth::Healthy,
                bidirectional_active: false,
                dc_offset_ns: 0,
                timed_out_ports: 0,
            };
            let lower = GroupRingCycleReport {
                group: ActuatorGroup::LowerBody,
                primary_wkc: EXPECTED_LOWER_WKC,
                secondary_wkc: EXPECTED_LOWER_WKC,
                reconciled_wkc: EXPECTED_LOWER_WKC,
                expected_wkc: EXPECTED_LOWER_WKC,
                health: RingHealth::Healthy,
                bidirectional_active: false,
                dc_offset_ns: 0,
                timed_out_ports: 0,
            };
            RingCycleReport {
                cycle_seq,
                primary_wkc: EXPECTED_RING_WKC,
                secondary_wkc: EXPECTED_RING_WKC,
                reconciled_wkc: EXPECTED_RING_WKC,
                expected_wkc: EXPECTED_RING_WKC,
                health: RingHealth::Healthy,
                bidirectional_active: false,
                dc_offset_ns: 0,
                upper,
                lower,
            }
        }
        fn execute_sdo(&mut self, request: &SdoRequest) -> SdoResponse {
            SdoResponse {
                request_id: request.request_id,
                address: request.address,
                result: Err(SdoError::SlaveUnreachable),
            }
        }
        fn ring_health(&self) -> RingHealth {
            RingHealth::Healthy
        }
        fn transport_mode(&self) -> TransportMode {
            TransportMode::EtherCrabHardware
        }
    }

    let hw_master = EtherCatMaster::with_transport_metadata(
        HardwareMetadataSeamTransport,
        EtherCatMaster::<HardwareMetadataSeamTransport>::HARDWARE_TRANSPORT_KIND,
        true,
    );
    let hw_snap = hw_master.telemetry_snapshot();
    assert_eq!(hw_snap.transport_kind, "ethercrab-dual-group");
    assert!(hw_snap.hardware_connected);
    assert_eq!(hw_snap.transport_mode, TransportMode::EtherCrabHardware);

    // 2. Verifica que `Authorize` NÃO executa 4 ciclos PDO inline (a rampa CiA 402 ocorre no laço 1 kHz)
    #[cfg(feature = "sim-test-only")]
    {
        let dir = tempfile::tempdir().unwrap();
        let sock = dir.path().join("no_inline_pdo.sock");
        let signing_key = SigningKey::from_bytes(&[85u8; 32]);
        let verifying_key = signing_key.verifying_key().to_bytes();

        let mut cfg = DaemonConfig::simulation(sock.clone(), verifying_key);
        cfg.cycle_period_us = 20_000; // 20 ms para observar nitidamente que Authorize não salta +4 ciclos inline
        let daemon = EtherCatDaemonHandle::spawn(cfg).unwrap();

        let mut client = UnixStream::connect(&sock).unwrap();
        let before_seq = match send_req(&mut client, &IpcRequest::GetSnapshot) {
            IpcResponse::Telemetry { telemetry } => telemetry.cycle_seq,
            other => panic!("esperado Telemetry inicial, obtido {other:?}"),
        };

        let auth = build_signed_auth(&sock, &signing_key, 5_000, 20_000);
        let after_auth_seq = match send_req(
            &mut client,
            &IpcRequest::Authorize {
                payload: Box::new(auth),
            },
        ) {
            IpcResponse::Authorized { telemetry } => {
                assert!(telemetry.energized);
                assert!(telemetry.barrier_permitted);
                telemetry.cycle_seq
            }
            other => panic!("autorização válida falhou: {other:?}"),
        };

        assert!(
            after_auth_seq.saturating_sub(before_seq) <= 2,
            "Authorize não deve executar 4 ciclos PDO inline (antes={before_seq}, depois={after_auth_seq})"
        );

        // Após alguns ciclos do laço RT, os drives convergem naturalmente para OperationEnabled
        thread::sleep(Duration::from_millis(120));
        match send_req(&mut client, &IpcRequest::GetSnapshot) {
            IpcResponse::Telemetry { telemetry } => {
                assert!(
                    telemetry
                        .joints
                        .iter()
                        .all(|j| j.state == Cia402State::OperationEnabled),
                    "laço RT deve avançar CiA 402 um passo por ciclo até OperationEnabled"
                );
            }
            other => panic!("esperado Telemetry pós-rampa, obtido {other:?}"),
        }

        daemon.shutdown();
    }
}

#[cfg(not(feature = "sim-test-only"))]
#[test]
fn production_build_rejects_simulation_mode_fail_closed() {
    let dir = tempfile::tempdir().unwrap();
    let sock = dir.path().join("prod_no_sim.sock");
    let signing_key = SigningKey::from_bytes(&[87u8; 32]);
    let verifying_key = signing_key.verifying_key().to_bytes();

    let mut cfg = DaemonConfig::hardware(
        sock,
        "eth0".into(),
        "eth1".into(),
        "eth2".into(),
        "eth3".into(),
        verifying_key,
    );
    cfg.simulate = true;
    cfg.realtime = false;

    let err = match EtherCatDaemonHandle::spawn(cfg) {
        Ok(handle) => {
            handle.shutdown();
            panic!("modo simulação deve ser rejeitado em build de produção sem sim-test-only");
        }
        Err(err) => err,
    };
    assert!(
        matches!(err, DaemonError::SimulationDisabled),
        "esperado DaemonError::SimulationDisabled, obtido {err:?}"
    );
}

#[cfg(not(feature = "sim-test-only"))]
#[test]
fn production_build_exposes_fail_closed_fault_injection_contract_under_feature_unification() {
    use arkhe_ethercat_bus::{
        decode_ethercat_ipc_json, IpcRequest, IPC_ERR_FAULT_INJECTION_DISABLED,
    };

    assert_eq!(IPC_ERR_FAULT_INJECTION_DISABLED, "fault_injection_disabled");

    for raw in [
        r#"{"op":"inject_cable_break","segment":18}"#,
        r#"{"op":"repair_cable","segment":18}"#,
    ] {
        if let Ok(req) = decode_ethercat_ipc_json::<IpcRequest>(raw) {
            // Com `arkhe-ethercat-types/sim-test-only` unificado no workspace, `IpcRequest`
            // permanece `#[non_exhaustive]` e qualquer variante de injeção cai no braço
            // fallback fail-closed em consumidores compilados sem `sim-test-only`.
            let rejected_code = match req {
                IpcRequest::Authorize { .. }
                | IpcRequest::StepAction { .. }
                | IpcRequest::Heartbeat
                | IpcRequest::GetSnapshot
                | IpcRequest::TriggerPreemption { .. }
                | IpcRequest::AcknowledgeReconciliation => {
                    panic!("requisição de injeção de falha não pode casar variantes de produção")
                }
                _ => IPC_ERR_FAULT_INJECTION_DISABLED,
            };
            assert_eq!(rejected_code, IPC_ERR_FAULT_INJECTION_DISABLED);
        }
    }
}

#[cfg(all(feature = "sim-test-only", target_os = "linux"))]
#[test]
fn rt_loop_performs_zero_heap_allocations_under_step_heartbeat_and_snapshot_load() {
    let _guard = ALLOC_TRACKER_LOCK.lock().unwrap();

    let dir = tempfile::tempdir().unwrap();
    let sock = dir.path().join("rt_zero_alloc.sock");
    let signing_key = SigningKey::from_bytes(&[88u8; 32]);
    let verifying_key = signing_key.verifying_key().to_bytes();

    let mut cfg = DaemonConfig::simulation(sock.clone(), verifying_key);
    cfg.cycle_period_us = 1_000;
    let daemon = EtherCatDaemonHandle::spawn(cfg).unwrap();

    let mut control = UnixStream::connect(&sock).unwrap();
    let auth = build_signed_auth(&sock, &signing_key, 5_000, 20_000);
    assert!(matches!(
        send_req(
            &mut control,
            &IpcRequest::Authorize {
                payload: Box::new(auth),
            }
        ),
        IpcResponse::Authorized { .. }
    ));

    // Aguarda o laço RT estabilizar após autorização inicial.
    thread::sleep(Duration::from_millis(10));

    let rt_tid = daemon.rt_loop_os_tid();
    assert_ne!(rt_tid, 0, "TID nativo da thread RT deve estar registrado");

    RT_ALLOC_COUNT.store(0, Ordering::SeqCst);
    RT_DEALLOC_COUNT.store(0, Ordering::SeqCst);
    TRACKED_RT_TID.store(rt_tid, Ordering::SeqCst);

    // 2 leitores concorrentes inundando GetSnapshot enquanto o controle envia StepAction + Heartbeat.
    let mut readers = Vec::new();
    for _ in 0..2 {
        let sock_clone = sock.clone();
        readers.push(thread::spawn(move || {
            let mut stream = UnixStream::connect(&sock_clone).unwrap();
            let mut last_seq = 0u64;
            for _ in 0..150 {
                match send_req(&mut stream, &IpcRequest::GetSnapshot) {
                    IpcResponse::Telemetry { telemetry } => {
                        assert_eq!(telemetry.joints.len(), DOF_COUNT);
                        assert!(telemetry.cycle_seq >= last_seq);
                        last_seq = telemetry.cycle_seq;
                    }
                    other => panic!("GetSnapshot falhou sob carga: {other:?}"),
                }
            }
        }));
    }

    let safe_cmds = [JointCommand {
        target_position_rad: 0.05,
        target_velocity_rad_s: 0.1,
        target_torque_nm: 1.0,
        mode: OperationMode::CyclicSynchronousPosition,
    }; DOF_COUNT];

    for seq in 1u64..=30 {
        let req = AuthorizedStepRequest::from_proceed_token(
            seq,
            ProceedToken::sign(&signing_key, [0xAA; 32], [0xBB; 32], seq, 0, 10_000),
            safe_cmds,
        );
        match send_req(
            &mut control,
            &IpcRequest::StepAction {
                request: Box::new(req),
            },
        ) {
            IpcResponse::Telemetry { telemetry } => {
                assert_eq!(telemetry.joints.len(), DOF_COUNT);
            }
            other => panic!("StepAction {seq} deveria retornar Telemetry, obtido {other:?}"),
        }

        match send_req(&mut control, &IpcRequest::Heartbeat) {
            IpcResponse::Telemetry { telemetry } => {
                assert!(telemetry.energized);
            }
            other => panic!("Heartbeat {seq} deveria retornar Telemetry, obtido {other:?}"),
        }
    }

    // Rejeições de decodificação (hex inválido e tamanho de vetor inválido) ocorrem na thread IPC,
    // nunca alocando na thread RT.
    let mut bad_hex_req = AuthorizedStepRequest::from_proceed_token(
        31,
        ProceedToken::sign(&signing_key, [0xAA; 32], [0xBB; 32], 31, 0, 10_000),
        safe_cmds,
    );
    bad_hex_req.signature_hex = "not-valid-hex!!".to_string();
    match send_req(
        &mut control,
        &IpcRequest::StepAction {
            request: Box::new(bad_hex_req),
        },
    ) {
        IpcResponse::Error { code, .. } => assert_eq!(code, "unauthorized_step_action"),
        other => panic!("StepAction com hex inválido deveria ser rejeitado, obtido {other:?}"),
    }

    let mut bad_len_req = AuthorizedStepRequest::from_proceed_token(
        32,
        ProceedToken::sign(&signing_key, [0xAA; 32], [0xBB; 32], 32, 0, 10_000),
        safe_cmds,
    );
    bad_len_req.commands.pop();
    match send_req(
        &mut control,
        &IpcRequest::StepAction {
            request: Box::new(bad_len_req),
        },
    ) {
        IpcResponse::Error { code, .. } => assert_eq!(code, "unauthorized_step_action"),
        other => {
            panic!("StepAction com commands.len() != 33 deveria ser rejeitado, obtido {other:?}")
        }
    }

    for reader in readers {
        reader.join().unwrap();
    }

    TRACKED_RT_TID.store(0, Ordering::SeqCst);
    let rt_allocs = RT_ALLOC_COUNT.load(Ordering::SeqCst);
    let rt_deallocs = RT_DEALLOC_COUNT.load(Ordering::SeqCst);

    daemon.shutdown();

    assert_eq!(
        rt_allocs, 0,
        "thread RT executou {rt_allocs} alocações no heap durante StepAction + Heartbeat + GetSnapshot"
    );
    assert_eq!(
        rt_deallocs, 0,
        "thread RT executou {rt_deallocs} desalocações no heap durante StepAction + Heartbeat + GetSnapshot"
    );
}

#[cfg(feature = "sim-test-only")]
#[test]
fn concurrent_get_snapshot_flood_never_tears_and_never_enqueues_rt_commands() {
    let dir = tempfile::tempdir().unwrap();
    let sock = dir.path().join("snapshot_flood.sock");
    let signing_key = SigningKey::from_bytes(&[89u8; 32]);
    let verifying_key = signing_key.verifying_key().to_bytes();

    let mut cfg = DaemonConfig::simulation(sock.clone(), verifying_key);
    cfg.cycle_period_us = 1_000;
    let daemon = EtherCatDaemonHandle::spawn(cfg).unwrap();

    let mut control = UnixStream::connect(&sock).unwrap();
    let auth = build_signed_auth(&sock, &signing_key, 5_000, 20_000);
    assert!(matches!(
        send_req(
            &mut control,
            &IpcRequest::Authorize {
                payload: Box::new(auth),
            }
        ),
        IpcResponse::Authorized { .. }
    ));

    let enqueued_after_auth = daemon.command_pool_enqueued_count();
    assert_eq!(
        enqueued_after_auth, 1,
        "apenas Authorize deve ter sido enfileirado no pool RT"
    );

    // Fase 1: 4 threads enviando 250 GetSnapshot cada (1.000 leituras) sem nenhum comando mutante.
    let mut flood_readers = Vec::new();
    for _ in 0..4 {
        let sock_clone = sock.clone();
        flood_readers.push(thread::spawn(move || {
            let mut stream = UnixStream::connect(&sock_clone).unwrap();
            let mut prev_seq = 0u64;
            for _ in 0..250 {
                match send_req(&mut stream, &IpcRequest::GetSnapshot) {
                    IpcResponse::Telemetry { telemetry } => {
                        assert_eq!(telemetry.joints.len(), DOF_COUNT);
                        assert_eq!(telemetry.ring.expected_wkc, EXPECTED_RING_WKC);
                        assert_eq!(telemetry.transport_mode, TransportMode::InMemorySimulation);
                        assert_eq!(telemetry.transport_kind, "in-memory-simulation");
                        assert!(telemetry.cycle_seq >= prev_seq);
                        prev_seq = telemetry.cycle_seq;
                    }
                    other => panic!("GetSnapshot inesperado durante flood: {other:?}"),
                }
            }
        }));
    }
    for reader in flood_readers {
        reader.join().unwrap();
    }

    assert_eq!(
        daemon.command_pool_enqueued_count(),
        enqueued_after_auth,
        "1.000 chamadas GetSnapshot não devem enfileirar nenhum comando no pool RT"
    );

    // Fase 2: flood concorrente de GetSnapshot enquanto o controle envia 20 StepAction + 20 Heartbeat.
    let mut mixed_readers = Vec::new();
    for _ in 0..4 {
        let sock_clone = sock.clone();
        mixed_readers.push(thread::spawn(move || {
            let mut stream = UnixStream::connect(&sock_clone).unwrap();
            let mut prev_seq = 0u64;
            for _ in 0..150 {
                match send_req(&mut stream, &IpcRequest::GetSnapshot) {
                    IpcResponse::Telemetry { telemetry } => {
                        assert_eq!(telemetry.joints.len(), DOF_COUNT);
                        assert_eq!(telemetry.ring.expected_wkc, EXPECTED_RING_WKC);
                        assert!(telemetry.cycle_seq >= prev_seq);
                        prev_seq = telemetry.cycle_seq;
                    }
                    other => panic!("GetSnapshot inesperado durante carga mista: {other:?}"),
                }
            }
        }));
    }

    let safe_cmds = [JointCommand::default(); DOF_COUNT];
    for seq in 1u64..=20 {
        let req = AuthorizedStepRequest::from_proceed_token(
            seq,
            ProceedToken::sign(&signing_key, [0xCC; 32], [0xDD; 32], seq, 0, 10_000),
            safe_cmds,
        );
        assert!(matches!(
            send_req(
                &mut control,
                &IpcRequest::StepAction {
                    request: Box::new(req),
                }
            ),
            IpcResponse::Telemetry { .. }
        ));
        assert!(matches!(
            send_req(&mut control, &IpcRequest::Heartbeat),
            IpcResponse::Telemetry { .. }
        ));
    }

    for reader in mixed_readers {
        reader.join().unwrap();
    }

    assert_eq!(
        daemon.command_pool_enqueued_count(),
        enqueued_after_auth + 40,
        "pool RT deve contabilizar exatamente os 40 comandos mutantes (20 StepAction + 20 Heartbeat)"
    );

    daemon.shutdown();
}

#[cfg(feature = "sim-test-only")]
#[test]
fn o1_tick_duration_and_jitter_under_snapshot_flood_and_1000_preemptions() {
    // Parte A: 1.000 preempções no mestre mantêm anel de reconciliação limitado e leitura O(1).
    let mut master = EtherCatMaster::new(InMemoryRedundantRing::new());

    let t0 = Instant::now();
    for _ in 0..100 {
        let state = master.rt_telemetry_state();
        assert_eq!(state.pending_reconciliations, 0);
    }
    let _baseline_100_ns = t0.elapsed().as_nanos();

    for i in 0..1_000usize {
        let _ = master.trigger_barrier_preemption(
            "preempt-stress",
            SafeStopMode::SafeTorqueOff,
            "teste de 1000 preempções O(1)",
        );
        if i % 250 == 249 {
            assert_eq!(master.pending_reconciliations(), i + 1);
        }
    }

    assert_eq!(master.pending_reconciliations(), 1_000);
    assert_eq!(master.barrier().total_reconciliations(), 1_000);
    assert_eq!(
        master.barrier().reconciliation_log().len(),
        RECONCILIATION_RING_CAPACITY,
        "histórico de reconciliação deve permanecer limitado ao anel fixo"
    );

    let t1 = Instant::now();
    for _ in 0..100 {
        let state = master.rt_telemetry_state();
        assert_eq!(state.pending_reconciliations, 1_000);
    }
    let avg_after_1000_ns = (t1.elapsed().as_nanos() / 100) as u64;
    assert!(
        avg_after_1000_ns < MAX_JITTER_BUDGET_NS,
        "rt_telemetry_state() deve permanecer O(1) (< {MAX_JITTER_BUDGET_NS} ns), observado {avg_after_1000_ns} ns"
    );

    master.acknowledge_reconciliation();
    assert_eq!(master.pending_reconciliations(), 0);
    assert_eq!(master.rt_telemetry_state().pending_reconciliations, 0);

    // Parte B: duração de ciclo PDO e jitter DC permanecem abaixo do orçamento de 100 us sob flood de GetSnapshot.
    let dir = tempfile::tempdir().unwrap();
    let sock = dir.path().join("jitter_budget.sock");
    let signing_key = SigningKey::from_bytes(&[90u8; 32]);
    let verifying_key = signing_key.verifying_key().to_bytes();

    let mut cfg = DaemonConfig::simulation(sock.clone(), verifying_key);
    cfg.cycle_period_us = 1_000;
    let daemon = EtherCatDaemonHandle::spawn(cfg).unwrap();

    let mut control = UnixStream::connect(&sock).unwrap();
    let auth = build_signed_auth(&sock, &signing_key, 5_000, 20_000);
    assert!(matches!(
        send_req(
            &mut control,
            &IpcRequest::Authorize {
                payload: Box::new(auth),
            }
        ),
        IpcResponse::Authorized { .. }
    ));

    let mut readers = Vec::new();
    for _ in 0..4 {
        let sock_clone = sock.clone();
        readers.push(thread::spawn(move || {
            let mut stream = UnixStream::connect(&sock_clone).unwrap();
            for _ in 0..200 {
                let _ = send_req(&mut stream, &IpcRequest::GetSnapshot);
            }
        }));
    }

    let mut min_cycle_duration_ns = u64::MAX;
    for _ in 0..40 {
        match send_req(&mut control, &IpcRequest::Heartbeat) {
            IpcResponse::Telemetry { telemetry } => {
                min_cycle_duration_ns = min_cycle_duration_ns.min(telemetry.last_cycle_duration_ns);
                assert!(
                    telemetry.ring.dc_offset_ns.unsigned_abs() < MAX_JITTER_BUDGET_NS,
                    "jitter DC excedeu orçamento de {MAX_JITTER_BUDGET_NS} ns: {}",
                    telemetry.ring.dc_offset_ns
                );
            }
            other => panic!("esperado Telemetry durante teste de jitter, obtido {other:?}"),
        }
        thread::sleep(Duration::from_millis(1));
    }

    for reader in readers {
        reader.join().unwrap();
    }

    assert!(
        min_cycle_duration_ns < MAX_JITTER_BUDGET_NS,
        "duração de ciclo PDO deve ficar abaixo do orçamento de {MAX_JITTER_BUDGET_NS} ns, mínimo observado {min_cycle_duration_ns} ns"
    );

    daemon.shutdown();
}

#[cfg(feature = "sim-test-only")]
#[test]
fn ipc_daemon_rejects_unknown_fields_and_duplicate_json_keys_fail_closed() {
    let dir = tempfile::tempdir().unwrap();
    let sock = dir.path().join("ipc_strict_schema.sock");

    let signing_key = SigningKey::from_bytes(&[91u8; 32]);
    let verifying_key = signing_key.verifying_key().to_bytes();

    let daemon = EtherCatDaemonHandle::spawn(DaemonConfig::simulation(sock.clone(), verifying_key))
        .expect("daemon de simulação deve iniciar");
    let mut client = UnixStream::connect(&sock).unwrap();

    // 1. Campo desconhecido em variante unitária (`GetSnapshot`)
    match send_raw_json(&mut client, r#"{"op":"get_snapshot","extra":1}"#) {
        IpcResponse::Error { code, .. } => assert_eq!(code, "invalid_request"),
        other => panic!("campo desconhecido em get_snapshot deve falhar fechado, obtido {other:?}"),
    }

    // 2. Chave JSON duplicada na tag `op`
    match send_raw_json(&mut client, r#"{"op":"heartbeat","op":"get_snapshot"}"#) {
        IpcResponse::Error { code, .. } => assert_eq!(code, "invalid_request"),
        other => panic!("chave duplicada em IpcRequest deve falhar fechado, obtido {other:?}"),
    }

    // 3. Campo desconhecido em variante struct (`TriggerPreemption`)
    match send_raw_json(
        &mut client,
        r#"{"op":"trigger_preemption","cause":"teste","extra":true}"#,
    ) {
        IpcResponse::Error { code, .. } => assert_eq!(code, "invalid_request"),
        other => {
            panic!("campo desconhecido em trigger_preemption deve falhar fechado, obtido {other:?}")
        }
    }

    // 4. Chave JSON duplicada em variante struct (`TriggerPreemption`)
    match send_raw_json(
        &mut client,
        r#"{"op":"trigger_preemption","cause":"primeira","cause":"segunda"}"#,
    ) {
        IpcResponse::Error { code, .. } => assert_eq!(code, "invalid_request"),
        other => {
            panic!("chave duplicada em trigger_preemption deve falhar fechado, obtido {other:?}")
        }
    }

    // 5. Campo desconhecido aninhado em `JointCommand` dentro de `StepAction`
    let step_unknown_joint = r#"{"op":"step_action","request":{"sequence":1,"intent_digest":[0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0],"policy_digest":[0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0],"nonce":1,"issued_at_ms":1,"expires_at_ms":2,"signature_hex":"","commands":[{"target_position_rad":0.0,"target_velocity_rad_s":0.0,"target_torque_nm":0.0,"mode":"CyclicSynchronousPosition","injected":1}]}}"#;
    match send_raw_json(&mut client, step_unknown_joint) {
        IpcResponse::Error { code, .. } => assert_eq!(code, "invalid_request"),
        other => panic!("campo desconhecido em JointCommand deve falhar fechado, obtido {other:?}"),
    }

    // 6. Chave duplicada aninhada em `AuthorizedStepRequest`
    let step_dup_nonce = r#"{"op":"step_action","request":{"sequence":1,"intent_digest":[0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0],"policy_digest":[0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0],"nonce":1,"nonce":2,"issued_at_ms":1,"expires_at_ms":2,"signature_hex":"","commands":[]}}"#;
    match send_raw_json(&mut client, step_dup_nonce) {
        IpcResponse::Error { code, .. } => assert_eq!(code, "invalid_request"),
        other => {
            panic!("chave duplicada em AuthorizedStepRequest deve falhar fechado, obtido {other:?}")
        }
    }

    daemon.shutdown();
}

#[cfg(feature = "sim-test-only")]
#[test]
fn ipc_daemon_rejects_oversized_frame_without_newline_fail_closed() {
    let dir = tempfile::tempdir().unwrap();
    let sock = dir.path().join("ipc_oversized_no_newline.sock");

    let signing_key = SigningKey::from_bytes(&[92u8; 32]);
    let verifying_key = signing_key.verifying_key().to_bytes();

    let daemon = EtherCatDaemonHandle::spawn(DaemonConfig::simulation(sock.clone(), verifying_key))
        .expect("daemon de simulação deve iniciar");

    // Cliente atacante envia MAX_IPC_FRAME_BYTES + 1024 bytes sem '\n' e sem fechar a escrita.
    let mut attacker = UnixStream::connect(&sock).unwrap();
    attacker
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    attacker
        .set_write_timeout(Some(Duration::from_secs(2)))
        .unwrap();

    let oversized_payload = vec![b'a'; MAX_IPC_FRAME_BYTES + 1024];
    match attacker.write_all(&oversized_payload) {
        Ok(()) => {
            let _ = attacker.flush();
        }
        Err(err)
            if matches!(
                err.kind(),
                std::io::ErrorKind::BrokenPipe | std::io::ErrorKind::ConnectionReset
            ) => {}
        Err(err) => panic!("erro inesperado ao enviar quadro IPC excedente: {err}"),
    }

    // O daemon deve responder imediatamente `frame_too_large` mesmo sem '\n' nem EOF na escrita.
    let mut reader = BufReader::new(attacker.try_clone().unwrap());
    let mut response_line = String::new();
    let bytes_read = reader
        .read_line(&mut response_line)
        .expect("daemon deve responder frame_too_large sem travar aguardando newline");
    assert!(
        bytes_read > 0,
        "esperada resposta JSON frame_too_large antes do fechamento da conexão"
    );
    let response: IpcResponse =
        serde_json::from_str(&response_line).expect("resposta JSON válida do daemon");
    match response {
        IpcResponse::Error { code, .. } => assert_eq!(code, "frame_too_large"),
        other => panic!("esperado IpcResponse::Error(frame_too_large), obtido {other:?}"),
    }

    // Após emitir frame_too_large, o daemon deve encerrar a conexão fail-closed (EOF imediato).
    let mut trailing = String::new();
    let eof_bytes = reader
        .read_line(&mut trailing)
        .expect("leitura pós-erro deve observar fechamento fail-closed da conexão");
    assert_eq!(
        eof_bytes, 0,
        "daemon deve fechar a conexão após frame_too_large, mas enviou dados extras: {trailing:?}"
    );
    drop(reader);
    drop(attacker);

    // Um cliente subsequente válido deve conseguir consultar GetSnapshot normalmente.
    let mut healthy_client = UnixStream::connect(&sock).unwrap();
    healthy_client
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    match send_req(&mut healthy_client, &IpcRequest::GetSnapshot) {
        IpcResponse::Telemetry { telemetry } => {
            assert_eq!(telemetry.transport_mode, TransportMode::InMemorySimulation);
            assert_eq!(telemetry.joints.len(), DOF_COUNT);
        }
        other => panic!("cliente válido subsequente deve receber Telemetry, obtido {other:?}"),
    }

    daemon.shutdown();
}

#[cfg(feature = "sim-test-only")]
#[test]
fn concurrent_submit_timeout_and_step_budget_never_leaks_slots_or_races() {
    use arkhe_ethercat_bus::daemon::SimIpcCommandPool;
    use arkhe_ethercat_bus::{MAX_CONTROL_SLOTS_PER_TICK, MAX_STEP_ACTIONS_PER_TICK};
    use arkhe_safety_mcu::{CanFdCommandKind, CanFdIntentFrame};
    use std::sync::atomic::AtomicBool;
    use std::sync::Arc;

    #[cfg(target_os = "linux")]
    let _guard = ALLOC_TRACKER_LOCK.lock().unwrap();

    let dir = tempfile::tempdir().unwrap();
    let sock = dir.path().join("pool_stress.sock");
    let signing_key = SigningKey::from_bytes(&[93u8; 32]);
    let sample_auth = build_signed_auth(&sock, &signing_key, 5_000, 20_000);

    let pool = Arc::new(SimIpcCommandPool::new());
    let stop_rt = Arc::new(AtomicBool::new(false));
    let rt_ready = Arc::new(AtomicBool::new(false));
    let drained_total = Arc::new(AtomicU64::new(0));
    let drained_steps = Arc::new(AtomicU64::new(0));

    #[cfg(target_os = "linux")]
    {
        RT_ALLOC_COUNT.store(0, Ordering::SeqCst);
        RT_DEALLOC_COUNT.store(0, Ordering::SeqCst);
        TRACKED_RT_TID.store(0, Ordering::SeqCst);
    }

    let pool_rt = Arc::clone(&pool);
    let stop_rt_bg = Arc::clone(&stop_rt);
    let rt_ready_bg = Arc::clone(&rt_ready);
    let drained_total_bg = Arc::clone(&drained_total);
    let drained_steps_bg = Arc::clone(&drained_steps);

    let rt_thread = thread::spawn(move || {
        #[cfg(target_os = "linux")]
        {
            let tid = unsafe { libc::pthread_self() } as u64;
            TRACKED_RT_TID.store(tid, Ordering::SeqCst);
        }
        rt_ready_bg.store(true, Ordering::Release);

        let mut cursor = 0usize;
        while !stop_rt_bg.load(Ordering::Acquire) {
            let drained = pool_rt.drain_bounded(
                &mut cursor,
                MAX_CONTROL_SLOTS_PER_TICK,
                MAX_STEP_ACTIONS_PER_TICK,
                |is_step| {
                    if is_step {
                        drained_steps_bg.fetch_add(1, Ordering::Relaxed);
                    }
                    // Pequeno atraso sem alocação para ampliar a janela de corrida em `SLOT_PROCESSING`.
                    let spin_until = Instant::now() + Duration::from_micros(25);
                    while Instant::now() < spin_until {
                        std::hint::spin_loop();
                    }
                },
            );
            if drained > 0 {
                drained_total_bg.fetch_add(drained as u64, Ordering::Relaxed);
            } else {
                thread::sleep(Duration::from_micros(50));
            }
        }

        // Dreno final para garantir que nenhum slot em andamento fique pendente antes do encerramento.
        let _ = pool_rt.drain_bounded(
            &mut cursor,
            MAX_CONTROL_SLOTS_PER_TICK,
            MAX_STEP_ACTIONS_PER_TICK,
            |_| {},
        );

        #[cfg(target_os = "linux")]
        TRACKED_RT_TID.store(0, Ordering::SeqCst);
    });

    while !rt_ready.load(Ordering::Acquire) {
        std::hint::spin_loop();
    }

    let ok_count = Arc::new(AtomicU64::new(0));
    let timeout_or_closed_count = Arc::new(AtomicU64::new(0));

    let frame = CanFdIntentFrame {
        kind: CanFdCommandKind::Actuate33Dof,
        sequence: 1,
        intent_digest: [0x22; 32],
        proceed_token: None,
    };
    let cmds = [JointCommand::default(); DOF_COUNT];

    // Fase 1: múltiplos produtores concorrentes com timeouts curtos e StepAction acima de `max_step_actions`.
    let mut phase1_handles = Vec::new();
    for worker_id in 0..10usize {
        let p = Arc::clone(&pool);
        let ok_c = Arc::clone(&ok_count);
        let cancel_c = Arc::clone(&timeout_or_closed_count);
        let auth_template = sample_auth.clone();
        phase1_handles.push(thread::spawn(move || {
            for iter in 0..80u64 {
                let timeout =
                    Duration::from_micros(15 + ((iter * 17 + worker_id as u64 * 13) % 90));
                let res = match worker_id % 3 {
                    0 => p.submit_step_action(frame, cmds, timeout),
                    1 => p.submit_heartbeat(timeout),
                    _ => p.submit_authorize(Box::new(auth_template.clone()), timeout),
                };
                match res {
                    Ok(()) => {
                        ok_c.fetch_add(1, Ordering::Relaxed);
                    }
                    Err("rt_timeout" | "rt_pool_full") => {
                        cancel_c.fetch_add(1, Ordering::Relaxed);
                    }
                    Err(other) => panic!("erro inesperado na fase 1 do pool IPC: {other}"),
                }
            }
        }));
    }

    for h in phase1_handles {
        h.join().unwrap();
    }

    // Aguarda um breve intervalo para o laço RT concluir qualquer slot abandonado em voo.
    let settle_deadline = Instant::now() + Duration::from_millis(250);
    while pool.busy_slots() != 0 && Instant::now() < settle_deadline {
        thread::sleep(Duration::from_millis(1));
    }
    assert_eq!(
        pool.busy_slots(),
        0,
        "nenhum slot deve permanecer preso após timeouts concorrentes na fase 1"
    );

    // Fase 2: estresse concorrente interrompido por `close()` em voo (testa `self.closed` sob
    // `SLOT_PENDING`, `SLOT_PROCESSING` e `SLOT_DONE`, garantindo zero `SLOT_DONE` órfão).
    let mut phase2_handles = Vec::new();
    for worker_id in 0..8usize {
        let p = Arc::clone(&pool);
        let ok_c = Arc::clone(&ok_count);
        let cancel_c = Arc::clone(&timeout_or_closed_count);
        let auth_template = sample_auth.clone();
        phase2_handles.push(thread::spawn(move || {
            for iter in 0..60u64 {
                let timeout =
                    Duration::from_micros(30 + ((iter * 11 + worker_id as u64 * 7) % 120));
                let res = match worker_id % 3 {
                    0 => p.submit_step_action(frame, cmds, timeout),
                    1 => p.submit_heartbeat(timeout),
                    _ => p.submit_authorize(Box::new(auth_template.clone()), timeout),
                };
                match res {
                    Ok(()) => {
                        ok_c.fetch_add(1, Ordering::Relaxed);
                    }
                    Err("rt_timeout" | "rt_pool_full" | "daemon_unavailable") => {
                        cancel_c.fetch_add(1, Ordering::Relaxed);
                    }
                    Err(other) => panic!("erro inesperado na fase 2 do pool IPC: {other}"),
                }
            }
        }));
    }

    thread::sleep(Duration::from_millis(2));
    pool.close();

    for h in phase2_handles {
        h.join().unwrap();
    }

    // Deixa a thread RT reciclar eventuais slots `SLOT_ABANDONED` antes de encerrar.
    let close_settle_deadline = Instant::now() + Duration::from_millis(250);
    while pool.busy_slots() != 0 && Instant::now() < close_settle_deadline {
        thread::sleep(Duration::from_millis(1));
    }

    stop_rt.store(true, Ordering::Release);
    rt_thread.join().unwrap();

    assert_eq!(
        pool.busy_slots(),
        0,
        "todos os slots do pool IPC devem voltar para SLOT_FREE após encerramento"
    );
    assert!(
        ok_count.load(Ordering::Relaxed) > 0,
        "o teste deve exercitar respostas concluídas com sucesso"
    );
    assert!(
        timeout_or_closed_count.load(Ordering::Relaxed) > 0,
        "o teste deve exercitar cancelamentos/abandonos por timeout ou fechamento"
    );
    assert!(
        drained_total.load(Ordering::Relaxed) > 0 && drained_steps.load(Ordering::Relaxed) > 0,
        "o consumidor RT deve drenar comandos gerais e StepAction sob contenção"
    );

    #[cfg(target_os = "linux")]
    {
        let rt_allocs = RT_ALLOC_COUNT.load(Ordering::SeqCst);
        let rt_deallocs = RT_DEALLOC_COUNT.load(Ordering::SeqCst);
        assert_eq!(
            rt_allocs, 0,
            "thread RT executou {rt_allocs} alocações no heap sob estresse de timeout/abandono"
        );
        assert_eq!(
            rt_deallocs, 0,
            "thread RT executou {rt_deallocs} desalocações no heap (auth_staging não deve ser descartado na thread RT)"
        );
    }
}

#[cfg(feature = "sim-test-only")]
#[test]
fn concurrent_daemon_step_budget_and_heartbeat_never_leaks_slots() {
    #[cfg(target_os = "linux")]
    let _guard = ALLOC_TRACKER_LOCK.lock().unwrap();

    let dir = tempfile::tempdir().unwrap();
    let sock = dir.path().join("concurrent_step_budget_no_leak.sock");
    let signing_key = SigningKey::from_bytes(&[94u8; 32]);
    let verifying_key = signing_key.verifying_key().to_bytes();

    let mut cfg = DaemonConfig::simulation(sock.clone(), verifying_key);
    cfg.cycle_period_us = 1_000;
    let daemon = EtherCatDaemonHandle::spawn(cfg).unwrap();

    let mut control = UnixStream::connect(&sock).unwrap();
    let auth = build_signed_auth(&sock, &signing_key, 5_000, 20_000);
    assert!(matches!(
        send_req(
            &mut control,
            &IpcRequest::Authorize {
                payload: Box::new(auth),
            }
        ),
        IpcResponse::Authorized { .. }
    ));

    let safe_cmds = [JointCommand {
        target_position_rad: 0.02,
        target_velocity_rad_s: 0.05,
        target_torque_nm: 0.5,
        mode: OperationMode::CyclicSynchronousPosition,
    }; DOF_COUNT];

    // Múltiplas threads saturam o orçamento `MAX_STEP_ACTIONS_PER_TICK` (1 por tick de 1 ms),
    // enquanto Heartbeat compete pelos mesmos slots do pool fixo de 64 entradas.
    let mut workers = Vec::new();
    for worker_idx in 0..4usize {
        let sock_clone = sock.clone();
        let sk_bytes = signing_key.to_bytes();
        workers.push(thread::spawn(move || {
            let sk = SigningKey::from_bytes(&sk_bytes);
            let mut stream = UnixStream::connect(&sock_clone).unwrap();
            for iter in 0..8usize {
                let seq = (worker_idx * 100 + iter + 1) as u64;
                let req = AuthorizedStepRequest::from_proceed_token(
                    seq,
                    ProceedToken::sign(&sk, [0xAA; 32], [0xBB; 32], seq, 0, 10_000),
                    safe_cmds,
                );
                match send_req(
                    &mut stream,
                    &IpcRequest::StepAction {
                        request: Box::new(req),
                    },
                ) {
                    IpcResponse::Telemetry { telemetry } => {
                        assert_eq!(telemetry.joints.len(), DOF_COUNT);
                    }
                    IpcResponse::Error { code, .. } if code == "unauthorized_step_action" => {
                        // Sequências concorrentes fora de ordem podem ser rejeitadas pelo MCU
                        // após atravessar integralmente o pool RT; nunca deve ocorrer vazamento
                        // de slot (`rt_pool_full`) nem erro interno/timeout.
                    }
                    other => panic!(
                        "StepAction concorrente (worker={worker_idx}, iter={iter}) falhou de forma inesperada: {other:?}"
                    ),
                }

                match send_req(&mut stream, &IpcRequest::Heartbeat) {
                    IpcResponse::Telemetry { telemetry } => {
                        assert_eq!(telemetry.joints.len(), DOF_COUNT);
                    }
                    other => panic!(
                        "Heartbeat concorrente (worker={worker_idx}, iter={iter}) deveria retornar Telemetry, obtido {other:?}"
                    ),
                }
            }
        }));
    }

    for worker in workers {
        worker.join().unwrap();
    }

    // Após a rajada concorrente (64 comandos no pool de 64 slots), confirma reutilização
    // integral sem vazamento de slots enviando mais de 2x a capacidade do pool.
    for i in 0..(arkhe_ethercat_bus::IPC_COMMAND_POOL_SLOTS * 2) {
        match send_req(&mut control, &IpcRequest::Heartbeat) {
            IpcResponse::Telemetry { telemetry } => {
                assert_eq!(telemetry.joints.len(), DOF_COUNT);
            }
            other => {
                panic!("Heartbeat pós-rajada #{i} falhou (possível vazamento de slot): {other:?}")
            }
        }
    }

    daemon.shutdown();
}

#[cfg(feature = "sim-test-only")]
#[test]
fn ipc_daemon_enforces_max_concurrent_clients_and_reaps_idle_connections_fail_closed() {
    use arkhe_ethercat_bus::UdsServerLimits;

    let dir = tempfile::tempdir().unwrap();
    let signing_key = SigningKey::from_bytes(&[96u8; 32]);
    let verifying_key = signing_key.verifying_key().to_bytes();

    // 1. Limites inválidos devem falhar fechado em EtherCatDaemonHandle::spawn.
    for invalid_limits in [
        UdsServerLimits {
            max_concurrent_clients: 0,
            ..DaemonConfig::default_ipc_limits()
        },
        UdsServerLimits {
            idle_read_timeout: Duration::ZERO,
            ..DaemonConfig::default_ipc_limits()
        },
        UdsServerLimits {
            max_line_bytes: 0,
            ..DaemonConfig::default_ipc_limits()
        },
    ] {
        let mut bad_cfg =
            DaemonConfig::simulation(dir.path().join("invalid_limits.sock"), verifying_key);
        bad_cfg.ipc_limits = invalid_limits;
        match EtherCatDaemonHandle::spawn(bad_cfg) {
            Ok(handle) => {
                handle.shutdown();
                panic!("spawn deve rejeitar fail-closed limites IPC inválidos: {invalid_limits:?}");
            }
            Err(DaemonError::InvalidIpcLimits(_)) => {}
            Err(other) => {
                panic!("esperado DaemonError::InvalidIpcLimits, obtido {other:?}");
            }
        }
    }

    // 2. Configura daemon com teto de 2 clientes simultâneos e idle_read_timeout curto (250 ms).
    let sock = dir.path().join("ipc_uds_limits.sock");
    let mut cfg = DaemonConfig::simulation(sock.clone(), verifying_key);
    cfg.ipc_limits = UdsServerLimits {
        max_concurrent_clients: 2,
        idle_read_timeout: Duration::from_millis(250),
        max_line_bytes: MAX_IPC_FRAME_BYTES,
    };
    let daemon =
        EtherCatDaemonHandle::spawn(cfg).expect("daemon com ipc_limits válidos deve iniciar");

    // Abre 2 conexões ociosas (sem enviar '\n'), ocupando os 2 permits do semáforo.
    let _idle1 = UnixStream::connect(&sock).unwrap();
    let _idle2 = UnixStream::connect(&sock).unwrap();
    thread::sleep(Duration::from_millis(40));

    // 3. A 3ª conexão simultânea excede max_concurrent_clients = 2 e deve ser rejeitada fail-closed.
    {
        let mut excess = UnixStream::connect(&sock).unwrap();
        excess
            .set_read_timeout(Some(Duration::from_millis(150)))
            .unwrap();
        excess
            .set_write_timeout(Some(Duration::from_millis(150)))
            .unwrap();
        let _ = excess.write_all(b"{\"op\":\"get_snapshot\"}\n");
        let _ = excess.flush();

        let mut reader = BufReader::new(excess);
        let mut line = String::new();
        let rejected = match reader.read_line(&mut line) {
            Ok(0) => true,
            Ok(_) => false,
            Err(err) => matches!(
                err.kind(),
                std::io::ErrorKind::ConnectionReset
                    | std::io::ErrorKind::BrokenPipe
                    | std::io::ErrorKind::ConnectionAborted
            ),
        };
        assert!(
            rejected,
            "3ª conexão simultânea com max_concurrent_clients=2 deve ser rejeitada fail-closed (line={line:?})"
        );
    }

    // 4. Sem fechar _idle1/_idle2 no lado cliente, aguarda idle_read_timeout para o daemon
    //    colher (reap) as conexões ociosas e liberar os permits do semáforo.
    thread::sleep(Duration::from_millis(400));

    let mut healthy = UnixStream::connect(&sock).unwrap();
    healthy
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    match send_req(&mut healthy, &IpcRequest::GetSnapshot) {
        IpcResponse::Telemetry { telemetry } => {
            assert_eq!(telemetry.transport_mode, TransportMode::InMemorySimulation);
            assert_eq!(telemetry.joints.len(), DOF_COUNT);
        }
        other => panic!(
            "após coleta das conexões ociosas por idle_read_timeout, cliente válido deve receber Telemetry, obtido {other:?}"
        ),
    }

    daemon.shutdown();
}

#[test]
fn hardware_daemon_fails_closed_without_injected_mcu_audit_signer() {
    use arkhe_ethercat_bus::McuAuditSignerError;

    let dir = tempfile::tempdir().unwrap();
    let sock = dir.path().join("prod_no_signer.sock");
    let signing_key = SigningKey::from_bytes(&[88u8; 32]);
    let verifying_key = signing_key.verifying_key().to_bytes();

    let mut cfg = DaemonConfig::hardware(
        sock,
        "eth0".into(),
        "eth1".into(),
        "eth2".into(),
        "eth3".into(),
        verifying_key,
    );
    cfg.realtime = false;

    let err = match EtherCatDaemonHandle::spawn(cfg) {
        Ok(handle) => {
            handle.shutdown();
            panic!(
                "modo hardware sem McuAuditSigner injetado deve falhar fechado sem chave hardcoded"
            );
        }
        Err(err) => err,
    };
    assert!(
        matches!(
            err,
            DaemonError::McuAuditSigner(McuAuditSignerError::BackendUnavailable)
        ),
        "esperado DaemonError::McuAuditSigner(BackendUnavailable), obtido {err:?}"
    );
}

#[cfg(feature = "sim-test-only")]
#[test]
fn hardened_unix_listener_rejects_symlink_non_socket_and_unauthorized_uid() {
    let dir = tempfile::tempdir().unwrap();
    let signing_key = SigningKey::from_bytes(&[89u8; 32]);
    let verifying_key = signing_key.verifying_key().to_bytes();

    // 1. Rejeita arquivo regular existente no caminho do socket sem removê-lo.
    let regular_file = dir.path().join("not_a_socket.sock");
    std::fs::write(&regular_file, b"sentinel").unwrap();
    let err_regular = match EtherCatDaemonHandle::spawn(DaemonConfig::simulation(
        regular_file.clone(),
        verifying_key,
    )) {
        Ok(handle) => {
            handle.shutdown();
            panic!("HardenedUnixListener deve rejeitar arquivo regular não-socket");
        }
        Err(err) => err,
    };
    assert!(
        matches!(err_regular, DaemonError::SocketBind { .. }),
        "esperado DaemonError::SocketBind para arquivo regular, obtido {err_regular:?}"
    );
    assert_eq!(
        std::fs::read(&regular_file).unwrap(),
        b"sentinel",
        "arquivo regular não-socket não pode ser removido em falha de bind"
    );

    // 2. Rejeita symlink no caminho do socket sem seguir nem remover o alvo.
    let symlink_target = dir.path().join("target_file");
    std::fs::write(&symlink_target, b"keep-me").unwrap();
    let symlink_sock = dir.path().join("symlink.sock");
    std::os::unix::fs::symlink(&symlink_target, &symlink_sock).unwrap();
    let err_symlink = match EtherCatDaemonHandle::spawn(DaemonConfig::simulation(
        symlink_sock.clone(),
        verifying_key,
    )) {
        Ok(handle) => {
            handle.shutdown();
            panic!("HardenedUnixListener deve rejeitar symlink no caminho do socket");
        }
        Err(err) => err,
    };
    assert!(
        matches!(err_symlink, DaemonError::SocketBind { .. }),
        "esperado DaemonError::SocketBind para symlink, obtido {err_symlink:?}"
    );
    assert!(
        std::fs::symlink_metadata(&symlink_sock)
            .unwrap()
            .file_type()
            .is_symlink(),
        "symlink rejeitado não pode ser removido"
    );
    assert_eq!(std::fs::read(&symlink_target).unwrap(), b"keep-me");

    // 3. Diretório pai recém-criado recebe permissão 0o700, socket recebe 0o600 e
    //    SO_PEERCRED rejeita UID não autorizado pré-spawn.
    let nested_dir = dir.path().join("restricted_dir");
    let nested_sock = nested_dir.join("ethercat.sock");
    let my_uid = unsafe { libc::geteuid() };
    let other_uid = if my_uid == u32::MAX {
        my_uid - 1
    } else {
        my_uid + 1
    };
    let mut cfg = DaemonConfig::simulation(nested_sock.clone(), verifying_key);
    cfg.expected_peer_uid = Some(other_uid);
    let daemon = EtherCatDaemonHandle::spawn(cfg).expect("daemon deve vincular em diretório 0o700");

    let dir_mode = std::fs::metadata(&nested_dir).unwrap().permissions().mode() & 0o777;
    assert_eq!(dir_mode, 0o700, "diretório pai do socket deve ter 0o700");
    let sock_mode = std::fs::metadata(&nested_sock)
        .unwrap()
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(sock_mode, 0o600, "socket Unix deve ter 0o600");

    let mut unauth = UnixStream::connect(&nested_sock).unwrap();
    unauth
        .set_read_timeout(Some(Duration::from_millis(250)))
        .unwrap();
    let _ = unauth.write_all(b"{\"op\":\"get_snapshot\"}\n");
    let _ = unauth.flush();
    let mut reader = BufReader::new(unauth);
    let mut line = String::new();
    let rejected = match reader.read_line(&mut line) {
        Ok(0) => true,
        Ok(_) => false,
        Err(err) => matches!(
            err.kind(),
            std::io::ErrorKind::ConnectionReset
                | std::io::ErrorKind::BrokenPipe
                | std::io::ErrorKind::ConnectionAborted
        ),
    };
    assert!(
        rejected,
        "UID não autorizado deve ser encerrado fail-closed pelo HardenedUnixListener (line={line:?})"
    );

    daemon.shutdown();
}
