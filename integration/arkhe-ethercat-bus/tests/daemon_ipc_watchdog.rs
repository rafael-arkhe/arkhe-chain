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
    DOF_COUNT, EXPECTED_RING_WKC, MAX_IPC_COMMANDS_PER_TICK, MAX_RECONCILIATION_LOG_CAPACITY,
};
use arkhe_ethercat_bus::{DaemonConfig, DaemonError, EtherCatDaemonHandle, TransportMode};
#[cfg(feature = "sim-test-only")]
use arkhe_safety_mcu::ProceedToken;
use ed25519_dalek::SigningKey;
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
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
#[cfg(feature = "sim-test-only")]
use std::sync::{Arc, Barrier, Mutex, MutexGuard};
#[cfg(feature = "sim-test-only")]
use std::thread;
#[cfg(feature = "sim-test-only")]
use std::time::{Duration, Instant};

struct CountingRtAllocator;

static RT_ALLOC_TRACKING: AtomicBool = AtomicBool::new(false);
static RT_TRACKED_TID: AtomicU64 = AtomicU64::new(0);
static RT_ALLOC_COUNT: AtomicUsize = AtomicUsize::new(0);
#[cfg(feature = "sim-test-only")]
static RT_ALLOC_LOCK: Mutex<()> = Mutex::new(());

#[inline]
fn current_thread_raw_id() -> u64 {
    #[cfg(unix)]
    {
        unsafe { libc::pthread_self() as u64 }
    }
    #[cfg(not(unix))]
    {
        0
    }
}

#[inline]
fn record_rt_allocation_if_tracked() {
    if RT_ALLOC_TRACKING.load(Ordering::Acquire) {
        let tid = current_thread_raw_id();
        if tid != 0 && tid == RT_TRACKED_TID.load(Ordering::Relaxed) {
            RT_ALLOC_COUNT.fetch_add(1, Ordering::Relaxed);
        }
    }
}

unsafe impl GlobalAlloc for CountingRtAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        record_rt_allocation_if_tracked();
        unsafe { System.alloc(layout) }
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        record_rt_allocation_if_tracked();
        unsafe { System.alloc_zeroed(layout) }
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        record_rt_allocation_if_tracked();
        unsafe { System.realloc(ptr, layout, new_size) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        unsafe { System.dealloc(ptr, layout) }
    }
}

#[global_allocator]
static GLOBAL_ALLOCATOR: CountingRtAllocator = CountingRtAllocator;

#[cfg(feature = "sim-test-only")]
struct RtAllocGuard {
    _lock: MutexGuard<'static, ()>,
}

#[cfg(feature = "sim-test-only")]
impl RtAllocGuard {
    fn for_thread(tid: u64) -> Self {
        assert_ne!(
            tid, 0,
            "ID de thread RT válido é obrigatório para auditoria de alocação"
        );
        let lock = RT_ALLOC_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        RT_ALLOC_COUNT.store(0, Ordering::SeqCst);
        RT_TRACKED_TID.store(tid, Ordering::SeqCst);
        RT_ALLOC_TRACKING.store(true, Ordering::Release);
        Self { _lock: lock }
    }

    fn allocations(&self) -> usize {
        RT_ALLOC_COUNT.load(Ordering::SeqCst)
    }
}

#[cfg(feature = "sim-test-only")]
impl Drop for RtAllocGuard {
    fn drop(&mut self) {
        RT_ALLOC_TRACKING.store(false, Ordering::SeqCst);
        RT_TRACKED_TID.store(0, Ordering::SeqCst);
    }
}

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
    let sock = dir.path().join("ethercat.sock");

    let signing_key = SigningKey::from_bytes(&[77u8; 32]);
    let verifying_key = signing_key.verifying_key().to_bytes();

    let daemon = EtherCatDaemonHandle::spawn(DaemonConfig::simulation(sock.clone(), verifying_key))
        .expect("daemon de simulação deve iniciar");

    // Permissões do socket restrito devem ser 0600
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

#[cfg(feature = "sim-test-only")]
#[test]
fn rt_loop_performs_zero_heap_allocations_for_step_heartbeat_and_snapshot() {
    let dir = tempfile::tempdir().unwrap();
    let sock = dir.path().join("zero_alloc_rt.sock");
    let signing_key = SigningKey::from_bytes(&[88u8; 32]);
    let wrong_key = SigningKey::from_bytes(&[89u8; 32]);
    let verifying_key = signing_key.verifying_key().to_bytes();

    let mut cfg = DaemonConfig::simulation(sock.clone(), verifying_key);
    cfg.cycle_period_us = 1_000;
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

    // Inicia auditoria de alocações exclusivamente na thread do laço RT.
    let guard = RtAllocGuard::for_thread(daemon.rt_thread_id());

    let nominal_cmds = [JointCommand {
        target_position_rad: 0.1,
        target_velocity_rad_s: 0.5,
        target_torque_nm: 5.0,
        mode: OperationMode::CyclicSynchronousTorque,
    }; DOF_COUNT];

    for seq in 1..=10u64 {
        let step_req = AuthorizedStepRequest::from_proceed_token(
            seq,
            ProceedToken::sign(&signing_key, [0xAA; 32], [0xBB; 32], seq, 0, 10_000),
            nominal_cmds,
        );
        match send_req(
            &mut client,
            &IpcRequest::StepAction {
                request: Box::new(step_req),
            },
        ) {
            IpcResponse::Telemetry { telemetry } => {
                assert!(telemetry.energized);
                assert_eq!(telemetry.watchdog_stage, "NOMINAL");
            }
            other => panic!("StepAction #{seq} válido falhou: {other:?}"),
        }

        match send_req(&mut client, &IpcRequest::Heartbeat) {
            IpcResponse::Telemetry { telemetry } => {
                assert!(telemetry.energized);
            }
            other => panic!("Heartbeat #{seq} falhou: {other:?}"),
        }

        match send_req(&mut client, &IpcRequest::GetSnapshot) {
            IpcResponse::Telemetry { telemetry } => {
                assert_eq!(telemetry.joints.len(), DOF_COUNT);
            }
            other => panic!("GetSnapshot #{seq} falhou: {other:?}"),
        }
    }
    let after_nominal = guard.allocations();

    // Rejeições de decodificação (hex inválido e tamanho de vetor inválido) ocorrem na thread IPC,
    // nunca alocando na thread RT.
    let mut bad_hex_req = AuthorizedStepRequest::from_proceed_token(
        11,
        ProceedToken::sign(&signing_key, [0xAA; 32], [0xBB; 32], 11, 0, 10_000),
        nominal_cmds,
    );
    bad_hex_req.signature_hex = "not-valid-hex!!".to_string();
    match send_req(
        &mut client,
        &IpcRequest::StepAction {
            request: Box::new(bad_hex_req),
        },
    ) {
        IpcResponse::Error { code, .. } => assert_eq!(code, "unauthorized_step_action"),
        other => panic!("StepAction com hex inválido deveria ser rejeitado, obtido {other:?}"),
    }

    let mut bad_len_req = AuthorizedStepRequest::from_proceed_token(
        12,
        ProceedToken::sign(&signing_key, [0xAA; 32], [0xBB; 32], 12, 0, 10_000),
        nominal_cmds,
    );
    bad_len_req.commands.pop();
    match send_req(
        &mut client,
        &IpcRequest::StepAction {
            request: Box::new(bad_len_req),
        },
    ) {
        IpcResponse::Error { code, .. } => assert_eq!(code, "unauthorized_step_action"),
        other => {
            panic!("StepAction com commands.len() != 33 deveria ser rejeitado, obtido {other:?}")
        }
    }
    let after_ipc_reject = guard.allocations();

    let rt_allocs = guard.allocations();
    drop(guard);

    assert_eq!(
        rt_allocs, 0,
        "laço RT deve executar 0 alocações no heap durante StepAction, Heartbeat, GetSnapshot e rejeições de decodificação IPC (after_nominal={after_nominal}, after_ipc_reject={after_ipc_reject}, total={rt_allocs})"
    );

    // Rejeição de assinatura no SafetyMcu continua fail-closed (dispara veto de segurança).
    let wrong_sig_req = AuthorizedStepRequest::from_proceed_token(
        13,
        ProceedToken::sign(&wrong_key, [0xAA; 32], [0xBB; 32], 13, 0, 10_000),
        nominal_cmds,
    );
    match send_req(
        &mut client,
        &IpcRequest::StepAction {
            request: Box::new(wrong_sig_req),
        },
    ) {
        IpcResponse::Error { code, .. } => assert_eq!(code, "unauthorized_step_action"),
        other => panic!("StepAction com chave errada deveria ser rejeitado, obtido {other:?}"),
    }

    daemon.shutdown();
}

#[cfg(feature = "sim-test-only")]
#[test]
fn rt_loop_bounds_ipc_draining_under_64_command_burst() {
    let dir = tempfile::tempdir().unwrap();
    let sock = dir.path().join("burst_64_ipc.sock");
    let signing_key = SigningKey::from_bytes(&[90u8; 32]);
    let verifying_key = signing_key.verifying_key().to_bytes();

    let mut cfg = DaemonConfig::simulation(sock.clone(), verifying_key);
    cfg.cycle_period_us = 1_000;
    let daemon = EtherCatDaemonHandle::spawn(cfg).unwrap();

    let mut auth_client = UnixStream::connect(&sock).unwrap();
    let auth = build_signed_auth(&sock, &signing_key, 5_000, 20_000);
    assert!(matches!(
        send_req(
            &mut auth_client,
            &IpcRequest::Authorize {
                payload: Box::new(auth),
            }
        ),
        IpcResponse::Authorized { .. }
    ));

    // Dispara rajada concorrente de 64 comandos IPC (mix de GetSnapshot e Heartbeat)
    // sincronizados por barreira para pressionar o canal limitado de 64 slots.
    const BURST_THREADS: usize = 64;
    let start_barrier = Arc::new(Barrier::new(BURST_THREADS));
    let mut handles = Vec::with_capacity(BURST_THREADS);

    for idx in 0..BURST_THREADS {
        let sock_path = sock.clone();
        let barrier = Arc::clone(&start_barrier);
        handles.push(thread::spawn(move || {
            let mut stream = UnixStream::connect(&sock_path).unwrap();
            barrier.wait();
            let req = if idx % 2 == 0 {
                IpcRequest::GetSnapshot
            } else {
                IpcRequest::Heartbeat
            };
            match send_req(&mut stream, &req) {
                IpcResponse::Telemetry { telemetry } => {
                    (telemetry.cycle_seq, telemetry.last_cycle_duration_ns)
                }
                other => panic!("comando #{idx} da rajada falhou: {other:?}"),
            }
        }));
    }

    let mut per_tick_counts: BTreeMap<u64, usize> = BTreeMap::new();
    let mut durations_ns: Vec<u64> = Vec::with_capacity(BURST_THREADS);
    for handle in handles {
        let (cycle_seq, duration_ns) = handle.join().unwrap();
        *per_tick_counts.entry(cycle_seq).or_insert(0) += 1;
        durations_ns.push(duration_ns);
    }

    // Nenhum tick individual do laço RT pode drenar mais do que MAX_IPC_COMMANDS_PER_TICK comandos.
    let max_drained_in_single_tick = per_tick_counts.values().copied().max().unwrap_or(0);
    assert!(
        max_drained_in_single_tick <= MAX_IPC_COMMANDS_PER_TICK,
        "drenagem por tick excedeu MAX_IPC_COMMANDS_PER_TICK ({MAX_IPC_COMMANDS_PER_TICK}): máximo observado={max_drained_in_single_tick}, distribuição={per_tick_counts:?}"
    );
    assert!(
        per_tick_counts.len() >= BURST_THREADS / MAX_IPC_COMMANDS_PER_TICK,
        "rajada de {BURST_THREADS} comandos deve se distribuir em pelo menos {} ticks (observado: {})",
        BURST_THREADS / MAX_IPC_COMMANDS_PER_TICK,
        per_tick_counts.len()
    );

    // Verifica que a duração p99 do tick permanece limitada sob a rajada de 64 comandos.
    durations_ns.sort_unstable();
    let p99_idx = ((durations_ns.len() * 99) / 100).min(durations_ns.len() - 1);
    let p99_ns = durations_ns[p99_idx];
    assert!(
        p99_ns < 5_000_000,
        "duração p99 do ciclo RT excedeu orçamento sob rajada de 64 comandos: p99={p99_ns} ns"
    );

    // Verifica também o limite de no máximo 1 StepAction por tick.
    let cmds = [JointCommand {
        target_position_rad: 0.05,
        target_velocity_rad_s: 0.2,
        target_torque_nm: 2.0,
        mode: OperationMode::CyclicSynchronousTorque,
    }; DOF_COUNT];
    let mut prev_step_seq = None;
    for seq in 1..=4u64 {
        let step_req = AuthorizedStepRequest::from_proceed_token(
            seq,
            ProceedToken::sign(&signing_key, [0xAA; 32], [0xBB; 32], seq, 0, 10_000),
            cmds,
        );
        match send_req(
            &mut auth_client,
            &IpcRequest::StepAction {
                request: Box::new(step_req),
            },
        ) {
            IpcResponse::Telemetry { telemetry } => {
                if let Some(prev) = prev_step_seq {
                    assert!(
                        telemetry.cycle_seq > prev,
                        "dois StepActions não devem ser executados no mesmo tick RT (anterior={prev}, atual={})",
                        telemetry.cycle_seq
                    );
                }
                prev_step_seq = Some(telemetry.cycle_seq);
            }
            other => panic!("StepAction #{seq} pós-rajada falhou: {other:?}"),
        }
    }

    daemon.shutdown();
}

#[cfg(feature = "sim-test-only")]
#[test]
fn reconciliation_counter_is_o1_after_1000_preemptions_and_resets_on_ack() {
    let mut master = EtherCatMaster::new(InMemoryRedundantRing::new());

    for idx in 0..1_000usize {
        master.trigger_barrier_preemption(
            format!("preempt-target-{idx}"),
            SafeStopMode::SafeTorqueOff,
            "teste de carga de reconciliação",
        );
    }

    assert_eq!(
        master.reconciliation_log().len(),
        MAX_RECONCILIATION_LOG_CAPACITY,
        "reconciliation_log deve permanecer limitado a MAX_RECONCILIATION_LOG_CAPACITY"
    );

    // Leitura do estado RT em O(1) deve reportar 1.000 reconciliações pendentes com 0 alocações.
    let guard = RtAllocGuard::for_thread(current_thread_raw_id());
    let rt_state = master.rt_telemetry_state();
    let rt_allocs = guard.allocations();
    drop(guard);

    assert_eq!(rt_allocs, 0, "rt_telemetry_state deve realizar 0 alocações");
    assert_eq!(rt_state.pending_reconciliations, 1_000);

    let snapshot = master.telemetry_snapshot();
    assert_eq!(snapshot.pending_reconciliations, 1_000);

    master.acknowledge_reconciliation();
    assert_eq!(master.rt_telemetry_state().pending_reconciliations, 0);
    assert_eq!(master.telemetry_snapshot().pending_reconciliations, 0);
    assert_eq!(
        master.reconciliation_log().len(),
        MAX_RECONCILIATION_LOG_CAPACITY
    );
}
