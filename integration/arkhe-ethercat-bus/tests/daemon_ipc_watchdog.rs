//! Testes de integração do daemon RT `arkhe-ethercat-daemon`:
//! - inicialização fail-closed em modo simulação (`energized=false`, `barrier_permitted=false`)
//! - rejeição de `BarrierQualification` não assinada, adulterada ou expirada
//! - autorização com qualificação assinada externamente + verificação de permissões `0o600`
//! - watchdog STO em desconexão abrupta do cliente e em stall de heartbeat
//! - reconciliação explícita pós-preempção
//! - bloqueio de injeção de falha em builds de produção (sem feature `dev-sim`)

use arkhe_barrier::container::{ContainerIsolationSpec, IpcMediation};
use arkhe_barrier::{BarrierQualification, Channel, ChannelPolicyBinding, QUALIFICATION_VECTORS};
use arkhe_ethercat_bus::{
    AuthorizationRequest, Cia402State, DaemonConfig, EtherCatDaemonHandle, IpcRequest, IpcResponse,
    TransportMode, EXPECTED_RING_WKC,
};
use ed25519_dalek::SigningKey;
use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::thread;
use std::time::Duration;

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

fn send_raw_json(stream: &mut UnixStream, raw: &str) -> IpcResponse {
    stream.write_all(raw.as_bytes()).unwrap();
    stream.write_all(b"\n").unwrap();
    stream.flush().unwrap();

    let mut reader = BufReader::new(stream.try_clone().unwrap());
    let mut line = String::new();
    reader.read_line(&mut line).unwrap();
    serde_json::from_str(&line).expect("resposta JSON válida do daemon")
}

fn send_req(stream: &mut UnixStream, req: &IpcRequest) -> IpcResponse {
    let payload = serde_json::to_string(req).unwrap();
    send_raw_json(stream, &payload)
}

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

    // 5. Em build de produção (sem `dev-sim`), injeção de falha de cabo é rejeitada
    #[cfg(not(feature = "dev-sim"))]
    {
        match send_raw_json(&mut client, r#"{"op":"inject_cable_break","segment":18}"#) {
            IpcResponse::Error { code, .. } => assert_eq!(code, "invalid_request"),
            other => panic!("injeção de falha não deve existir sem dev-sim: {other:?}"),
        }
    }

    daemon.shutdown();
}

#[test]
fn client_disconnect_triggers_watchdog_sto_and_requires_reconciliation() {
    let dir = tempfile::tempdir().unwrap();
    let sock = dir.path().join("watchdog.sock");

    let signing_key = SigningKey::from_bytes(&[81u8; 32]);
    let verifying_key = signing_key.verifying_key().to_bytes();

    let mut cfg = DaemonConfig::simulation(sock.clone(), verifying_key);
    cfg.watchdog_timeout_ms = 500;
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

    // Aguarda um intervalo curto de ciclo RT para o watchdog acionar STO
    thread::sleep(Duration::from_millis(60));

    // Cliente 2 (operador/monitor) inspeciona o estado do daemon
    let mut observer = UnixStream::connect(&sock).unwrap();
    match send_req(&mut observer, &IpcRequest::GetSnapshot) {
        IpcResponse::Telemetry { telemetry } => {
            assert!(!telemetry.energized, "watchdog deve desenergizar os drives");
            assert!(
                !telemetry.barrier_permitted,
                "watchdog deve revogar a concessão da barreira"
            );
            assert!(
                telemetry.pending_reconciliations >= 1,
                "watchdog deve registrar PreemptedUncertain pendente de reconciliação"
            );
            assert!(
                telemetry
                    .joints
                    .iter()
                    .all(|j| j.state == Cia402State::SwitchOnDisabled && j.state.is_safe_state()),
                "todos os 33 drives devem estar em STO (SwitchOnDisabled)"
            );
        }
        other => panic!("esperado Telemetry pós-watchdog, obtido {other:?}"),
    }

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

#[test]
fn client_heartbeat_stall_triggers_watchdog_sto() {
    let dir = tempfile::tempdir().unwrap();
    let sock = dir.path().join("stall.sock");

    let signing_key = SigningKey::from_bytes(&[82u8; 32]);
    let verifying_key = signing_key.verifying_key().to_bytes();

    let mut cfg = DaemonConfig::simulation(sock.clone(), verifying_key);
    cfg.watchdog_timeout_ms = 50;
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

    // Cliente fica congelado (socket aberto, sem enviar passos ou heartbeats) além do watchdog
    thread::sleep(Duration::from_millis(120));

    match send_req(&mut client, &IpcRequest::GetSnapshot) {
        IpcResponse::Telemetry { telemetry } => {
            assert!(!telemetry.energized);
            assert!(!telemetry.barrier_permitted);
            assert!(telemetry.pending_reconciliations >= 1);
            assert!(telemetry.joints.iter().all(|j| j.state.is_safe_state()));
        }
        other => panic!("esperado Telemetry após stall de heartbeat, obtido {other:?}"),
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
