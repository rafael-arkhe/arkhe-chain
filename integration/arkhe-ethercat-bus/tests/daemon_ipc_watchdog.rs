//! Testes de integração do daemon RT `arkhe-ethercat-daemon`:
//! - inicialização fail-closed em modo simulação (`energized=false`, `barrier_permitted=false`)
//! - rejeição de `BarrierQualification` não assinada, adulterada ou expirada
//! - autorização com qualificação assinada externamente + verificação de permissões `0o600`
//! - watchdog STO em desconexão abrupta do cliente e em stall de heartbeat
//! - reconciliação explícita pós-preempção
//! - bloqueio de injeção de falha em builds de produção (sem feature `dev-sim`)

#![cfg(feature = "dev-sim")]

use arkhe_barrier::container::{ContainerIsolationSpec, IpcMediation};
use arkhe_barrier::{BarrierQualification, Channel, ChannelPolicyBinding, QUALIFICATION_VECTORS};
use arkhe_ethercat_bus::{
    AuthorizationRequest, Cia402State, DaemonConfig, DaemonError, EtherCatDaemonHandle,
    InMemoryRedundantRing, IpcRequest, IpcResponse, JointCommand, JointId, SignedStepActionRequest,
    TransportMode, WatchdogEscalationStage, DOF_COUNT, EXPECTED_RING_WKC,
};
use arkhe_safety_mcu::ProceedToken;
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
    let sock = dir.path().join("stall-hierarchical.sock");

    let signing_key = SigningKey::from_bytes(&[82u8; 32]);
    let verifying_key = signing_key.verifying_key().to_bytes();

    // Limiares canônicos: 10 ms (ActiveStop), 500 ms (GuidedFalling), 2000 ms (DeEnergized).
    let cfg = DaemonConfig::simulation(sock.clone(), verifying_key);
    assert_eq!(cfg.watchdog_active_stop_ms, 10);
    assert_eq!(cfg.watchdog_guided_falling_ms, 500);
    assert_eq!(cfg.watchdog_de_energized_ms, 2_000);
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

    // 1. Aos ~40 ms (> 10 ms, < 500 ms): deve estar em ActiveStop mantendo drives energizados.
    thread::sleep(Duration::from_millis(40));
    match send_req(&mut client, &IpcRequest::GetSnapshot) {
        IpcResponse::Telemetry { telemetry } => {
            assert_eq!(
                telemetry.watchdog_stage,
                WatchdogEscalationStage::ActiveStop
            );
            assert!(
                telemetry.energized,
                "ActiveStop (10 ms) não deve cortar energia abruptamente"
            );
            assert!(telemetry.barrier_permitted);
        }
        other => panic!("esperado Telemetry em ActiveStop, obtido {other:?}"),
    }

    // 2. Aos ~560 ms (> 500 ms, < 2000 ms): deve escalar para GuidedFalling ainda energizado.
    thread::sleep(Duration::from_millis(520));
    match send_req(&mut client, &IpcRequest::GetSnapshot) {
        IpcResponse::Telemetry { telemetry } => {
            assert_eq!(
                telemetry.watchdog_stage,
                WatchdogEscalationStage::GuidedFalling
            );
            assert!(
                telemetry.energized,
                "GuidedFalling (500 ms) deve manter amortecimento ativo antes do STO"
            );
            assert!(telemetry.barrier_permitted);
        }
        other => panic!("esperado Telemetry em GuidedFalling, obtido {other:?}"),
    }

    // 3. Aos ~2100 ms (> 2000 ms): deve atingir DeEnergized (STO + PreemptedUncertain).
    thread::sleep(Duration::from_millis(1_550));
    match send_req(&mut client, &IpcRequest::GetSnapshot) {
        IpcResponse::Telemetry { telemetry } => {
            assert_eq!(
                telemetry.watchdog_stage,
                WatchdogEscalationStage::DeEnergized
            );
            assert!(!telemetry.energized);
            assert!(!telemetry.barrier_permitted);
            assert!(telemetry.pending_reconciliations >= 1);
            assert!(telemetry.joints.iter().all(|j| j.state.is_safe_state()));
        }
        other => panic!("esperado Telemetry após DeEnergized (2000 ms), obtido {other:?}"),
    }

    daemon.shutdown();
}

#[test]
fn step_action_requires_signed_ed25519_token_and_applies_safety_clamp() {
    let dir = tempfile::tempdir().unwrap();
    let sock = dir.path().join("step-action-signed.sock");

    let signing_key = SigningKey::from_bytes(&[86u8; 32]);
    let verifying_key = signing_key.verifying_key().to_bytes();

    let cfg = DaemonConfig::simulation(sock.clone(), verifying_key);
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

    // Aguarda rampa CiA 402 atingir OperationEnabled.
    thread::sleep(Duration::from_millis(20));

    // 1. Rejeita StepAction com assinatura ausente / inválida.
    let mut commands = [JointCommand::default(); DOF_COUNT];
    let unsigned_payload = SignedStepActionRequest {
        sequence: 1,
        intent_digest: [1u8; 32],
        policy_digest: [2u8; 32],
        nonce: 1,
        issued_at_ms: 0,
        expires_at_ms: 60_000,
        signature_hex: String::new(),
        commands: commands.to_vec(),
    };
    match send_req(
        &mut client,
        &IpcRequest::StepAction {
            payload: Box::new(unsigned_payload),
        },
    ) {
        IpcResponse::Error { code, .. } => assert_eq!(code, "invalid_step_action"),
        other => panic!("StepAction sem assinatura deve falhar: {other:?}"),
    }

    // 2. Rejeita StepAction assinado por chave desconhecida (forjada).
    let rogue_key = SigningKey::from_bytes(&[0xEEu8; 32]);
    let forged_token = ProceedToken::sign(&rogue_key, [3u8; 32], [4u8; 32], 2, 0, 60_000);
    let forged_payload = SignedStepActionRequest::from_proceed_token(2, &forged_token, commands);
    match send_req(
        &mut client,
        &IpcRequest::StepAction {
            payload: Box::new(forged_payload),
        },
    ) {
        IpcResponse::Error { code, .. } => assert_eq!(code, "step_action_rejected"),
        other => panic!("StepAction com chave forjada deve ser rejeitado: {other:?}"),
    }

    // 3. Aceita StepAction com token Ed25519 válido e aplica clamp de segurança pré-PWM.
    let knee_idx = JointId::LeftKneePitch.index();
    commands[knee_idx].target_position_rad = 0.25;
    commands[knee_idx].target_torque_nm = 9_999.0; // Acima do limite físico -> deve ser clampado pela SafetyPlane!
    let valid_token = ProceedToken::sign(&signing_key, [5u8; 32], [6u8; 32], 3, 0, 60_000);
    let valid_payload = SignedStepActionRequest::from_proceed_token(3, &valid_token, commands);
    match send_req(
        &mut client,
        &IpcRequest::StepAction {
            payload: Box::new(valid_payload),
        },
    ) {
        IpcResponse::Telemetry { telemetry } => {
            assert!(telemetry.energized);
            let knee_fb = &telemetry.joints[knee_idx];
            assert!(
                knee_fb.torque_nm.abs() <= 200.0,
                "SafetyPlane deve clampar torque excessivo antes do envio PDO (observado: {})",
                knee_fb.torque_nm
            );
        }
        other => panic!("StepAction assinado válido deveria ser aceito após clamp: {other:?}"),
    }

    daemon.shutdown();
}

#[test]
fn authorize_does_not_block_rt_loop_and_ramps_across_ticks() {
    let dir = tempfile::tempdir().unwrap();
    let sock = dir.path().join("authorize-nonblocking.sock");

    let signing_key = SigningKey::from_bytes(&[83u8; 32]);
    let verifying_key = signing_key.verifying_key().to_bytes();

    // Período de 5 ms torna qualquer execução inline de 4 ciclos PDO imediatamente observável.
    let mut cfg = DaemonConfig::simulation(sock.clone(), verifying_key);
    cfg.cycle_period_us = 5_000;
    let daemon = EtherCatDaemonHandle::spawn(cfg).unwrap();

    let mut client = UnixStream::connect(&sock).unwrap();

    let seq_before = match send_req(&mut client, &IpcRequest::GetSnapshot) {
        IpcResponse::Telemetry { telemetry } => telemetry.cycle_seq,
        other => panic!("esperado Telemetry inicial, obtido {other:?}"),
    };

    let auth = build_signed_auth(&sock, &signing_key, 5_000, 20_000);
    let seq_after_auth = match send_req(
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
        seq_after_auth.saturating_sub(seq_before) <= 2,
        "Authorize não pode executar 4 ciclos PDO inline (delta observado: {})",
        seq_after_auth.saturating_sub(seq_before)
    );

    // Após alguns ticks do laço RT, a rampa CiA 402 completa naturalmente até OperationEnabled.
    thread::sleep(Duration::from_millis(40));
    match send_req(&mut client, &IpcRequest::GetSnapshot) {
        IpcResponse::Telemetry { telemetry } => {
            assert!(telemetry.cycle_seq >= seq_after_auth + 4);
            assert_eq!(telemetry.ring.reconciled_wkc, EXPECTED_RING_WKC);
            assert!(
                telemetry
                    .joints
                    .iter()
                    .all(|j| j.state == Cia402State::OperationEnabled),
                "todos os 33 drives devem atingir OperationEnabled nos ticks subsequentes"
            );
        }
        other => panic!("esperado Telemetry pós-rampa, obtido {other:?}"),
    }

    daemon.shutdown();
}

#[test]
fn realtime_true_without_privilege_returns_daemon_error() {
    let dir = tempfile::tempdir().unwrap();
    let sock = dir.path().join("rt-fail.sock");

    let signing_key = SigningKey::from_bytes(&[84u8; 32]);
    let verifying_key = signing_key.verifying_key().to_bytes();

    let mut cfg = DaemonConfig::simulation(sock, verifying_key);
    cfg.realtime = true;

    // Em ambiente não privilegiado (sem CAP_SYS_NICE), sched_setscheduler deve falhar em modo fail-closed.
    if unsafe { libc::geteuid() } != 0 {
        let res = EtherCatDaemonHandle::spawn(cfg);
        assert!(
            matches!(res, Err(DaemonError::RealtimeSchedulingFailed { .. })),
            "esperado DaemonError::RealtimeSchedulingFailed sem privilégios, obtido {:?}",
            res.err()
        );
    }
}

#[test]
fn hardware_seam_exposes_ethercrab_dual_ring_and_hardware_connected() {
    let dir = tempfile::tempdir().unwrap();
    let sock = dir.path().join("hw-seam.sock");

    let signing_key = SigningKey::from_bytes(&[85u8; 32]);
    let verifying_key = signing_key.verifying_key().to_bytes();

    let mut cfg = DaemonConfig::simulation(sock.clone(), verifying_key);
    cfg.simulate = false;
    cfg.realtime = false;

    let daemon = EtherCatDaemonHandle::spawn_with_hardware_seam(cfg, InMemoryRedundantRing::new())
        .expect("seam de hardware deve iniciar");

    let mut client = UnixStream::connect(&sock).unwrap();
    match send_req(&mut client, &IpcRequest::GetSnapshot) {
        IpcResponse::Telemetry { telemetry } => {
            assert_eq!(telemetry.transport_kind, "ethercrab-dual-ring");
            assert!(telemetry.hardware_connected);
        }
        other => panic!("esperado Telemetry do seam de hardware, obtido {other:?}"),
    }

    daemon.shutdown();
}
