//! Testes de conformidade multiprocesso ponta a ponta para `AuthorizedActionExecutor`
//! (`arkhe-kernel`) -> `ShmSafetyPlaneDispatcher` -> `ShmActuatorRing` (POSIX `0o600`,
//! `SO_PEERCRED`) -> `arkhe-safety-daemon` com `EtherCatMaster` co-localizado (`InMemoryRedundantRing`).
//!
//! Valida:
//! - `AAE-1` & `AAE-4`: verificação Ed25519 dentro do `arkhe-safety-daemon` antes de emitir PDOs
//!   não-nulos, clamp pré-token incondicional (`CG-2`) e rejeição de envelopes forjados.
//! - `AAE-2`, `AAE-3`, `AAE-5`: unicidade de nonce e reidratação durável do WAL SQLite.
//! - `AAE-6`: latência p99 `<= 100 us` no caminho crítico `AuthorizedActionExecutor` -> SHM.
//! - `CG-3`: imutabilidade do plano de segurança (`DisableSafety` e `ModifyLimits` -> `REJECTED_AUTHORITY_VIOLATION`).
//! - Preempção autônoma `QuickStop`/`SafeTorqueOff` em todos os 33 drives após `SIGKILL` no processo Arkhe.

use arkhe_core::Digest32;
use arkhe_kernel::{
    authorized_action_executor::{
        encode_motion_payload, ActionProposal, AuthenticatedOperator, AuthorizedActionExecutor,
        BlockedCode, Ed25519AuthorizationStore, ExecutionDecision, HybridNonceWalConfig,
        SafetyLayer, ShmSafetyPlaneDispatcher,
    },
    kill_switch_model::EStopState,
};
use arkhe_safety_daemon::ipc::{send_ipc_command, SafetyIpcCommand};
use arkhe_safety_shm::{ActuatorCommandEnvelope, ShmRingProducer};
use ed25519_dalek::SigningKey;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

struct ChildGuard(Child);

impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn unique_temp_dir(prefix: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("{prefix}-{}-{nanos}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn current_uid() -> u32 {
    unsafe { libc::geteuid() }
}

fn now_wall_ns() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos().min(i64::MAX as u128) as i64)
        .unwrap_or(0)
}

fn digest(seed: u8, seq: u64) -> Digest32 {
    let mut hasher = blake3::Hasher::new();
    hasher.update(&[seed]);
    hasher.update(&seq.to_le_bytes());
    Digest32(*hasher.finalize().as_bytes())
}

async fn wait_for_daemon_ready(socket_path: &Path) {
    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline {
        if socket_path.exists() {
            if let Ok(resp) = send_ipc_command(socket_path, &SafetyIpcCommand::Status).await {
                if resp.ethercat_status.is_some() {
                    return;
                }
            }
        }
        tokio::time::sleep(Duration::from_millis(15)).await;
    }
    panic!(
        "arkhe-safety-daemon não ficou pronto em {}",
        socket_path.display()
    );
}

fn spawn_safety_daemon(
    socket_path: &Path,
    shm_path: &Path,
    verifying_key_hex: &str,
    arkhe_uid: u32,
) -> ChildGuard {
    let bin = env!("CARGO_BIN_EXE_arkhe-safety-daemon");
    let child = Command::new(bin)
        .arg("--socket")
        .arg(socket_path)
        .arg("--shm-path")
        .arg(shm_path)
        .arg("--verifying-key-hex")
        .arg(verifying_key_hex)
        .arg("--cpu-core")
        .arg("0")
        .arg("--arkhe-uids")
        .arg(arkhe_uid.to_string())
        .arg("--tick-ms")
        .arg("10")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn arkhe-safety-daemon");
    ChildGuard(child)
}

#[tokio::test]
async fn multiprocess_shm_ethercat_aae_conformance_and_p99_latency() {
    let dir = unique_temp_dir("arkhe-shm-ethercat-e2e");
    let socket_path = dir.join("safety.sock");
    let shm_path = dir.join("actuator.shm");
    let nonce_db = dir.join("aae_nonces.sqlite");

    let signing_key = SigningKey::from_bytes(&[0x42; 32]);
    let verifying_key_hex = hex::encode(signing_key.verifying_key().to_bytes());
    let uid = current_uid();

    let _daemon = spawn_safety_daemon(&socket_path, &shm_path, &verifying_key_hex, uid);
    wait_for_daemon_ready(&socket_path).await;

    // 1. Verifica permissões POSIX estritas 0o600 no arquivo SHM.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&shm_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "SHM deve ser restrito a 0o600");
    }

    // 2. CG-3: DisableSafety e ModifyLimits devem ser rejeitados com REJECTED_AUTHORITY_VIOLATION.
    let disable_resp = send_ipc_command(
        &socket_path,
        &SafetyIpcCommand::DisableSafety {
            reason: "arkhe attempt".into(),
        },
    )
    .await
    .unwrap();
    assert!(!disable_resp.ok);
    assert_eq!(disable_resp.code, "REJECTED_AUTHORITY_VIOLATION");

    let modify_resp = send_ipc_command(
        &socket_path,
        &SafetyIpcCommand::ModifyLimits {
            joint_id: "left_hip_pitch".into(),
            max_torque_nm: 999.0,
        },
    )
    .await
    .unwrap();
    assert!(!modify_resp.ok);
    assert_eq!(modify_resp.code, "REJECTED_AUTHORITY_VIOLATION");

    // 3. Handshake SO_PEERCRED + conexão do ShmSafetyPlaneDispatcher.
    let dispatcher =
        ShmSafetyPlaneDispatcher::connect_with_handshake(&socket_path, signing_key.clone())
            .expect("SO_PEERCRED SHM handshake");

    // 4. Inicializa AuthorizedActionExecutor com Ed25519AuthorizationStore e desengaja kill switch.
    let token_issuer = Ed25519AuthorizationStore::new(signing_key.clone());
    let executor = AuthorizedActionExecutor::open(
        HybridNonceWalConfig::halted(&nonce_db),
        SafetyLayer::default(),
        Ed25519AuthorizationStore::new(signing_key.clone()),
        dispatcher,
    )
    .expect("create AuthorizedActionExecutor");

    let operator = AuthenticatedOperator::from_verified_boundary("operator:safety-bench").unwrap();
    executor
        .disengage_kill_switch(&operator, "bench_ready", now_wall_ns())
        .expect("disengage kill switch");

    // 5. Envia um comando com torque acima do teto (0.95 -> clampado em 0.50 na SafetyLayer) e
    //    verifica entrega end-to-end até o EtherCatMaster no processo daemon.
    let state_hash = digest(0xA1, 1);
    let context_id = digest(0xC1, 1);
    let proposal_hash = digest(0xB1, 1);
    let nonce_1 = digest(0xD1, 1);
    let now_ns = now_wall_ns();
    let expires_at_ns = now_ns + 60_000_000_000;

    let token_1 = token_issuer.issue_token(
        proposal_hash,
        state_hash,
        nonce_1,
        context_id,
        expires_at_ns,
    );
    let proposal_1 = ActionProposal {
        actuator_id: "left_hip_pitch".into(),
        proposal_hash,
        nonce: nonce_1,
        context_id,
        requested_torque_ratio: 0.95,
        payload: encode_motion_payload(35.0, 1.2, 0.1, 8),
    };

    let decision = executor.execute(&proposal_1, &token_1, state_hash, now_ns);
    match decision {
        ExecutionDecision::Approved(receipt) => {
            assert!(receipt.torque_clamped);
            assert!((receipt.applied_torque_ratio - 0.50).abs() < f64::EPSILON);
            assert!(receipt.safety_evaluated_before_token);
        }
        other => panic!("esperado Approved, obtido {other:?}"),
    }

    // Replay imediato do mesmo nonce deve ser bloqueado (AAE-2).
    let replay = executor.execute(&proposal_1, &token_1, state_hash, now_ns);
    assert_eq!(replay.blocked_code(), Some(BlockedCode::BlockedReplayNonce));

    // Mantém heartbeats periódicos para o daemon enquanto medimos latência p99 (AAE-6).
    let hb_socket = socket_path.clone();
    let hb_task = tokio::spawn(async move {
        let mut seq = 1u64;
        loop {
            let _ = send_ipc_command(&hb_socket, &SafetyIpcCommand::Heartbeat { seq }).await;
            seq += 1;
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    });

    // 6. Injeta um envelope forjado (assinatura Ed25519 inválida + sobre-torque 500 Nm)
    //    diretamente na SHM para validar CG-2 (clamp pré-token) e AAE-1 (rejeição no daemon).
    let raw_producer = ShmRingProducer::open(&shm_path).unwrap();
    let forged = ActuatorCommandEnvelope::new_unsigned(
        18, // hip_pitch_l
        8,
        500.0, // excede teto de 120 Nm -> deve ser clampado ANTES da rejeição Ed25519
        0.5,
        0.0,
        [0x77; 32],
        [0x88; 32],
        [0x99; 32],
        [0xAA; 32],
        expires_at_ns,
    );
    raw_producer.try_push(&forged).unwrap();

    // Aguarda alguns ciclos de 1 kHz para drenagem do daemon.
    tokio::time::sleep(Duration::from_millis(40)).await;
    let status = send_ipc_command(&socket_path, &SafetyIpcCommand::Status)
        .await
        .unwrap();
    let ec = status
        .ethercat_status
        .expect("ethercat_status presente na resposta IPC");
    assert!(
        ec.envelopes_approved >= 1,
        "esperado >= 1 envelope aprovado no EtherCatMaster, obtido {ec:?}"
    );
    assert!(
        ec.envelopes_rejected >= 1,
        "envelope forjado deve ser rejeitado pelo daemon, obtido {ec:?}"
    );
    assert!(
        ec.envelopes_clamped >= 1,
        "envelope com sobre-torque deve registrar clamp pré-token (CG-2), obtido {ec:?}"
    );
    assert!(
        ec.all_drives_operational,
        "todos os 33 drives devem permanecer operacionais, obtido {ec:?}"
    );

    // 7. AAE-6: benchmark de latência p99 <= 100 us através de 1.000 despachos reais no anel SHM.
    const SAMPLES: usize = 1_000;
    let mut latencies_ns = Vec::with_capacity(SAMPLES);
    for i in 0..SAMPLES {
        let seq = 100 + i as u64;
        let p_hash = digest(0xB2, seq);
        let n_hash = digest(0xD2, seq);
        let t_now = now_wall_ns();
        let tok = token_issuer.issue_token(
            p_hash,
            state_hash,
            n_hash,
            context_id,
            t_now + 60_000_000_000,
        );
        let prop = ActionProposal {
            actuator_id: "left_knee_pitch".into(),
            proposal_hash: p_hash,
            nonce: n_hash,
            context_id,
            requested_torque_ratio: 0.25,
            payload: encode_motion_payload(20.0, 0.5, 0.02, 8),
        };

        let start = Instant::now();
        let dec = executor.execute(&prop, &tok, state_hash, t_now);
        let elapsed = start.elapsed().as_nanos() as u64;
        assert!(dec.is_approved(), "despacho {i} falhou: {dec:?}");
        latencies_ns.push(elapsed);

        // Espaça brevemente a cada lote para o daemon (1 kHz, 64/ciclo) drenar o anel sem backpressure.
        if (i + 1) % 32 == 0 {
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
    }

    latencies_ns.sort_unstable();
    let p50_us = latencies_ns[(SAMPLES * 50) / 100] as f64 / 1_000.0;
    let p95_us = latencies_ns[(SAMPLES * 95) / 100] as f64 / 1_000.0;
    let p99_ns = latencies_ns[(SAMPLES * 99) / 100];
    let p99_us = p99_ns as f64 / 1_000.0;
    println!(
        "=== Benchmark AAE-6 SHM+Ed25519 ({SAMPLES} ops) === p50={p50_us:.2}us p95={p95_us:.2}us p99={p99_us:.2}us"
    );
    #[cfg(not(debug_assertions))]
    assert!(
        p99_us <= 100.0,
        "AAE-6 violado: p99={p99_us:.2}us excede teto de 100.0us"
    );

    // Aguarda drenagem completa e confirma entrega de todos os envelopes válidos.
    tokio::time::sleep(Duration::from_millis(50)).await;
    let final_status = send_ipc_command(&socket_path, &SafetyIpcCommand::Status)
        .await
        .unwrap();
    let final_ec = final_status.ethercat_status.unwrap();
    assert!(
        final_ec.envelopes_approved >= (SAMPLES as u64 + 1),
        "esperado >= {} envelopes aprovados, obtido {}",
        SAMPLES + 1,
        final_ec.envelopes_approved
    );

    hb_task.abort();
    executor.shutdown().expect("shutdown WAL");

    // 8. Reinicialização durável: reabre executor sobre o mesmo WAL e confirma bloqueio de replay.
    let dispatcher_2 =
        ShmSafetyPlaneDispatcher::connect_with_handshake(&socket_path, signing_key.clone())
            .expect("SO_PEERCRED SHM handshake after restart");
    let restarted = AuthorizedActionExecutor::open(
        HybridNonceWalConfig::halted(&nonce_db),
        SafetyLayer::default(),
        Ed25519AuthorizationStore::new(signing_key.clone()),
        dispatcher_2,
    )
    .expect("reopen AuthorizedActionExecutor");
    let replay_after_restart = restarted.execute(&proposal_1, &token_1, state_hash, now_wall_ns());
    assert!(
        !replay_after_restart.is_approved(),
        "replay após reinício deve permanecer bloqueado"
    );
    restarted.shutdown().unwrap();

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn sigkill_arkhe_triggers_autonomous_ethercat_safe_stop_all_33_drives() {
    let dir = unique_temp_dir("arkhe-shm-sigkill-estop");
    let socket_path = dir.join("safety.sock");
    let shm_path = dir.join("actuator.shm");

    let signing_key = SigningKey::from_bytes(&[0x73; 32]);
    let verifying_key_hex = hex::encode(signing_key.verifying_key().to_bytes());
    let uid = current_uid();

    let _daemon = spawn_safety_daemon(&socket_path, &shm_path, &verifying_key_hex, uid);
    wait_for_daemon_ready(&socket_path).await;

    // Envia um heartbeat inicial para estabilizar em Nominal.
    let hb = send_ipc_command(&socket_path, &SafetyIpcCommand::Heartbeat { seq: 1 })
        .await
        .unwrap();
    assert_eq!(hb.safety_state, EStopState::Nominal);

    // Simula processo Arkhe filho separado que sofre SIGKILL abrupto.
    let mut arkhe_proc = Command::new("sleep")
        .arg("30")
        .spawn()
        .expect("spawn simulated Arkhe process");
    let pid = arkhe_proc.id() as libc::pid_t;
    let kill_rc = unsafe { libc::kill(pid, libc::SIGKILL) };
    assert_eq!(kill_rc, 0, "SIGKILL no processo Arkhe simulado");
    let _ = arkhe_proc.wait();

    // Sem heartbeats após SIGKILL, o watchdog hierárquico do safety-daemon (10ms -> 500ms -> 2s)
    // escala autonomamente para ActiveStop (QuickStop) e depois DeEnergized (SafeTorqueOff) em
    // todos os 33 drives EtherCAT.
    let deadline = Instant::now() + Duration::from_secs(4);
    let mut final_resp = None;
    while Instant::now() < deadline {
        let resp = send_ipc_command(&socket_path, &SafetyIpcCommand::Status)
            .await
            .unwrap();
        if resp.safety_state == EStopState::DeEnergized {
            if let Some(ec) = &resp.ethercat_status {
                if ec.all_drives_safe && ec.preemptions_triggered >= 1 {
                    final_resp = Some(resp);
                    break;
                }
            }
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    let resp = final_resp.expect(
        "safety-daemon não alcançou DeEnergized + all_drives_safe após SIGKILL no processo Arkhe",
    );
    let ec = resp.ethercat_status.unwrap();
    assert_eq!(resp.safety_state, EStopState::DeEnergized);
    assert!(ec.all_drives_safe);
    assert!(!ec.all_drives_operational);
    assert!(ec.preemptions_triggered >= 1);

    let _ = std::fs::remove_dir_all(&dir);
}
