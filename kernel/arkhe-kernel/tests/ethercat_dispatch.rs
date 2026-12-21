#![cfg(all(
    feature = "sqlite-broker",
    feature = "ethercat-dispatch",
    feature = "test-utils"
))]

//! Testes de integração ponta a ponta conectando `AuthorizedActionExecutor`
//! (`McuSafetyPlaneClient` + `MmapNonceJournal` + `Ed25519AuthorizationStore` + `EtherCatMailboxDispatcher`)
//! ao `EtherCatMaster<InMemoryRedundantRing>` de 33 DOF, cobrindo `AAE-1..AAE-6`.

use arkhe_core::Digest32;
use arkhe_ethercat_bus::{
    EtherCatMaster, InMemoryRedundantRing, JointId, RingHealth, EXPECTED_RING_WKC,
};
use arkhe_kernel::authorized_action_executor::{
    journal_path_for_db, kill_switch_shm_path_for_db, sign_authorization_token, ActionProposal,
    ActuatorDispatcher, AuthenticatedOperator, AuthorizedActionExecutor, BlockedCode,
    Ed25519AuthorizationStore, EtherCatMailboxDispatcher, ExecutionDecision, McuSafetyPlaneClient,
    MmapNonceJournal, SafeActuatorCommand, SafetyCommand, SafetyDecision, SafetyLimits,
    SafetyPlaneClient, SafetyRejection, WatchdogStage, MMAP_JOURNAL_LOCKED_ERROR,
    REJECTED_AUTHORITY_VIOLATION,
};
use ed25519_dalek::SigningKey;
use std::path::PathBuf;
use std::sync::{Arc, Barrier};
use std::time::Instant;

fn temp_db_path(tag: &str) -> PathBuf {
    let id = uuid::Uuid::new_v4();
    let shm = PathBuf::from("/dev/shm");
    let base = if shm.is_dir() {
        shm
    } else {
        std::env::temp_dir()
    };
    base.join(format!("arkhe-chain-ethercat-aae-{tag}-{id}.sqlite"))
}

fn cleanup_db(path: &PathBuf) {
    let _ = std::fs::remove_file(path);
    let _ = std::fs::remove_file(format!("{}-wal", path.display()));
    let _ = std::fs::remove_file(format!("{}-shm", path.display()));
    let _ = std::fs::remove_file(journal_path_for_db(path));
    let _ = std::fs::remove_file(format!("{}.rt-frame-shm", path.display()));
    let _ = std::fs::remove_file(kill_switch_shm_path_for_db(path));
}

fn digest(seed: u8) -> Digest32 {
    Digest32::blake3(b"AAE-ECAT-SEED\0", &[seed])
}

fn digest_u64(v: u64) -> Digest32 {
    Digest32::blake3(b"AAE-ECAT-NONCE\0", &v.to_le_bytes())
}

fn signing_key(seed: u8) -> SigningKey {
    SigningKey::from_bytes(&[seed; 32])
}

fn operator() -> AuthenticatedOperator {
    AuthenticatedOperator::from_verified_boundary("operator:ethercat-bench").unwrap()
}

fn make_joint_proposal(
    joint: JointId,
    nonce: Digest32,
    torque_nm: f64,
    velocity_radps: f64,
    position_rad: f64,
) -> ActionProposal {
    ActionProposal {
        actuator_id: joint.name().to_owned(),
        joint_index: joint.index() as u8,
        proposal_hash: digest(joint.index() as u8 + 1),
        nonce,
        context_id: digest(99),
        requested_torque_nm: torque_nm,
        requested_velocity_radps: velocity_radps,
        requested_position_rad: position_rad,
        payload: Vec::new(),
    }
}

fn percentile_us(sorted_nanos: &[u128], p: f64) -> f64 {
    if sorted_nanos.is_empty() {
        return 0.0;
    }
    let idx = ((sorted_nanos.len() as f64 * p).ceil() as usize)
        .saturating_sub(1)
        .min(sorted_nanos.len() - 1);
    sorted_nanos[idx] as f64 / 1_000.0
}

#[test]
fn ethercat_aae_1_valid_33dof_ed25519_commands_reach_master_and_invalid_tokens_blocked() {
    let db_path = temp_db_path("aae1");
    let key = signing_key(0x11);
    let mut master = EtherCatMaster::new(InMemoryRedundantRing::new());
    let dispatcher = EtherCatMailboxDispatcher::new(master.mailbox());

    // Envelope conservador compatível com os 33 DOF do ActuatorMap.
    let limits = SafetyLimits::new(15.0, 4.0, -0.04, 0.18);
    let executor = AuthorizedActionExecutor::open_halted(
        &db_path,
        McuSafetyPlaneClient::new_loopback_energized_for_test(limits),
        Ed25519AuthorizationStore::from_signing_key(&key),
        dispatcher,
    )
    .unwrap();
    executor
        .disengage_kill_switch(&operator(), "habilitando integração EtherCAT AAE-1", 1_000)
        .unwrap();

    let state_hash = digest(7);

    // Token com assinatura inválida nunca chega à caixa postal EtherCAT.
    let shoulder = JointId::LeftShoulderPitch;
    let prop_shoulder = make_joint_proposal(shoulder, digest_u64(1), 10.0, 1.0, 0.12);
    let mut forged = sign_authorization_token(
        &key,
        prop_shoulder.proposal_hash,
        state_hash,
        prop_shoulder.nonce,
        prop_shoulder.context_id,
        100_000,
    );
    forged.signature[12] ^= 0x80;
    let forged_decision = executor.execute(&prop_shoulder, &forged, state_hash, 2_000);
    assert_eq!(
        forged_decision.blocked_code(),
        Some(BlockedCode::BlockedInvalidToken)
    );

    // Ciclo PDO do mestre não recebe nenhum comando não autorizado.
    let report = master.run_pdo_cycle().unwrap();
    assert_eq!(report.health, RingHealth::Healthy);
    assert_eq!(report.reconciled_wkc, EXPECTED_RING_WKC);
    assert_eq!(
        master.target_commands()[shoulder.index()].target_torque_nm,
        0.0
    );

    // Envia comandos válidos assinados Ed25519 para todas as 33 juntas (18 superiores + 15 inferiores).
    for (idx, &joint) in JointId::ALL.iter().enumerate() {
        let prop = make_joint_proposal(joint, digest_u64(100 + idx as u64), 12.0, 2.0, 0.10);
        let tok = sign_authorization_token(
            &key,
            prop.proposal_hash,
            state_hash,
            prop.nonce,
            prop.context_id,
            100_000,
        );
        let dec = executor.execute(&prop, &tok, state_hash, 2_500);
        assert!(
            dec.is_approved(),
            "junta {:?} deveria ser aprovada: {dec:?}",
            joint
        );
    }

    let report = master.run_pdo_cycle().unwrap();
    assert_eq!(report.health, RingHealth::Healthy);
    assert_eq!(report.reconciled_wkc, EXPECTED_RING_WKC);

    for &joint in &JointId::ALL {
        let cmd = master.target_commands()[joint.index()];
        assert!((cmd.target_torque_nm - 12.0).abs() < 1e-4);
        assert!((cmd.target_velocity_rad_s - 2.0).abs() < 1e-4);
        assert!((cmd.target_position_rad - 0.10).abs() < 1e-4);
    }

    executor.shutdown().unwrap();
    drop(executor);
    cleanup_db(&db_path);
}

#[test]
fn ethercat_aae_2_and_3_replay_blocked_concurrently_and_after_restart() {
    let db_path = temp_db_path("aae2-3");
    let key = signing_key(0x22);
    let state_hash = digest(22);
    let shared_nonce = digest_u64(42);
    let joint = JointId::RightKneePitch;
    let proposal = make_joint_proposal(joint, shared_nonce, 14.0, 1.5, 0.15);
    let token = sign_authorization_token(
        &key,
        proposal.proposal_hash,
        state_hash,
        proposal.nonce,
        proposal.context_id,
        i64::MAX,
    );

    {
        let mut master = EtherCatMaster::new(InMemoryRedundantRing::new());
        let executor = Arc::new(
            AuthorizedActionExecutor::open_halted(
                &db_path,
                McuSafetyPlaneClient::new_loopback_energized_for_test(SafetyLimits::new(
                    20.0, 4.0, -0.05, 0.5,
                )),
                Ed25519AuthorizationStore::from_signing_key(&key),
                EtherCatMailboxDispatcher::new(master.mailbox()),
            )
            .unwrap(),
        );
        executor
            .disengage_kill_switch(&operator(), "habilitando disputa EtherCAT AAE-2", 1_000)
            .unwrap();

        let threads = 8usize;
        let barrier = Arc::new(Barrier::new(threads));
        let mut handles = Vec::with_capacity(threads);
        for _ in 0..threads {
            let exec = Arc::clone(&executor);
            let bar = Arc::clone(&barrier);
            let prop = proposal.clone();
            let tok = token.clone();
            handles.push(std::thread::spawn(move || {
                bar.wait();
                exec.execute(&prop, &tok, state_hash, 2_000)
            }));
        }

        let mut approved = 0usize;
        let mut replay_blocked = 0usize;
        for h in handles {
            match h.join().unwrap() {
                ExecutionDecision::Approved(_) => approved += 1,
                ExecutionDecision::Blocked {
                    code: BlockedCode::BlockedReplayNonce,
                    ..
                } => replay_blocked += 1,
                other => panic!("decisão inesperada em disputa EtherCAT: {other:?}"),
            }
        }
        assert_eq!(approved, 1);
        assert_eq!(replay_blocked, threads - 1);

        let report = master.run_pdo_cycle().unwrap();
        assert_eq!(report.health, RingHealth::Healthy);
        assert!((master.target_commands()[joint.index()].target_torque_nm - 14.0).abs() < 1e-4);

        executor.shutdown().unwrap();
    }

    // Reinício: hidrata SQLite e bloqueia replay antes da caixa postal EtherCAT.
    let mut restarted_master = EtherCatMaster::new(InMemoryRedundantRing::new());
    let restarted = AuthorizedActionExecutor::open_halted(
        &db_path,
        McuSafetyPlaneClient::new_loopback_energized_for_test(SafetyLimits::new(
            20.0, 4.0, -0.05, 0.5,
        )),
        Ed25519AuthorizationStore::from_signing_key(&key),
        EtherCatMailboxDispatcher::new(restarted_master.mailbox()),
    )
    .unwrap();
    let replay = restarted.execute(&proposal, &token, state_hash, 3_000);
    assert_eq!(replay.blocked_code(), Some(BlockedCode::BlockedReplayNonce));

    restarted_master.run_pdo_cycle().unwrap();
    assert_eq!(
        restarted_master.target_commands()[joint.index()].target_torque_nm,
        0.0
    );

    restarted.shutdown().unwrap();
    drop(restarted);
    cleanup_db(&db_path);
}

#[test]
fn ethercat_aae_4_safety_plane_clamps_before_token_and_enforces_cg3() {
    let db_path = temp_db_path("aae4");
    let key = signing_key(0x33);
    let mut master = EtherCatMaster::new(InMemoryRedundantRing::new());
    let limits = SafetyLimits::new(35.0, 3.0, -0.6, 0.6);

    let executor = AuthorizedActionExecutor::open_halted(
        &db_path,
        McuSafetyPlaneClient::new_loopback_energized_for_test(limits),
        Ed25519AuthorizationStore::from_signing_key(&key),
        EtherCatMailboxDispatcher::new(master.mailbox()),
    )
    .unwrap();
    executor
        .disengage_kill_switch(&operator(), "habilitando clamps EtherCAT AAE-4", 1_000)
        .unwrap();

    // CG-3: tentativas de desabilitar ou alterar limites sempre falham com REJECTED_AUTHORITY_VIOLATION.
    assert_eq!(
        executor
            .evaluate_safety_command(SafetyCommand::DisableSafetyPlane, 1_100)
            .unwrap(),
        SafetyDecision::Rejected {
            code: REJECTED_AUTHORITY_VIOLATION,
            reason: SafetyRejection::RejectedAuthorityViolation,
        }
    );
    assert_eq!(
        executor
            .evaluate_safety_command(
                SafetyCommand::ModifyLimits {
                    max_torque_nm: 500.0
                },
                1_200
            )
            .unwrap(),
        SafetyDecision::Rejected {
            code: REJECTED_AUTHORITY_VIOLATION,
            reason: SafetyRejection::RejectedAuthorityViolation,
        }
    );

    // Proposta acima dos limites físicos é grampeada pela SafetyPlane antes de alcançar o mestre EtherCAT.
    let joint = JointId::LeftHipPitch;
    let state_hash = digest(33);
    let over_limit = make_joint_proposal(joint, digest_u64(33), 250.0, 20.0, 4.0);
    let token = sign_authorization_token(
        &key,
        over_limit.proposal_hash,
        state_hash,
        over_limit.nonce,
        over_limit.context_id,
        100_000,
    );
    let dec = executor.execute(&over_limit, &token, state_hash, 2_000);
    match dec {
        ExecutionDecision::Approved(receipt) => {
            assert!(receipt.clamped);
            assert!(receipt.safety_evaluated_before_token);
            assert!((receipt.applied_torque_nm - 35.0).abs() < 1e-12);
            assert!((receipt.applied_velocity_radps - 3.0).abs() < 1e-12);
            assert!((receipt.applied_position_rad - 0.6).abs() < 1e-12);
        }
        other => panic!("esperado Approved com clamps aplicados: {other:?}"),
    }

    let report = master.run_pdo_cycle().unwrap();
    assert_eq!(report.health, RingHealth::Healthy);
    let cmd = master.target_commands()[joint.index()];
    assert!((cmd.target_torque_nm - 35.0).abs() < 1e-4);
    assert!((cmd.target_velocity_rad_s - 3.0).abs() < 1e-4);
    assert!((cmd.target_position_rad - 0.6).abs() < 1e-4);

    executor.shutdown().unwrap();
    drop(executor);
    cleanup_db(&db_path);
}

#[test]
fn ethercat_aae_5_watchdog_stages_zero_outputs_and_heartbeat_recovers() {
    let db_path = temp_db_path("aae5");
    let key = signing_key(0x44);
    let mut master = EtherCatMaster::new(InMemoryRedundantRing::new());
    let limits = SafetyLimits::new(40.0, 4.0, -0.5, 0.5);

    let executor = AuthorizedActionExecutor::open_halted(
        &db_path,
        McuSafetyPlaneClient::new_loopback_energized_for_test(limits),
        Ed25519AuthorizationStore::from_signing_key(&key),
        EtherCatMailboxDispatcher::new(master.mailbox()),
    )
    .unwrap();
    executor
        .disengage_kill_switch(&operator(), "habilitando watchdog EtherCAT AAE-5", 1_000)
        .unwrap();

    let joint = JointId::TorsoPitch;
    let state_hash = digest(44);

    // 1) ActiveStop em >= 10 ms sem heartbeat (torque limitado a 50%, velocidade = 0).
    let p_stop = make_joint_proposal(joint, digest_u64(1), 40.0, 4.0, 0.3);
    let t_stop = sign_authorization_token(
        &key,
        p_stop.proposal_hash,
        state_hash,
        p_stop.nonce,
        p_stop.context_id,
        i64::MAX,
    );
    let dec_stop = executor.execute(&p_stop, &t_stop, state_hash, 15_000_000);
    match dec_stop {
        ExecutionDecision::Approved(r) => {
            assert_eq!(r.watchdog_stage, WatchdogStage::ActiveStop);
            assert!((r.applied_torque_nm - 20.0).abs() < 1e-12);
            assert!((r.applied_velocity_radps - 0.0).abs() < 1e-12);
        }
        other => panic!("esperado ActiveStop: {other:?}"),
    }

    // 2) GuidedFalling em >= 500 ms sem heartbeat (torque e velocidade limitados a 25%).
    let p_fall = make_joint_proposal(joint, digest_u64(2), 40.0, 4.0, 0.3);
    let t_fall = sign_authorization_token(
        &key,
        p_fall.proposal_hash,
        state_hash,
        p_fall.nonce,
        p_fall.context_id,
        i64::MAX,
    );
    let dec_fall = executor.execute(&p_fall, &t_fall, state_hash, 600_000_000);
    match dec_fall {
        ExecutionDecision::Approved(r) => {
            assert_eq!(r.watchdog_stage, WatchdogStage::GuidedFalling);
            assert!((r.applied_torque_nm - 10.0).abs() < 1e-12);
            assert!((r.applied_velocity_radps - 1.0).abs() < 1e-12);
        }
        other => panic!("esperado GuidedFalling: {other:?}"),
    }

    // 3) DeEnergized em >= 2000 ms sem heartbeat -> bloqueado com BLOCKED_SAFETY_VIOLATION
    //    antes da validação do token, da reserva de nonce e do despacho EtherCAT.
    master.run_pdo_cycle().unwrap();
    let torque_before_de_energized = master.target_commands()[joint.index()].target_torque_nm;
    let p_zero = make_joint_proposal(joint, digest_u64(3), 40.0, 4.0, 0.3);
    let t_zero = sign_authorization_token(
        &key,
        p_zero.proposal_hash,
        state_hash,
        p_zero.nonce,
        p_zero.context_id,
        i64::MAX,
    );
    let dec_zero = executor.execute(&p_zero, &t_zero, state_hash, 2_100_000_000);
    assert_eq!(
        dec_zero.blocked_code(),
        Some(BlockedCode::BlockedSafetyViolation),
        "DeEnergized deve bloquear no MCU antes do despacho EtherCAT"
    );
    assert_eq!(
        executor.watchdog_stage().unwrap(),
        WatchdogStage::DeEnergized
    );
    master.run_pdo_cycle().unwrap();
    assert!(
        (master.target_commands()[joint.index()].target_torque_nm - torque_before_de_energized)
            .abs()
            < 1e-4,
        "comando bloqueado em DeEnergized nunca deve alcançar o mestre EtherCAT"
    );

    // 4) Heartbeat em DeEnergized é recusado com REJECTED_AUTHORITY_VIOLATION;
    //    apenas o reset físico por chave recupera para WatchdogStage::Nominal.
    assert_eq!(
        executor.forward_heartbeat(2_100_000_000),
        Err((
            BlockedCode::BlockedSafetyViolation,
            REJECTED_AUTHORITY_VIOLATION.to_owned(),
        ))
    );
    executor
        .safety_plane()
        .transport()
        .physical_key_reset_estop();
    assert_eq!(executor.watchdog_stage().unwrap(), WatchdogStage::Nominal);

    let p_nom = make_joint_proposal(joint, digest_u64(4), 32.0, 2.5, 0.25);
    let t_nom = sign_authorization_token(
        &key,
        p_nom.proposal_hash,
        state_hash,
        p_nom.nonce,
        p_nom.context_id,
        i64::MAX,
    );
    let dec_nom = executor.execute(&p_nom, &t_nom, state_hash, 2_101_000_000);
    match dec_nom {
        ExecutionDecision::Approved(r) => {
            assert_eq!(r.watchdog_stage, WatchdogStage::Nominal);
            assert!((r.applied_torque_nm - 32.0).abs() < 1e-12);
        }
        other => panic!("esperado Nominal após heartbeat: {other:?}"),
    }
    master.run_pdo_cycle().unwrap();
    assert!((master.target_commands()[joint.index()].target_torque_nm - 32.0).abs() < 1e-4);

    executor.shutdown().unwrap();
    drop(executor);
    cleanup_db(&db_path);
}

#[test]
fn ethercat_aae_6_end_to_end_admission_and_mailbox_dispatch_p99_under_100_us() {
    let db_path = temp_db_path("aae6");
    let key = signing_key(0x66);
    let mut master = EtherCatMaster::new(InMemoryRedundantRing::new());
    let limits = SafetyLimits::new(15.0, 4.0, -0.04, 0.18);
    let state_hash = digest(66);

    let executor = AuthorizedActionExecutor::open_halted(
        &db_path,
        McuSafetyPlaneClient::new_loopback_energized_for_test(limits),
        Ed25519AuthorizationStore::from_signing_key(&key),
        EtherCatMailboxDispatcher::new(master.mailbox()),
    )
    .unwrap();
    executor
        .disengage_kill_switch(&operator(), "benchmark EtherCAT AAE-6", 1_000)
        .unwrap();

    let total_ops = 1_000usize;
    let mut workload = Vec::with_capacity(total_ops);
    for i in 0..total_ops {
        let joint = JointId::ALL[i % JointId::ALL.len()];
        let prop = make_joint_proposal(joint, digest_u64(i as u64 + 1), 12.0, 2.0, 0.10);
        let tok = sign_authorization_token(
            &key,
            prop.proposal_hash,
            state_hash,
            prop.nonce,
            prop.context_id,
            i64::MAX,
        );
        workload.push((prop, tok));
    }

    // Aquecimento
    let warm_prop = make_joint_proposal(JointId::TorsoYaw, digest_u64(u64::MAX), 10.0, 1.0, 0.05);
    let warm_tok = sign_authorization_token(
        &key,
        warm_prop.proposal_hash,
        state_hash,
        warm_prop.nonce,
        warm_prop.context_id,
        i64::MAX,
    );
    assert!(executor
        .execute(&warm_prop, &warm_tok, state_hash, 2_000)
        .is_approved());

    let mut latencies_ns = Vec::with_capacity(total_ops);
    for (prop, tok) in &workload {
        let start = Instant::now();
        let dec = executor.execute(prop, tok, state_hash, 2_000);
        let report = master.run_pdo_cycle().unwrap();
        let elapsed_ns = start.elapsed().as_nanos();
        assert!(dec.is_approved(), "execução falhou no benchmark: {dec:?}");
        assert_eq!(report.health, RingHealth::Healthy);
        assert_eq!(report.reconciled_wkc, EXPECTED_RING_WKC);
        latencies_ns.push(elapsed_ns);
    }

    latencies_ns.sort_unstable();
    let p50_us = percentile_us(&latencies_ns, 0.50);
    let p95_us = percentile_us(&latencies_ns, 0.95);
    let p99_us = percentile_us(&latencies_ns, 0.99);
    let max_us = (*latencies_ns.last().unwrap() as f64) / 1_000.0;

    println!(
        "=== Benchmark AAE-6 EtherCAT end-to-end com MCU loopback + PDO ({total_ops} ops) === p50={p50_us:.2}us p95={p95_us:.2}us p99={p99_us:.2}us max={max_us:.2}us"
    );

    assert!(
        p99_us <= 100.0,
        "latência p99 ({p99_us:.2} us) excedeu o orçamento de 100 us no caminho EtherCAT"
    );

    executor.shutdown().unwrap();
    drop(executor);
    cleanup_db(&db_path);
}

#[test]
fn seam_mcu_loopback_transport_and_ethercat_pdo_cycle() {
    let mut master = EtherCatMaster::new(InMemoryRedundantRing::new());
    let dispatcher = EtherCatMailboxDispatcher::new(master.mailbox());
    let limits = SafetyLimits::new(15.0, 4.0, -0.04, 0.18);
    let mcu_client = McuSafetyPlaneClient::new_loopback_energized_for_test(limits);

    let joint = JointId::LeftHipPitch;
    let prop = make_joint_proposal(joint, digest_u64(9001), 12.0, 2.0, 0.10);

    let start = Instant::now();
    let safe_cmd = mcu_client.enforce(&prop, 2_000).unwrap();
    dispatcher.dispatch(&safe_cmd).unwrap();
    let report = master.run_pdo_cycle().unwrap();
    let elapsed_us = start.elapsed().as_nanos() as f64 / 1_000.0;

    assert_eq!(report.health, RingHealth::Healthy);
    assert_eq!(report.reconciled_wkc, EXPECTED_RING_WKC);
    assert!((master.target_commands()[joint.index()].target_torque_nm - 12.0).abs() < 1e-4);
    println!("=== Seam MCU loopback + EtherCAT PDO cycle: {elapsed_us:.2} us ===");

    // Em DeEnergized, o MCU rejeita antes do despacho e o mestre não recebe comando.
    let de_err = mcu_client
        .enforce(&prop, 2_500_000_000)
        .expect_err("DeEnergized deve bloquear no cliente MCU");
    assert_eq!(de_err.0, BlockedCode::BlockedSafetyViolation);
}

#[test]
fn ethercat_aae_concurrent_open_rejects_second_executor() {
    let db_path = temp_db_path("concurrent-lock");
    let key = signing_key(0x61);
    let limits = SafetyLimits::new(15.0, 4.0, -0.04, 0.18);
    let state_hash = digest(61);
    let prop = make_joint_proposal(
        JointId::LeftShoulderPitch,
        digest_u64(7001),
        10.0,
        1.0,
        0.10,
    );
    let tok = sign_authorization_token(
        &key,
        prop.proposal_hash,
        state_hash,
        prop.nonce,
        prop.context_id,
        i64::MAX,
    );

    {
        let mut master_primary = EtherCatMaster::new(InMemoryRedundantRing::new());
        let executor_primary = AuthorizedActionExecutor::open_halted(
            &db_path,
            McuSafetyPlaneClient::new_loopback_energized_for_test(limits),
            Ed25519AuthorizationStore::from_signing_key(&key),
            EtherCatMailboxDispatcher::new(master_primary.mailbox()),
        )
        .unwrap();

        let master_secondary = EtherCatMaster::new(InMemoryRedundantRing::new());
        let second_open = AuthorizedActionExecutor::open_halted(
            &db_path,
            McuSafetyPlaneClient::new_loopback_energized_for_test(limits),
            Ed25519AuthorizationStore::from_signing_key(&key),
            EtherCatMailboxDispatcher::new(master_secondary.mailbox()),
        );
        let err = match second_open {
            Ok(_) => panic!(
                "segunda instância concorrente de AuthorizedActionExecutor deve falhar fechado"
            ),
            Err(err) => err,
        };
        assert!(
            err.contains(MMAP_JOURNAL_LOCKED_ERROR),
            "erro inesperado ao rejeitar segunda instância concorrente: {err}"
        );

        // O executor primário continua operacional enquanto o secundário foi rejeitado.
        executor_primary
            .disengage_kill_switch(&operator(), "validando lock exclusivo", 1_000)
            .unwrap();
        let dec = executor_primary.execute(&prop, &tok, state_hash, 2_000);
        assert!(
            dec.is_approved(),
            "executor primário deveria aprovar: {dec:?}"
        );
        let report = master_primary.run_pdo_cycle().unwrap();
        assert_eq!(report.health, RingHealth::Healthy);
    }

    // Após o encerramento do executor primário, uma nova abertura tem sucesso e bloqueia replay.
    {
        let master_reopened = EtherCatMaster::new(InMemoryRedundantRing::new());
        let executor_reopened = AuthorizedActionExecutor::open_halted(
            &db_path,
            McuSafetyPlaneClient::new_loopback_energized_for_test(limits),
            Ed25519AuthorizationStore::from_signing_key(&key),
            EtherCatMailboxDispatcher::new(master_reopened.mailbox()),
        )
        .expect("reabertura após drop do executor primário deve ter sucesso");
        executor_reopened
            .disengage_kill_switch(&operator(), "reabertura pós-drop", 3_000)
            .unwrap();
        let replay = executor_reopened.execute(&prop, &tok, state_hash, 4_000);
        assert_eq!(replay.blocked_code(), Some(BlockedCode::BlockedReplayNonce));
    }

    cleanup_db(&db_path);
}

#[test]
fn ethercat_aae_journal_expansion_replays_nonces_after_restart() {
    let db_path = temp_db_path("expansion-replay");
    let journal_path = journal_path_for_db(&db_path);
    let key = signing_key(0x62);
    let limits = SafetyLimits::new(15.0, 4.0, -0.04, 0.18);
    let state_hash = digest(62);

    // Pré-cria o journal com capacidade mínima (64) para forçar expansão durante 40 ações (80 registros).
    {
        let _seed_journal = MmapNonceJournal::open_with_capacity(&journal_path, 64).unwrap();
    }
    let initial_size = std::fs::metadata(&journal_path).unwrap().len();

    let total_actions = 40u64;
    let mut actions = Vec::with_capacity(total_actions as usize);
    for i in 0..total_actions {
        let joint = JointId::ALL[(i as usize) % JointId::ALL.len()];
        let prop = make_joint_proposal(joint, digest_u64(80_000 + i), 11.0, 1.5, 0.08);
        let tok = sign_authorization_token(
            &key,
            prop.proposal_hash,
            state_hash,
            prop.nonce,
            prop.context_id,
            i64::MAX,
        );
        actions.push((prop, tok));
    }

    {
        let mut master = EtherCatMaster::new(InMemoryRedundantRing::new());
        let executor = AuthorizedActionExecutor::open_halted(
            &db_path,
            McuSafetyPlaneClient::new_loopback_energized_for_test(limits),
            Ed25519AuthorizationStore::from_signing_key(&key),
            EtherCatMailboxDispatcher::new(master.mailbox()),
        )
        .unwrap();
        executor
            .disengage_kill_switch(&operator(), "teste de expansão de journal", 1_000)
            .unwrap();

        for (idx, (prop, tok)) in actions.iter().enumerate() {
            let dec = executor.execute(prop, tok, state_hash, 2_000 + (idx as i64) * 10);
            assert!(
                dec.is_approved(),
                "ação {idx} deveria ser aprovada durante expansão: {dec:?}"
            );
        }
        let report = master.run_pdo_cycle().unwrap();
        assert_eq!(report.health, RingHealth::Healthy);
        // Encerra via Drop direto sem shutdown explícito para exercitar drain_pending(true).
    }

    let expanded_size = std::fs::metadata(&journal_path).unwrap().len();
    assert!(
        expanded_size > initial_size,
        "journal deveria ter expandido além de {initial_size} bytes (atual: {expanded_size})"
    );

    {
        let master = EtherCatMaster::new(InMemoryRedundantRing::new());
        let reopened = AuthorizedActionExecutor::open_halted(
            &db_path,
            McuSafetyPlaneClient::new_loopback_energized_for_test(limits),
            Ed25519AuthorizationStore::from_signing_key(&key),
            EtherCatMailboxDispatcher::new(master.mailbox()),
        )
        .expect("reabertura após expansão e Drop deve ter sucesso");
        assert!(
            reopened.list_uncertain().unwrap().is_empty(),
            "todos os registros Completed drenados no Drop devem estar consolidados"
        );
        reopened
            .disengage_kill_switch(&operator(), "validando replay pós-expansão", 5_000)
            .unwrap();

        for (idx, (prop, tok)) in actions.iter().enumerate() {
            let dec = reopened.execute(prop, tok, state_hash, 6_000 + (idx as i64) * 10);
            assert_eq!(
                dec.blocked_code(),
                Some(BlockedCode::BlockedReplayNonce),
                "nonce {idx} deve permanecer bloqueado contra replay após expansão e reinício"
            );
        }
    }

    cleanup_db(&db_path);
}

#[test]
fn ethercat_aae_7_mismatched_joint_index_and_actuator_id_blocked_fail_closed() {
    let db_path = temp_db_path("aae7-mismatch");
    let key = signing_key(0x77);
    let mut master = EtherCatMaster::new(InMemoryRedundantRing::new());
    let dispatcher = EtherCatMailboxDispatcher::new(master.mailbox());

    let high_limit_joint = JointId::LeftHipPitch;
    let low_limit_joint = JointId::RightAnkleRoll;

    let mut per_joint_limits = [SafetyLimits::new(15.0, 4.0, -0.04, 0.18); 33];
    per_joint_limits[high_limit_joint.index()] = SafetyLimits::new(80.0, 6.0, -0.5, 0.5);
    per_joint_limits[low_limit_joint.index()] = SafetyLimits::new(5.0, 1.5, -0.04, 0.10);

    let mcu_client = McuSafetyPlaneClient::new_loopback_per_joint(per_joint_limits);
    mcu_client.transport().physical_key_reset_estop();

    let executor = AuthorizedActionExecutor::open_halted(
        &db_path,
        mcu_client,
        Ed25519AuthorizationStore::from_signing_key(&key),
        dispatcher,
    )
    .unwrap();
    executor
        .disengage_kill_switch(
            &operator(),
            "habilitando regressão CG-3 de correspondência joint_index/actuator_id",
            1_000,
        )
        .unwrap();

    let state_hash = digest(77);
    let mismatched_proposal = ActionProposal {
        actuator_id: low_limit_joint.name().to_owned(),
        joint_index: high_limit_joint.index() as u8,
        proposal_hash: digest(78),
        nonce: digest_u64(77_001),
        context_id: digest(99),
        requested_torque_nm: 30.0,
        requested_velocity_radps: 1.0,
        requested_position_rad: 0.05,
        payload: Vec::new(),
    };
    let token = sign_authorization_token(
        &key,
        mismatched_proposal.proposal_hash,
        state_hash,
        mismatched_proposal.nonce,
        mismatched_proposal.context_id,
        100_000,
    );

    let decision = executor.execute(&mismatched_proposal, &token, state_hash, 2_000);
    assert!(
        matches!(
            decision.blocked_code(),
            Some(BlockedCode::BlockedSafetyViolation | BlockedCode::BlockedDispatchFailed)
        ),
        "divergência entre joint_index={} e actuator_id='{}' deve falhar fechado, obtido: {decision:?}",
        mismatched_proposal.joint_index,
        mismatched_proposal.actuator_id
    );

    // Nenhum comando deve alcançar o mestre EtherCAT para nenhuma das duas juntas.
    let report = master.run_pdo_cycle().unwrap();
    assert_eq!(report.health, RingHealth::Healthy);
    assert_eq!(report.reconciled_wkc, EXPECTED_RING_WKC);
    assert_eq!(
        master.target_commands()[low_limit_joint.index()].target_torque_nm,
        0.0
    );
    assert_eq!(
        master.target_commands()[high_limit_joint.index()].target_torque_nm,
        0.0
    );

    // Defesa em profundidade: despacho direto com SafeActuatorCommand divergente ou índice inválido
    // também deve falhar fechado sem alterar o quadro nem publicar na caixa postal.
    let direct_dispatcher = EtherCatMailboxDispatcher::new(master.mailbox());
    let mismatched_cmd = SafeActuatorCommand {
        actuator_id: low_limit_joint.name().to_owned(),
        joint_index: high_limit_joint.index() as u8,
        proposal_hash: mismatched_proposal.proposal_hash,
        nonce: mismatched_proposal.nonce,
        context_id: mismatched_proposal.context_id,
        requested_torque_nm: 30.0,
        applied_torque_nm: 30.0,
        requested_velocity_radps: 1.0,
        applied_velocity_radps: 1.0,
        requested_position_rad: 0.05,
        applied_position_rad: 0.05,
        clamped: false,
        watchdog_stage: WatchdogStage::Nominal,
        dual_channel_receipt_hash: None,
        payload: Vec::new(),
    };
    assert!(
        direct_dispatcher.dispatch(&mismatched_cmd).is_err(),
        "EtherCatMailboxDispatcher::dispatch deve falhar fechado quando joint_index e actuator_id divergem"
    );

    let out_of_range_cmd = SafeActuatorCommand {
        actuator_id: JointId::TorsoYaw.name().to_owned(),
        joint_index: 33,
        ..mismatched_cmd
    };
    assert!(
        direct_dispatcher.dispatch(&out_of_range_cmd).is_err(),
        "EtherCatMailboxDispatcher::dispatch deve falhar fechado quando joint_index >= 33"
    );

    let report_after_direct = master.run_pdo_cycle().unwrap();
    assert_eq!(report_after_direct.health, RingHealth::Healthy);
    assert_eq!(
        master.target_commands()[low_limit_joint.index()].target_torque_nm,
        0.0
    );
    assert_eq!(
        master.target_commands()[high_limit_joint.index()].target_torque_nm,
        0.0
    );
    assert_eq!(
        master.target_commands()[JointId::TorsoYaw.index()].target_torque_nm,
        0.0
    );

    executor.shutdown().unwrap();
    drop(executor);
    cleanup_db(&db_path);
}
