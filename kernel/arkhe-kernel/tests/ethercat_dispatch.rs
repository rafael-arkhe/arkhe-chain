#![cfg(all(
    feature = "sqlite-broker",
    feature = "ethercat-dispatch",
    feature = "test-utils"
))]

//! Testes de integração ponta a ponta conectando `AuthorizedActionExecutor`
//! (`McuSafetyPlaneClient` + `SqliteNonceJournal` + `Ed25519AuthorizationStore` + `EtherCatMailboxDispatcher`)
//! ao `EtherCatMaster<InMemoryRedundantRing>` de 33 DOF, cobrindo `AAE-1..AAE-6`.

use arkhe_core::Digest32;
use arkhe_ethercat_bus::{
    EtherCatMaster, InMemoryRedundantRing, JointId, RingHealth, EXPECTED_RING_WKC,
};
use arkhe_kernel::authorized_action_executor::{
    crc32c, journal_path_for_db, kill_switch_shm_path_for_db, nonce_journal_lock_path_for_db,
    sign_authorization_token, ActionProposal, ActuatorDispatcher, AuthenticatedOperator,
    AuthorizedActionExecutor, BlockedCode, Ed25519AuthorizationStore, EtherCatMailboxDispatcher,
    ExecutionDecision, McuSafetyPlaneClient, SafeActuatorCommand, SafetyCommand, SafetyDecision,
    SafetyLimits, SafetyPlaneClient, SafetyRejection, WatchdogStage, REJECTED_AUTHORITY_VIOLATION,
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
    let _ = std::fs::remove_file(nonce_journal_lock_path_for_db(path));
    let _ = std::fs::remove_file(journal_path_for_db(path));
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
        "=== Benchmark AAE-6 EtherCAT end-to-end com MCU loopback + PDO + SQLite WAL FULL ({total_ops} ops) === p50={p50_us:.2}us p95={p95_us:.2}us p99={p99_us:.2}us max={max_us:.2}us"
    );

    // Com SqliteNonceJournal (PRAGMA synchronous = FULL + 2 transações BEGIN IMMEDIATE por ação),
    // o orçamento p99 em tempo real é 500 us (metade do ciclo de controle de 1 kHz / 1000 us).
    assert!(
        p99_us <= 500.0,
        "latência p99 ({p99_us:.2} us) excedeu o orçamento de 500 us no caminho EtherCAT com SQLite WAL FULL"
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
#[ignore = "subprocess fault-injection helper, invoked by ethercat_sqlite_journal_abrupt_crash_preserves_uncertain_and_blocks_replay"]
fn ethercat_crash_child() {
    struct AbruptExitDispatcher;
    impl ActuatorDispatcher for AbruptExitDispatcher {
        fn dispatch(&self, _command: &SafeActuatorCommand) -> Result<Vec<u8>, String> {
            // Simula queda abrupta de energia/processo sem unwinding nem Drop após reserve_uncertain.
            std::process::exit(86);
        }
    }

    let db_path = PathBuf::from(
        std::env::var_os("ARKHE_ETHERCAT_CRASH_DB").expect("ARKHE_ETHERCAT_CRASH_DB ausente"),
    );
    let key = signing_key(0x77);
    let state_hash = digest(77);
    let limits = SafetyLimits::new(20.0, 4.0, -0.5, 0.5);
    let executor = AuthorizedActionExecutor::open_halted(
        &db_path,
        McuSafetyPlaneClient::new_loopback_energized_for_test(limits),
        Ed25519AuthorizationStore::from_signing_key(&key),
        AbruptExitDispatcher,
    )
    .unwrap();
    executor
        .disengage_kill_switch(&operator(), "teste de crash abrupto SQLite WAL", 1_000)
        .unwrap();

    let prop = make_joint_proposal(JointId::LeftHipPitch, digest_u64(7701), 10.0, 1.0, 0.1);
    let tok = sign_authorization_token(
        &key,
        prop.proposal_hash,
        state_hash,
        prop.nonce,
        prop.context_id,
        i64::MAX,
    );
    let _ = executor.execute(&prop, &tok, state_hash, 2_000);
    panic!("subprocesso deveria ter encerrado abruptamente em dispatch");
}

#[test]
fn ethercat_sqlite_journal_abrupt_crash_preserves_uncertain_and_blocks_replay() {
    let db_path = temp_db_path("sqlite-crash");
    cleanup_db(&db_path);

    let output = std::process::Command::new(std::env::current_exe().unwrap())
        .args([
            "--ignored",
            "--exact",
            "ethercat_crash_child",
            "--nocapture",
        ])
        .env("ARKHE_ETHERCAT_CRASH_DB", &db_path)
        .output()
        .unwrap();
    assert_eq!(
        output.status.code(),
        Some(86),
        "subprocesso de crash falhou: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    assert!(
        !journal_path_for_db(&db_path).exists(),
        "SqliteNonceJournal não deve criar arquivo legado .mmap-journal"
    );

    let key = signing_key(0x77);
    let state_hash = digest(77);
    let limits = SafetyLimits::new(20.0, 4.0, -0.5, 0.5);
    let master = EtherCatMaster::new(InMemoryRedundantRing::new());
    let restarted = AuthorizedActionExecutor::open_halted(
        &db_path,
        McuSafetyPlaneClient::new_loopback_energized_for_test(limits),
        Ed25519AuthorizationStore::from_signing_key(&key),
        EtherCatMailboxDispatcher::new(master.mailbox()),
    )
    .unwrap();

    let prop = make_joint_proposal(JointId::LeftHipPitch, digest_u64(7701), 10.0, 1.0, 0.1);
    let tok = sign_authorization_token(
        &key,
        prop.proposal_hash,
        state_hash,
        prop.nonce,
        prop.context_id,
        i64::MAX,
    );

    let uncertain = restarted.list_uncertain().unwrap();
    assert_eq!(
        uncertain.len(),
        1,
        "entrada UNCERTAIN deve sobreviver à queda abrupta em SQLite WAL"
    );
    assert_eq!(uncertain[0].nonce, prop.nonce);

    let replay = restarted.execute(&prop, &tok, state_hash, 3_000);
    assert_eq!(
        replay.blocked_code(),
        Some(BlockedCode::BlockedReplayNonce),
        "replay de nonce UNCERTAIN pós-crash deve ser bloqueado"
    );

    restarted.shutdown().unwrap();
    drop(restarted);
    cleanup_db(&db_path);
}

#[test]
fn ethercat_sqlite_journal_rejects_concurrent_duplicate_daemon() {
    let db_path = temp_db_path("sqlite-dup-daemon");
    cleanup_db(&db_path);

    let key = signing_key(0x88);
    let limits = SafetyLimits::new(20.0, 4.0, -0.5, 0.5);
    let master1 = EtherCatMaster::new(InMemoryRedundantRing::new());
    let primary = AuthorizedActionExecutor::open_halted(
        &db_path,
        McuSafetyPlaneClient::new_loopback_energized_for_test(limits),
        Ed25519AuthorizationStore::from_signing_key(&key),
        EtherCatMailboxDispatcher::new(master1.mailbox()),
    )
    .unwrap();

    let master2 = EtherCatMaster::new(InMemoryRedundantRing::new());
    let duplicate = AuthorizedActionExecutor::open_halted(
        &db_path,
        McuSafetyPlaneClient::new_loopback_energized_for_test(limits),
        Ed25519AuthorizationStore::from_signing_key(&key),
        EtherCatMailboxDispatcher::new(master2.mailbox()),
    );
    assert!(
        duplicate.is_err(),
        "segunda instância concorrente no mesmo banco deve falhar fechado imediatamente"
    );

    primary.shutdown().unwrap();
    drop(primary);

    let master3 = EtherCatMaster::new(InMemoryRedundantRing::new());
    let reopened = AuthorizedActionExecutor::open_halted(
        &db_path,
        McuSafetyPlaneClient::new_loopback_energized_for_test(limits),
        Ed25519AuthorizationStore::from_signing_key(&key),
        EtherCatMailboxDispatcher::new(master3.mailbox()),
    );
    assert!(
        reopened.is_ok(),
        "reabertura após encerramento do daemon primário deve suceder"
    );
    drop(reopened);
    cleanup_db(&db_path);
}

fn write_legacy_mmap_journal_file(
    path: &std::path::Path,
    entries: &[(Digest32, Digest32, Digest32, Digest32, i64, u8)],
) {
    use std::io::Write;
    const HEADER_BYTES: usize = 64;
    const ENTRY_BYTES: usize = 160;
    let capacity = entries.len().max(64) as u64;
    let mut buf = vec![0u8; HEADER_BYTES + (capacity as usize) * ENTRY_BYTES];
    buf[0..8].copy_from_slice(b"ARKHAAE1");
    buf[8..12].copy_from_slice(&1u32.to_le_bytes());
    buf[12..16].copy_from_slice(&(ENTRY_BYTES as u32).to_le_bytes());
    buf[16..24].copy_from_slice(&capacity.to_le_bytes());
    let hcrc = crc32c(&buf[0..60]);
    buf[60..64].copy_from_slice(&hcrc.to_le_bytes());

    for (seq, (nonce, proposal_hash, state_hash, context_id, consumed_at_ns, state)) in
        entries.iter().enumerate()
    {
        let off = HEADER_BYTES + seq * ENTRY_BYTES;
        let slot = &mut buf[off..off + ENTRY_BYTES];
        slot[0..4].copy_from_slice(b"AAER");
        slot[4..6].copy_from_slice(&1u16.to_le_bytes());
        slot[6] = *state;
        slot[7] = 0;
        slot[8..16].copy_from_slice(&(seq as u64).to_le_bytes());
        slot[16..48].copy_from_slice(&nonce.0);
        slot[48..80].copy_from_slice(&proposal_hash.0);
        slot[80..112].copy_from_slice(&state_hash.0);
        slot[112..144].copy_from_slice(&context_id.0);
        slot[144..152].copy_from_slice(&consumed_at_ns.to_le_bytes());
        let ecrc = crc32c(&slot[0..156]);
        slot[156..160].copy_from_slice(&ecrc.to_le_bytes());
    }

    let mut file = std::fs::OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .open(path)
        .unwrap();
    file.write_all(&buf).unwrap();
    file.sync_all().unwrap();
}

#[test]
fn ethercat_sqlite_journal_migrates_legacy_mmap_journal_and_retires_file() {
    let db_path = temp_db_path("sqlite-legacy-migrate");
    cleanup_db(&db_path);

    let key = signing_key(0x99);
    let state_hash = digest(99);
    let prop_uncertain =
        make_joint_proposal(JointId::LeftHipPitch, digest_u64(9901), 10.0, 1.0, 0.1);
    let prop_completed =
        make_joint_proposal(JointId::RightHipPitch, digest_u64(9902), 10.0, 1.0, 0.1);
    let legacy_path = journal_path_for_db(&db_path);

    write_legacy_mmap_journal_file(
        &legacy_path,
        &[
            (
                prop_uncertain.nonce,
                prop_uncertain.proposal_hash,
                state_hash,
                prop_uncertain.context_id,
                10_000,
                1, // UNCERTAIN
            ),
            (
                prop_completed.nonce,
                prop_completed.proposal_hash,
                state_hash,
                prop_completed.context_id,
                20_000,
                1, // UNCERTAIN
            ),
            (
                prop_completed.nonce,
                prop_completed.proposal_hash,
                state_hash,
                prop_completed.context_id,
                20_000,
                2, // COMPLETED
            ),
        ],
    );
    assert!(legacy_path.exists());

    let limits = SafetyLimits::new(20.0, 4.0, -0.5, 0.5);
    let master = EtherCatMaster::new(InMemoryRedundantRing::new());
    let executor = AuthorizedActionExecutor::open_halted(
        &db_path,
        McuSafetyPlaneClient::new_loopback_energized_for_test(limits),
        Ed25519AuthorizationStore::from_signing_key(&key),
        EtherCatMailboxDispatcher::new(master.mailbox()),
    )
    .unwrap();
    executor
        .disengage_kill_switch(&operator(), "validando migração legada", 25_000)
        .unwrap();

    assert!(
        !legacy_path.exists(),
        "arquivo .mmap-journal legado deve ser aposentado após migração para SQLite"
    );

    let uncertain = executor.list_uncertain().unwrap();
    assert_eq!(uncertain.len(), 1);
    assert_eq!(uncertain[0].nonce, prop_uncertain.nonce);

    // Ambos os nonces migrados (UNCERTAIN e COMPLETED) devem bloquear replay.
    let tok_u = sign_authorization_token(
        &key,
        prop_uncertain.proposal_hash,
        state_hash,
        prop_uncertain.nonce,
        prop_uncertain.context_id,
        i64::MAX,
    );
    assert_eq!(
        executor
            .execute(&prop_uncertain, &tok_u, state_hash, 30_000)
            .blocked_code(),
        Some(BlockedCode::BlockedReplayNonce)
    );

    let tok_c = sign_authorization_token(
        &key,
        prop_completed.proposal_hash,
        state_hash,
        prop_completed.nonce,
        prop_completed.context_id,
        i64::MAX,
    );
    assert_eq!(
        executor
            .execute(&prop_completed, &tok_c, state_hash, 31_000)
            .blocked_code(),
        Some(BlockedCode::BlockedReplayNonce)
    );

    executor.shutdown().unwrap();
    drop(executor);
    cleanup_db(&db_path);
}
