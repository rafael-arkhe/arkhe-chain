#![cfg(feature = "sqlite-broker")]

#[cfg(not(feature = "test-utils"))]
mod production_excludes_energized_test_constructor {
    use arkhe_kernel::authorized_action_executor::{McuSafetyPlaneClient, SafetyLimits};

    trait ProbeNoEnergizedCtor {
        fn new_loopback_energized_for_test(_limits: SafetyLimits) -> &'static str {
            "absent_in_production"
        }

        fn new_loopback(_limits: SafetyLimits) -> &'static str {
            "absent_in_production"
        }
    }

    impl ProbeNoEnergizedCtor for McuSafetyPlaneClient {}

    #[test]
    fn new_loopback_energized_for_test_is_not_exposed_without_test_utils() {
        // Em builds sem `test-utils`, nem `new_loopback` nem `new_loopback_energized_for_test`
        // podem existir como métodos inerentes; caso contrário, sombreariam o trait acima
        // retornando `McuSafetyPlaneClient` em vez de `&'static str` e falhariam a compilação.
        let marker_energized: &'static str =
            McuSafetyPlaneClient::new_loopback_energized_for_test(SafetyLimits::default());
        assert_eq!(marker_energized, "absent_in_production");
        let marker_loopback: &'static str =
            McuSafetyPlaneClient::new_loopback(SafetyLimits::default());
        assert_eq!(marker_loopback, "absent_in_production");
    }
}

#[cfg(feature = "test-utils")]
use arkhe_core::Digest32;
#[cfg(all(unix, feature = "test-utils"))]
use arkhe_kernel::authorized_action_executor::UnixSocketMcuServer;
#[cfg(feature = "test-utils")]
use arkhe_kernel::authorized_action_executor::{
    engage_kill_switch_external, journal_path_for_db, kill_switch_shm_path_for_db,
    sign_authorization_token, ActionProposal, ActuatorDispatcher, AuthenticatedOperator,
    AuthorizedActionExecutor, BlockedCode, Ed25519AuthorizationStore, ExecutionDecision,
    HybridNonceWalConfig, InitialKillSwitchMode, LoopbackMcuTransport, McuSafetyPlaneClient,
    SafeActuatorCommand, SafetyCommand, SafetyDecision, SafetyLimits, SafetyPlaneClient,
    SafetyRejection, WatchdogStage, MCU_GOVERNANCE_SIGNING_KEY_HEX_ENV,
    MCU_SERVER_GOVERNANCE_VERIFYING_KEY_HEX_ENV, MCU_SERVER_SIGNING_KEY_HEX_ENV,
    MCU_VERIFYING_KEY_HEX_ENV, REJECTED_AUTHORITY_VIOLATION,
};
#[cfg(feature = "test-utils")]
use arkhe_safety_transport::PeerUidPolicy;
#[cfg(feature = "test-utils")]
use ed25519_dalek::SigningKey;
#[cfg(feature = "test-utils")]
use std::path::PathBuf;
#[cfg(feature = "test-utils")]
use std::sync::atomic::{AtomicUsize, Ordering};
#[cfg(feature = "test-utils")]
use std::sync::{Arc, Barrier, Mutex};
#[cfg(feature = "test-utils")]
use std::time::Instant;

#[cfg(feature = "test-utils")]
struct RecordingDispatcher {
    count: AtomicUsize,
    last_command: Mutex<Option<SafeActuatorCommand>>,
}

#[cfg(feature = "test-utils")]
impl RecordingDispatcher {
    fn new() -> Self {
        Self {
            count: AtomicUsize::new(0),
            last_command: Mutex::new(None),
        }
    }

    fn count(&self) -> usize {
        self.count.load(Ordering::Acquire)
    }

    fn last_command(&self) -> Option<SafeActuatorCommand> {
        self.last_command.lock().unwrap().clone()
    }
}

#[cfg(feature = "test-utils")]
impl ActuatorDispatcher for RecordingDispatcher {
    fn dispatch(&self, command: &SafeActuatorCommand) -> Result<Vec<u8>, String> {
        self.count.fetch_add(1, Ordering::AcqRel);
        if let Ok(mut guard) = self.last_command.lock() {
            *guard = Some(command.clone());
        }
        Ok(b"OK".to_vec())
    }
}

#[cfg(feature = "test-utils")]
struct FailingDispatcher {
    count: AtomicUsize,
}

#[cfg(feature = "test-utils")]
impl FailingDispatcher {
    fn new() -> Self {
        Self {
            count: AtomicUsize::new(0),
        }
    }

    fn count(&self) -> usize {
        self.count.load(Ordering::Acquire)
    }
}

#[cfg(feature = "test-utils")]
impl ActuatorDispatcher for FailingDispatcher {
    fn dispatch(&self, _command: &SafeActuatorCommand) -> Result<Vec<u8>, String> {
        self.count.fetch_add(1, Ordering::AcqRel);
        Err("falha simulada no barramento físico pós-reserva".into())
    }
}

#[cfg(feature = "test-utils")]
struct NoopDispatcher {
    count: AtomicUsize,
}

#[cfg(feature = "test-utils")]
impl NoopDispatcher {
    fn new() -> Self {
        Self {
            count: AtomicUsize::new(0),
        }
    }

    fn count(&self) -> usize {
        self.count.load(Ordering::Acquire)
    }
}

#[cfg(feature = "test-utils")]
impl ActuatorDispatcher for NoopDispatcher {
    fn dispatch(&self, _command: &SafeActuatorCommand) -> Result<Vec<u8>, String> {
        self.count.fetch_add(1, Ordering::Relaxed);
        Ok(Vec::new())
    }
}

#[cfg(feature = "test-utils")]
fn temp_db_path(tag: &str) -> PathBuf {
    let id = uuid::Uuid::new_v4();
    let shm = PathBuf::from("/dev/shm");
    let base = if shm.is_dir() {
        shm
    } else {
        std::env::temp_dir()
    };
    base.join(format!("arkhe-chain-aae-{tag}-{id}.sqlite"))
}

#[cfg(feature = "test-utils")]
fn cleanup_db(path: &PathBuf) {
    let _ = std::fs::remove_file(path);
    let _ = std::fs::remove_file(format!("{}-wal", path.display()));
    let _ = std::fs::remove_file(format!("{}-shm", path.display()));
    let _ = std::fs::remove_file(journal_path_for_db(path));
    let _ = std::fs::remove_file(kill_switch_shm_path_for_db(path));
}

#[cfg(feature = "test-utils")]
fn default_mcu_client() -> McuSafetyPlaneClient<LoopbackMcuTransport> {
    McuSafetyPlaneClient::new_loopback_energized_for_test(SafetyLimits::default())
}

#[cfg(feature = "test-utils")]
fn digest(seed: u8) -> Digest32 {
    Digest32::blake3(b"AAE-TEST-SEED\0", &[seed])
}

#[cfg(feature = "test-utils")]
fn digest_u64(v: u64) -> Digest32 {
    Digest32::blake3(b"AAE-TEST-NONCE\0", &v.to_le_bytes())
}

#[cfg(feature = "test-utils")]
fn signing_key(seed: u8) -> SigningKey {
    SigningKey::from_bytes(&[seed; 32])
}

#[cfg(feature = "test-utils")]
fn operator() -> AuthenticatedOperator {
    AuthenticatedOperator::from_verified_boundary("operator:safety-bench").unwrap()
}

#[cfg(feature = "test-utils")]
fn make_proposal(nonce: Digest32, torque_nm: f64) -> ActionProposal {
    ActionProposal {
        actuator_id: "left_hip_pitch".into(),
        joint_index: 0,
        proposal_hash: digest(1),
        nonce,
        context_id: digest(2),
        requested_torque_nm: torque_nm,
        requested_velocity_radps: 1.5,
        requested_position_rad: 0.4,
        payload: vec![1, 2, 3, 4],
    }
}

#[cfg(feature = "test-utils")]
#[test]
fn aae_1_ed25519_verification_and_state_hash_mutation_block_without_consuming_nonce() {
    let db_path = temp_db_path("aae1");
    let key = signing_key(0x42);
    let store = Ed25519AuthorizationStore::from_signing_key(&key);
    let state_hash = digest(10);
    let nonce = digest(11);
    let proposal = make_proposal(nonce, 25.0);
    let token = sign_authorization_token(
        &key,
        proposal.proposal_hash,
        state_hash,
        proposal.nonce,
        proposal.context_id,
        10_000,
    );

    let executor = AuthorizedActionExecutor::open_halted(
        &db_path,
        default_mcu_client(),
        store,
        RecordingDispatcher::new(),
    )
    .unwrap();
    executor
        .disengage_kill_switch(&operator(), "habilitando teste AAE-1", 1_000)
        .unwrap();

    // Assinatura Ed25519 adulterada deve ser rejeitada sem consumir nonce.
    let mut bad_sig_token = token.clone();
    bad_sig_token.signature[0] ^= 0xFF;
    let bad_sig_decision = executor.execute(&proposal, &bad_sig_token, state_hash, 2_000);
    assert_eq!(
        bad_sig_decision.blocked_code(),
        Some(BlockedCode::BlockedInvalidToken)
    );
    assert_eq!(executor.dispatcher().count(), 0);

    // Token expirado deve ser rejeitado sem consumir nonce.
    let expired_decision = executor.execute(&proposal, &token, state_hash, 10_001);
    assert_eq!(
        expired_decision.blocked_code(),
        Some(BlockedCode::BlockedInvalidToken)
    );
    assert_eq!(executor.dispatcher().count(), 0);

    // Mutação de exatamente 1 byte no state_hash medido pelos sensores.
    let mut mutated_state = state_hash;
    mutated_state.0[17] ^= 0x01;
    let decision = executor.execute(&proposal, &token, mutated_state, 2_000);
    assert_eq!(
        decision.blocked_code(),
        Some(BlockedCode::BlockedStateMutated)
    );
    assert_eq!(executor.dispatcher().count(), 0);

    // O nonce NÃO deve ter sido consumido durante as rejeições anteriores.
    let valid_decision = executor.execute(&proposal, &token, state_hash, 2_100);
    assert!(valid_decision.is_approved());
    assert_eq!(executor.dispatcher().count(), 1);

    drop(executor);
    cleanup_db(&db_path);
}

#[cfg(feature = "test-utils")]
#[test]
fn aae_2_concurrent_16_threads_same_nonce_exactly_one_effect() {
    let db_path = temp_db_path("aae2");
    let key = signing_key(0x55);
    let store = Ed25519AuthorizationStore::from_signing_key(&key);
    let state_hash = digest(20);
    let shared_nonce = digest(21);
    let proposal = make_proposal(shared_nonce, 30.0);
    let token = sign_authorization_token(
        &key,
        proposal.proposal_hash,
        state_hash,
        proposal.nonce,
        proposal.context_id,
        100_000,
    );

    let executor = Arc::new(
        AuthorizedActionExecutor::open_halted(
            &db_path,
            default_mcu_client(),
            store,
            RecordingDispatcher::new(),
        )
        .unwrap(),
    );
    executor
        .disengage_kill_switch(&operator(), "habilitando teste AAE-2", 1_000)
        .unwrap();

    let threads = 16usize;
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
    for handle in handles {
        match handle.join().unwrap() {
            ExecutionDecision::Approved(_) => approved += 1,
            ExecutionDecision::Blocked {
                code: BlockedCode::BlockedReplayNonce,
                ..
            } => replay_blocked += 1,
            other => panic!("decisão inesperada na disputa concorrente AAE-2: {other:?}"),
        }
    }

    assert_eq!(approved, 1, "exatamente 1 execução deve ser aprovada");
    assert_eq!(
        replay_blocked, 15,
        "exatamente 15 threads devem receber BLOCKED_REPLAY_NONCE"
    );
    assert_eq!(executor.dispatcher().count(), 1);

    drop(executor);
    cleanup_db(&db_path);
}

#[cfg(feature = "test-utils")]
#[test]
fn aae_3_restart_rehydrates_nonce_db_and_blocks_replay() {
    let db_path = temp_db_path("aae3");
    let key = signing_key(0x77);
    let state_hash = digest(30);
    let nonce = digest(31);
    let proposal = make_proposal(nonce, 20.0);

    let token = {
        let store = Ed25519AuthorizationStore::from_signing_key(&key);
        let tok = sign_authorization_token(
            &key,
            proposal.proposal_hash,
            state_hash,
            proposal.nonce,
            proposal.context_id,
            100_000,
        );
        let executor = AuthorizedActionExecutor::open_halted(
            &db_path,
            default_mcu_client(),
            store,
            RecordingDispatcher::new(),
        )
        .unwrap();
        executor
            .disengage_kill_switch(&operator(), "habilitando primeira sessão AAE-3", 1_000)
            .unwrap();
        let first = executor.execute(&proposal, &tok, state_hash, 2_000);
        assert!(first.is_approved());
        assert_eq!(executor.dispatcher().count(), 1);
        executor.shutdown().unwrap();
        tok
    };

    let store_restarted = Ed25519AuthorizationStore::from_signing_key(&key);
    let restarted = AuthorizedActionExecutor::open_halted(
        &db_path,
        default_mcu_client(),
        store_restarted,
        RecordingDispatcher::new(),
    )
    .unwrap();

    let replay = restarted.execute(&proposal, &token, state_hash, 3_000);
    assert_eq!(
        replay.blocked_code(),
        Some(BlockedCode::BlockedReplayNonce),
        "replay após reinício deve retornar BLOCKED_REPLAY_NONCE"
    );
    assert_eq!(restarted.dispatcher().count(), 0);

    drop(restarted);
    cleanup_db(&db_path);
}

#[cfg(feature = "test-utils")]
#[test]
fn aae_3_mmap_journal_preserves_uncertain_on_dispatch_failure() {
    let db_path = temp_db_path("aae3-uncertain");
    let key = signing_key(0x78);
    let state_hash = digest(32);
    let nonce = digest(33);
    let proposal = make_proposal(nonce, 20.0);
    let token = sign_authorization_token(
        &key,
        proposal.proposal_hash,
        state_hash,
        proposal.nonce,
        proposal.context_id,
        100_000,
    );

    {
        let executor = AuthorizedActionExecutor::open_halted(
            &db_path,
            default_mcu_client(),
            Ed25519AuthorizationStore::from_signing_key(&key),
            FailingDispatcher::new(),
        )
        .unwrap();
        executor
            .disengage_kill_switch(&operator(), "habilitando teste AAE-3 UNCERTAIN", 1_000)
            .unwrap();

        let failed = executor.execute(&proposal, &token, state_hash, 2_000);
        assert_eq!(
            failed.blocked_code(),
            Some(BlockedCode::BlockedDispatchFailed),
            "falha pós-reserva no dispatcher deve retornar BLOCKED_DISPATCH_FAILED"
        );
        assert_eq!(executor.dispatcher().count(), 1);

        let uncertain = executor.list_uncertain().unwrap();
        assert_eq!(uncertain.len(), 1);
        assert_eq!(uncertain[0].nonce, nonce);
        assert_eq!(uncertain[0].proposal_hash, proposal.proposal_hash);

        // Nova tentativa na mesma sessão deve falhar com BLOCKED_REPLAY_NONCE sem redespachar.
        let replay_same = executor.execute(&proposal, &token, state_hash, 2_100);
        assert_eq!(
            replay_same.blocked_code(),
            Some(BlockedCode::BlockedReplayNonce)
        );
        assert_eq!(executor.dispatcher().count(), 1);
        executor.shutdown().unwrap();
    }

    // Após reinício, o journal mmap + projetor SQLite preservam UNCERTAIN e bloqueiam replay.
    let restarted = AuthorizedActionExecutor::open_halted(
        &db_path,
        default_mcu_client(),
        Ed25519AuthorizationStore::from_signing_key(&key),
        RecordingDispatcher::new(),
    )
    .unwrap();
    let uncertain_after_restart = restarted.list_uncertain().unwrap();
    assert_eq!(uncertain_after_restart.len(), 1);
    assert_eq!(uncertain_after_restart[0].nonce, nonce);

    let replay_after_restart = restarted.execute(&proposal, &token, state_hash, 3_000);
    assert_eq!(
        replay_after_restart.blocked_code(),
        Some(BlockedCode::BlockedReplayNonce)
    );
    assert_eq!(restarted.dispatcher().count(), 0);

    drop(restarted);
    cleanup_db(&db_path);
}

#[cfg(feature = "test-utils")]
#[test]
fn aae_4_safety_plane_clamps_torque_velocity_position_before_token_and_enforces_cg3() {
    let db_path = temp_db_path("aae4");
    let key = signing_key(0x88);
    let store = Ed25519AuthorizationStore::from_signing_key(&key);
    let state_hash = digest(40);
    let limits = SafetyLimits::new(50.0, 5.0, -1.5, 1.5);

    let over_limit_proposal = ActionProposal {
        actuator_id: "left_hip_pitch".into(),
        joint_index: 0,
        proposal_hash: digest(1),
        nonce: digest(41),
        context_id: digest(2),
        requested_torque_nm: 120.0,
        requested_velocity_radps: 14.0,
        requested_position_rad: 3.2,
        payload: vec![1, 2, 3, 4],
    };
    let valid_token = sign_authorization_token(
        &key,
        over_limit_proposal.proposal_hash,
        state_hash,
        over_limit_proposal.nonce,
        over_limit_proposal.context_id,
        100_000,
    );

    let executor = AuthorizedActionExecutor::open_halted(
        &db_path,
        McuSafetyPlaneClient::new_loopback_energized_for_test(limits),
        store,
        RecordingDispatcher::new(),
    )
    .unwrap();
    assert_eq!(executor.safety_plane().limits().unwrap(), limits);
    executor
        .disengage_kill_switch(&operator(), "habilitando teste AAE-4", 1_000)
        .unwrap();

    // CG-3: DisableSafetyPlane e ModifyLimits sempre rejeitados com REJECTED_AUTHORITY_VIOLATION.
    let disable_res = executor
        .evaluate_safety_command(SafetyCommand::DisableSafetyPlane, 1_500)
        .unwrap();
    assert_eq!(
        disable_res,
        SafetyDecision::Rejected {
            code: REJECTED_AUTHORITY_VIOLATION,
            reason: SafetyRejection::RejectedAuthorityViolation,
        }
    );
    let modify_res = executor
        .evaluate_safety_command(
            SafetyCommand::ModifyLimits {
                max_torque_nm: 999.0,
            },
            1_600,
        )
        .unwrap();
    assert_eq!(
        modify_res,
        SafetyDecision::Rejected {
            code: REJECTED_AUTHORITY_VIOLATION,
            reason: SafetyRejection::RejectedAuthorityViolation,
        }
    );
    assert_eq!(executor.safety_plane().authority_violations().unwrap(), 2);
    assert_eq!(executor.safety_plane().limits().unwrap(), limits);

    // Clamp determinístico de torque, velocidade e posição antes da validação de token.
    let decision = executor.execute(&over_limit_proposal, &valid_token, state_hash, 2_000);
    match decision {
        ExecutionDecision::Approved(receipt) => {
            assert!((receipt.requested_torque_nm - 120.0).abs() < 1e-12);
            assert!((receipt.applied_torque_nm - 50.0).abs() < 1e-12);
            assert!((receipt.applied_velocity_radps - 5.0).abs() < 1e-12);
            assert!((receipt.applied_position_rad - 1.5).abs() < 1e-12);
            assert!(receipt.clamped);
            assert_eq!(receipt.watchdog_stage, WatchdogStage::Nominal);
            assert!(receipt.safety_evaluated_before_token);
        }
        other => panic!("esperado Approved com clamps da SafetyPlane, obtido: {other:?}"),
    }
    let dispatched = executor.dispatcher().last_command().unwrap();
    assert!((dispatched.applied_torque_nm - 50.0).abs() < 1e-12);
    assert!((dispatched.applied_velocity_radps - 5.0).abs() < 1e-12);
    assert!((dispatched.applied_position_rad - 1.5).abs() < 1e-12);

    // Comando não-finito deve ser rejeitado pela SafetyPlane ANTES da validação Ed25519.
    let invalid_proposal = make_proposal(digest(42), f64::NAN);
    let mut forged_token = valid_token;
    forged_token.nonce = invalid_proposal.nonce;
    forged_token.signature = [0xFF; 64];
    let safety_first = executor.execute(&invalid_proposal, &forged_token, state_hash, 2_500);
    assert_eq!(
        safety_first.blocked_code(),
        Some(BlockedCode::BlockedSafetyViolation),
        "McuSafetyPlaneClient deve executar antes da validação criptográfica do token"
    );

    drop(executor);
    cleanup_db(&db_path);
}

#[cfg(feature = "test-utils")]
#[test]
fn aae_5_fail_closed_kill_switch_dependency_outage_and_watchdog_timeout() {
    let db_path = temp_db_path("aae5");
    let key = signing_key(0x99);
    let store = Ed25519AuthorizationStore::from_signing_key(&key);
    let state_hash = digest(50);

    let p1 = make_proposal(digest(51), 30.0);
    let t1 = sign_authorization_token(
        &key,
        p1.proposal_hash,
        state_hash,
        p1.nonce,
        p1.context_id,
        i64::MAX,
    );

    let p2 = make_proposal(digest(52), 30.0);
    let t2 = sign_authorization_token(
        &key,
        p2.proposal_hash,
        state_hash,
        p2.nonce,
        p2.context_id,
        i64::MAX,
    );

    let p3 = make_proposal(digest(53), 30.0);
    let t3 = sign_authorization_token(
        &key,
        p3.proposal_hash,
        state_hash,
        p3.nonce,
        p3.context_id,
        i64::MAX,
    );

    let p_timeout = make_proposal(digest(54), 30.0);
    let t_timeout = sign_authorization_token(
        &key,
        p_timeout.proposal_hash,
        state_hash,
        p_timeout.nonce,
        p_timeout.context_id,
        i64::MAX,
    );

    let executor = AuthorizedActionExecutor::open_halted(
        &db_path,
        default_mcu_client(),
        store,
        RecordingDispatcher::new(),
    )
    .unwrap();

    let halted = executor.execute(&p1, &t1, state_hash, 2_000);
    assert_eq!(halted.blocked_code(), Some(BlockedCode::BlockedKillSwitch));
    assert_eq!(executor.dispatcher().count(), 0);

    executor
        .disengage_kill_switch(&operator(), "habilitando teste AAE-5", 2_100)
        .unwrap();

    // Watchdog timeout (> 2000 ms sem heartbeat) transita para DeEnergized e bloqueia
    // com BLOCKED_SAFETY_VIOLATION sem consumir nonce nem despachar ao atuador.
    let de_energized = executor.execute(&p_timeout, &t_timeout, state_hash, 2_500_000_000);
    assert_eq!(
        de_energized.blocked_code(),
        Some(BlockedCode::BlockedSafetyViolation),
        "WatchdogStage::DeEnergized deve bloquear com BLOCKED_SAFETY_VIOLATION"
    );
    assert_eq!(executor.dispatcher().count(), 0);
    assert_eq!(
        executor.watchdog_stage().unwrap(),
        WatchdogStage::DeEnergized
    );

    // Heartbeat nunca pode re-energizar a MCU em DeEnergized; apenas reset físico recupera Nominal.
    assert_eq!(
        executor.forward_heartbeat(2_500_000_000),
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

    // Desconexão do MCU de segurança falha fechado com BLOCKED_DEPENDENCY_UNAVAILABLE.
    executor.safety_plane().transport().set_connected(false);
    let mcu_down = executor.execute(&p_timeout, &t_timeout, state_hash, 2_500_000_500);
    assert_eq!(
        mcu_down.blocked_code(),
        Some(BlockedCode::BlockedDependencyUnavailable)
    );
    assert_eq!(executor.dispatcher().count(), 0);
    executor.safety_plane().transport().set_connected(true);

    executor.authorization_store().set_healthy(false);
    let auth_down = executor.execute(&p1, &t1, state_hash, 2_500_001_000);
    assert_eq!(
        auth_down.blocked_code(),
        Some(BlockedCode::BlockedDependencyUnavailable)
    );
    assert!(!auth_down.is_approved());
    executor.authorization_store().set_healthy(true);

    executor
        .engage_kill_switch(&operator(), "emergência física simulada", 2_500_002_000)
        .unwrap();
    let ks_engaged = executor.execute(&p2, &t2, state_hash, 2_500_003_000);
    assert_eq!(
        ks_engaged.blocked_code(),
        Some(BlockedCode::BlockedKillSwitch)
    );
    executor
        .disengage_kill_switch(&operator(), "retomada para teste de handle", 2_500_004_000)
        .unwrap();

    executor.drop_nonce_db_handle();
    let db_down = executor.execute(&p3, &t3, state_hash, 2_500_005_000);
    assert_eq!(
        db_down.blocked_code(),
        Some(BlockedCode::BlockedDependencyUnavailable)
    );
    assert!(executor.verify_health().is_err());
    assert_eq!(executor.dispatcher().count(), 0);

    drop(executor);

    {
        let conn = rusqlite::Connection::open(&db_path).unwrap();
        conn.execute("DELETE FROM broker_global_kill_switch", [])
            .unwrap();
    }
    let reopened = AuthorizedActionExecutor::open(
        HybridNonceWalConfig {
            nonce_db_path: db_path.clone(),
            initial_kill_switch_mode: InitialKillSwitchMode::Open,
            checkpoint_interval: 1024,
        },
        default_mcu_client(),
        Ed25519AuthorizationStore::from_signing_key(&key),
        RecordingDispatcher::new(),
    )
    .unwrap();
    let missing_ks = reopened.execute(&p3, &t3, state_hash, 2_700);
    assert_eq!(
        missing_ks.blocked_code(),
        Some(BlockedCode::BlockedDependencyUnavailable)
    );
    assert_eq!(reopened.dispatcher().count(), 0);
    drop(reopened);

    std::fs::write(&db_path, b"corrupted-sqlite-header-bytes-aae5").unwrap();
    let corrupted_open = AuthorizedActionExecutor::open_halted(
        &db_path,
        default_mcu_client(),
        Ed25519AuthorizationStore::from_signing_key(&key),
        RecordingDispatcher::new(),
    );
    assert!(
        corrupted_open.is_err(),
        "banco corrompido deve falhar fechado na abertura"
    );

    cleanup_db(&db_path);
}

#[cfg(feature = "test-utils")]
fn percentile_us(sorted_nanos: &[u128], p: f64) -> f64 {
    if sorted_nanos.is_empty() {
        return 0.0;
    }
    let idx = ((sorted_nanos.len() as f64 * p).ceil() as usize)
        .saturating_sub(1)
        .min(sorted_nanos.len() - 1);
    sorted_nanos[idx] as f64 / 1_000.0
}

#[cfg(feature = "test-utils")]
#[test]
fn aae_6_release_latency_p99_under_100_us_with_16_threads() {
    let db_path = temp_db_path("aae6-bench");
    let key = signing_key(0xAA);
    let store = Ed25519AuthorizationStore::from_signing_key(&key);
    let state_hash = digest(60);
    let threads = 16usize;
    let ops_per_thread = 250usize;

    let mut workloads = Vec::with_capacity(threads);
    for t in 0..threads {
        let mut items = Vec::with_capacity(ops_per_thread);
        for i in 0..ops_per_thread {
            let nonce = digest_u64(((t as u64) << 32) | (i as u64));
            let proposal = make_proposal(nonce, 45.0);
            let token = sign_authorization_token(
                &key,
                proposal.proposal_hash,
                state_hash,
                proposal.nonce,
                proposal.context_id,
                i64::MAX,
            );
            items.push((proposal, token));
        }
        workloads.push(items);
    }

    let executor = Arc::new(
        AuthorizedActionExecutor::open_halted(
            &db_path,
            default_mcu_client(),
            store,
            NoopDispatcher::new(),
        )
        .unwrap(),
    );
    executor
        .disengage_kill_switch(&operator(), "benchmark concorrente AAE-6", 1_000)
        .unwrap();

    let warm_prop = make_proposal(digest_u64(u64::MAX), 25.0);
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

    let barrier = Arc::new(Barrier::new(threads));
    let mut handles = Vec::with_capacity(threads);
    for items in workloads {
        let exec = Arc::clone(&executor);
        let bar = Arc::clone(&barrier);
        handles.push(std::thread::spawn(move || {
            let mut latencies_ns = Vec::with_capacity(items.len());
            bar.wait();
            for (proposal, token) in &items {
                let start = Instant::now();
                let decision = exec.execute(proposal, token, state_hash, 2_000);
                let elapsed_ns = start.elapsed().as_nanos();
                assert!(
                    decision.is_approved(),
                    "execução nominal falhou: {decision:?}"
                );
                latencies_ns.push(elapsed_ns);
            }
            latencies_ns
        }));
    }

    let mut all_ns = Vec::with_capacity(threads * ops_per_thread);
    for handle in handles {
        all_ns.extend(handle.join().unwrap());
    }
    all_ns.sort_unstable();

    let p50_us = percentile_us(&all_ns, 0.50);
    let p95_us = percentile_us(&all_ns, 0.95);
    let p99_us = percentile_us(&all_ns, 0.99);
    let max_us = (*all_ns.last().unwrap() as f64) / 1_000.0;

    println!(
        "=== Benchmark AAE-6 Ed25519 + SafetyPlane ({} ops, {} threads) === p50={p50_us:.2}us p95={p95_us:.2}us p99={p99_us:.2}us max={max_us:.2}us",
        all_ns.len(),
        threads
    );

    assert_eq!(executor.dispatcher().count(), threads * ops_per_thread + 1);

    assert!(
        p99_us <= 100.0,
        "latência p99 ({p99_us:.2} us) excedeu o orçamento de 100 us sob 16 threads"
    );

    executor.shutdown().unwrap();
    drop(executor);
    cleanup_db(&db_path);
}

#[cfg(all(unix, feature = "test-utils"))]
fn current_unix_uid() -> u32 {
    use std::os::unix::fs::MetadataExt;
    let probe = std::env::temp_dir().join(format!(
        "arkhe-uid-probe-{}-{}",
        std::process::id(),
        uuid::Uuid::new_v4()
    ));
    std::fs::write(&probe, b"uid").unwrap();
    let uid = std::fs::metadata(&probe).unwrap().uid();
    let _ = std::fs::remove_file(&probe);
    uid
}

#[cfg(all(unix, feature = "test-utils"))]
#[test]
#[ignore = "subprocesso servidor MCU sobre UDS, invocado por cg7_cross_process_uds_mcu_and_multi_joint_limits"]
fn cg7_uds_mcu_server_child() {
    let sock_path = PathBuf::from(
        std::env::var_os("ARKHE_TEST_MCU_UDS_SOCKET").expect("ARKHE_TEST_MCU_UDS_SOCKET"),
    );
    let allowed_uid: u32 = std::env::var("ARKHE_TEST_MCU_ALLOWED_UID")
        .expect("ARKHE_TEST_MCU_ALLOWED_UID")
        .parse()
        .unwrap();
    let policy = PeerUidPolicy::new(vec![allowed_uid], vec![]).unwrap();

    let mut joint_limits = [SafetyLimits::new(10.0, 2.0, -0.5, 0.5); 33];
    joint_limits[0] = SafetyLimits::new(20.0, 3.0, -1.0, 1.0);
    joint_limits[1] = SafetyLimits::new(50.0, 5.0, -1.5, 1.5);
    joint_limits[32] = SafetyLimits::new(8.0, 1.5, -0.3, 0.3);

    let server = Arc::new(
        UnixSocketMcuServer::from_env(joint_limits, policy)
            .expect("servidor MCU deve carregar chaves obrigatórias via arkhe-safety-transport"),
    );
    // Simula reset físico auditável por chave de hardware no processo MCU isolado.
    server.physical_key_reset_estop();

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async move {
        let listener = UnixSocketMcuServer::bind_listener(&sock_path)
            .expect("bind 0o600 do socket Unix da MCU");
        server.serve_listener(listener).await;
    });
}

#[cfg(all(unix, feature = "test-utils"))]
#[test]
fn cg7_cross_process_uds_mcu_and_multi_joint_limits() {
    use std::os::unix::fs::PermissionsExt;
    use std::time::Duration;

    let uid = current_unix_uid();
    let policy = PeerUidPolicy::new(vec![uid], vec![]).unwrap();
    let sock_path =
        std::env::temp_dir().join(format!("arkhe-cg7-mcu-{}.sock", uuid::Uuid::new_v4()));
    let db_path = temp_db_path("cg7-uds");

    let mcu_sk = SigningKey::from_bytes(&[0x31u8; 32]);
    let gov_sk = SigningKey::from_bytes(&[0x62u8; 32]);
    let auth_sk = signing_key(0x73);
    let state_hash = digest(77);

    // Sem chaves configuradas no ambiente, connect_unix_from_env deve falhar fechado.
    assert!(
        McuSafetyPlaneClient::connect_unix_from_env(
            &sock_path,
            Duration::from_secs(2),
            policy.clone(),
            [0x42u8; 32],
            5_000,
        )
        .is_err(),
        "connect_unix_from_env deve falhar fechado sem chaves Ed25519 configuradas"
    );

    let mut child = std::process::Command::new(std::env::current_exe().unwrap())
        .args([
            "--ignored",
            "--exact",
            "cg7_uds_mcu_server_child",
            "--nocapture",
        ])
        .env("ARKHE_TEST_MCU_UDS_SOCKET", &sock_path)
        .env("ARKHE_TEST_MCU_ALLOWED_UID", uid.to_string())
        .env(
            MCU_SERVER_SIGNING_KEY_HEX_ENV,
            hex::encode(mcu_sk.to_bytes()),
        )
        .env(
            MCU_SERVER_GOVERNANCE_VERIFYING_KEY_HEX_ENV,
            hex::encode(gov_sk.verifying_key().as_bytes()),
        )
        .spawn()
        .expect("falha ao iniciar processo isolado da MCU");

    // Aguarda o socket Unix 0o600 ficar pronto no processo filho.
    let deadline = Instant::now() + Duration::from_secs(5);
    while !sock_path.exists() {
        assert!(
            Instant::now() < deadline,
            "timeout aguardando socket Unix da MCU em {}",
            sock_path.display()
        );
        std::thread::sleep(Duration::from_millis(10));
    }
    // Pequena espera para garantir que set_permissions(0o600) concluiu no filho.
    let perm_deadline = Instant::now() + Duration::from_secs(2);
    loop {
        let mode = std::fs::metadata(&sock_path).unwrap().permissions().mode() & 0o777;
        if mode == 0o600 {
            break;
        }
        assert!(
            Instant::now() < perm_deadline,
            "permissões do socket MCU não convergiram para 0o600: obtido 0o{mode:03o}"
        );
        std::thread::sleep(Duration::from_millis(5));
    }

    let mcu_client = McuSafetyPlaneClient::connect_unix(
        &sock_path,
        Duration::from_secs(2),
        policy,
        gov_sk,
        mcu_sk.verifying_key(),
        [0x42u8; 32],
        5_000,
    );

    // Valida limites individuais das juntas 0, 1 e 32 recebidos via UDS cross-process.
    let limits = mcu_client.joint_limits().unwrap();
    assert_eq!(limits[0].max_torque_nm(), 20.0);
    assert_eq!(limits[1].max_torque_nm(), 50.0);
    assert_eq!(limits[32].max_torque_nm(), 8.0);

    let executor = AuthorizedActionExecutor::open_halted(
        &db_path,
        mcu_client,
        Ed25519AuthorizationStore::from_signing_key(&auth_sk),
        RecordingDispatcher::new(),
    )
    .unwrap();
    executor
        .disengage_kill_switch(&operator(), "teste CG-7 cross-process UDS", 1_000)
        .unwrap();

    // Junta 0: limite 20 N·m (solicitado 30 -> clamped para 20).
    let prop_j0 = ActionProposal {
        actuator_id: "joint_0".into(),
        joint_index: 0,
        proposal_hash: digest(100),
        nonce: digest_u64(1000),
        context_id: digest(200),
        requested_torque_nm: 30.0,
        requested_velocity_radps: 1.0,
        requested_position_rad: 0.1,
        payload: Vec::new(),
    };
    let tok_j0 = sign_authorization_token(
        &auth_sk,
        prop_j0.proposal_hash,
        state_hash,
        prop_j0.nonce,
        prop_j0.context_id,
        i64::MAX,
    );
    match executor.execute(&prop_j0, &tok_j0, state_hash, 2_000) {
        ExecutionDecision::Approved(receipt) => {
            assert!((receipt.applied_torque_nm - 20.0).abs() < 1e-9);
            assert!(receipt.clamped);
        }
        other => panic!("esperado Approved na junta 0: {other:?}"),
    }

    // Junta 1: limite 50 N·m (solicitado 45 -> não deve ser limitado pela junta 0).
    let prop_j1 = ActionProposal {
        actuator_id: "joint_1".into(),
        joint_index: 1,
        proposal_hash: digest(101),
        nonce: digest_u64(1001),
        context_id: digest(200),
        requested_torque_nm: 45.0,
        requested_velocity_radps: 2.0,
        requested_position_rad: 0.2,
        payload: Vec::new(),
    };
    let tok_j1 = sign_authorization_token(
        &auth_sk,
        prop_j1.proposal_hash,
        state_hash,
        prop_j1.nonce,
        prop_j1.context_id,
        i64::MAX,
    );
    match executor.execute(&prop_j1, &tok_j1, state_hash, 3_000) {
        ExecutionDecision::Approved(receipt) => {
            assert!((receipt.applied_torque_nm - 45.0).abs() < 1e-9);
            assert!(!receipt.clamped);
        }
        other => panic!("esperado Approved na junta 1: {other:?}"),
    }

    // Junta 32: limite 8 N·m (solicitado 15 -> clamped para 8).
    let prop_j32 = ActionProposal {
        actuator_id: "joint_32".into(),
        joint_index: 32,
        proposal_hash: digest(102),
        nonce: digest_u64(1002),
        context_id: digest(200),
        requested_torque_nm: 15.0,
        requested_velocity_radps: 1.0,
        requested_position_rad: 0.1,
        payload: Vec::new(),
    };
    let tok_j32 = sign_authorization_token(
        &auth_sk,
        prop_j32.proposal_hash,
        state_hash,
        prop_j32.nonce,
        prop_j32.context_id,
        i64::MAX,
    );
    match executor.execute(&prop_j32, &tok_j32, state_hash, 4_000) {
        ExecutionDecision::Approved(receipt) => {
            assert!((receipt.applied_torque_nm - 8.0).abs() < 1e-9);
            assert!(receipt.clamped);
        }
        other => panic!("esperado Approved na junta 32: {other:?}"),
    }

    // Junta inválida (>= 33) deve falhar fechado com BlockedSafetyViolation sem despachar.
    let prop_invalid = ActionProposal {
        actuator_id: "joint_33_invalid".into(),
        joint_index: 33,
        proposal_hash: digest(103),
        nonce: digest_u64(1003),
        context_id: digest(200),
        requested_torque_nm: 5.0,
        requested_velocity_radps: 0.5,
        requested_position_rad: 0.0,
        payload: Vec::new(),
    };
    let tok_invalid = sign_authorization_token(
        &auth_sk,
        prop_invalid.proposal_hash,
        state_hash,
        prop_invalid.nonce,
        prop_invalid.context_id,
        i64::MAX,
    );
    assert_eq!(
        executor
            .execute(&prop_invalid, &tok_invalid, state_hash, 5_000)
            .blocked_code(),
        Some(BlockedCode::BlockedSafetyViolation)
    );
    assert_eq!(executor.dispatcher().count(), 3);

    // Verifica que variáveis de ambiente do cliente estão definidas nas constantes públicas.
    assert!(!MCU_GOVERNANCE_SIGNING_KEY_HEX_ENV.is_empty());
    assert!(!MCU_VERIFYING_KEY_HEX_ENV.is_empty());

    let _ = child.kill();
    let _ = child.wait();
    executor.shutdown().unwrap();
    drop(executor);
    let _ = std::fs::remove_file(&sock_path);
    cleanup_db(&db_path);
}

#[cfg(feature = "test-utils")]
#[test]
#[ignore = "subprocesso supervisor de kill switch, invocado por cross_process_kill_switch_engages_gate_zero"]
fn cross_process_kill_switch_supervisor_child() {
    let db_path = PathBuf::from(std::env::var_os("ARKHE_TEST_KS_DB").expect("ARKHE_TEST_KS_DB"));
    let op = AuthenticatedOperator::from_verified_boundary("supervisor:external-estop").unwrap();
    let state = engage_kill_switch_external(
        &db_path,
        &op,
        "parada de emergência acionada por processo supervisor externo",
        10_000,
    )
    .expect("supervisor externo deve acionar kill switch sem contenção de lock exclusivo");
    assert!(state.engaged);
}

#[cfg(feature = "test-utils")]
#[test]
fn cross_process_kill_switch_engages_gate_zero() {
    let db_path = temp_db_path("ks-cross-proc");
    let key = signing_key(0x91);
    let state_hash = digest(91);

    let executor = AuthorizedActionExecutor::open_halted(
        &db_path,
        default_mcu_client(),
        Ed25519AuthorizationStore::from_signing_key(&key),
        RecordingDispatcher::new(),
    )
    .unwrap();
    executor
        .disengage_kill_switch(
            &operator(),
            "habilitando teste de kill switch cross-process",
            1_000,
        )
        .unwrap();

    // Antes do acionamento externo, uma execução nominal deve ser aprovada.
    let prop_ok = make_proposal(digest_u64(5001), 20.0);
    let tok_ok = sign_authorization_token(
        &key,
        prop_ok.proposal_hash,
        state_hash,
        prop_ok.nonce,
        prop_ok.context_id,
        i64::MAX,
    );
    assert!(executor
        .execute(&prop_ok, &tok_ok, state_hash, 2_000)
        .is_approved());
    assert_eq!(executor.dispatcher().count(), 1);

    // Um segundo processo supervisor conectado ao mesmo SQLite (locking_mode = NORMAL)
    // e à mesma página compartilhada dispara o kill switch.
    let output = std::process::Command::new(std::env::current_exe().unwrap())
        .args([
            "--ignored",
            "--exact",
            "cross_process_kill_switch_supervisor_child",
            "--nocapture",
        ])
        .env("ARKHE_TEST_KS_DB", &db_path)
        .output()
        .expect("falha ao executar processo supervisor de kill switch");
    assert!(
        output.status.success(),
        "supervisor falhou: stderr={}",
        String::from_utf8_lossy(&output.stderr)
    );

    // Sem consultar SQLite no processo pai, Gate 0 lê a página compartilhada em O(1)
    // e retorna BlockedCode::BlockedKillSwitch imediatamente.
    let prop_blocked = make_proposal(digest_u64(5002), 20.0);
    let tok_blocked = sign_authorization_token(
        &key,
        prop_blocked.proposal_hash,
        state_hash,
        prop_blocked.nonce,
        prop_blocked.context_id,
        i64::MAX,
    );
    assert_eq!(
        executor
            .execute(&prop_blocked, &tok_blocked, state_hash, 11_000)
            .blocked_code(),
        Some(BlockedCode::BlockedKillSwitch)
    );
    assert_eq!(executor.dispatcher().count(), 1);

    // Estado persistido no SQLite reflete o operador externo.
    let persisted = executor.global_kill_switch_state().unwrap();
    assert!(persisted.engaged);
    assert_eq!(persisted.updated_by, "supervisor:external-estop");

    executor.shutdown().unwrap();
    drop(executor);
    cleanup_db(&db_path);
}
