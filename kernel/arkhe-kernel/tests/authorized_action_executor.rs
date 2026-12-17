#![cfg(feature = "sqlite-broker")]

#[cfg(not(feature = "test-utils"))]
mod production_excludes_energized_test_constructor {
    use arkhe_kernel::authorized_action_executor::{McuSafetyPlaneClient, SafetyLimits};

    trait ProbeNoLoopbackCtors {
        fn new_loopback(_limits: SafetyLimits) -> &'static str {
            "absent_in_production"
        }

        fn new_loopback_energized_for_test(_limits: SafetyLimits) -> &'static str {
            "absent_in_production"
        }
    }

    impl ProbeNoLoopbackCtors for McuSafetyPlaneClient {}

    #[test]
    fn new_loopback_energized_for_test_is_not_exposed_without_test_utils() {
        // Em builds sem `test-utils`, nem `new_loopback` nem `new_loopback_energized_for_test`
        // podem existir como métodos inerentes; caso contrário, sombreariam o trait acima
        // retornando `McuSafetyPlaneClient` em vez de `&'static str` e falhariam a compilação.
        let marker_loopback: &'static str =
            McuSafetyPlaneClient::new_loopback(SafetyLimits::default());
        assert_eq!(marker_loopback, "absent_in_production");
        let marker: &'static str =
            McuSafetyPlaneClient::new_loopback_energized_for_test(SafetyLimits::default());
        assert_eq!(marker, "absent_in_production");
    }
}

#[cfg(feature = "test-utils")]
use arkhe_core::Digest32;
#[cfg(feature = "test-utils")]
use arkhe_kernel::authorized_action_executor::{
    journal_path_for_db, sign_authorization_token, ActionProposal, ActuatorDispatcher,
    AuthenticatedOperator, AuthorizedActionExecutor, BlockedCode, Ed25519AuthorizationStore,
    ExecutionDecision, HybridNonceWalConfig, InitialKillSwitchMode, LoopbackMcuTransport,
    McuSafetyPlaneClient, SafeActuatorCommand, SafetyCommand, SafetyDecision, SafetyLimits,
    SafetyPlaneClient, SafetyRejection, WatchdogStage, REJECTED_AUTHORITY_VIOLATION,
};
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
fn build_multi_joint_limits() -> [SafetyLimits; arkhe_safety_mcu::DOF_COUNT] {
    let mut limits = [SafetyLimits::new(15.0, 3.0, -0.8, 0.8); arkhe_safety_mcu::DOF_COUNT];
    limits[0] = SafetyLimits::new(10.0, 2.0, -0.5, 0.5);
    limits[1] = SafetyLimits::new(25.0, 4.0, -1.0, 1.0);
    limits[32] = SafetyLimits::new(40.0, 6.0, -1.5, 1.5);
    limits
}

#[cfg(all(unix, feature = "test-utils"))]
fn decode_hex32(var_name: &str) -> [u8; 32] {
    let raw = std::env::var(var_name)
        .unwrap_or_else(|e| panic!("variável de ambiente {var_name} ausente: {e}"));
    let bytes =
        hex::decode(raw.trim()).unwrap_or_else(|e| panic!("hex inválido em {var_name}: {e}"));
    bytes
        .try_into()
        .unwrap_or_else(|_| panic!("{var_name} deve ter exatamente 32 bytes"))
}

#[cfg(all(unix, feature = "test-utils"))]
#[test]
#[ignore = "processo auxiliar MCU isolado invocado por cg7_cross_process_shm_mcu_and_multi_joint_limits e cross_process_kill_switch_shm_header"]
fn cg7_shm_mcu_child_process() {
    use arkhe_kernel::mcu_shm_transport::SharedMemoryMcuServer;
    use arkhe_safety_transport::PeerUidPolicy;
    use ed25519_dalek::{SigningKey, VerifyingKey};

    let shm_name = std::env::var("ARKHE_TEST_SHM_NAME").expect("ARKHE_TEST_SHM_NAME");
    let sock_path = std::env::var("ARKHE_TEST_SOCK_PATH").expect("ARKHE_TEST_SOCK_PATH");
    let mcu_sk_bytes = decode_hex32("ARKHE_TEST_MCU_SK");
    let gov_vk_bytes = decode_hex32("ARKHE_TEST_GOV_VK");

    let mcu_signing_key = SigningKey::from_bytes(&mcu_sk_bytes);
    let gov_verifying_key = VerifyingKey::from_bytes(&gov_vk_bytes).expect("chave pública gov");
    let limits = build_multi_joint_limits();

    let current_uid = {
        use std::os::unix::fs::MetadataExt;
        std::fs::metadata("/proc/self")
            .expect("ler uid de /proc/self")
            .uid()
    };
    let peer_policy =
        PeerUidPolicy::new(vec![current_uid], vec![current_uid]).expect("PeerUidPolicy");

    let mut server = SharedMemoryMcuServer::create(
        &shm_name,
        &sock_path,
        limits,
        mcu_signing_key,
        gov_verifying_key,
        peer_policy,
        1_000,
    )
    .expect("falha ao inicializar SharedMemoryMcuServer no processo filho");

    server
        .accept_authenticated_handshake()
        .expect("handshake SO_PEERCRED + Ed25519 falhou no processo MCU");
    server.serve_until_shutdown();
}

#[cfg(all(unix, feature = "test-utils"))]
#[test]
#[ignore = "processo supervisor externo invocado por cross_process_kill_switch_shm_header"]
fn external_kill_switch_supervisor_child() {
    use arkhe_kernel::mcu_shm_transport::SharedKillSwitchHandle;

    let db_path = std::env::var("ARKHE_TEST_DB_PATH").expect("ARKHE_TEST_DB_PATH");
    let shm_name = std::env::var("ARKHE_TEST_SHM_NAME").expect("ARKHE_TEST_SHM_NAME");

    // Abre o mesmo banco SQLite em modo concorrente (PRAGMA locking_mode = NORMAL)
    // e persiste o acionamento externo do kill switch sem conflito de lock exclusivo.
    let conn = rusqlite::Connection::open(&db_path)
        .expect("supervisor externo não conseguiu abrir SQLite em modo NORMAL");
    conn.busy_timeout(std::time::Duration::from_secs(5))
        .expect("busy_timeout");
    let tx = conn
        .unchecked_transaction()
        .expect("transação SQLite externa");
    let prev_epoch: i64 = tx
        .query_row(
            "SELECT epoch FROM broker_global_kill_switch WHERE id = 1",
            [],
            |r| r.get(0),
        )
        .expect("leitura de epoch do kill switch");
    let next_epoch = prev_epoch + 1;
    tx.execute(
        "UPDATE broker_global_kill_switch
         SET engaged = 1, reason = ?1, updated_by = ?2, updated_at_ns = ?3, epoch = ?4
         WHERE id = 1",
        rusqlite::params![
            "parada de emergência externa (supervisor)",
            "supervisor_externo",
            9_000i64,
            next_epoch
        ],
    )
    .expect("falha ao atualizar broker_global_kill_switch externamente");
    tx.execute(
        "INSERT INTO broker_kill_switch_audit(epoch, engaged, operator, reason, updated_at_ns)
         VALUES(?1, 1, ?2, ?3, ?4)",
        rusqlite::params![
            next_epoch,
            "supervisor_externo",
            "parada de emergência externa (supervisor)",
            9_000i64
        ],
    )
    .expect("falha ao gravar auditoria externa do kill switch");
    tx.commit().expect("commit SQLite externo");

    // Atualiza imediatamente o registrador atômico no cabeçalho da memória compartilhada.
    let ks_handle =
        SharedKillSwitchHandle::open(&shm_name).expect("falha ao anexar cabeçalho SHM externo");
    ks_handle.engage(next_epoch as u64);
}

#[cfg(all(unix, feature = "test-utils"))]
#[test]
fn cg7_cross_process_shm_mcu_and_multi_joint_limits() {
    use arkhe_kernel::mcu_shm_transport::SharedMemoryMcuTransport;
    use std::process::Command;
    use std::time::Duration;

    let tag = uuid::Uuid::new_v4().simple().to_string();
    let short = &tag[..12];
    let shm_name = format!("/arkhe-cg7-{short}");
    let sock_path = std::env::temp_dir().join(format!("arkhe-cg7-{short}.sock"));
    let db_path = temp_db_path(&format!("cg7-{short}"));

    let auth_key = signing_key(0x71);
    let gov_key = signing_key(0x72);
    let mcu_key = signing_key(0x73);
    let policy_digest = [0x99u8; 32];
    let state_hash = digest(71);

    let mut child = Command::new(std::env::current_exe().expect("current_exe"))
        .args([
            "--exact",
            "cg7_shm_mcu_child_process",
            "--ignored",
            "--nocapture",
        ])
        .env("ARKHE_TEST_SHM_NAME", &shm_name)
        .env("ARKHE_TEST_SOCK_PATH", &sock_path)
        .env("ARKHE_TEST_MCU_SK", hex::encode(mcu_key.to_bytes()))
        .env(
            "ARKHE_TEST_GOV_VK",
            hex::encode(gov_key.verifying_key().to_bytes()),
        )
        .spawn()
        .expect("falha ao iniciar processo filho MCU isolado");

    let transport = Arc::new(
        SharedMemoryMcuTransport::connect(
            &sock_path,
            gov_key.verifying_key(),
            mcu_key.verifying_key(),
            Duration::from_secs(5),
        )
        .expect("handshake SO_PEERCRED + Ed25519 com processo MCU falhou"),
    );

    // Energiza o contator físico via chave física no processo MCU isolado.
    let stage = transport
        .physical_key_reset_estop()
        .expect("reset físico no processo MCU falhou");
    assert_eq!(stage, WatchdogStage::Nominal);

    let mcu_client = McuSafetyPlaneClient::with_transport(
        Arc::clone(&transport),
        gov_key,
        mcu_key.verifying_key(),
        policy_digest,
        5_000,
    );

    // Confirma limites distintos por junta (0, 1 e 32) lidos do processo MCU isolado.
    let joint_limits = mcu_client.joint_limits().expect("joint_limits");
    assert!((joint_limits[0].max_torque_nm() - 10.0).abs() < 1e-4);
    assert!((joint_limits[1].max_torque_nm() - 25.0).abs() < 1e-4);
    assert!((joint_limits[32].max_torque_nm() - 40.0).abs() < 1e-4);

    let executor = AuthorizedActionExecutor::open_halted(
        &db_path,
        mcu_client,
        Ed25519AuthorizationStore::from_signing_key(&auth_key),
        NoopDispatcher::new(),
    )
    .expect("open_halted com SharedMemoryMcuTransport");
    executor
        .disengage_kill_switch(&operator(), "teste CG-7 entre processos", 1_000)
        .expect("disengage_kill_switch");

    // Envia 50.0 Nm para as juntas 0, 1 e 32 e comprova clamps independentes (10, 25 e 40 Nm).
    for (idx, (joint_idx, expected_torque)) in [(0u8, 10.0f64), (1u8, 25.0f64), (32u8, 40.0f64)]
        .into_iter()
        .enumerate()
    {
        let mut proposal = make_proposal(digest_u64(100 + idx as u64), 50.0);
        proposal.joint_index = joint_idx;
        proposal.requested_velocity_radps = 1.0;
        proposal.requested_position_rad = 0.2;
        let token = sign_authorization_token(
            &auth_key,
            proposal.proposal_hash,
            state_hash,
            proposal.nonce,
            proposal.context_id,
            i64::MAX,
        );
        match executor.execute(&proposal, &token, state_hash, 2_000) {
            ExecutionDecision::Approved(receipt) => {
                assert!(
                    receipt.clamped,
                    "junta {joint_idx} deveria ter sido limitada pelo clamp da MCU"
                );
                assert!(
                    (receipt.applied_torque_nm - expected_torque).abs() < 1e-4,
                    "junta {joint_idx}: esperado clamp {expected_torque} Nm, obtido {}",
                    receipt.applied_torque_nm
                );
            }
            other => panic!("esperado Approved na junta {joint_idx}, obtido {other:?}"),
        }
    }

    // Índice de junta fora do intervalo 0..32 deve ser bloqueado fail-closed.
    let mut invalid_joint = make_proposal(digest_u64(999), 5.0);
    invalid_joint.joint_index = 33;
    let invalid_tok = sign_authorization_token(
        &auth_key,
        invalid_joint.proposal_hash,
        state_hash,
        invalid_joint.nonce,
        invalid_joint.context_id,
        i64::MAX,
    );
    match executor.execute(&invalid_joint, &invalid_tok, state_hash, 2_000) {
        ExecutionDecision::Blocked { code, .. } => {
            assert_eq!(code, BlockedCode::BlockedSafetyViolation);
        }
        other => panic!("esperado BlockedSafetyViolation para junta 33, obtido {other:?}"),
    }

    transport
        .shutdown_server()
        .expect("encerramento limpo do servidor MCU");
    let status = child.wait().expect("wait processo filho MCU");
    assert!(
        status.success(),
        "processo filho MCU terminou com erro: {status}"
    );

    executor.shutdown().unwrap();
    drop(executor);
    let _ = std::fs::remove_file(&sock_path);
    cleanup_db(&db_path);
}

#[cfg(all(unix, feature = "test-utils"))]
#[test]
fn cross_process_kill_switch_shm_header() {
    use arkhe_kernel::mcu_shm_transport::SharedMemoryMcuTransport;
    use std::process::Command;
    use std::time::Duration;

    let tag = uuid::Uuid::new_v4().simple().to_string();
    let short = &tag[..12];
    let shm_name = format!("/arkhe-ks-{short}");
    let sock_path = std::env::temp_dir().join(format!("arkhe-ks-{short}.sock"));
    let db_path = temp_db_path(&format!("ks-{short}"));

    let auth_key = signing_key(0x81);
    let gov_key = signing_key(0x82);
    let mcu_key = signing_key(0x83);
    let policy_digest = [0x88u8; 32];
    let state_hash = digest(81);

    let mut mcu_child = Command::new(std::env::current_exe().expect("current_exe"))
        .args([
            "--exact",
            "cg7_shm_mcu_child_process",
            "--ignored",
            "--nocapture",
        ])
        .env("ARKHE_TEST_SHM_NAME", &shm_name)
        .env("ARKHE_TEST_SOCK_PATH", &sock_path)
        .env("ARKHE_TEST_MCU_SK", hex::encode(mcu_key.to_bytes()))
        .env(
            "ARKHE_TEST_GOV_VK",
            hex::encode(gov_key.verifying_key().to_bytes()),
        )
        .spawn()
        .expect("falha ao iniciar processo filho MCU");

    let transport = Arc::new(
        SharedMemoryMcuTransport::connect(
            &sock_path,
            gov_key.verifying_key(),
            mcu_key.verifying_key(),
            Duration::from_secs(5),
        )
        .expect("falha no handshake SHM"),
    );
    transport
        .physical_key_reset_estop()
        .expect("reset físico no processo MCU");

    let mcu_client = McuSafetyPlaneClient::with_transport(
        Arc::clone(&transport),
        gov_key,
        mcu_key.verifying_key(),
        policy_digest,
        5_000,
    );

    let executor = AuthorizedActionExecutor::open_halted(
        &db_path,
        mcu_client,
        Ed25519AuthorizationStore::from_signing_key(&auth_key),
        NoopDispatcher::new(),
    )
    .expect("open_halted");
    executor
        .disengage_kill_switch(&operator(), "liberação inicial do teste kill switch", 1_000)
        .expect("disengage_kill_switch");

    // 1. Antes do supervisor externo, uma ação válida é aprovada.
    let prop_ok = make_proposal(digest_u64(500), 8.0);
    let tok_ok = sign_authorization_token(
        &auth_key,
        prop_ok.proposal_hash,
        state_hash,
        prop_ok.nonce,
        prop_ok.context_id,
        i64::MAX,
    );
    assert!(executor
        .execute(&prop_ok, &tok_ok, state_hash, 2_000)
        .is_approved());

    // 2. Um processo supervisor externo grava no SQLite (PRAGMA locking_mode = NORMAL)
    //    e aciona o registrador atômico no cabeçalho da memória compartilhada.
    let supervisor_status = Command::new(std::env::current_exe().expect("current_exe"))
        .args([
            "--exact",
            "external_kill_switch_supervisor_child",
            "--ignored",
            "--nocapture",
        ])
        .env("ARKHE_TEST_DB_PATH", &db_path)
        .env("ARKHE_TEST_SHM_NAME", &shm_name)
        .status()
        .expect("falha ao executar processo supervisor externo");
    assert!(
        supervisor_status.success(),
        "processo supervisor externo falhou: {supervisor_status}"
    );

    // 3. Sem nenhuma chamada in-process, o Gate 0 observa o cabeçalho SHM em leitura atômica única
    //    e bloqueia imediatamente com BlockedCode::BlockedKillSwitch.
    assert!(
        executor
            .global_kill_switch_state()
            .expect("ler estado global do kill switch")
            .engaged
    );
    let prop_blocked = make_proposal(digest_u64(501), 8.0);
    let tok_blocked = sign_authorization_token(
        &auth_key,
        prop_blocked.proposal_hash,
        state_hash,
        prop_blocked.nonce,
        prop_blocked.context_id,
        i64::MAX,
    );
    match executor.execute(&prop_blocked, &tok_blocked, state_hash, 3_000) {
        ExecutionDecision::Blocked { code, .. } => {
            assert_eq!(code, BlockedCode::BlockedKillSwitch);
        }
        other => panic!("esperado BlockedKillSwitch imediato no Gate 0, obtido {other:?}"),
    }

    transport.shutdown_server().expect("shutdown MCU");
    let mcu_status = mcu_child.wait().expect("wait MCU");
    assert!(mcu_status.success(), "MCU terminou com erro: {mcu_status}");

    executor.shutdown().unwrap();
    drop(executor);
    let _ = std::fs::remove_file(&sock_path);
    cleanup_db(&db_path);
}
