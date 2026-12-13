#![cfg(feature = "sqlite-broker")]

use arkhe_core::Digest32;
use arkhe_kernel::authorized_action_executor::{
    ActionProposal, ActuatorDispatcher, AuthenticatedOperator, AuthorizedActionExecutor,
    BlockedCode, Ed25519AuthorizationStore, ExecutionDecision, HybridNonceWalConfig,
    InMemoryAuthorizationStore, InitialKillSwitchMode, SafeActuatorCommand, SafetyLayer,
    UnixSocketSafetyPlaneGuard, DEFAULT_MAX_TORQUE_RATIO,
};
use ed25519_dalek::SigningKey;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Barrier, Mutex};
use std::time::Instant;

struct RecordingDispatcher {
    count: AtomicUsize,
    last_torque: Mutex<Option<f64>>,
}

impl RecordingDispatcher {
    fn new() -> Self {
        Self {
            count: AtomicUsize::new(0),
            last_torque: Mutex::new(None),
        }
    }

    fn count(&self) -> usize {
        self.count.load(Ordering::Acquire)
    }

    fn last_torque(&self) -> Option<f64> {
        *self.last_torque.lock().unwrap()
    }
}

impl ActuatorDispatcher for RecordingDispatcher {
    fn dispatch(&self, command: &SafeActuatorCommand) -> Result<Vec<u8>, String> {
        self.count.fetch_add(1, Ordering::AcqRel);
        if let Ok(mut guard) = self.last_torque.lock() {
            *guard = Some(command.applied_torque_ratio);
        }
        Ok(b"OK".to_vec())
    }
}

struct NoopDispatcher {
    count: AtomicUsize,
}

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

impl ActuatorDispatcher for NoopDispatcher {
    fn dispatch(&self, _command: &SafeActuatorCommand) -> Result<Vec<u8>, String> {
        self.count.fetch_add(1, Ordering::Relaxed);
        Ok(Vec::new())
    }
}

fn temp_db_path(tag: &str) -> PathBuf {
    let id = uuid::Uuid::new_v4();
    std::env::temp_dir().join(format!("arkhe-chain-aae-{tag}-{id}.sqlite"))
}

fn cleanup_db(path: &PathBuf) {
    let _ = std::fs::remove_file(path);
    let _ = std::fs::remove_file(format!("{}-wal", path.display()));
    let _ = std::fs::remove_file(format!("{}-shm", path.display()));
}

fn digest(seed: u8) -> Digest32 {
    Digest32::blake3(b"AAE-TEST-SEED\0", &[seed])
}

fn digest_u64(v: u64) -> Digest32 {
    Digest32::blake3(b"AAE-TEST-NONCE\0", &v.to_le_bytes())
}

fn operator() -> AuthenticatedOperator {
    AuthenticatedOperator::from_verified_boundary("operator:safety-bench").unwrap()
}

fn make_proposal(nonce: Digest32, torque: f64) -> ActionProposal {
    ActionProposal {
        actuator_id: "hip_left_pitch".into(),
        proposal_hash: digest(1),
        nonce,
        context_id: digest(2),
        requested_torque_ratio: torque,
        requested_torque_nm: torque * 50.0,
        requested_velocity_rad_s: 1.0,
        requested_position_rad: 0.2,
        safety_token_hex: None,
        payload: vec![1, 2, 3, 4],
    }
}

#[test]
fn aae_1_state_hash_one_byte_mutation_blocks_without_consuming_nonce() {
    let db_path = temp_db_path("aae1");
    let store = InMemoryAuthorizationStore::new([0x42; 32]);
    let state_hash = digest(10);
    let nonce = digest(11);
    let proposal = make_proposal(nonce, 0.35);
    let token = store.issue_token(
        proposal.proposal_hash,
        state_hash,
        proposal.nonce,
        proposal.context_id,
        10_000,
    );

    let executor = AuthorizedActionExecutor::open_halted(
        &db_path,
        SafetyLayer::default(),
        store,
        RecordingDispatcher::new(),
    )
    .unwrap();
    executor
        .disengage_kill_switch(&operator(), "habilitando teste AAE-1", 1_000)
        .unwrap();

    // Mutação de exatamente 1 byte no state_hash medido pelos sensores.
    let mut mutated_state = state_hash;
    mutated_state.0[17] ^= 0x01;

    let decision = executor.execute(&proposal, &token, mutated_state, 2_000);
    assert_eq!(
        decision.blocked_code(),
        Some(BlockedCode::BlockedStateMutated)
    );
    assert_eq!(executor.dispatcher().count(), 0);

    // O nonce NÃO deve ter sido consumido durante a rejeição por mutação de estado.
    let valid_decision = executor.execute(&proposal, &token, state_hash, 2_100);
    assert!(valid_decision.is_approved());
    assert_eq!(executor.dispatcher().count(), 1);

    drop(executor);
    cleanup_db(&db_path);
}

#[test]
fn aae_2_concurrent_16_threads_same_nonce_exactly_one_effect() {
    let db_path = temp_db_path("aae2");
    let store = InMemoryAuthorizationStore::new([0x55; 32]);
    let state_hash = digest(20);
    let shared_nonce = digest(21);
    let proposal = make_proposal(shared_nonce, 0.40);
    let token = store.issue_token(
        proposal.proposal_hash,
        state_hash,
        proposal.nonce,
        proposal.context_id,
        100_000,
    );

    let executor = Arc::new(
        AuthorizedActionExecutor::open_halted(
            &db_path,
            SafetyLayer::default(),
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

#[test]
fn aae_3_restart_rehydrates_nonce_db_and_blocks_replay() {
    let db_path = temp_db_path("aae3");
    let secret = [0x77; 32];
    let state_hash = digest(30);
    let nonce = digest(31);
    let proposal = make_proposal(nonce, 0.25);

    let token = {
        let store = InMemoryAuthorizationStore::new(secret);
        let tok = store.issue_token(
            proposal.proposal_hash,
            state_hash,
            proposal.nonce,
            proposal.context_id,
            100_000,
        );
        let executor = AuthorizedActionExecutor::open_halted(
            &db_path,
            SafetyLayer::default(),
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

    let store_restarted = InMemoryAuthorizationStore::new(secret);
    let restarted = AuthorizedActionExecutor::open_halted(
        &db_path,
        SafetyLayer::default(),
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

#[test]
fn aae_4_safety_layer_clamps_100_percent_torque_to_50_percent_before_token() {
    let db_path = temp_db_path("aae4");
    let store = InMemoryAuthorizationStore::new([0x88; 32]);
    let state_hash = digest(40);
    let nonce_valid = digest(41);
    let proposal_full_torque = make_proposal(nonce_valid, 1.0);
    let valid_token = store.issue_token(
        proposal_full_torque.proposal_hash,
        state_hash,
        proposal_full_torque.nonce,
        proposal_full_torque.context_id,
        100_000,
    );

    let executor = AuthorizedActionExecutor::open_halted(
        &db_path,
        SafetyLayer::new(1.0),
        store,
        RecordingDispatcher::new(),
    )
    .unwrap();
    assert!((executor.safety_layer().max_torque_ratio() - DEFAULT_MAX_TORQUE_RATIO).abs() < 1e-12);
    executor
        .disengage_kill_switch(&operator(), "habilitando teste AAE-4", 1_000)
        .unwrap();

    let decision = executor.execute(&proposal_full_torque, &valid_token, state_hash, 2_000);
    match decision {
        ExecutionDecision::Approved(receipt) => {
            assert!((receipt.requested_torque_ratio - 1.0).abs() < 1e-12);
            assert!((receipt.applied_torque_ratio - 0.50).abs() < 1e-12);
            assert!(receipt.torque_clamped);
            assert!(receipt.safety_evaluated_before_token);
        }
        other => panic!("esperado Approved com torque limitado a 50%, obtido: {other:?}"),
    }
    assert_eq!(executor.dispatcher().last_torque(), Some(0.50));

    let invalid_torque_proposal = make_proposal(digest(42), f64::NAN);
    let mut forged_token = valid_token;
    forged_token.nonce = invalid_torque_proposal.nonce;
    forged_token.mac = Digest32([0xFF; 32]);
    let safety_first = executor.execute(&invalid_torque_proposal, &forged_token, state_hash, 2_500);
    assert_eq!(
        safety_first.blocked_code(),
        Some(BlockedCode::BlockedSafetyViolation),
        "SafetyLayer deve executar antes da validação criptográfica do token"
    );

    drop(executor);
    cleanup_db(&db_path);
}

#[test]
fn aae_5_fail_closed_kill_switch_and_dependency_outage() {
    let db_path = temp_db_path("aae5");
    let secret = [0x99; 32];
    let store = InMemoryAuthorizationStore::new(secret);
    let state_hash = digest(50);

    let p1 = make_proposal(digest(51), 0.30);
    let t1 = store.issue_token(
        p1.proposal_hash,
        state_hash,
        p1.nonce,
        p1.context_id,
        100_000,
    );

    let p2 = make_proposal(digest(52), 0.30);
    let t2 = store.issue_token(
        p2.proposal_hash,
        state_hash,
        p2.nonce,
        p2.context_id,
        100_000,
    );

    let p3 = make_proposal(digest(53), 0.30);
    let t3 = store.issue_token(
        p3.proposal_hash,
        state_hash,
        p3.nonce,
        p3.context_id,
        100_000,
    );

    let executor = AuthorizedActionExecutor::open_halted(
        &db_path,
        SafetyLayer::default(),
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

    executor.authorization_store().set_healthy(false);
    let auth_down = executor.execute(&p1, &t1, state_hash, 2_200);
    assert_eq!(
        auth_down.blocked_code(),
        Some(BlockedCode::BlockedDependencyUnavailable)
    );
    assert!(!auth_down.is_approved());
    executor.authorization_store().set_healthy(true);

    executor
        .engage_kill_switch(&operator(), "emergência física simulada", 2_300)
        .unwrap();
    let ks_engaged = executor.execute(&p2, &t2, state_hash, 2_400);
    assert_eq!(
        ks_engaged.blocked_code(),
        Some(BlockedCode::BlockedKillSwitch)
    );
    executor
        .disengage_kill_switch(&operator(), "retomada para teste de handle", 2_500)
        .unwrap();

    executor.drop_nonce_db_handle();
    let db_down = executor.execute(&p3, &t3, state_hash, 2_600);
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
        SafetyLayer::default(),
        InMemoryAuthorizationStore::new(secret),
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
        SafetyLayer::default(),
        InMemoryAuthorizationStore::new(secret),
        RecordingDispatcher::new(),
    );
    assert!(
        corrupted_open.is_err(),
        "banco corrompido deve falhar fechado na abertura"
    );

    cleanup_db(&db_path);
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
fn aae_6_release_latency_p99_under_100_us_with_16_threads() {
    let db_path = temp_db_path("aae6-bench");
    let secret = [0xAA; 32];
    let store = InMemoryAuthorizationStore::new(secret);
    let state_hash = digest(60);
    let threads = 16usize;
    let ops_per_thread = 500usize;

    let mut workloads = Vec::with_capacity(threads);
    for t in 0..threads {
        let mut items = Vec::with_capacity(ops_per_thread);
        for i in 0..ops_per_thread {
            let nonce = digest_u64(((t as u64) << 32) | (i as u64));
            let proposal = make_proposal(nonce, 0.80);
            let token = store.issue_token(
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
            SafetyLayer::default(),
            store,
            NoopDispatcher::new(),
        )
        .unwrap(),
    );
    executor
        .disengage_kill_switch(&operator(), "benchmark concorrente AAE-6", 1_000)
        .unwrap();

    let warm_prop = make_proposal(digest_u64(u64::MAX), 0.50);
    let warm_tok = executor.authorization_store().issue_token(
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
        "=== Benchmark AAE-6 ({} ops, {} threads) === p50={p50_us:.2}us p95={p95_us:.2}us p99={p99_us:.2}us max={max_us:.2}us",
        all_ns.len(),
        threads
    );

    assert_eq!(executor.dispatcher().count(), threads * ops_per_thread + 1);

    #[cfg(not(debug_assertions))]
    assert!(
        p99_us <= 100.0,
        "latência p99 ({p99_us:.2} us) excedeu o orçamento de 100 us sob 16 threads"
    );

    executor.shutdown().unwrap();
    drop(executor);
    cleanup_db(&db_path);
}

#[test]
fn aae_1_and_4_ed25519_rejects_one_byte_mutation_and_expired_tokens() {
    let db_path = temp_db_path("aae-ed25519");
    let signing_key = SigningKey::from_bytes(&[0x33; 32]);
    let store = Ed25519AuthorizationStore::new(signing_key.verifying_key());
    let state_hash = digest(70);
    let nonce = digest(71);
    let proposal = make_proposal(nonce, 0.35);
    let valid_token = Ed25519AuthorizationStore::sign_token(
        &signing_key,
        proposal.proposal_hash,
        state_hash,
        proposal.nonce,
        proposal.context_id,
        10_000,
    );

    let executor = AuthorizedActionExecutor::open_halted(
        &db_path,
        SafetyLayer::default(),
        store,
        RecordingDispatcher::new(),
    )
    .unwrap();
    executor
        .disengage_kill_switch(&operator(), "habilitando teste Ed25519", 1_000)
        .unwrap();

    // Mutação de 1 byte na assinatura Ed25519 -> BlockedInvalidToken.
    let mut bad_sig = valid_token.clone();
    bad_sig.signature[12] ^= 0x01;
    assert_eq!(
        executor
            .execute(&proposal, &bad_sig, state_hash, 2_000)
            .blocked_code(),
        Some(BlockedCode::BlockedInvalidToken)
    );

    // Mutação de 1 byte em expires_at_ns -> BlockedInvalidToken.
    let mut bad_exp = valid_token.clone();
    bad_exp.expires_at_ns += 1;
    assert_eq!(
        executor
            .execute(&proposal, &bad_exp, state_hash, 2_000)
            .blocked_code(),
        Some(BlockedCode::BlockedInvalidToken)
    );

    // Mutação de 1 byte em state_hash observado -> BlockedStateMutated.
    let mut bad_state = state_hash;
    bad_state.0[5] ^= 0x01;
    assert_eq!(
        executor
            .execute(&proposal, &valid_token, bad_state, 2_000)
            .blocked_code(),
        Some(BlockedCode::BlockedStateMutated)
    );

    // Token expirado -> BlockedInvalidToken.
    assert_eq!(
        executor
            .execute(&proposal, &valid_token, state_hash, 10_001)
            .blocked_code(),
        Some(BlockedCode::BlockedInvalidToken)
    );

    // Nenhum despacho deve ter ocorrido e o nonce deve permanecer livre.
    assert_eq!(executor.dispatcher().count(), 0);

    // Token Ed25519 válido aprova e consome o nonce uma única vez.
    assert!(executor
        .execute(&proposal, &valid_token, state_hash, 2_500)
        .is_approved());
    assert_eq!(executor.dispatcher().count(), 1);
    assert_eq!(
        executor
            .execute(&proposal, &valid_token, state_hash, 2_600)
            .blocked_code(),
        Some(BlockedCode::BlockedReplayNonce)
    );

    drop(executor);
    cleanup_db(&db_path);
}

#[test]
fn unix_socket_safety_guard_unconfigured_fails_closed() {
    let db_path = temp_db_path("aae-unconfigured-ipc");
    let signing_key = SigningKey::from_bytes(&[0x44; 32]);
    let store = Ed25519AuthorizationStore::new(signing_key.verifying_key());
    let state_hash = digest(80);
    let proposal = make_proposal(digest(81), 0.30);
    let token = Ed25519AuthorizationStore::sign_token(
        &signing_key,
        proposal.proposal_hash,
        state_hash,
        proposal.nonce,
        proposal.context_id,
        10_000,
    );

    let executor = AuthorizedActionExecutor::open_halted(
        &db_path,
        UnixSocketSafetyPlaneGuard::unconfigured(),
        store,
        RecordingDispatcher::new(),
    )
    .unwrap();
    executor
        .disengage_kill_switch(&operator(), "habilitando teste IPC fail-closed", 1_000)
        .unwrap();

    let decision = executor.execute(&proposal, &token, state_hash, 2_000);
    assert_eq!(
        decision.blocked_code(),
        Some(BlockedCode::BlockedDependencyUnavailable)
    );
    assert_eq!(executor.dispatcher().count(), 0);

    drop(executor);
    cleanup_db(&db_path);
}
