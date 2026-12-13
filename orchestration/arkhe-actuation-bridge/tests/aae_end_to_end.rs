//! Testes de integração ponta a ponta do `AuthorizedActionExecutor` conectado ao
//! `arkhe-safety-daemon` (via Unix domain socket com `SO_PEERCRED`) e ao `EtherCatMaster`
//! de 33 DOF (`InMemoryRedundantRing`) através da ponte `arkhe-actuation-bridge`.
//!
//! Valida:
//! - `AAE-1` / `AAE-4`: Assinatura Ed25519 sobre `(proposal_hash, state_hash, nonce, context_id, expires_at_ns)` e rejeição de mutação de 1 byte ou expiração.
//! - `AAE-2` / `AAE-5`: Consumo concorrente at-most-once sob 16 threads disputando o mesmo nonce.
//! - `AAE-3`: Hidratação após reinício bloqueando replay de nonces persistidos no WAL SQLite.
//! - `AAE-6`: Latência p99 <= 100 us no caminho crítico local de admissão Ed25519 + nonce + caixa postal.
//! - `CG-2` / `CG-3` / `CG-5` / `CG-7`: Clamps pré-token de torque/velocidade/posição, veto por E-stop, telemetria corrompida, escalonamento de watchdog, queda do daemon IPC e falha de publicação na caixa postal acionando `EtherCatMaster::trigger_barrier_preemption`.

use arkhe_actuation_bridge::{
    sign_safety_actuator_command, EtherCatMailboxDispatcher, NoopPreemptionTrigger,
    SharedMasterPreemption,
};
use arkhe_barrier::container::{ContainerIsolationSpec, IpcMediation};
use arkhe_barrier::{BarrierQualification, Channel, ChannelPolicyBinding, QUALIFICATION_VECTORS};
use arkhe_core::Digest32;
use arkhe_ethercat_bus::{
    EtherCatMaster, InMemoryRedundantRing, JointId, NonBlockingBusMailbox, OperationMode,
    DOF_COUNT, EXPECTED_RING_WKC,
};
use arkhe_kernel::authorized_action_executor::{
    ActionProposal, AuthenticatedOperator, AuthorizedActionExecutor, BlockedCode,
    Ed25519AuthorizationStore, ExecutionDecision, SafetyLayer, UnixSocketSafetyPlaneGuard,
};
use arkhe_safety_daemon::{
    active_stop::{ActiveStopConfig, JointMotionState},
    clamp::JointLimits as SafetyJointLimits,
    ipc::{serve_unix_socket, SafetyIpcCommand, SafetyPlaneConfig, SafetyPlaneEngine},
    watchdog::{MockMonotonicClock, WatchdogThresholds},
};
use ed25519_dalek::SigningKey;
use std::collections::{BTreeMap, HashMap};
use std::path::PathBuf;
use std::sync::{Arc, Barrier, Mutex};
use std::time::{Duration, Instant};

fn test_image() -> String {
    format!("sha256:{}", "c".repeat(64))
}

fn authorize_and_energize(master: &mut EtherCatMaster<InMemoryRedundantRing>) {
    let signer = SigningKey::from_bytes(&[21u8; 32]);
    let pubkey = signer.verifying_key().to_bytes();
    let engine = [4u8; 32];
    let binary = [5u8; 32];

    let mut spec = ContainerIsolationSpec::hardened_default();
    spec.local_ipc = IpcMediation::RestrictedUnixSocket {
        socket_path: PathBuf::from("/run/arkhe-broker/ethercat.sock"),
        expected_peer_uid: 10001,
    };

    let vectors: BTreeMap<String, String> = QUALIFICATION_VECTORS
        .iter()
        .map(|v| ((*v).to_string(), "PASS".to_string()))
        .collect();

    let mut qual = BarrierQualification {
        version: 1,
        image: test_image(),
        runtime_profile: spec.profile_digest(),
        engine_identity: engine,
        executor_digest: binary,
        issued_at: 1_000,
        expires_at: 10_000,
        evidence_digest: [8u8; 32],
        vectors,
        signature: String::new(),
    };
    qual.sign(&signer);

    let binding = ChannelPolicyBinding {
        policy_digest: [9u8; 32],
        image: test_image(),
        allowed_channels: vec![Channel::LocalIpc],
        isolation: spec,
    };

    master
        .authorize_with_barrier(
            b"ethercat-humanoid-33dof-bridge",
            Channel::LocalIpc,
            Some(&binding),
            Some(&qual),
            &pubkey,
            engine,
            binary,
            5_000,
        )
        .expect("concessão mediada válida deve ser admitida");
    master
        .request_energize()
        .expect("energização deve ser liberada após concessão");

    for _ in 0..4 {
        let report = master.run_pdo_cycle().expect("ciclo nominal de partida");
        assert_eq!(report.reconciled_wkc, EXPECTED_RING_WKC);
    }
    assert!(master.all_drives_operational());
}

fn build_33dof_safety_engine(
    verifying_key: ed25519_dalek::VerifyingKey,
    clock: Arc<MockMonotonicClock>,
) -> Arc<SafetyPlaneEngine> {
    let mut limits = HashMap::new();
    let mut initial_joints = Vec::with_capacity(DOF_COUNT);
    let master_ref = EtherCatMaster::new(InMemoryRedundantRing::new());
    for joint in JointId::ALL {
        let spec = master_ref.actuator_map().spec(joint);
        limits.insert(
            joint.name().to_string(),
            SafetyJointLimits {
                joint_id: joint.name().to_string(),
                // Mantém teto estritamente dentro dos limites físicos do mestre EtherCAT
                max_torque_nm: (spec.limits.max_torque_nm as f64) * 0.5,
                max_velocity_rad_s: (spec.limits.max_velocity_rad_s as f64) * 0.5,
                min_position_rad: (spec.limits.min_position_rad as f64) * 0.5,
                max_position_rad: (spec.limits.max_position_rad as f64) * 0.5,
            },
        );
        initial_joints.push(JointMotionState {
            joint_id: joint.name().to_string(),
            position_rad: 0.0,
            velocity_rad_s: 0.0,
            inertia_kg_m2: 0.25,
        });
    }

    let config = SafetyPlaneConfig {
        arkhe_uids: vec![0, 1000, 1001],
        operator_uids: vec![0],
        limits,
        initial_joints,
        verifying_key: Some(verifying_key),
        watchdog_thresholds: WatchdogThresholds::default(),
        active_stop_config: ActiveStopConfig::default(),
        pinned_cpu: None,
        capabilities: Vec::new(),
    };
    Arc::new(SafetyPlaneEngine::new(config, clock))
}

fn digest(tag: &[u8], val: u64) -> Digest32 {
    let mut buf = Vec::with_capacity(tag.len() + 8);
    buf.extend_from_slice(tag);
    buf.extend_from_slice(&val.to_le_bytes());
    Digest32::blake3(b"BRIDGE-E2E\0", &buf)
}

fn operator() -> AuthenticatedOperator {
    AuthenticatedOperator::from_verified_boundary("operator:humanoid-e2e").unwrap()
}

fn signed_proposal(
    signing_key: &SigningKey,
    joint: JointId,
    nonce: Digest32,
    torque_ratio: f64,
    torque_nm: f64,
    velocity_rad_s: f64,
    position_rad: f64,
) -> ActionProposal {
    let safety_token_hex = sign_safety_actuator_command(
        signing_key,
        joint.name(),
        torque_nm,
        velocity_rad_s,
        position_rad,
        nonce,
    );
    ActionProposal {
        actuator_id: joint.name().to_string(),
        proposal_hash: digest(b"prop", joint.index() as u64),
        nonce,
        context_id: digest(b"ctx", 1),
        requested_torque_ratio: torque_ratio,
        requested_torque_nm: torque_nm,
        requested_velocity_rad_s: velocity_rad_s,
        requested_position_rad: position_rad,
        safety_token_hex: Some(safety_token_hex),
        payload: vec![joint.index() as u8],
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn e2e_33dof_pre_token_clamp_ed25519_and_ethercat_delivery() {
    let tmp = tempfile::tempdir().unwrap();
    let socket_path = tmp.path().join("safety.sock");
    let db_path = tmp.path().join("aae-33dof.sqlite");

    let signing_key = SigningKey::from_bytes(&[0x11; 32]);
    let verifying_key = signing_key.verifying_key();
    let clock = Arc::new(MockMonotonicClock::new(1_000_000));
    let safety_engine = build_33dof_safety_engine(verifying_key, Arc::clone(&clock));
    let server_handle = serve_unix_socket(&socket_path, Arc::clone(&safety_engine))
        .await
        .expect("servidor IPC do safety daemon deve subir");

    let mut master = EtherCatMaster::new(InMemoryRedundantRing::new());
    authorize_and_energize(&mut master);
    let mailbox = master.mailbox();
    let master = Arc::new(Mutex::new(master));
    let preemption = SharedMasterPreemption::new(Arc::clone(&master));

    let safety_guard = UnixSocketSafetyPlaneGuard::new(socket_path.clone(), Duration::from_secs(2))
        .with_preemption_hook(preemption.safety_preemption_hook());
    let auth_store = Ed25519AuthorizationStore::new(verifying_key);
    let dispatcher =
        EtherCatMailboxDispatcher::new(mailbox, OperationMode::CyclicSynchronousTorque, preemption);

    let executor = Arc::new(
        AuthorizedActionExecutor::open_halted(&db_path, safety_guard, auth_store, dispatcher)
            .expect("executor deve abrir"),
    );
    executor
        .disengage_kill_switch(&operator(), "habilitando atuação 33-DOF", 1_000)
        .unwrap();

    let state_hash = digest(b"state", 100);

    // Envia comandos acima dos limites para todas as 33 juntas e valida clamps + entrega EtherCAT.
    for (idx, joint) in JointId::ALL.iter().copied().enumerate() {
        let nonce = digest(b"nonce-33dof", idx as u64 + 1);
        let proposal = signed_proposal(&signing_key, joint, nonce, 1.0, 500.0, 40.0, 9.0);
        let token = Ed25519AuthorizationStore::sign_token(
            &signing_key,
            proposal.proposal_hash,
            state_hash,
            proposal.nonce,
            proposal.context_id,
            100_000,
        );

        let exec = Arc::clone(&executor);
        let decision =
            tokio::task::spawn_blocking(move || exec.execute(&proposal, &token, state_hash, 2_000))
                .await
                .unwrap();

        match decision {
            ExecutionDecision::Approved(receipt) => {
                assert!(receipt.safety_evaluated_before_token);
                assert!(
                    receipt.torque_clamped,
                    "junta {} deveria limitar torque",
                    joint.name()
                );
                assert!(
                    receipt.velocity_clamped,
                    "junta {} deveria limitar velocidade",
                    joint.name()
                );
                assert!(
                    receipt.position_clamped,
                    "junta {} deveria limitar posição",
                    joint.name()
                );
                assert_eq!(receipt.actuator_response, b"MAILBOX_PUBLISHED");
            }
            other => panic!(
                "esperado Approved na junta {}, obtido: {other:?}",
                joint.name()
            ),
        }
    }

    // Executa ciclo PDO de 1 kHz e confirma que todos os 33 drives permanecem operacionais com comandos aplicados.
    {
        let mut m = master.lock().unwrap();
        let report = m.run_pdo_cycle().expect("ciclo PDO após 33 comandos");
        assert_eq!(report.reconciled_wkc, EXPECTED_RING_WKC);
        assert!(m.all_drives_operational());
        for joint in JointId::ALL {
            let fb = m.feedback()[joint.index()];
            let spec = m.actuator_map().spec(joint);
            assert!(
                fb.torque_nm.abs() <= spec.limits.max_torque_nm * 0.5 + 1e-3,
                "torque aplicado na junta {} excedeu clamp do safety daemon: {}",
                joint.name(),
                fb.torque_nm
            );
        }
    }

    executor.shutdown().unwrap();
    server_handle.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn e2e_forged_and_expired_ed25519_tokens_never_reach_mailbox() {
    let tmp = tempfile::tempdir().unwrap();
    let socket_path = tmp.path().join("safety-forged.sock");
    let db_path = tmp.path().join("aae-forged.sqlite");

    let signing_key = SigningKey::from_bytes(&[0x22; 32]);
    let verifying_key = signing_key.verifying_key();
    let clock = Arc::new(MockMonotonicClock::new(1_000_000));
    let safety_engine = build_33dof_safety_engine(verifying_key, Arc::clone(&clock));
    let server_handle = serve_unix_socket(&socket_path, Arc::clone(&safety_engine))
        .await
        .unwrap();

    let mut master = EtherCatMaster::new(InMemoryRedundantRing::new());
    authorize_and_energize(&mut master);
    let mailbox = master.mailbox();
    let master = Arc::new(Mutex::new(master));
    let preemption = SharedMasterPreemption::new(Arc::clone(&master));

    let safety_guard = UnixSocketSafetyPlaneGuard::new(socket_path.clone(), Duration::from_secs(2))
        .with_preemption_hook(preemption.safety_preemption_hook());
    let auth_store = Ed25519AuthorizationStore::new(verifying_key);
    let dispatcher = EtherCatMailboxDispatcher::new(
        mailbox.clone(),
        OperationMode::CyclicSynchronousTorque,
        preemption,
    );

    let executor = Arc::new(
        AuthorizedActionExecutor::open_halted(&db_path, safety_guard, auth_store, dispatcher)
            .unwrap(),
    );
    executor
        .disengage_kill_switch(&operator(), "habilitando teste de token forjado", 1_000)
        .unwrap();

    let state_hash = digest(b"state", 200);
    let nonce = digest(b"nonce-forged", 1);
    let proposal = signed_proposal(
        &signing_key,
        JointId::LeftHipPitch,
        nonce,
        0.3,
        15.0,
        1.0,
        0.1,
    );
    let valid_token = Ed25519AuthorizationStore::sign_token(
        &signing_key,
        proposal.proposal_hash,
        state_hash,
        proposal.nonce,
        proposal.context_id,
        5_000,
    );

    // 1) Assinatura Ed25519 adulterada em 1 byte -> BlockedInvalidToken.
    let mut forged = valid_token.clone();
    forged.signature[0] ^= 0x80;
    let exec = Arc::clone(&executor);
    let prop_clone = proposal.clone();
    let dec =
        tokio::task::spawn_blocking(move || exec.execute(&prop_clone, &forged, state_hash, 2_000))
            .await
            .unwrap();
    assert_eq!(dec.blocked_code(), Some(BlockedCode::BlockedInvalidToken));

    // 2) Mutação de 1 byte em state_hash -> BlockedStateMutated.
    let mut bad_state = state_hash;
    bad_state.0[31] ^= 0x01;
    let exec = Arc::clone(&executor);
    let prop_clone = proposal.clone();
    let tok_clone = valid_token.clone();
    let dec = tokio::task::spawn_blocking(move || {
        exec.execute(&prop_clone, &tok_clone, bad_state, 2_000)
    })
    .await
    .unwrap();
    assert_eq!(dec.blocked_code(), Some(BlockedCode::BlockedStateMutated));

    // 3) Token expirado -> BlockedInvalidToken.
    let exec = Arc::clone(&executor);
    let prop_clone = proposal.clone();
    let tok_clone = valid_token.clone();
    let dec = tokio::task::spawn_blocking(move || {
        exec.execute(&prop_clone, &tok_clone, state_hash, 5_001)
    })
    .await
    .unwrap();
    assert_eq!(dec.blocked_code(), Some(BlockedCode::BlockedInvalidToken));

    // Nenhum quadro chegou à NonBlockingBusMailbox.
    let mut consumed = [arkhe_ethercat_bus::JointCommand::default(); DOF_COUNT];
    assert!(
        !mailbox.try_consume_commands(&mut consumed),
        "nenhum comando rejeitado pode alcançar a caixa postal"
    );

    executor.shutdown().unwrap();
    server_handle.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn e2e_safety_daemon_estop_watchdog_disconnect_and_mailbox_failure_preempt_master() {
    let tmp = tempfile::tempdir().unwrap();
    let socket_path = tmp.path().join("safety-preempt.sock");
    let db_path = tmp.path().join("aae-preempt.sqlite");

    let signing_key = SigningKey::from_bytes(&[0x33; 32]);
    let verifying_key = signing_key.verifying_key();
    let clock = Arc::new(MockMonotonicClock::new(1_000_000));
    let safety_engine = build_33dof_safety_engine(verifying_key, Arc::clone(&clock));
    let server_handle = serve_unix_socket(&socket_path, Arc::clone(&safety_engine))
        .await
        .unwrap();

    // --- Caso 1: E-stop no safety daemon dispara preempção no EtherCatMaster ---
    {
        let mut master = EtherCatMaster::new(InMemoryRedundantRing::new());
        authorize_and_energize(&mut master);
        let mailbox = master.mailbox();
        let master = Arc::new(Mutex::new(master));
        let preemption = SharedMasterPreemption::new(Arc::clone(&master));
        let safety_guard =
            UnixSocketSafetyPlaneGuard::new(socket_path.clone(), Duration::from_secs(2))
                .with_preemption_hook(preemption.safety_preemption_hook());
        let executor = Arc::new(
            AuthorizedActionExecutor::open_halted(
                &db_path,
                safety_guard,
                Ed25519AuthorizationStore::new(verifying_key),
                EtherCatMailboxDispatcher::new(
                    mailbox,
                    OperationMode::CyclicSynchronousTorque,
                    preemption,
                ),
            )
            .unwrap(),
        );
        executor
            .disengage_kill_switch(&operator(), "habilitando teste E-stop", 1_000)
            .unwrap();

        // Aciona E-stop diretamente no safety daemon.
        let estop_resp = safety_engine.handle_command(
            0,
            None,
            SafetyIpcCommand::TriggerEStop {
                reason: "teste_estop_e2e".into(),
            },
        );
        assert!(estop_resp.ok);

        let state_hash = digest(b"state", 300);
        let proposal = signed_proposal(
            &signing_key,
            JointId::RightKneePitch,
            digest(b"nonce-estop", 1),
            0.2,
            10.0,
            0.5,
            0.0,
        );
        let token = Ed25519AuthorizationStore::sign_token(
            &signing_key,
            proposal.proposal_hash,
            state_hash,
            proposal.nonce,
            proposal.context_id,
            100_000,
        );

        let exec = Arc::clone(&executor);
        let dec =
            tokio::task::spawn_blocking(move || exec.execute(&proposal, &token, state_hash, 2_000))
                .await
                .unwrap();
        assert_eq!(
            dec.blocked_code(),
            Some(BlockedCode::BlockedSafetyViolation)
        );

        let m = master.lock().unwrap();
        assert!(
            m.all_drives_safe(),
            "todos os 33 drives devem entrar em estado seguro após E-stop"
        );
        assert!(!m.reconciliation_log().is_empty());
        executor.shutdown().unwrap();
    }

    // --- Caso 2: Desconexão / morte do daemon IPC -> BlockedDependencyUnavailable + preempção ---
    server_handle.abort();
    let _ = std::fs::remove_file(&socket_path);
    {
        let db_path2 = tmp.path().join("aae-disconnect.sqlite");
        let mut master = EtherCatMaster::new(InMemoryRedundantRing::new());
        authorize_and_energize(&mut master);
        let mailbox = master.mailbox();
        let master = Arc::new(Mutex::new(master));
        let preemption = SharedMasterPreemption::new(Arc::clone(&master));
        let safety_guard =
            UnixSocketSafetyPlaneGuard::new(socket_path.clone(), Duration::from_millis(200))
                .with_preemption_hook(preemption.safety_preemption_hook());
        let executor = Arc::new(
            AuthorizedActionExecutor::open_halted(
                &db_path2,
                safety_guard,
                Ed25519AuthorizationStore::new(verifying_key),
                EtherCatMailboxDispatcher::new(
                    mailbox.clone(),
                    OperationMode::CyclicSynchronousTorque,
                    preemption,
                ),
            )
            .unwrap(),
        );
        executor
            .disengage_kill_switch(&operator(), "habilitando teste desconexão", 1_000)
            .unwrap();

        let state_hash = digest(b"state", 301);
        let proposal = signed_proposal(
            &signing_key,
            JointId::LeftAnklePitch,
            digest(b"nonce-disc", 1),
            0.2,
            10.0,
            0.5,
            0.0,
        );
        let token = Ed25519AuthorizationStore::sign_token(
            &signing_key,
            proposal.proposal_hash,
            state_hash,
            proposal.nonce,
            proposal.context_id,
            100_000,
        );

        let exec = Arc::clone(&executor);
        let dec =
            tokio::task::spawn_blocking(move || exec.execute(&proposal, &token, state_hash, 2_000))
                .await
                .unwrap();
        assert_eq!(
            dec.blocked_code(),
            Some(BlockedCode::BlockedDependencyUnavailable)
        );

        let mut consumed = [arkhe_ethercat_bus::JointCommand::default(); DOF_COUNT];
        assert!(!mailbox.try_consume_commands(&mut consumed));
        let m = master.lock().unwrap();
        assert!(
            m.all_drives_safe(),
            "todos os 33 drives devem entrar em QuickStop/STO quando o daemon IPC cai"
        );
        assert!(!m.reconciliation_log().is_empty());
        executor.shutdown().unwrap();
    }

    // --- Caso 3: Escalonamento do watchdog dispara preempção ---
    {
        let socket_path3 = tmp.path().join("safety-wd.sock");
        let db_path3 = tmp.path().join("aae-wd.sqlite");
        let clock_wd = Arc::new(MockMonotonicClock::new(1_000_000));
        let engine_wd = build_33dof_safety_engine(verifying_key, Arc::clone(&clock_wd));
        let handle_wd = serve_unix_socket(&socket_path3, Arc::clone(&engine_wd))
            .await
            .unwrap();

        // Avança relógio monotônico além de 500 ms para escalonar watchdog.
        clock_wd.advance_ms(600);
        let _ = engine_wd.tick_watchdog();

        let mut master = EtherCatMaster::new(InMemoryRedundantRing::new());
        authorize_and_energize(&mut master);
        let mailbox = master.mailbox();
        let master = Arc::new(Mutex::new(master));
        let preemption = SharedMasterPreemption::new(Arc::clone(&master));
        let safety_guard = UnixSocketSafetyPlaneGuard::new(socket_path3, Duration::from_secs(2))
            .with_preemption_hook(preemption.safety_preemption_hook());
        let executor = Arc::new(
            AuthorizedActionExecutor::open_halted(
                &db_path3,
                safety_guard,
                Ed25519AuthorizationStore::new(verifying_key),
                EtherCatMailboxDispatcher::new(
                    mailbox,
                    OperationMode::CyclicSynchronousTorque,
                    preemption,
                ),
            )
            .unwrap(),
        );
        executor
            .disengage_kill_switch(&operator(), "habilitando teste watchdog", 1_000)
            .unwrap();

        let state_hash = digest(b"state", 302);
        let proposal = signed_proposal(
            &signing_key,
            JointId::TorsoPitch,
            digest(b"nonce-wd", 1),
            0.2,
            10.0,
            0.5,
            0.0,
        );
        let token = Ed25519AuthorizationStore::sign_token(
            &signing_key,
            proposal.proposal_hash,
            state_hash,
            proposal.nonce,
            proposal.context_id,
            100_000,
        );

        let exec = Arc::clone(&executor);
        let dec =
            tokio::task::spawn_blocking(move || exec.execute(&proposal, &token, state_hash, 2_000))
                .await
                .unwrap();
        assert_eq!(
            dec.blocked_code(),
            Some(BlockedCode::BlockedSafetyViolation)
        );

        let m = master.lock().unwrap();
        assert!(m.all_drives_safe());
        executor.shutdown().unwrap();
        handle_wd.abort();
    }
}

#[test]
fn e2e_aae_2_3_5_concurrent_nonce_race_and_restart_rehydration() {
    let tmp = tempfile::tempdir().unwrap();
    let db_path = tmp.path().join("aae-race.sqlite");
    let signing_key = SigningKey::from_bytes(&[0x55; 32]);
    let verifying_key = signing_key.verifying_key();
    let state_hash = digest(b"state", 500);
    let shared_nonce = digest(b"shared-nonce", 1);

    let proposal = ActionProposal {
        actuator_id: JointId::LeftHipPitch.name().to_string(),
        proposal_hash: digest(b"prop", 500),
        nonce: shared_nonce,
        context_id: digest(b"ctx", 500),
        requested_torque_ratio: 0.4,
        requested_torque_nm: 20.0,
        requested_velocity_rad_s: 1.0,
        requested_position_rad: 0.1,
        safety_token_hex: None,
        payload: vec![1, 2, 3],
    };
    let token = Ed25519AuthorizationStore::sign_token(
        &signing_key,
        proposal.proposal_hash,
        state_hash,
        proposal.nonce,
        proposal.context_id,
        100_000,
    );

    {
        let mailbox = NonBlockingBusMailbox::new();
        let executor = Arc::new(
            AuthorizedActionExecutor::open_halted(
                &db_path,
                SafetyLayer::default(),
                Ed25519AuthorizationStore::new(verifying_key),
                EtherCatMailboxDispatcher::new(
                    mailbox,
                    OperationMode::CyclicSynchronousTorque,
                    NoopPreemptionTrigger,
                ),
            )
            .unwrap(),
        );
        executor
            .disengage_kill_switch(&operator(), "habilitando disputa AAE-2/AAE-5", 1_000)
            .unwrap();

        let threads = 16usize;
        let barrier = Arc::new(Barrier::new(threads));
        let mut handles = Vec::with_capacity(threads);
        for _ in 0..threads {
            let exec = Arc::clone(&executor);
            let bar = Arc::clone(&barrier);
            let p = proposal.clone();
            let t = token.clone();
            handles.push(std::thread::spawn(move || {
                bar.wait();
                exec.execute(&p, &t, state_hash, 2_000)
            }));
        }

        let mut approved = 0usize;
        let mut replay = 0usize;
        for h in handles {
            match h.join().unwrap() {
                ExecutionDecision::Approved(_) => approved += 1,
                ExecutionDecision::Blocked {
                    code: BlockedCode::BlockedReplayNonce,
                    ..
                } => replay += 1,
                other => panic!("decisão inesperada: {other:?}"),
            }
        }
        assert_eq!(approved, 1);
        assert_eq!(replay, 15);
        executor.shutdown().unwrap();
    }

    // Reinício: deve hidratar o nonce do WAL SQLite e bloquear replay (AAE-3).
    let restarted = AuthorizedActionExecutor::open_halted(
        &db_path,
        SafetyLayer::default(),
        Ed25519AuthorizationStore::new(verifying_key),
        EtherCatMailboxDispatcher::new(
            NonBlockingBusMailbox::new(),
            OperationMode::CyclicSynchronousTorque,
            NoopPreemptionTrigger,
        ),
    )
    .unwrap();
    restarted
        .disengage_kill_switch(&operator(), "retomada AAE-3", 2_500)
        .unwrap();
    let replay_after_restart = restarted.execute(&proposal, &token, state_hash, 3_000);
    assert_eq!(
        replay_after_restart.blocked_code(),
        Some(BlockedCode::BlockedReplayNonce)
    );
    restarted.shutdown().unwrap();
}

#[test]
fn e2e_aae_6_local_ed25519_admission_p99_under_100_us() {
    let tmp = tempfile::tempdir().unwrap();
    let db_path = tmp.path().join("aae-bench.sqlite");
    let signing_key = SigningKey::from_bytes(&[0x66; 32]);
    let verifying_key = signing_key.verifying_key();
    let state_hash = digest(b"state", 600);
    let total_ops = 2_000usize;

    let mut items = Vec::with_capacity(total_ops);
    for i in 0..total_ops {
        let joint = JointId::ALL[i % DOF_COUNT];
        let nonce = digest(b"bench-nonce", i as u64);
        let proposal = ActionProposal {
            actuator_id: joint.name().to_string(),
            proposal_hash: digest(b"prop", i as u64),
            nonce,
            context_id: digest(b"ctx", 600),
            requested_torque_ratio: 0.40,
            requested_torque_nm: 15.0,
            requested_velocity_rad_s: 1.0,
            requested_position_rad: 0.05,
            safety_token_hex: None,
            payload: Vec::new(),
        };
        let token = Ed25519AuthorizationStore::sign_token(
            &signing_key,
            proposal.proposal_hash,
            state_hash,
            proposal.nonce,
            proposal.context_id,
            i64::MAX,
        );
        items.push((proposal, token));
    }

    let executor = AuthorizedActionExecutor::open_halted(
        &db_path,
        SafetyLayer::default(),
        Ed25519AuthorizationStore::new(verifying_key),
        EtherCatMailboxDispatcher::new(
            NonBlockingBusMailbox::new(),
            OperationMode::CyclicSynchronousTorque,
            NoopPreemptionTrigger,
        ),
    )
    .unwrap();
    executor
        .disengage_kill_switch(&operator(), "benchmark AAE-6 Ed25519", 1_000)
        .unwrap();

    // Aquecimento
    let warm_nonce = digest(b"bench-warm", 0);
    let warm_prop = ActionProposal {
        actuator_id: JointId::TorsoYaw.name().to_string(),
        proposal_hash: digest(b"prop", u64::MAX),
        nonce: warm_nonce,
        context_id: digest(b"ctx", 600),
        requested_torque_ratio: 0.30,
        requested_torque_nm: 10.0,
        requested_velocity_rad_s: 0.5,
        requested_position_rad: 0.0,
        safety_token_hex: None,
        payload: Vec::new(),
    };
    let warm_tok = Ed25519AuthorizationStore::sign_token(
        &signing_key,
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
    for (proposal, token) in &items {
        let start = Instant::now();
        let decision = executor.execute(proposal, token, state_hash, 2_000);
        let elapsed_ns = start.elapsed().as_nanos();
        assert!(decision.is_approved(), "falha na admissão: {decision:?}");
        latencies_ns.push(elapsed_ns);
    }

    latencies_ns.sort_unstable();
    let p50_us = latencies_ns[total_ops / 2] as f64 / 1_000.0;
    let p99_idx = ((total_ops as f64 * 0.99).ceil() as usize)
        .saturating_sub(1)
        .min(total_ops - 1);
    let p99_us = latencies_ns[p99_idx] as f64 / 1_000.0;

    println!("=== Benchmark Bridge AAE-6 Ed25519 ({total_ops} ops) === p50={p50_us:.2}us p99={p99_us:.2}us");

    #[cfg(not(debug_assertions))]
    assert!(
        p99_us <= 100.0,
        "latência p99 ({p99_us:.2} us) excedeu orçamento AAE-6 de 100 us"
    );

    executor.shutdown().unwrap();
}

#[test]
fn e2e_nan_telemetry_and_unknown_joint_trigger_barrier_preemption() {
    let tmp = tempfile::tempdir().unwrap();
    let db_path = tmp.path().join("aae-nan-unknown.sqlite");
    let signing_key = SigningKey::from_bytes(&[0x77; 32]);
    let verifying_key = signing_key.verifying_key();
    let state_hash = digest(b"state", 700);

    // 1) Telemetria NaN no UnixSocketSafetyPlaneGuard -> BlockedSafetyViolation + preempção.
    {
        let mut master = EtherCatMaster::new(InMemoryRedundantRing::new());
        authorize_and_energize(&mut master);
        let mailbox = master.mailbox();
        let master = Arc::new(Mutex::new(master));
        let preemption = SharedMasterPreemption::new(Arc::clone(&master));
        let safety_guard = UnixSocketSafetyPlaneGuard::new(
            tmp.path().join("unused.sock"),
            Duration::from_millis(200),
        )
        .with_preemption_hook(preemption.safety_preemption_hook());
        let executor = AuthorizedActionExecutor::open_halted(
            &db_path,
            safety_guard,
            Ed25519AuthorizationStore::new(verifying_key),
            EtherCatMailboxDispatcher::new(
                mailbox,
                OperationMode::CyclicSynchronousTorque,
                preemption,
            ),
        )
        .unwrap();
        executor
            .disengage_kill_switch(&operator(), "habilitando teste NaN", 1_000)
            .unwrap();

        let nonce = digest(b"nonce-nan", 1);
        let nan_proposal = ActionProposal {
            actuator_id: JointId::LeftHipPitch.name().to_string(),
            proposal_hash: digest(b"prop", 700),
            nonce,
            context_id: digest(b"ctx", 700),
            requested_torque_ratio: 0.2,
            requested_torque_nm: f64::NAN,
            requested_velocity_rad_s: 0.0,
            requested_position_rad: 0.0,
            safety_token_hex: None,
            payload: Vec::new(),
        };
        let token = Ed25519AuthorizationStore::sign_token(
            &signing_key,
            nan_proposal.proposal_hash,
            state_hash,
            nan_proposal.nonce,
            nan_proposal.context_id,
            100_000,
        );
        let dec = executor.execute(&nan_proposal, &token, state_hash, 2_000);
        assert_eq!(
            dec.blocked_code(),
            Some(BlockedCode::BlockedSafetyViolation)
        );
        let m = master.lock().unwrap();
        assert!(m.all_drives_safe());
        executor.shutdown().unwrap();
    }

    // 2) Junta desconhecida no EtherCatMailboxDispatcher -> BlockedDispatchFailed + preempção.
    {
        let db_path2 = tmp.path().join("aae-unknown-joint.sqlite");
        let mut master = EtherCatMaster::new(InMemoryRedundantRing::new());
        authorize_and_energize(&mut master);
        let mailbox = master.mailbox();
        let master = Arc::new(Mutex::new(master));
        let preemption = SharedMasterPreemption::new(Arc::clone(&master));
        let executor = AuthorizedActionExecutor::open_halted(
            &db_path2,
            SafetyLayer::default(),
            Ed25519AuthorizationStore::new(verifying_key),
            EtherCatMailboxDispatcher::new(
                mailbox,
                OperationMode::CyclicSynchronousTorque,
                preemption,
            ),
        )
        .unwrap();
        executor
            .disengage_kill_switch(&operator(), "habilitando teste junta desconhecida", 1_000)
            .unwrap();

        let nonce = digest(b"nonce-unknown", 1);
        let bad_joint = ActionProposal {
            actuator_id: "nonexistent_joint_99".into(),
            proposal_hash: digest(b"prop", 701),
            nonce,
            context_id: digest(b"ctx", 701),
            requested_torque_ratio: 0.2,
            requested_torque_nm: 5.0,
            requested_velocity_rad_s: 0.5,
            requested_position_rad: 0.1,
            safety_token_hex: None,
            payload: Vec::new(),
        };
        let token = Ed25519AuthorizationStore::sign_token(
            &signing_key,
            bad_joint.proposal_hash,
            state_hash,
            bad_joint.nonce,
            bad_joint.context_id,
            100_000,
        );
        let dec = executor.execute(&bad_joint, &token, state_hash, 2_000);
        assert_eq!(dec.blocked_code(), Some(BlockedCode::BlockedDispatchFailed));
        let m = master.lock().unwrap();
        assert!(m.all_drives_safe());
        assert!(!m.reconciliation_log().is_empty());
        executor.shutdown().unwrap();
    }
}
