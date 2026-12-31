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
        // existem como métodos inerentes; caso contrário, sombreariam o trait acima.
        let marker_loopback: &'static str =
            McuSafetyPlaneClient::new_loopback(SafetyLimits::default());
        assert_eq!(marker_loopback, "absent_in_production");
        let marker: &'static str =
            McuSafetyPlaneClient::new_loopback_energized_for_test(SafetyLimits::default());
        assert_eq!(marker, "absent_in_production");
    }
}

#[cfg(unix)]
mod cross_process_consumers {
    use arkhe_core::Digest32;
    use arkhe_kernel::authorized_action_executor::{
        canonical_joint_actuator_id, journal_path_for_db, kill_switch_shm_path_for_db,
        sign_authorization_token, update_cross_process_kill_switch, ActionProposal,
        ActuatorDispatcher, AuthenticatedOperator, AuthorizedActionExecutor, BlockedCode,
        DualChannelCycleInput, Ed25519AuthorizationStore, ExecutionDecision, McuSafetyPlaneClient,
        McuTransport, McuTransportError, SafeActuatorCommand, SafetyCommand, SafetyDecision,
        SafetyLimits, SafetyPlaneClient, SafetyRejection, UnixSocketMcuServer,
        UnixSocketMcuTransport, WatchdogStage,
    };
    use arkhe_kernel::mcu_unix_transport::{
        DEFAULT_SERVER_IDLE_TIMEOUT, MAX_CONCURRENT_MCU_CLIENTS, MAX_RPC_LINE_BYTES,
    };
    use arkhe_kernel::rt_frame_shm::rt_frame_shm_path_for_journal;
    use arkhe_safety_mcu::{
        compute_mcu_session_handshake_digest, compute_mcu_session_receipt_digest,
        compute_mcu_session_receipt_mac, compute_mcu_session_request_mac, derive_mcu_session_keys,
        x25519_public_key_from_secret, x25519_shared_secret, BrakeState, CanFdCommandKind,
        CanFdIntentFrame, DualChannelTorqueSample, JointActuationCommand, McuCommandError,
        ProceedToken, DOF_COUNT as MCU_DOF_COUNT, MCU_SESSION_REQ_KEY_DOMAIN,
    };
    use arkhe_safety_transport::{PeerUidPolicy, UdsServerLimits};
    use ed25519_dalek::{SigningKey, VerifyingKey};
    use sha2::{Digest as Sha2Digest, Sha256};
    use std::os::unix::fs::PermissionsExt;
    use std::path::{Path, PathBuf};
    use std::process::{Command, Stdio};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::{Duration, Instant};

    struct CountingDispatcher(AtomicUsize);

    impl ActuatorDispatcher for CountingDispatcher {
        fn dispatch(&self, _command: &SafeActuatorCommand) -> Result<Vec<u8>, String> {
            self.0.fetch_add(1, Ordering::AcqRel);
            Ok(b"OK".to_vec())
        }
    }

    fn temp_path(prefix: &str, ext: &str) -> PathBuf {
        let id = uuid::Uuid::new_v4();
        std::env::temp_dir().join(format!("arkhe-{prefix}-{id}.{ext}"))
    }

    fn cleanup_all(db_path: &Path) {
        let _ = std::fs::remove_file(db_path);
        let _ = std::fs::remove_file(format!("{}-wal", db_path.display()));
        let _ = std::fs::remove_file(format!("{}-shm", db_path.display()));
        let jpath = journal_path_for_db(db_path);
        let _ = std::fs::remove_file(&jpath);
        let _ = std::fs::remove_file(rt_frame_shm_path_for_journal(&jpath));
        let _ = std::fs::remove_file(kill_switch_shm_path_for_db(db_path));
    }

    fn test_joint_limits() -> [SafetyLimits; MCU_DOF_COUNT] {
        let mut limits = [SafetyLimits::new(50.0, 5.0, -1.5, 1.5); MCU_DOF_COUNT];
        limits[0] = SafetyLimits::new(20.0, 2.0, -0.5, 0.5);
        limits[1] = SafetyLimits::new(35.0, 3.0, -1.0, 1.0);
        limits[32] = SafetyLimits::new(8.0, 1.5, -0.25, 0.25);
        limits
    }

    fn current_uid_policy() -> PeerUidPolicy {
        use std::os::unix::fs::MetadataExt;
        let uid = std::fs::metadata("/proc/self")
            .expect("falha ao obter UID atual via /proc/self")
            .uid();
        PeerUidPolicy::new(vec![uid], vec![]).expect("PeerUidPolicy válida para o UID atual")
    }

    /// Helper de processo filho para `cg7_cross_process_uds_mcu_and_multi_joint_limits`.
    #[test]
    #[ignore = "executado apenas como processo filho por cg7_cross_process_uds_mcu_and_multi_joint_limits"]
    fn cg7_cross_process_uds_mcu_child_helper() {
        let sock_path = PathBuf::from(
            std::env::var("ARKHE_TEST_MCU_UDS_SOCKET")
                .expect("ARKHE_TEST_MCU_UDS_SOCKET ausente no processo filho"),
        );
        let mcu_sk_hex = std::env::var("ARKHE_TEST_MCU_SK_HEX")
            .expect("ARKHE_TEST_MCU_SK_HEX ausente no processo filho");
        let gov_vk_hex = std::env::var("ARKHE_TEST_GOV_VK_HEX")
            .expect("ARKHE_TEST_GOV_VK_HEX ausente no processo filho");

        let mcu_sk_bytes: [u8; 32] = hex::decode(mcu_sk_hex)
            .expect("hex inválido para chave MCU")
            .try_into()
            .expect("tamanho inválido para chave MCU");
        let gov_vk_bytes: [u8; 32] = hex::decode(gov_vk_hex)
            .expect("hex inválido para chave pública de governança")
            .try_into()
            .expect("tamanho inválido para chave pública de governança");

        let mcu_sk = SigningKey::from_bytes(&mcu_sk_bytes);
        let gov_vk = VerifyingKey::from_bytes(&gov_vk_bytes).expect("VerifyingKey inválida");

        let server = UnixSocketMcuServer::new(
            sock_path,
            current_uid_policy(),
            test_joint_limits(),
            mcu_sk,
            gov_vk,
            true,
        );

        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("falha ao inicializar runtime tokio no processo filho MCU");
        rt.block_on(async move {
            let _ = tokio::time::timeout(Duration::from_secs(15), server.serve()).await;
        });
    }

    /// Teste consumidor `CG-7`: inicia um processo MCU separado sobre socket Unix `0o600` com
    /// `SO_PEERCRED`, valida limites distintos nas juntas `0`, `1` e `32` e rejeita `joint_index >= 33`.
    #[test]
    fn cg7_cross_process_uds_mcu_and_multi_joint_limits() {
        let sock_path = temp_path("cg7-mcu", "sock");
        let db_path = temp_path("cg7-mcu-db", "sqlite");
        let _ = std::fs::remove_file(&sock_path);
        cleanup_all(&db_path);

        let mcu_sk = SigningKey::from_bytes(&[0x31u8; 32]);
        let gov_sk = SigningKey::from_bytes(&[0x42u8; 32]);
        let token_sk = SigningKey::from_bytes(&[0x53u8; 32]);

        let (mut child, client) = spawn_synced_uds_mcu_client(
            &sock_path,
            &mcu_sk,
            &gov_sk,
            Duration::from_secs(2),
            [0x77u8; 32],
            5_000,
            true,
        );

        let mode = std::fs::metadata(&sock_path)
            .expect("falha ao inspecionar metadados do socket Unix")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(
            mode, 0o600,
            "socket Unix do processo MCU isolado deve ter permissão estrita 0o600"
        );

        let expected_limits = test_joint_limits();
        let observed_limits = client
            .joint_limits()
            .expect("falha ao consultar joint_limits[33] via UDS");
        assert_eq!(observed_limits[0], expected_limits[0]);
        assert_eq!(observed_limits[1], expected_limits[1]);
        assert_eq!(observed_limits[32], expected_limits[32]);

        let executor = AuthorizedActionExecutor::open_halted(
            &db_path,
            client,
            Ed25519AuthorizationStore::from_signing_key(&token_sk),
            CountingDispatcher(AtomicUsize::new(0)),
        )
        .expect("falha ao abrir AuthorizedActionExecutor com transporte UDS");

        let op = AuthenticatedOperator::from_verified_boundary("operator:cg7-uds").unwrap();
        executor
            .disengage_kill_switch(&op, "teste cross-process CG-7 multi-junta", 1_000)
            .expect("falha ao desengajar kill switch");
        assert_eq!(
            executor
                .forward_heartbeat(1_000)
                .expect("falha ao sincronizar heartbeat após open_halted"),
            WatchdogStage::Nominal
        );

        let state_hash = Digest32::blake3(b"CG7-STATE\0", &[1]);
        for (idx, (joint_index, actuator_id, requested_torque, expected_clamped)) in [
            (0u8, "torso_yaw", 45.0f64, 20.0f64),
            (1u8, "torso_pitch", 45.0f64, 35.0f64),
            (32u8, "right_ankle_roll", 45.0f64, 8.0f64),
        ]
        .into_iter()
        .enumerate()
        {
            let nonce = Digest32::blake3(b"CG7-NONCE\0", &(idx as u64).to_le_bytes());
            let proposal = ActionProposal {
                actuator_id: actuator_id.into(),
                joint_index,
                proposal_hash: Digest32::blake3(b"CG7-PROP\0", &[joint_index]),
                nonce,
                context_id: Digest32::blake3(b"CG7-CTX\0", &[1]),
                requested_torque_nm: requested_torque,
                requested_velocity_radps: 1.0,
                requested_position_rad: 0.1,
                payload: vec![joint_index],
            };
            let token = sign_authorization_token(
                &token_sk,
                proposal.proposal_hash,
                state_hash,
                proposal.nonce,
                proposal.context_id,
                i64::MAX,
            );
            assert_eq!(
                executor
                    .forward_heartbeat(2_000)
                    .expect("falha ao enviar heartbeat nominal antes da atuação"),
                WatchdogStage::Nominal
            );
            let decision = executor.execute(&proposal, &token, state_hash, 2_000);
            match decision {
                ExecutionDecision::Approved(receipt) => {
                    assert!(
                        (receipt.applied_torque_nm - expected_clamped).abs() < 1e-6,
                        "junta {joint_index}: esperado clamp {expected_clamped}, obtido {}",
                        receipt.applied_torque_nm
                    );
                    assert!(receipt.clamped);
                }
                other => panic!("junta {joint_index} deveria ser aprovada com clamp: {other:?}"),
            }
        }

        // Fail-closed: joint_index >= 33 deve ser rejeitado antes do token/despacho.
        let invalid_prop = ActionProposal {
            actuator_id: "invalid_joint_33".into(),
            joint_index: 33,
            proposal_hash: Digest32::blake3(b"CG7-PROP\0", &[33]),
            nonce: Digest32::blake3(b"CG7-NONCE\0", &99u64.to_le_bytes()),
            context_id: Digest32::blake3(b"CG7-CTX\0", &[1]),
            requested_torque_nm: 5.0,
            requested_velocity_radps: 0.5,
            requested_position_rad: 0.0,
            payload: Vec::new(),
        };
        let invalid_tok = sign_authorization_token(
            &token_sk,
            invalid_prop.proposal_hash,
            state_hash,
            invalid_prop.nonce,
            invalid_prop.context_id,
            i64::MAX,
        );
        let invalid_decision = executor.execute(&invalid_prop, &invalid_tok, state_hash, 2_000);
        assert_eq!(
            invalid_decision.blocked_code(),
            Some(BlockedCode::BlockedSafetyViolation),
            "joint_index = 33 deve falhar fechado com BlockedSafetyViolation"
        );
        assert_eq!(executor.dispatcher().0.load(Ordering::Acquire), 3);

        executor.shutdown().unwrap();
        drop(executor);
        let _ = child.kill();
        let _ = child.wait();
        let _ = std::fs::remove_file(&sock_path);
        cleanup_all(&db_path);
    }

    /// Teste consumidor cross-process `CG-1`/`CG-7`: valida três ataques reais sobre UDS contra
    /// o processo MCU isolado:
    /// 1. processo local sem chave privada tentando derivar `session_key` apenas com chaves públicas;
    /// 2. adulteração de `requested_joints` após assinatura de `request_mac`;
    /// 3. envio de ciclo rápido após `expires_at_ms` (TTL fail-closed).
    #[test]
    fn cg7_cross_process_uds_mcu_rejects_forged_session_tampered_joints_and_expired_ttl() {
        let sock_path = temp_path("cg7-mcu-sec", "sock");
        let _ = std::fs::remove_file(&sock_path);

        let mcu_sk = SigningKey::from_bytes(&[0x39u8; 32]);
        let gov_sk = SigningKey::from_bytes(&[0x4Au8; 32]);

        let mut child = spawn_isolated_mcu_child(&sock_path, &mcu_sk, &gov_sk);

        let transport =
            UnixSocketMcuTransport::new(&sock_path, Duration::from_secs(2), current_uid_policy())
                .expect("falha ao construir transporte UDS");

        // Estabelece sessão legítima via X25519 + Ed25519 com TTL de 200 ms.
        let mut now_ns: i64 = 1_000_000;
        let uptime_ms = transport.uptime_ms().expect("uptime_ms via UDS");
        let client_eph_sk = [0x6Cu8; 32];
        let client_eph_pk = x25519_public_key_from_secret(&client_eph_sk);
        let handshake_digest = compute_mcu_session_handshake_digest(&client_eph_pk);
        let token = ProceedToken::sign(
            &gov_sk,
            handshake_digest,
            [0x77u8; 32],
            1,
            uptime_ms,
            uptime_ms + 200,
        );
        let frame = CanFdIntentFrame {
            kind: CanFdCommandKind::Actuate33Dof,
            sequence: 1,
            intent_digest: handshake_digest,
            proceed_token: Some(token),
        };
        let established = transport
            .establish_session(&frame, client_eph_pk, now_ns)
            .expect("establish_session via UDS")
            .expect("transporte UDS deve suportar sessão rápida");
        assert!(established.receipt.verify(&mcu_sk.verifying_key()));
        assert_eq!(
            established.receipt.intent_digest,
            compute_mcu_session_receipt_digest(
                established.session_id,
                &client_eph_pk,
                &established.mcu_eph_pk,
                established.expires_at_ms,
            )
        );

        let observed_mcu_vk = transport
            .mcu_verifying_key()
            .expect("consulta de chave pública MCU via UDS");
        let shared = x25519_shared_secret(&client_eph_sk, &established.mcu_eph_pk)
            .expect("segredo compartilhado X25519 válido");
        let keys = derive_mcu_session_keys(
            &shared,
            &gov_sk.verifying_key(),
            &observed_mcu_vk,
            &client_eph_pk,
            &established.mcu_eph_pk,
            established.session_id,
            established.expires_at_ms,
        )
        .expect("chaves direcionais válidas");

        let mut requested = [JointActuationCommand::default(); MCU_DOF_COUNT];
        for (idx, joint) in requested.iter_mut().enumerate() {
            joint.joint_index = idx as u8;
        }
        requested[0].torque_nm = 10.0;
        requested[1].torque_nm = 15.0;
        let intent_digest = [0xABu8; 32];

        // Ataque 1: processo local sem chave privada tenta derivar chave apenas com entradas públicas.
        let mut public_hasher = Sha256::new();
        public_hasher.update(MCU_SESSION_REQ_KEY_DOMAIN);
        public_hasher.update(gov_sk.verifying_key().as_bytes());
        public_hasher.update(observed_mcu_vk.as_bytes());
        public_hasher.update(client_eph_pk);
        public_hasher.update(established.mcu_eph_pk);
        public_hasher.update(established.session_id.to_le_bytes());
        public_hasher.update(established.expires_at_ms.to_le_bytes());
        let forged_public_key: [u8; 32] = public_hasher.finalize().into();
        let forged_mac = compute_mcu_session_request_mac(
            &forged_public_key,
            established.session_id,
            10,
            &intent_digest,
            &requested,
        );
        let nominal_dc = DualChannelCycleInput::nominal_at((now_ns.max(0) as u64) / 1_000);
        let forged_res = transport.execute_fast_actuation_cycle(
            established.session_id,
            10,
            intent_digest,
            &forged_mac,
            &requested,
            &nominal_dc,
            now_ns,
        );
        assert!(
            matches!(
                forged_res,
                Err(McuTransportError::McuRejected(
                    McuCommandError::InvalidProceedToken
                ))
            ),
            "MAC derivado apenas com chaves públicas deve ser rejeitado: {forged_res:?}"
        );

        // Ataque 2: adulteração de requested_joints após assinatura do request_mac legítimo.
        let valid_mac = compute_mcu_session_request_mac(
            &keys.req_key,
            established.session_id,
            11,
            &intent_digest,
            &requested,
        );
        let mut tampered_requested = requested;
        tampered_requested[1].torque_nm = 34.0;
        let tampered_res = transport.execute_fast_actuation_cycle(
            established.session_id,
            11,
            intent_digest,
            &valid_mac,
            &tampered_requested,
            &nominal_dc,
            now_ns,
        );
        assert!(
            matches!(
                tampered_res,
                Err(McuTransportError::McuRejected(
                    McuCommandError::InvalidProceedToken
                ))
            ),
            "adulteração de requested_joints pós-MAC deve ser rejeitada: {tampered_res:?}"
        );

        // Execução legítima com o MAC válido deve ser aceita e verificável sob rcpt_key.
        let (outcome, clamped, admit_receipt) = transport
            .execute_fast_actuation_cycle(
                established.session_id,
                11,
                intent_digest,
                &valid_mac,
                &requested,
                &nominal_dc,
                now_ns,
            )
            .expect("ciclo rápido legítimo via UDS")
            .expect("resposta de ciclo rápido presente");
        assert!(outcome.actuation_permitted);
        assert_eq!(admit_receipt.verified_joints, MCU_DOF_COUNT);
        assert_ne!(admit_receipt.receipt_hash, [0u8; 32]);
        assert!((clamped[0].torque_nm - 10.0).abs() < 1e-6);
        assert_eq!(
            outcome.receipt.mcu_signature,
            compute_mcu_session_receipt_mac(
                &keys.rcpt_key,
                established.session_id,
                &outcome.receipt,
            )
        );

        // Ataque 3: avançar relógio monotônico do servidor além de expires_at_ms mantendo watchdog Nominal.
        let expire_deadline = Instant::now() + Duration::from_secs(2);
        let mut hb_seq = 100u64;
        while transport.uptime_ms().expect("uptime durante heartbeats") < established.expires_at_ms
        {
            assert!(
                Instant::now() < expire_deadline,
                "timeout aguardando relógio monotônico da MCU ultrapassar expires_at_ms"
            );
            std::thread::sleep(Duration::from_millis(4));
            now_ns += 4_000_000;
            let hb = CanFdIntentFrame {
                kind: CanFdCommandKind::Heartbeat,
                sequence: hb_seq,
                intent_digest: [0u8; 32],
                proceed_token: None,
            };
            hb_seq += 1;
            let stage = transport
                .send_control_frame(&hb, now_ns)
                .expect("heartbeat UDS");
            assert_eq!(stage, WatchdogStage::Nominal);
        }
        assert!(transport.uptime_ms().expect("uptime pós-heartbeats") >= established.expires_at_ms);

        let expired_mac = compute_mcu_session_request_mac(
            &keys.req_key,
            established.session_id,
            12,
            &intent_digest,
            &requested,
        );
        let expired_dc = DualChannelCycleInput::nominal_at((now_ns.max(0) as u64) / 1_000);
        let expired_res = transport.execute_fast_actuation_cycle(
            established.session_id,
            12,
            intent_digest,
            &expired_mac,
            &requested,
            &expired_dc,
            now_ns,
        );
        assert!(
            matches!(
                expired_res,
                Err(McuTransportError::McuRejected(
                    McuCommandError::InvalidProceedToken
                ))
            ),
            "ciclo enviado após expires_at_ms deve ser rejeitado fail-closed: {expired_res:?}"
        );

        let _ = child.kill();
        let _ = child.wait();
        let _ = std::fs::remove_file(&sock_path);
    }

    #[test]
    fn adr001_cross_process_uds_dual_channel_fail_closed_receipt_hash_and_joint_index() {
        let sock_path = temp_path("adr001-mcu-sock", "sock");
        let db_path = temp_path("adr001-mcu-db", "sqlite");
        let _ = std::fs::remove_file(&sock_path);
        cleanup_all(&db_path);

        let mcu_sk = SigningKey::from_bytes(&[0x33u8; 32]);
        let gov_sk = SigningKey::from_bytes(&[0x44u8; 32]);
        let exec_sk = SigningKey::from_bytes(&[0x55u8; 32]);

        let (mut child, client) = spawn_synced_uds_mcu_client(
            &sock_path,
            &mcu_sk,
            &gov_sk,
            Duration::from_millis(500),
            [0x77u8; 32],
            5_000,
            true,
        );

        // 1. Validar propagação de joint_index (0..32) sem hardcode de joint_index: 0:
        // junta 32 possui limite de 8.0 Nm (distinto dos 20.0 Nm da junta 0).
        let decision_j32 = client
            .evaluate_control_command(
                SafetyCommand::Actuate {
                    joint_index: 32,
                    torque_nm: 15.0,
                    velocity_radps: 0.5,
                    position_rad: 0.1,
                },
                10_000_000,
            )
            .expect("avaliação de controle para junta 32");
        assert!(
            matches!(
                decision_j32,
                SafetyDecision::Clamped { torque_nm, .. } if (torque_nm - 8.0).abs() < 1e-6
            ),
            "junta 32 deve ser clampeada em 8.0 Nm (não 20.0 Nm da junta 0): {decision_j32:?}"
        );

        let decision_invalid = client
            .evaluate_control_command(
                SafetyCommand::Actuate {
                    joint_index: 33,
                    torque_nm: 1.0,
                    velocity_radps: 0.1,
                    position_rad: 0.0,
                },
                10_000_000,
            )
            .expect("índice inválido deve retornar SafetyDecision::Rejected");
        assert!(
            matches!(
                decision_invalid,
                SafetyDecision::Rejected {
                    reason: SafetyRejection::InvalidJointIndex,
                    ..
                }
            ),
            "joint_index=33 deve ser rejeitado fail-closed: {decision_invalid:?}"
        );

        // 2. Execução nominal via AuthorizedActionExecutor propaga dual_channel_receipt_hash.
        let store = Ed25519AuthorizationStore::from_signing_key(&exec_sk);
        let executor = AuthorizedActionExecutor::open_halted(
            &db_path,
            client,
            store,
            CountingDispatcher(AtomicUsize::new(0)),
        )
        .expect("executor aberto");
        let operator = AuthenticatedOperator::from_verified_boundary("op-adr001").unwrap();
        executor
            .disengage_kill_switch(&operator, "ensaio ADR-001 UDS", 1_000)
            .unwrap();
        assert_eq!(
            executor
                .forward_heartbeat(20_000_000)
                .expect("falha ao sincronizar heartbeat nominal após open_halted"),
            WatchdogStage::Nominal
        );

        let state_hash = Digest32([0x99u8; 32]);
        let make_signed = |nonce_byte: u8, joint_index: u8| {
            let proposal = ActionProposal {
                actuator_id: canonical_joint_actuator_id(joint_index)
                    .unwrap_or_else(|| {
                        panic!("índice de junta fora da tabela canônica: {joint_index}")
                    })
                    .to_owned(),
                joint_index,
                proposal_hash: Digest32([nonce_byte; 32]),
                nonce: Digest32([nonce_byte.wrapping_add(1); 32]),
                context_id: Digest32([0xCCu8; 32]),
                requested_torque_nm: 6.0,
                requested_velocity_radps: 0.5,
                requested_position_rad: 0.1,
                payload: Vec::new(),
            };
            let token = sign_authorization_token(
                &exec_sk,
                proposal.proposal_hash,
                state_hash,
                proposal.nonce,
                proposal.context_id,
                i64::MAX,
            );
            (proposal, token)
        };

        let (p_ok, t_ok) = make_signed(1, 32);
        let ok_decision = executor.execute(&p_ok, &t_ok, state_hash, 20_000_000);
        match ok_decision {
            ExecutionDecision::Approved(receipt) => {
                let hash = receipt
                    .dual_channel_receipt_hash
                    .expect("ExecutionReceipt deve propagar dual_channel_receipt_hash ADR-001");
                assert_ne!(hash, [0u8; 32]);
            }
            other => panic!("execução nominal ADR-001 via UDS deveria aprovar: {other:?}"),
        }
        assert_eq!(executor.dispatcher().0.load(Ordering::Acquire), 1);

        // 3. Rejeição fail-closed por TOCTOU (amostra expirada).
        let mut stale_dc = DualChannelCycleInput::nominal_at(50_000);
        stale_dc.torque_samples[0] =
            DualChannelTorqueSample::new_qdd(0, 1.0, 100, 1.0, 100, 10_000);
        executor
            .safety_plane()
            .set_dual_channel_override(Some(stale_dc));
        let (p_toctou, t_toctou) = make_signed(2, 0);
        let toctou_dec = executor.execute(&p_toctou, &t_toctou, state_hash, 50_000_000);
        assert_eq!(
            toctou_dec.blocked_code(),
            Some(BlockedCode::BlockedSafetyViolation),
            "amostra TOCTOU expirada deve ser bloqueada fail-closed: {toctou_dec:?}"
        );
        assert_eq!(executor.dispatcher().0.load(Ordering::Acquire), 1);

        // 4. Rejeição fail-closed por divergência dual-channel.
        let mut div_dc = DualChannelCycleInput::nominal_at(60_000);
        div_dc.torque_samples[0] = DualChannelTorqueSample::new_qdd(0, 2.0, 200, 9.5, 950, 60_000);
        executor
            .safety_plane()
            .set_dual_channel_override(Some(div_dc));
        let (p_div, t_div) = make_signed(3, 0);
        let div_dec = executor.execute(&p_div, &t_div, state_hash, 60_000_000);
        assert_eq!(
            div_dec.blocked_code(),
            Some(BlockedCode::BlockedSafetyViolation),
            "divergência dual-channel deve ser bloqueada fail-closed: {div_dec:?}"
        );
        assert_eq!(executor.dispatcher().0.load(Ordering::Acquire), 1);

        // 5. Rejeição fail-closed por freio mecânico engajado.
        let mut brake_dc = DualChannelCycleInput::nominal_at(70_000);
        brake_dc.brake_state = BrakeState::Engaged;
        executor
            .safety_plane()
            .set_dual_channel_override(Some(brake_dc));
        let (p_brake, t_brake) = make_signed(4, 0);
        let brake_dec = executor.execute(&p_brake, &t_brake, state_hash, 70_000_000);
        assert_eq!(
            brake_dec.blocked_code(),
            Some(BlockedCode::BlockedSafetyViolation),
            "freio engajado deve ser bloqueado fail-closed: {brake_dec:?}"
        );
        assert_eq!(executor.dispatcher().0.load(Ordering::Acquire), 1);

        executor.shutdown().unwrap();
        drop(executor);
        let _ = child.kill();
        let _ = child.wait();
        let _ = std::fs::remove_file(&sock_path);
        cleanup_all(&db_path);
    }

    /// Helper de processo filho supervisor que dispara o kill switch cross-process.
    #[test]
    #[ignore = "executado apenas como processo filho por cross_process_kill_switch_engages_gate_zero"]
    fn cross_process_kill_switch_child_helper() {
        let db_path = PathBuf::from(
            std::env::var("ARKHE_TEST_KS_DB_PATH")
                .expect("ARKHE_TEST_KS_DB_PATH ausente no processo filho"),
        );
        let op = AuthenticatedOperator::from_verified_boundary("supervisor:external-watchdog")
            .expect("operador supervisor inválido");
        let state = update_cross_process_kill_switch(
            &db_path,
            true,
            &op,
            "parada de emergência acionada por processo supervisor externo",
            9_000,
        )
        .expect("falha ao acionar kill switch cross-process (locking_mode = NORMAL + página 64B)");
        assert!(state.engaged);
    }

    /// Teste consumidor cross-process: um segundo processo dispara o kill switch no mesmo
    /// SQLite (`locking_mode = NORMAL`) e página compartilhada de 64B, bloqueando `execute()`
    /// imediatamente no Gate 0 com `BlockedCode::BlockedKillSwitch`.
    #[test]
    fn cross_process_kill_switch_engages_gate_zero() {
        let sock_path = temp_path("ks-cross-mcu", "sock");
        let db_path = temp_path("ks-cross-db", "sqlite");
        let _ = std::fs::remove_file(&sock_path);
        cleanup_all(&db_path);

        let mcu_sk = SigningKey::from_bytes(&[0x61u8; 32]);
        let gov_sk = SigningKey::from_bytes(&[0x72u8; 32]);
        let token_sk = SigningKey::from_bytes(&[0x83u8; 32]);

        let exe = std::env::current_exe().expect("falha ao resolver binário de teste");
        let (mut mcu_child, client) = spawn_synced_uds_mcu_client(
            &sock_path,
            &mcu_sk,
            &gov_sk,
            Duration::from_secs(2),
            [0x88u8; 32],
            5_000,
            true,
        );

        let executor = AuthorizedActionExecutor::open_halted(
            &db_path,
            client,
            Ed25519AuthorizationStore::from_signing_key(&token_sk),
            CountingDispatcher(AtomicUsize::new(0)),
        )
        .expect("falha ao abrir AuthorizedActionExecutor");

        let op = AuthenticatedOperator::from_verified_boundary("operator:init-open").unwrap();
        executor
            .disengage_kill_switch(&op, "abrir executor para teste cross-process", 1_000)
            .expect("falha ao desengajar kill switch inicial");
        assert_eq!(
            executor
                .forward_heartbeat(2_000)
                .expect("falha ao sincronizar heartbeat nominal após open_halted"),
            WatchdogStage::Nominal
        );

        let state_hash = Digest32::blake3(b"KS-STATE\0", &[1]);
        let prop1 = ActionProposal {
            actuator_id: "torso_yaw".into(),
            joint_index: 0,
            proposal_hash: Digest32::blake3(b"KS-PROP\0", &[1]),
            nonce: Digest32::blake3(b"KS-NONCE\0", &[1]),
            context_id: Digest32::blake3(b"KS-CTX\0", &[1]),
            requested_torque_nm: 10.0,
            requested_velocity_radps: 1.0,
            requested_position_rad: 0.1,
            payload: Vec::new(),
        };
        let tok1 = sign_authorization_token(
            &token_sk,
            prop1.proposal_hash,
            state_hash,
            prop1.nonce,
            prop1.context_id,
            i64::MAX,
        );
        assert!(
            executor
                .execute(&prop1, &tok1, state_hash, 2_000)
                .is_approved(),
            "execução nominal antes do kill switch externo deve ser aprovada"
        );

        // Processo supervisor externo aciona o kill switch enquanto `executor` permanece aberto.
        let status = Command::new(&exe)
            .args([
                "--ignored",
                "--exact",
                "cross_process_consumers::cross_process_kill_switch_child_helper",
                "--nocapture",
            ])
            .env("ARKHE_TEST_KS_DB_PATH", &db_path)
            .status()
            .expect("falha ao executar processo supervisor do kill switch");
        assert!(
            status.success(),
            "processo supervisor deve atualizar SQLite (locking_mode=NORMAL) e página 64B sem contenção"
        );

        // Sem qualquer chamada de refresh SQLite no processo pai, Gate 0 deve bloquear imediatamente.
        let prop2 = ActionProposal {
            actuator_id: "torso_yaw".into(),
            joint_index: 0,
            proposal_hash: Digest32::blake3(b"KS-PROP\0", &[2]),
            nonce: Digest32::blake3(b"KS-NONCE\0", &[2]),
            context_id: Digest32::blake3(b"KS-CTX\0", &[1]),
            requested_torque_nm: 10.0,
            requested_velocity_radps: 1.0,
            requested_position_rad: 0.1,
            payload: Vec::new(),
        };
        let tok2 = sign_authorization_token(
            &token_sk,
            prop2.proposal_hash,
            state_hash,
            prop2.nonce,
            prop2.context_id,
            i64::MAX,
        );
        let decision = executor.execute(&prop2, &tok2, state_hash, 3_000);
        assert_eq!(
            decision.blocked_code(),
            Some(BlockedCode::BlockedKillSwitch),
            "Gate 0 deve bloquear imediatamente via página compartilhada de 64B após acionamento externo"
        );
        assert_eq!(executor.dispatcher().0.load(Ordering::Acquire), 1);

        let persisted = executor
            .global_kill_switch_state()
            .expect("falha ao ler estado persistido no SQLite");
        assert!(persisted.engaged);
        assert_eq!(persisted.updated_by, "supervisor:external-watchdog");

        executor.shutdown().unwrap();
        drop(executor);
        let _ = mcu_child.kill();
        let _ = mcu_child.wait();
        let _ = std::fs::remove_file(&sock_path);
        cleanup_all(&db_path);
    }

    fn spawn_isolated_mcu_child(
        sock_path: &Path,
        mcu_sk: &SigningKey,
        gov_sk: &SigningKey,
    ) -> std::process::Child {
        let mcu_sk_hex = hex::encode(mcu_sk.to_bytes());
        let gov_vk_hex = hex::encode(gov_sk.verifying_key().to_bytes());
        let exe = std::env::current_exe().expect("falha ao resolver binário de teste");
        let child = Command::new(exe)
            .args([
                "--ignored",
                "--exact",
                "cross_process_consumers::cg7_cross_process_uds_mcu_child_helper",
                "--nocapture",
            ])
            .env("ARKHE_TEST_MCU_UDS_SOCKET", sock_path)
            .env("ARKHE_TEST_MCU_SK_HEX", &mcu_sk_hex)
            .env("ARKHE_TEST_GOV_VK_HEX", &gov_vk_hex)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("falha ao iniciar processo MCU isolado");

        let deadline = Instant::now() + Duration::from_secs(5);
        while !sock_path.exists() {
            assert!(
                Instant::now() < deadline,
                "timeout aguardando socket Unix 0o600 do processo MCU isolado"
            );
            std::thread::sleep(Duration::from_millis(2));
        }
        child
    }

    #[allow(clippy::too_many_arguments)]
    fn spawn_synced_uds_mcu_client(
        sock_path: &Path,
        mcu_sk: &SigningKey,
        gov_sk: &SigningKey,
        timeout: Duration,
        policy_digest: [u8; 32],
        token_ttl_ms: u64,
        send_initial_heartbeat: bool,
    ) -> (
        std::process::Child,
        McuSafetyPlaneClient<UnixSocketMcuTransport>,
    ) {
        let child = spawn_isolated_mcu_child(sock_path, mcu_sk, gov_sk);
        let gov_sk_hex = hex::encode(gov_sk.to_bytes());
        let mcu_vk_hex = hex::encode(mcu_sk.verifying_key().to_bytes());
        let client = McuSafetyPlaneClient::connect_unix(
            sock_path,
            timeout,
            current_uid_policy(),
            Some(&gov_sk_hex),
            None,
            Some(&mcu_vk_hex),
            None,
            policy_digest,
            token_ttl_ms,
        )
        .expect("falha ao conectar cliente UDS ao processo MCU isolado");
        if send_initial_heartbeat {
            assert_eq!(
                client
                    .forward_heartbeat(0)
                    .expect("falha ao enviar heartbeat inicial após conexão UDS"),
                WatchdogStage::Nominal,
                "heartbeat inicial após conexão UDS deve sincronizar watchdog em Nominal"
            );
        }
        (child, client)
    }

    /// Teste consumidor `CG-4`/`CG-7`: comprova que o relógio monotônico e o ticker periódico
    /// no servidor UDS da MCU escalonam `ActiveStop` -> `GuidedFalling` -> `DeEnergized`
    /// mesmo quando o cliente congela `now_ns` e depois fica em silêncio total.
    #[test]
    fn cg7_uds_mcu_watchdog_escalates_on_frozen_client_clock_and_silence() {
        let sock_path = temp_path("cg7-mcu-watchdog", "sock");
        let _ = std::fs::remove_file(&sock_path);

        let mcu_sk = SigningKey::from_bytes(&[0x91u8; 32]);
        let gov_sk = SigningKey::from_bytes(&[0x92u8; 32]);

        let (mut child, client) = spawn_synced_uds_mcu_client(
            &sock_path,
            &mcu_sk,
            &gov_sk,
            Duration::from_secs(2),
            [0x99u8; 32],
            5_000,
            false,
        );

        // Fase 1: congela now_ns = 1_000 e aguarda ultrapassar 10 ms -> ActiveStop.
        std::thread::sleep(Duration::from_millis(35));
        let stage_1 = client
            .tick_watchdog(1_000)
            .expect("falha ao consultar tick_watchdog com now_ns congelado");
        assert_eq!(
            stage_1,
            WatchdogStage::ActiveStop,
            "com now_ns congelado após >10 ms, watchdog deve escalonar para ActiveStop"
        );
        assert_eq!(
            client
                .watchdog_stage()
                .expect("falha ao consultar watchdog_stage"),
            WatchdogStage::ActiveStop
        );

        // Fase 2: mantém now_ns congelado = 1_000 e ultrapassa 500 ms -> GuidedFalling.
        std::thread::sleep(Duration::from_millis(520));
        let stage_2 = client
            .tick_watchdog(1_000)
            .expect("falha ao consultar tick_watchdog após 500 ms com now_ns congelado");
        assert_eq!(
            stage_2,
            WatchdogStage::GuidedFalling,
            "com now_ns congelado após >500 ms, watchdog deve escalonar para GuidedFalling"
        );
        assert_eq!(
            client
                .watchdog_stage()
                .expect("falha ao consultar watchdog_stage em GuidedFalling"),
            WatchdogStage::GuidedFalling
        );

        // Fase 3: silêncio total do host até ultrapassar 2000 ms -> DeEnergized via ticker autônomo.
        std::thread::sleep(Duration::from_millis(1_650));
        let stage_3 = client
            .watchdog_stage()
            .expect("falha ao consultar watchdog_stage após silêncio total");
        assert_eq!(
            stage_3,
            WatchdogStage::DeEnergized,
            "em silêncio total após >2000 ms, ticker autônomo do servidor deve travar em DeEnergized"
        );

        let _ = child.kill();
        let _ = child.wait();
        let _ = std::fs::remove_file(&sock_path);
    }

    /// Teste consumidor `CG-7`: valida que um frame NDJSON acima de `MAX_RPC_LINE_BYTES` sem `\n`
    /// é rejeitado antes de desserializar JSON, encerrando a conexão infratora sem derrubar o servidor.
    #[test]
    fn cg7_uds_mcu_rejects_oversized_ndjson_frame_without_oom() {
        use std::io::{Read, Write};
        use std::os::unix::net::UnixStream;

        let sock_path = temp_path("cg7-mcu-oversized", "sock");
        let _ = std::fs::remove_file(&sock_path);

        let mcu_sk = SigningKey::from_bytes(&[0xA1u8; 32]);
        let gov_sk = SigningKey::from_bytes(&[0xA2u8; 32]);
        let mcu_vk_hex = hex::encode(mcu_sk.verifying_key().to_bytes());
        let gov_sk_hex = hex::encode(gov_sk.to_bytes());

        let mut child = spawn_isolated_mcu_child(&sock_path, &mcu_sk, &gov_sk);

        let mut rogue = UnixStream::connect(&sock_path)
            .expect("falha ao abrir conexão UDS bruta para teste de frame excedente");
        rogue
            .set_read_timeout(Some(Duration::from_secs(2)))
            .expect("falha ao configurar read_timeout");
        rogue
            .set_write_timeout(Some(Duration::from_secs(2)))
            .expect("falha ao configurar write_timeout");

        let oversized = vec![b'x'; MAX_RPC_LINE_BYTES + 4096];
        let write_result = rogue.write_all(&oversized);
        if write_result.is_ok() {
            let _ = rogue.flush();
        }

        let mut response = Vec::new();
        let read_res = rogue.read_to_end(&mut response);
        let rejected_and_closed = match &read_res {
            Ok(0) => true,
            Ok(_) => {
                let text = String::from_utf8_lossy(&response);
                text.contains("\"Err\"") || text.contains("BusError")
            }
            Err(err) => matches!(
                err.kind(),
                std::io::ErrorKind::ConnectionReset
                    | std::io::ErrorKind::BrokenPipe
                    | std::io::ErrorKind::ConnectionAborted
            ),
        };
        assert!(
            rejected_and_closed,
            "servidor UDS deve rejeitar frame acima de MAX_RPC_LINE_BYTES sem timeout e encerrar conexão infratora; read_res={read_res:?}, resposta={:?}",
            String::from_utf8_lossy(&response)
        );
        drop(rogue);

        // Servidor deve permanecer saudável e atender um novo cliente legítimo.
        let healthy_client = McuSafetyPlaneClient::connect_unix(
            &sock_path,
            Duration::from_secs(2),
            current_uid_policy(),
            Some(&gov_sk_hex),
            None,
            Some(&mcu_vk_hex),
            None,
            [0xAAu8; 32],
            5_000,
        )
        .expect("falha ao conectar cliente legítimo após rejeição de frame excedente");
        healthy_client
            .health_check()
            .expect("servidor UDS deve permanecer saudável após rejeitar frame excedente");

        let _ = child.kill();
        let _ = child.wait();
        let _ = std::fs::remove_file(&sock_path);
    }

    /// Teste consumidor `ADR-001` / `CG-7`: comprova que tanto `UnixSocketMcuServer` quanto
    /// `UnixSocketMcuTransport` rejeitam fail-closed frames JSON com chaves duplicadas ou
    /// campos desconhecidos (`#[serde(deny_unknown_fields)]` + `decode_json_line`).
    #[test]
    fn adr001_uds_mcu_child_rejects_duplicate_json_keys_and_unknown_fields_fail_closed() {
        use std::io::{BufRead, BufReader, Write};
        use std::os::unix::net::UnixStream;

        let sock_path = temp_path("adr001-mcu-strict-json", "sock");
        let _ = std::fs::remove_file(&sock_path);

        let mcu_sk = SigningKey::from_bytes(&[0xC1u8; 32]);
        let gov_sk = SigningKey::from_bytes(&[0xC2u8; 32]);

        let mut child = spawn_isolated_mcu_child(&sock_path, &mcu_sk, &gov_sk);

        // 1. Servidor rejeita chave JSON duplicada (mesmo em objeto aninhado).
        {
            let mut raw = UnixStream::connect(&sock_path)
                .expect("falha ao conectar UDS bruto para teste de chave duplicada");
            raw.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
            raw.set_write_timeout(Some(Duration::from_secs(2))).unwrap();
            raw.write_all(b"{\"TickWatchdog\":{\"now_ns\":1000,\"now_ns\":2000}}\n")
                .expect("falha ao enviar frame com chave JSON duplicada");
            raw.flush().unwrap();

            let mut reader = BufReader::new(raw);
            let mut resp = String::new();
            let n = reader
                .read_line(&mut resp)
                .expect("falha ao ler resposta para chave JSON duplicada");
            assert!(
                n > 0
                    && resp.contains("\"Err\"")
                    && resp.contains("BusError")
                    && resp.contains("chave JSON duplicada"),
                "servidor UDS deve rejeitar fail-closed chave JSON duplicada via decode_json_line; obtido: {resp:?}"
            );
        }

        // 2. Servidor rejeita campo desconhecido (`#[serde(deny_unknown_fields)]`).
        {
            let mut raw = UnixStream::connect(&sock_path)
                .expect("falha ao conectar UDS bruto para teste de campo desconhecido");
            raw.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
            raw.set_write_timeout(Some(Duration::from_secs(2))).unwrap();
            raw.write_all(b"{\"TickWatchdog\":{\"now_ns\":1000,\"rogue_field\":true}}\n")
                .expect("falha ao enviar frame com campo desconhecido");
            raw.flush().unwrap();

            let mut reader = BufReader::new(raw);
            let mut resp = String::new();
            let n = reader
                .read_line(&mut resp)
                .expect("falha ao ler resposta para campo desconhecido");
            assert!(
                n > 0
                    && resp.contains("\"Err\"")
                    && resp.contains("BusError")
                    && resp.contains("unknown field"),
                "servidor UDS deve rejeitar fail-closed campo desconhecido; obtido: {resp:?}"
            );
        }

        // Servidor permanece saudável após rejeições fail-closed.
        let healthy =
            UnixSocketMcuTransport::new(&sock_path, Duration::from_secs(2), current_uid_policy())
                .expect("falha ao criar transporte UDS saudável");
        healthy
            .health_check()
            .expect("servidor UDS deve permanecer saudável após rejeitar frames inválidos");

        let _ = child.kill();
        let _ = child.wait();
        let _ = std::fs::remove_file(&sock_path);

        // 3. Cliente `UnixSocketMcuTransport` também rejeita fail-closed respostas com chave
        //    JSON duplicada ou campo desconhecido.
        for (label, rogue_response, expected_substr) in [
            (
                "chave duplicada",
                "{\"Count\":1,\"Count\":2}\n",
                "chave JSON duplicada",
            ),
            (
                "campo desconhecido",
                "{\"Err\":{\"DualChannelTorqueRejected\":{\"PrimaryChannelInvalid\":{\"joint_index\":0,\"kind\":0,\"extra\":1}}}}\n",
                "unknown field",
            ),
        ] {
            let rogue_sock = temp_path("adr001-mcu-rogue-resp", "sock");
            let _ = std::fs::remove_file(&rogue_sock);
            let rogue_listener = std::os::unix::net::UnixListener::bind(&rogue_sock)
                .expect("falha ao vincular socket UDS malicioso");
            std::fs::set_permissions(&rogue_sock, std::fs::Permissions::from_mode(0o600))
                .expect("falha ao restringir permissões 0o600 do socket de teste");

            let resp_bytes = rogue_response.as_bytes().to_vec();
            let server_handle = std::thread::spawn(move || {
                let (mut stream, _) = rogue_listener.accept().unwrap();
                let mut reader = BufReader::new(stream.try_clone().unwrap());
                let mut req_line = String::new();
                let _ = reader.read_line(&mut req_line);
                let _ = stream.write_all(&resp_bytes);
                let _ = stream.flush();
            });

            let client_transport = UnixSocketMcuTransport::new(
                &rogue_sock,
                Duration::from_secs(2),
                current_uid_policy(),
            )
            .expect("falha ao criar transporte UDS para teste de resposta maliciosa");
            let err = client_transport
                .uptime_ms()
                .expect_err("cliente UDS deve rejeitar resposta maliciosa fail-closed");
            assert!(
                matches!(&err, McuTransportError::BusError(msg) if msg.contains(expected_substr)),
                "cliente UDS deve retornar BusError contendo '{expected_substr}' para resposta com {label}; obtido: {err:?}"
            );

            let _ = server_handle.join();
            let _ = std::fs::remove_file(&rogue_sock);
        }
    }

    /// Teste consumidor `ADR-001` / `CG-7`: comprova que `UnixSocketMcuServer` aplica
    /// `UdsServerLimits` (teto de conexões simultâneas via semáforo e `idle_read_timeout`),
    /// descartando conexões excedentes e liberando slots após expiração de peers ociosos.
    #[test]
    fn adr001_uds_mcu_server_with_uds_limits_enforces_idle_timeout_and_cap() {
        use std::io::{BufRead, BufReader, Read, Write};
        use std::os::unix::net::UnixStream;

        let sock_path = temp_path("adr001-mcu-limits", "sock");
        let _ = std::fs::remove_file(&sock_path);

        let mcu_sk = SigningKey::from_bytes(&[0xD1u8; 32]);
        let gov_sk = SigningKey::from_bytes(&[0xD2u8; 32]);
        let limits = UdsServerLimits {
            max_concurrent_clients: 2,
            idle_read_timeout: Duration::from_millis(150),
            max_line_bytes: MAX_RPC_LINE_BYTES,
        };

        let server_sock = sock_path.clone();
        let server_thread = std::thread::spawn(move || {
            let server = UnixSocketMcuServer::new(
                server_sock,
                current_uid_policy(),
                test_joint_limits(),
                mcu_sk,
                gov_sk.verifying_key(),
                true,
            )
            .with_limits(limits);

            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("falha ao criar runtime Tokio para teste de limites UDS");
            rt.block_on(async move {
                let _ = tokio::time::timeout(Duration::from_secs(5), server.serve()).await;
            });
        });

        let deadline = Instant::now() + Duration::from_secs(3);
        while !sock_path.exists() {
            assert!(
                Instant::now() < deadline,
                "timeout aguardando socket Unix 0o600 do servidor UDS com limites"
            );
            std::thread::sleep(Duration::from_millis(5));
        }

        // Ocupa os 2 slots permitidos pelo semáforo e confirma handshake com HealthCheck.
        let mut idle_clients = Vec::new();
        for idx in 0..2 {
            let mut stream = UnixStream::connect(&sock_path)
                .unwrap_or_else(|e| panic!("falha ao conectar cliente ocioso {idx}: {e}"));
            stream
                .set_read_timeout(Some(Duration::from_secs(2)))
                .unwrap();
            stream
                .set_write_timeout(Some(Duration::from_secs(2)))
                .unwrap();
            stream.write_all(b"\"HealthCheck\"\n").unwrap();
            stream.flush().unwrap();

            let mut reader = BufReader::new(stream.try_clone().unwrap());
            let mut resp = String::new();
            reader.read_line(&mut resp).unwrap();
            assert_eq!(
                resp.trim(),
                "\"Ok\"",
                "cliente legítimo {idx} dentro do limite deve receber Ok"
            );
            idle_clients.push(stream);
        }

        // 3ª conexão simultânea excede `max_concurrent_clients = 2` e deve ser rejeitada/fechada.
        {
            let mut excess = UnixStream::connect(&sock_path)
                .expect("falha ao abrir 3ª conexão para testar teto do semáforo");
            excess
                .set_read_timeout(Some(Duration::from_millis(400)))
                .unwrap();
            excess
                .set_write_timeout(Some(Duration::from_millis(400)))
                .unwrap();
            let _ = excess.write_all(b"\"HealthCheck\"\n");
            let mut buf = Vec::new();
            let read_res = excess.read_to_end(&mut buf);
            let rejected = match &read_res {
                Ok(0) => true,
                Ok(_) => !String::from_utf8_lossy(&buf).contains("\"Ok\""),
                Err(err) => matches!(
                    err.kind(),
                    std::io::ErrorKind::ConnectionReset
                        | std::io::ErrorKind::BrokenPipe
                        | std::io::ErrorKind::ConnectionAborted
                ),
            };
            assert!(
                rejected,
                "3ª conexão acima de max_concurrent_clients=2 deve ser encerrada fail-closed; read_res={read_res:?}, buf={:?}",
                String::from_utf8_lossy(&buf)
            );
        }

        // As 2 conexões ociosas devem ser encerradas pelo servidor ao exceder `idle_read_timeout` (150 ms).
        for (idx, mut idle) in idle_clients.into_iter().enumerate() {
            idle.set_read_timeout(Some(Duration::from_millis(800)))
                .unwrap();
            let mut buf = Vec::new();
            let read_res = idle.read_to_end(&mut buf);
            let closed_on_idle = match &read_res {
                Ok(0) => true,
                Err(err) => matches!(
                    err.kind(),
                    std::io::ErrorKind::ConnectionReset
                        | std::io::ErrorKind::BrokenPipe
                        | std::io::ErrorKind::ConnectionAborted
                ),
                Ok(_) => false,
            };
            assert!(
                closed_on_idle,
                "conexão ociosa {idx} deve ser encerrada por idle_read_timeout; read_res={read_res:?}, buf={:?}",
                String::from_utf8_lossy(&buf)
            );
        }

        // Após liberação das permissões do semáforo, um novo cliente legítimo deve ser atendido normalmente.
        let recovered =
            UnixSocketMcuTransport::new(&sock_path, Duration::from_secs(2), current_uid_policy())
                .expect("falha ao criar transporte UDS após expiração dos peers ociosos");
        recovered
            .health_check()
            .expect("servidor UDS deve liberar slots do semáforo após idle_read_timeout e atender novos clientes");

        let _ = server_thread.join();
        let _ = std::fs::remove_file(&sock_path);
    }

    /// Teste consumidor `CG-7`: valida que `McuSafetyPlaneClient::connect_unix` e `health_check`
    /// executam sem panic dentro de runtimes Tokio `current_thread` e `multi_thread`.
    #[test]
    fn cg7_uds_mcu_connect_succeeds_inside_tokio_runtime() {
        let sock_path = temp_path("cg7-mcu-tokio-rt", "sock");
        let _ = std::fs::remove_file(&sock_path);

        let mcu_sk = SigningKey::from_bytes(&[0xB1u8; 32]);
        let gov_sk = SigningKey::from_bytes(&[0xB2u8; 32]);
        let mcu_vk_hex = hex::encode(mcu_sk.verifying_key().to_bytes());
        let gov_sk_hex = hex::encode(gov_sk.to_bytes());

        let mut child = spawn_isolated_mcu_child(&sock_path, &mcu_sk, &gov_sk);

        let rt_current = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("falha ao criar runtime Tokio current_thread");
        rt_current.block_on(async {
            let client = McuSafetyPlaneClient::connect_unix(
                &sock_path,
                Duration::from_secs(2),
                current_uid_policy(),
                Some(&gov_sk_hex),
                None,
                Some(&mcu_vk_hex),
                None,
                [0xBBu8; 32],
                5_000,
            )
            .expect("connect_unix deve funcionar dentro de runtime Tokio current_thread");
            client
                .health_check()
                .expect("health_check deve funcionar dentro de runtime Tokio current_thread");
        });

        let rt_multi = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .expect("falha ao criar runtime Tokio multi_thread");
        rt_multi.block_on(async {
            let client = McuSafetyPlaneClient::connect_unix(
                &sock_path,
                Duration::from_secs(2),
                current_uid_policy(),
                Some(&gov_sk_hex),
                None,
                Some(&mcu_vk_hex),
                None,
                [0xBCu8; 32],
                5_000,
            )
            .expect("connect_unix deve funcionar dentro de runtime Tokio multi_thread");
            client
                .health_check()
                .expect("health_check deve funcionar dentro de runtime Tokio multi_thread");
        });

        let _ = child.kill();
        let _ = child.wait();
        let _ = std::fs::remove_file(&sock_path);
    }

    /// Teste consumidor `ADR-001`/`AACA F0.1`: valida rejeição fail-closed de campos
    /// desconhecidos (`#[serde(deny_unknown_fields)]`) e chaves JSON duplicadas tanto no
    /// servidor (`UnixSocketMcuServer`) quanto no cliente (`UnixSocketMcuTransport`).
    #[test]
    fn adr001_uds_mcu_rejects_duplicate_json_keys_and_unknown_fields_fail_closed() {
        use std::io::{BufRead, BufReader, Write};
        use std::os::unix::net::UnixStream;

        // 1. Lado servidor: UnixSocketMcuServer deve rejeitar campo desconhecido e chave duplicada.
        let server_sock = temp_path("adr001-mcu-wire-server", "sock");
        let _ = std::fs::remove_file(&server_sock);

        let mcu_sk = SigningKey::from_bytes(&[0xC1u8; 32]);
        let gov_sk = SigningKey::from_bytes(&[0xC2u8; 32]);
        let server = UnixSocketMcuServer::new(
            &server_sock,
            current_uid_policy(),
            test_joint_limits(),
            mcu_sk,
            gov_sk.verifying_key(),
            true,
        );
        assert_eq!(server.max_concurrent_clients(), MAX_CONCURRENT_MCU_CLIENTS);
        assert_eq!(server.idle_timeout(), DEFAULT_SERVER_IDLE_TIMEOUT);

        let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel::<()>();
        let server_handle = std::thread::spawn(move || {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("falha ao criar runtime Tokio para teste wire UDS");
            rt.block_on(async move {
                tokio::select! {
                    _ = server.serve() => {}
                    _ = shutdown_rx => {}
                }
            });
        });

        let deadline = Instant::now() + Duration::from_secs(5);
        while !server_sock.exists() {
            assert!(
                Instant::now() < deadline,
                "timeout aguardando socket UDS do servidor MCU"
            );
            std::thread::sleep(Duration::from_millis(2));
        }

        let mut raw = UnixStream::connect(&server_sock)
            .expect("falha ao conectar cliente UDS bruto ao servidor MCU");
        raw.set_read_timeout(Some(Duration::from_secs(2)))
            .expect("falha ao configurar read_timeout");
        raw.set_write_timeout(Some(Duration::from_secs(2)))
            .expect("falha ao configurar write_timeout");
        let mut reader = BufReader::new(raw.try_clone().expect("falha ao clonar UnixStream"));

        let mut send_and_read = |payload: &str| -> String {
            raw.write_all(payload.as_bytes())
                .expect("falha ao enviar frame NDJSON ao servidor MCU");
            raw.flush().expect("falha ao flush no socket UDS");
            let mut line = String::new();
            let n = reader
                .read_line(&mut line)
                .expect("falha ao ler resposta NDJSON do servidor MCU");
            assert!(n > 0, "servidor MCU encerrou conexão antes da resposta");
            line
        };

        // Campo desconhecido em variante de McuRpcRequest deve ser rejeitado fail-closed.
        let unknown_req_resp =
            send_and_read("{\"TickWatchdog\":{\"now_ns\":1000,\"injected\":\"bypass\"}}\n");
        assert!(
            unknown_req_resp.contains("\"Err\"") && unknown_req_resp.contains("BusError"),
            "servidor MCU deve rejeitar campo desconhecido na requisição RPC: {unknown_req_resp}"
        );

        // Chave JSON duplicada em requisição RPC deve ser rejeitada fail-closed via decode_json_line.
        let dup_req_resp = send_and_read("{\"TickWatchdog\":{\"now_ns\":1000,\"now_ns\":2000}}\n");
        assert!(
            dup_req_resp.contains("\"Err\"")
                && dup_req_resp.contains("BusError")
                && dup_req_resp.contains("chave JSON duplicada"),
            "servidor MCU deve rejeitar chave JSON duplicada via decode_json_line: {dup_req_resp}"
        );

        // Requisição legítima continua sendo atendida normalmente.
        let ok_resp = send_and_read("\"HealthCheck\"\n");
        assert_eq!(
            ok_resp.trim(),
            "\"Ok\"",
            "servidor MCU deve continuar atendendo HealthCheck legítimo"
        );

        drop(reader);
        drop(raw);
        let _ = shutdown_tx.send(());
        let _ = server_handle.join();
        let _ = std::fs::remove_file(&server_sock);

        // 2. Lado cliente: UnixSocketMcuTransport deve rejeitar resposta com campo desconhecido
        // e resposta com chave JSON duplicada.
        let valid_limit = "{\"max_torque_nm\":20.0,\"max_velocity_radps\":2.0,\"min_position_rad\":-0.5,\"max_position_rad\":0.5}";
        let mut unknown_limits = Vec::with_capacity(MCU_DOF_COUNT);
        unknown_limits.push(
            "{\"max_torque_nm\":20.0,\"max_velocity_radps\":2.0,\"min_position_rad\":-0.5,\"max_position_rad\":0.5,\"injected\":true}",
        );
        unknown_limits.extend(std::iter::repeat_n(valid_limit, MCU_DOF_COUNT - 1));
        let unknown_resp_line = format!("{{\"JointLimits\":[{}]}}\n", unknown_limits.join(","));

        let mut dup_limits = Vec::with_capacity(MCU_DOF_COUNT);
        dup_limits.push(
            "{\"max_torque_nm\":20.0,\"max_torque_nm\":999.0,\"max_velocity_radps\":2.0,\"min_position_rad\":-0.5,\"max_position_rad\":0.5}",
        );
        dup_limits.extend(std::iter::repeat_n(valid_limit, MCU_DOF_COUNT - 1));
        let dup_resp_line = format!("{{\"JointLimits\":[{}]}}\n", dup_limits.join(","));

        for (label, malformed_response) in [
            ("campo desconhecido", unknown_resp_line),
            ("chave JSON duplicada", dup_resp_line),
        ] {
            let rogue_sock = temp_path("adr001-mcu-wire-client", "sock");
            let _ = std::fs::remove_file(&rogue_sock);
            let rogue_sock_server = rogue_sock.clone();

            let rogue_handle = std::thread::spawn(move || {
                use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader as TokioBufReader};
                let rt = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .expect("falha ao criar runtime Tokio para servidor malformado");
                rt.block_on(async move {
                    let listener =
                        arkhe_safety_transport::bind_restricted_unix_listener(&rogue_sock_server)
                            .expect("falha ao abrir listener UDS 0o600 para teste cliente");
                    if let Ok((stream, _)) =
                        tokio::time::timeout(Duration::from_secs(5), listener.accept())
                            .await
                            .expect("timeout aguardando conexão do cliente MCU")
                    {
                        let (read_half, mut write_half) = stream.into_split();
                        let mut r = TokioBufReader::new(read_half);
                        let mut req_line = String::new();
                        let _ = r.read_line(&mut req_line).await;
                        let _ = write_half.write_all(malformed_response.as_bytes()).await;
                        let _ = write_half.flush().await;
                    }
                });
            });

            let deadline = Instant::now() + Duration::from_secs(5);
            while !rogue_sock.exists() {
                assert!(
                    Instant::now() < deadline,
                    "timeout aguardando socket UDS do servidor malformado ({label})"
                );
                std::thread::sleep(Duration::from_millis(2));
            }

            let transport = UnixSocketMcuTransport::new(
                &rogue_sock,
                Duration::from_secs(2),
                current_uid_policy(),
            )
            .expect("falha ao criar UnixSocketMcuTransport");
            let err = transport.joint_limits().expect_err(&format!(
                "UnixSocketMcuTransport deve rejeitar resposta com {label} fail-closed"
            ));
            match err {
                McuTransportError::BusError(detail) => {
                    if label == "chave JSON duplicada" {
                        assert!(
                            detail.contains("chave JSON duplicada"),
                            "rejeição de {label} deve passar por decode_json_line, obtido: {detail}"
                        );
                    }
                }
                other => panic!(
                    "erro para {label} deve ser McuTransportError::BusError, obtido: {other:?}"
                ),
            }

            let _ = rogue_handle.join();
            let _ = std::fs::remove_file(&rogue_sock);
        }
    }

    /// Teste consumidor `ADR-001`/`AACA F0.1`: valida que `UnixSocketMcuServer` aplica limite de
    /// conexões simultâneas (`Semaphore::try_acquire_owned`) fechando excesso de forma fail-closed
    /// e encerra conexões ociosas ao expirar `idle_timeout`, liberando os slots para novos clientes.
    #[test]
    fn adr001_uds_mcu_server_enforces_idle_timeout_and_connection_cap() {
        use std::io::{BufRead, BufReader, Read, Write};
        use std::os::unix::net::UnixStream;

        let sock_path = temp_path("adr001-mcu-limits", "sock");
        let _ = std::fs::remove_file(&sock_path);

        let mcu_sk = SigningKey::from_bytes(&[0xD1u8; 32]);
        let gov_sk = SigningKey::from_bytes(&[0xD2u8; 32]);
        let idle_timeout = Duration::from_millis(120);
        let server = UnixSocketMcuServer::new(
            &sock_path,
            current_uid_policy(),
            test_joint_limits(),
            mcu_sk,
            gov_sk.verifying_key(),
            true,
        )
        .with_server_limits(2, idle_timeout);
        assert_eq!(server.max_concurrent_clients(), 2);
        assert_eq!(server.idle_timeout(), idle_timeout);

        let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel::<()>();
        let server_handle = std::thread::spawn(move || {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("falha ao criar runtime Tokio para teste de limites UDS");
            rt.block_on(async move {
                tokio::select! {
                    _ = server.serve() => {}
                    _ = shutdown_rx => {}
                }
            });
        });

        let deadline = Instant::now() + Duration::from_secs(5);
        while !sock_path.exists() {
            assert!(
                Instant::now() < deadline,
                "timeout aguardando socket UDS do servidor MCU com limites"
            );
            std::thread::sleep(Duration::from_millis(2));
        }

        // Abre 2 conexões válidas (atinge o teto max_concurrent_clients = 2) e confirma que
        // ambas estão ativas e segurando permissões no servidor.
        let connect_and_ping = |path: &Path| -> UnixStream {
            let mut stream = UnixStream::connect(path).expect("falha ao conectar cliente UDS");
            stream
                .set_read_timeout(Some(Duration::from_millis(500)))
                .expect("falha ao configurar read_timeout");
            stream
                .set_write_timeout(Some(Duration::from_millis(500)))
                .expect("falha ao configurar write_timeout");
            stream
                .write_all(b"\"HealthCheck\"\n")
                .expect("falha ao enviar HealthCheck");
            stream.flush().expect("falha ao flush");
            let mut reader = BufReader::new(stream.try_clone().expect("falha ao clonar stream"));
            let mut resp = String::new();
            let n = reader.read_line(&mut resp).expect("falha ao ler resposta");
            assert!(
                n > 0 && resp.trim() == "\"Ok\"",
                "esperado Ok, obtido {resp:?}"
            );
            stream
        };

        let mut c1 = connect_and_ping(&sock_path);
        let mut c2 = connect_and_ping(&sock_path);

        // 3ª conexão simultânea excede max_concurrent_clients = 2 e deve ser fechada fail-closed.
        let mut c3 = UnixStream::connect(&sock_path).expect("falha ao iniciar 3ª conexão UDS");
        c3.set_read_timeout(Some(Duration::from_millis(500)))
            .expect("falha ao configurar read_timeout em c3");
        c3.set_write_timeout(Some(Duration::from_millis(500)))
            .expect("falha ao configurar write_timeout em c3");
        let write_res = c3.write_all(b"\"HealthCheck\"\n");
        let mut c3_buf = Vec::new();
        let c3_rejected = match write_res {
            Err(err) => matches!(
                err.kind(),
                std::io::ErrorKind::BrokenPipe
                    | std::io::ErrorKind::ConnectionReset
                    | std::io::ErrorKind::ConnectionAborted
            ),
            Ok(()) => match c3.read_to_end(&mut c3_buf) {
                Ok(0) => true,
                Ok(_) => false,
                Err(err) => matches!(
                    err.kind(),
                    std::io::ErrorKind::ConnectionReset
                        | std::io::ErrorKind::BrokenPipe
                        | std::io::ErrorKind::ConnectionAborted
                ),
            },
        };
        assert!(
            c3_rejected,
            "3ª conexão acima de max_concurrent_clients=2 deve ser encerrada fail-closed; resposta={:?}",
            String::from_utf8_lossy(&c3_buf)
        );
        drop(c3);

        // Mantém c1 e c2 ociosas além do idle_timeout (120 ms) e verifica encerramento pelo servidor.
        std::thread::sleep(Duration::from_millis(260));
        for (idx, conn) in [(1usize, &mut c1), (2usize, &mut c2)] {
            let mut buf = [0u8; 64];
            let read_res = conn.read(&mut buf);
            let closed_on_idle = match &read_res {
                Ok(0) => true,
                Ok(_) => false,
                Err(err) => matches!(
                    err.kind(),
                    std::io::ErrorKind::ConnectionReset
                        | std::io::ErrorKind::BrokenPipe
                        | std::io::ErrorKind::ConnectionAborted
                ),
            };
            assert!(
                closed_on_idle,
                "conexão ociosa c{idx} deve ser encerrada pelo servidor após idle_timeout; read_res={read_res:?}"
            );
        }
        drop(c1);
        drop(c2);

        // Após expiração das conexões ociosas, os permits do semáforo devem ter sido liberados
        // e um novo cliente legítimo deve conseguir realizar health_check.
        let healthy =
            UnixSocketMcuTransport::new(&sock_path, Duration::from_secs(2), current_uid_policy())
                .expect("falha ao criar UnixSocketMcuTransport pós-timeout");
        healthy
            .health_check()
            .expect("servidor MCU deve liberar slots e atender novo cliente após idle_timeout");

        let _ = shutdown_tx.send(());
        let _ = server_handle.join();
        let _ = std::fs::remove_file(&sock_path);
    }

    /// Teste consumidor `ADR-001` / `CG-7`: valida que `UnixSocketMcuServer` aplica timeout
    /// fail-closed de escrita (`write_all` + `flush` com `Duration::from_secs(2)`), encerrando
    /// um peer slow-reader que satura o buffer de envio do socket e liberando o permit do
    /// semáforo muito antes do `idle_read_timeout` (30 s).
    #[test]
    fn mcu_server_reaps_slow_reader_on_write_timeout_and_releases_semaphore_permit() {
        use std::io::{Read, Write};
        use std::os::unix::net::UnixStream;

        let sock_path = temp_path("adr001-mcu-write-timeout", "sock");
        let _ = std::fs::remove_file(&sock_path);

        let mcu_sk = SigningKey::from_bytes(&[0xE1u8; 32]);
        let gov_sk = SigningKey::from_bytes(&[0xE2u8; 32]);
        // `max_concurrent_clients = 1` e `idle_read_timeout = 30s` garantem que somente o
        // timeout de escrita (2s) pode liberar o único slot do semáforo dentro da janela de teste.
        let server = UnixSocketMcuServer::new(
            &sock_path,
            current_uid_policy(),
            test_joint_limits(),
            mcu_sk,
            gov_sk.verifying_key(),
            true,
        )
        .with_server_limits(1, Duration::from_secs(30));

        let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel::<()>();
        let server_handle = std::thread::spawn(move || {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("falha ao criar runtime Tokio para teste de write timeout UDS");
            rt.block_on(async move {
                tokio::select! {
                    _ = server.serve() => {}
                    _ = shutdown_rx => {}
                }
            });
        });

        let deadline = Instant::now() + Duration::from_secs(5);
        while !sock_path.exists() {
            assert!(
                Instant::now() < deadline,
                "timeout aguardando socket UDS do servidor MCU"
            );
            std::thread::sleep(Duration::from_millis(2));
        }

        // Conecta um cliente slow-reader que nunca lê respostas e dispara centenas de
        // requisições `JointLimits` (~3 KiB cada resposta) para saturar o buffer do socket
        // no servidor e bloquear `write_all`.
        let mut slow_reader =
            UnixStream::connect(&sock_path).expect("falha ao conectar slow-reader UDS");
        slow_reader
            .set_write_timeout(Some(Duration::from_millis(200)))
            .expect("falha ao configurar write_timeout no slow-reader");
        let burst_req = b"\"JointLimits\"\n";
        for _ in 0..512 {
            match slow_reader.write_all(burst_req) {
                Ok(()) => {}
                Err(err)
                    if matches!(
                        err.kind(),
                        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                    ) =>
                {
                    break;
                }
                Err(err) => panic!("erro inesperado ao enfileirar rajada no slow-reader: {err}"),
            }
        }
        let saturated_at = Instant::now();

        // Enquanto o slow-reader segura o único permit, uma conexão extra imediata deve falhar.
        std::thread::sleep(Duration::from_millis(100));
        let mut probe =
            UnixStream::connect(&sock_path).expect("falha ao abrir conexão probe simultânea");
        probe
            .set_read_timeout(Some(Duration::from_millis(300)))
            .expect("falha ao configurar read_timeout no probe");
        probe
            .set_write_timeout(Some(Duration::from_millis(300)))
            .expect("falha ao configurar write_timeout no probe");
        let probe_write = probe.write_all(b"\"HealthCheck\"\n");
        let mut probe_buf = Vec::new();
        let probe_rejected = match probe_write {
            Err(_) => true,
            Ok(()) => match probe.read_to_end(&mut probe_buf) {
                Ok(0) | Err(_) => true,
                Ok(_) => false,
            },
        };
        assert!(
            probe_rejected,
            "conexão simultânea acima de max_concurrent_clients=1 deve ser rejeitada enquanto slow-reader ocupa o permit"
        );
        drop(probe);

        // Sem fechar `slow_reader`, aguarda o servidor encerrá-lo pelo timeout de escrita (2s)
        // e liberar o permit do semáforo para um novo cliente legítimo muito antes dos 30s de idle.
        let recovery_deadline = Instant::now() + Duration::from_secs(7);
        let mut recovered = false;
        while Instant::now() < recovery_deadline {
            if let Ok(client) = UnixSocketMcuTransport::new(
                &sock_path,
                Duration::from_millis(500),
                current_uid_policy(),
            ) {
                if client.health_check().is_ok() {
                    recovered = true;
                    break;
                }
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        let recovery_elapsed = saturated_at.elapsed();
        assert!(
            recovered,
            "servidor MCU deve encerrar slow-reader no write timeout (2s) e liberar permit do semáforo (elapsed={recovery_elapsed:?})"
        );
        assert!(
            recovery_elapsed < Duration::from_secs(10),
            "liberação do permit deve ocorrer pelo write timeout (~2s), muito antes do idle_read_timeout (30s); elapsed={recovery_elapsed:?}"
        );

        drop(slow_reader);
        let _ = shutdown_tx.send(());
        let _ = server_handle.join();
        let _ = std::fs::remove_file(&sock_path);
    }
}

#[cfg(feature = "test-utils")]
use arkhe_core::Digest32;
#[cfg(feature = "test-utils")]
use arkhe_kernel::authorized_action_executor::{
    journal_path_for_db, kill_switch_shm_path_for_db, sign_authorization_token, ActionProposal,
    ActuatorDispatcher, AuthenticatedOperator, AuthorizedActionExecutor, BlockedCode,
    DualLatencyEnvelope, Ed25519AuthorizationStore, EffectReversibility, EnvelopeBreachKind,
    ExecutionDecision, HybridNonceWalConfig, InitialKillSwitchMode, IrreversibleRecoveryOutcome,
    LatencyTelemetrySample, LoopbackMcuTransport, McuSafetyPlaneClient, SafeActuatorCommand,
    SafetyCommand, SafetyDecision, SafetyLimits, SafetyPlaneClient, SafetyRejection, WatchdogStage,
    DEFAULT_MAX_CONTROL_LOOP_NS, DEFAULT_MAX_PERCEPTION_AGE_NS, DEFAULT_MIN_PERCEPTION_WINDOW_NS,
    REJECTED_AUTHORITY_VIOLATION,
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
    let jpath = journal_path_for_db(path);
    let _ = std::fs::remove_file(&jpath);
    let _ = std::fs::remove_file(arkhe_kernel::rt_frame_shm::rt_frame_shm_path_for_journal(
        &jpath,
    ));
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
        joint_index: 23,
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
fn irreversible_actuator_command_rejects_memory_rollback_and_routes_safe_stop() {
    let db_path = temp_db_path("aae3-irreversible-safe-stop");
    let key = signing_key(0x79);
    let state_hash = digest(34);
    let nonce = digest(35);
    let proposal = make_proposal(nonce, 25.0);
    assert_eq!(
        proposal.effect_reversibility(),
        EffectReversibility::Irreversible,
        "todo comando físico de atuador deve ser classificado como EffectReversibility::Irreversible"
    );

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
            .disengage_kill_switch(
                &operator(),
                "habilitando teste de reversibilidade irreversível",
                1_000,
            )
            .unwrap();

        // 1. Execução grava barreira pré-execução (Prepare/Uncertain) com EffectReversibility::Irreversible
        //    e falha no despacho físico, preservando UNCERTAIN.
        let failed = executor.execute(&proposal, &token, state_hash, 2_000);
        assert_eq!(
            failed.blocked_code(),
            Some(BlockedCode::BlockedDispatchFailed)
        );
        assert_eq!(executor.dispatcher().count(), 1);

        let uncertain = executor.list_uncertain().unwrap();
        assert_eq!(uncertain.len(), 1);
        assert_eq!(uncertain[0].nonce, nonce);
        assert_eq!(
            uncertain[0].reversibility,
            EffectReversibility::Irreversible,
            "registro UNCERTAIN de atuador deve persistir EffectReversibility::Irreversible"
        );

        // 2. Tentativa de rollback em memória após Prepare/Uncertain deve ser rejeitada fail-closed
        //    e roteada obrigatoriamente para IrreversibleRecoveryOutcome::SafeStopRequired.
        let rollback_outcome = executor
            .attempt_in_memory_rollback(nonce, "tentativa indevida de rollback em memória")
            .expect("tentativa de rollback deve retornar rota explícita SafeStopRequired");
        match rollback_outcome {
            IrreversibleRecoveryOutcome::SafeStopRequired {
                nonce: out_nonce,
                proposal_hash,
                reversibility,
                reason,
            } => {
                assert_eq!(out_nonce, nonce);
                assert_eq!(proposal_hash, proposal.proposal_hash);
                assert_eq!(reversibility, EffectReversibility::Irreversible);
                assert!(
                    reason.contains("parada segura física obrigatória"),
                    "motivo inesperado: {reason}"
                );
            }
            other => panic!("esperado SafeStopRequired, obtido: {other:?}"),
        }

        // 3. O registro UNCERTAIN e o bloqueio de replay permanecem intactos após a rejeição do rollback.
        let still_uncertain = executor.list_uncertain().unwrap();
        assert_eq!(still_uncertain.len(), 1);
        assert_eq!(still_uncertain[0].nonce, nonce);

        let replay_after_rollback_attempt = executor.execute(&proposal, &token, state_hash, 2_100);
        assert_eq!(
            replay_after_rollback_attempt.blocked_code(),
            Some(BlockedCode::BlockedReplayNonce),
            "rollback rejeitado nunca pode liberar o nonce para replay"
        );
        assert_eq!(executor.dispatcher().count(), 1);

        // 4. Reconciliação explícita de parada segura física engaja kill switch e persiste ReconciledSafeStop.
        let reconciled = executor
            .reconcile_physical_safe_stop(
                nonce,
                &operator(),
                "parada segura física confirmada após falha de despacho",
                2_500,
            )
            .expect("reconciliação explícita de parada segura deve ter sucesso");
        assert_eq!(
            reconciled,
            IrreversibleRecoveryOutcome::ReconciledPhysicalStop {
                nonce,
                proposal_hash: proposal.proposal_hash,
                reversibility: EffectReversibility::Irreversible,
                reconciled_by: operator().as_str().to_owned(),
                reconciled_at_ns: 2_500,
                reason: "parada segura física confirmada após falha de despacho".to_owned(),
            }
        );

        let ks = executor.global_kill_switch_state().unwrap();
        assert!(
            ks.engaged,
            "reconciliação de parada segura deve engajar o kill switch global"
        );
        assert!(
            executor.list_uncertain().unwrap().is_empty(),
            "ação reconciliada em parada segura não deve permanecer pendente em list_uncertain"
        );

        // Nova proposta com outro nonce é bloqueada no Gate 0 pelo kill switch engajado.
        let next_proposal = make_proposal(digest(36), 10.0);
        let next_token = sign_authorization_token(
            &key,
            next_proposal.proposal_hash,
            state_hash,
            next_proposal.nonce,
            next_proposal.context_id,
            100_000,
        );
        let blocked_by_ks = executor.execute(&next_proposal, &next_token, state_hash, 2_600);
        assert_eq!(
            blocked_by_ks.blocked_code(),
            Some(BlockedCode::BlockedKillSwitch)
        );
        executor.shutdown().unwrap();
    }

    // 5. Após reinício e reabertura explícita do kill switch, o nonce reconciliado continua
    //    permanentemente bloqueado contra replay e não reaparece como UNCERTAIN.
    let restarted = AuthorizedActionExecutor::open_halted(
        &db_path,
        default_mcu_client(),
        Ed25519AuthorizationStore::from_signing_key(&key),
        RecordingDispatcher::new(),
    )
    .unwrap();
    assert!(restarted.list_uncertain().unwrap().is_empty());
    restarted
        .disengage_kill_switch(&operator(), "retomada pós-parada segura auditada", 3_000)
        .unwrap();

    let replay_after_reconcile = restarted.execute(&proposal, &token, state_hash, 3_100);
    assert_eq!(
        replay_after_reconcile.blocked_code(),
        Some(BlockedCode::BlockedReplayNonce),
        "nonce reconciliado em parada segura deve permanecer bloqueado contra replay após reinício"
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
        joint_index: 23,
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

#[cfg(feature = "test-utils")]
#[test]
fn aae6_1khz_budget() {
    let db_path = temp_db_path("aae6-1khz-budget");
    let key = signing_key(0xAB);
    let store = Ed25519AuthorizationStore::from_signing_key(&key);
    let state_hash = digest(61);
    let ops = 500usize;

    let executor = AuthorizedActionExecutor::open_halted(
        &db_path,
        default_mcu_client(),
        store,
        NoopDispatcher::new(),
    )
    .unwrap();
    executor
        .disengage_kill_switch(&operator(), "validação orçamento 1 kHz AAE-6", 1_000)
        .unwrap();

    // Aquecimento de sessão autenticada MCU.
    let warm_prop = make_proposal(digest_u64(u64::MAX - 1), 20.0);
    let warm_tok = sign_authorization_token(
        &key,
        warm_prop.proposal_hash,
        state_hash,
        warm_prop.nonce,
        warm_prop.context_id,
        i64::MAX,
    );
    let warm_dec = executor.execute(&warm_prop, &warm_tok, state_hash, 2_000);
    assert!(warm_dec.is_approved());

    let mut latencies_ns = Vec::with_capacity(ops);
    for i in 0..ops {
        let proposal = make_proposal(digest_u64(10_000 + i as u64), 35.0);
        let token = sign_authorization_token(
            &key,
            proposal.proposal_hash,
            state_hash,
            proposal.nonce,
            proposal.context_id,
            i64::MAX,
        );
        let start = Instant::now();
        let decision = executor.execute(&proposal, &token, state_hash, 2_000);
        latencies_ns.push(start.elapsed().as_nanos());
        match decision {
            ExecutionDecision::Approved(receipt) => {
                assert!(
                    receipt.dual_channel_receipt_hash.is_some(),
                    "recibo de ciclo 1 kHz deve propagar dual_channel_receipt_hash ADR-001"
                );
            }
            other => panic!("execução nominal 1 kHz falhou: {other:?}"),
        }
    }

    latencies_ns.sort_unstable();
    let p50_us = percentile_us(&latencies_ns, 0.50);
    let p99_us = percentile_us(&latencies_ns, 0.99);
    let max_us = (*latencies_ns.last().unwrap() as f64) / 1_000.0;
    println!(
        "=== aae6_1khz_budget ({ops} ops) === p50={p50_us:.2}us p99={p99_us:.2}us max={max_us:.2}us"
    );

    assert!(
        p99_us <= 1_000.0,
        "latência p99 ({p99_us:.2} us) violou o orçamento de 1 kHz (1000 us)"
    );

    executor.shutdown().unwrap();
    drop(executor);
    cleanup_db(&db_path);
}

#[cfg(feature = "test-utils")]
#[test]
fn gate0_rejects_action_after_rollback_manager_engages_kill_switch() {
    use arkhe_kernel::authorized_action_executor::crc32c;
    use arkhe_kernel::kill_switch_shm::{
        KillSwitchShm, KS_SHM_DISENGAGED as KS_DISENGAGED, KS_SHM_ENGAGED as KS_ENGAGED,
        KS_SHM_PAGE_BYTES,
    };
    use std::fs::OpenOptions;
    use std::io::Write;
    use std::process::Command;

    let db_path = std::env::temp_dir().join(format!(
        "arkhe-aae-rollback-shm-{}.sqlite",
        uuid::Uuid::new_v4()
    ));
    let shm_path = kill_switch_shm_path_for_db(&db_path);
    let key = SigningKey::from_bytes(&[0x55; 32]);
    let store = Ed25519AuthorizationStore::from_signing_key(&key);
    let mcu = McuSafetyPlaneClient::new_loopback_energized_for_test(SafetyLimits::default());
    let executor =
        AuthorizedActionExecutor::open_halted(&db_path, mcu, store, RecordingDispatcher::new())
            .expect("abertura do AuthorizedActionExecutor deve ter sucesso");

    let op = AuthenticatedOperator::from_verified_boundary("operator:gate0-test").unwrap();
    executor
        .disengage_kill_switch(&op, "liberando gate0 para teste cross-process", 1_000)
        .expect("disengage inicial deve ter sucesso");

    // Invoca RollbackManager real em Python provocando split-brain (HALTED_SPLIT_BRAIN)
    // sobre o mesmo banco SQLite + página SHM de 64 bytes.
    let runtime_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../cognition/arkhe-runtime")
        .canonicalize()
        .expect("diretório cognition/arkhe-runtime deve existir");
    let py_script = r#"
import sys
from pathlib import Path
from arkhe_runtime.metacognition.rollback import KillSwitchEngagedError, RollbackManager

db_path = Path(sys.argv[1])
live = {"layer1": {"x": 1.0}}
fail_restore = False

def restore_l1(state):
    if fail_restore:
        raise RuntimeError("split-brain simulado")
    live["layer1"] = dict(state)

manager = RollbackManager(
    db_path=db_path,
    restore_hooks={"layer1": restore_l1},
    capture_hooks={"layer1": lambda: dict(live["layer1"])},
)
manager.save_checkpoint("cp_clean", {"layer1": {"x": 1.0}})
live["layer1"]["x"] = float("nan")
fail_restore = True
try:
    manager.rollback("cp_clean")
    raise SystemExit("esperava KillSwitchEngagedError")
except KillSwitchEngagedError:
    pass
"#;
    let output = Command::new("python3")
        .arg("-c")
        .arg(py_script)
        .arg(&db_path)
        .env("PYTHONPATH", &runtime_dir)
        .env("ARKHE_KILL_SWITCH_SHM_PATH", &shm_path)
        .output()
        .expect("execução de python3 com RollbackManager deve iniciar");
    assert!(
        output.status.success(),
        "script Python RollbackManager falhou: stdout={} stderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );

    // Gate 0 deve bloquear imediatamente com BlockedKillSwitch sem consultar SQLite.
    let state_hash = Digest32::blake3(b"GATE0-STATE\0", &[1]);
    let nonce = Digest32::blake3(b"GATE0-NONCE\0", &[1]);
    let proposal = ActionProposal {
        actuator_id: "left_hip_pitch".into(),
        joint_index: 23,
        proposal_hash: Digest32::blake3(b"GATE0-PROP\0", &[1]),
        nonce,
        context_id: Digest32::blake3(b"GATE0-CTX\0", &[1]),
        requested_torque_nm: 10.0,
        requested_velocity_radps: 1.0,
        requested_position_rad: 0.2,
        payload: vec![1, 2, 3],
    };
    let token = sign_authorization_token(
        &key,
        proposal.proposal_hash,
        state_hash,
        proposal.nonce,
        proposal.context_id,
        10_000,
    );
    let decision = executor.execute(&proposal, &token, state_hash, 2_000);
    assert_eq!(
        decision.blocked_code(),
        Some(BlockedCode::BlockedKillSwitch),
        "Gate 0 deve rejeitar ação após RollbackManager acionar kill switch no SHM: {decision:?}"
    );
    assert_eq!(executor.dispatcher().count(), 0);

    // Leitura via global_kill_switch_state() não pode sobrescrever SHM quando sqlite_epoch < shm_epoch.
    let shm_handle = KillSwitchShm::open_existing(&shm_path).unwrap();
    shm_handle
        .write_state_monotonic(KS_ENGAGED, 50, 2_200)
        .expect("avanço monotônico do SHM para epoch 50 deve ter sucesso");
    let _ = executor.global_kill_switch_state().unwrap();
    assert_eq!(
        shm_handle.read_state().unwrap(),
        (KS_ENGAGED, 50),
        "global_kill_switch_state() não deve sobrescrever epoch mais novo no SHM"
    );

    // Defesa em profundidade: se o arquivo SHM regredir para um epoch antigo (ex. epoch 1 DISENGAGED),
    // o Gate 0 deve falhar fechado ao comparar com o maior epoch observado em memória.
    {
        let mut regressed_page = [0u8; KS_SHM_PAGE_BYTES];
        regressed_page[0..8].copy_from_slice(b"ARKHKS01");
        regressed_page[8..12].copy_from_slice(&1u32.to_le_bytes());
        regressed_page[12] = KS_DISENGAGED;
        regressed_page[16..24].copy_from_slice(&1u64.to_le_bytes());
        regressed_page[24..32].copy_from_slice(&2_500i64.to_le_bytes());
        let checksum = crc32c(&regressed_page[0..60]);
        regressed_page[60..64].copy_from_slice(&checksum.to_le_bytes());
        let mut file = OpenOptions::new()
            .read(true)
            .write(true)
            .open(&shm_path)
            .unwrap();
        file.write_all(&regressed_page).unwrap();
        file.sync_data().unwrap();
    }
    let regressed_decision = executor.execute(&proposal, &token, state_hash, 3_000);
    assert_eq!(
        regressed_decision.blocked_code(),
        Some(BlockedCode::BlockedDependencyUnavailable),
        "Gate 0 deve falhar fechado quando o epoch do SHM regredir abaixo do máximo observado: {regressed_decision:?}"
    );
    assert_eq!(executor.dispatcher().count(), 0);

    cleanup_db(&db_path);
}

#[cfg(feature = "test-utils")]
#[test]
fn aae_dual_latency_envelope_blocks_jitter_and_stale_perception_fail_closed() {
    let db_path = temp_db_path("aae-dual-latency-envelope");
    let key = signing_key(0x71);
    let store = Ed25519AuthorizationStore::from_signing_key(&key);
    let state_hash = digest(91);
    let nonce = digest(92);
    let proposal = make_proposal(nonce, 22.5);
    let token = sign_authorization_token(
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
        .disengage_kill_switch(&operator(), "habilitando teste dual-latency", 1_000)
        .unwrap();

    // Envelope padrão canônico: loop de controle <= 1 ms (1 kHz) e percepção 14..=25 ms.
    let envelope = executor.dual_latency_envelope();
    assert_eq!(envelope.max_control_loop_ns, DEFAULT_MAX_CONTROL_LOOP_NS);
    assert_eq!(
        envelope.min_perception_window_ns,
        DEFAULT_MIN_PERCEPTION_WINDOW_NS
    );
    assert_eq!(
        envelope.max_perception_age_ns,
        DEFAULT_MAX_PERCEPTION_AGE_NS
    );
    assert!(!executor.is_envelope_hold_active());
    assert_eq!(executor.envelope_breach_count(), 0);

    // 1. Jitter > 1 ms no loop de controle bloqueia fail-closed em O(1), sinaliza HOLD
    //    e NÃO consome nonce nem despacha ao atuador.
    let jitter_breach_sample =
        LatencyTelemetrySample::from_elapsed_ns(DEFAULT_MAX_CONTROL_LOOP_NS + 1, 18_000_000);
    let jitter_decision = executor.execute_within_envelope(
        &proposal,
        &token,
        state_hash,
        2_000,
        jitter_breach_sample,
    );
    match &jitter_decision {
        ExecutionDecision::Blocked { code, reason } => {
            assert_eq!(*code, BlockedCode::BlockedEnvelopeBreach);
            assert!(
                reason.contains("HOLD"),
                "motivo deve sinalizar transição para HOLD: {reason}"
            );
        }
        other => panic!("esperado BlockedEnvelopeBreach para jitter > 1 ms, obtido {other:?}"),
    }
    assert!(executor.is_envelope_hold_active());
    assert_eq!(executor.envelope_breach_count(), 1);
    assert_eq!(executor.dispatcher().count(), 0);

    // 2. Percepção obsoleta (> 25 ms) bloqueia fail-closed, mantém HOLD e NÃO consome nonce.
    let stale_perception_sample =
        LatencyTelemetrySample::from_elapsed_ns(900_000, DEFAULT_MAX_PERCEPTION_AGE_NS + 1);
    let stale_decision = executor.execute_within_envelope(
        &proposal,
        &token,
        state_hash,
        2_100,
        stale_perception_sample,
    );
    match &stale_decision {
        ExecutionDecision::Blocked { code, reason } => {
            assert_eq!(*code, BlockedCode::BlockedEnvelopeBreach);
            assert!(
                reason.contains("HOLD"),
                "motivo deve sinalizar transição para HOLD: {reason}"
            );
        }
        other => panic!("esperado BlockedEnvelopeBreach para percepção > 25 ms, obtido {other:?}"),
    }
    assert!(executor.is_envelope_hold_active());
    assert_eq!(executor.envelope_breach_count(), 2);
    assert_eq!(executor.dispatcher().count(), 0);

    // 3. Regressão do relógio monotônico bloqueia fail-closed e NÃO consome nonce.
    let regressed_clock_sample =
        LatencyTelemetrySample::from_monotonic_timestamps(10_000_000, 10_000_001, 5_000_000);
    let regression_decision = executor.execute_within_envelope(
        &proposal,
        &token,
        state_hash,
        2_200,
        regressed_clock_sample,
    );
    assert_eq!(
        regression_decision.blocked_code(),
        Some(BlockedCode::BlockedEnvelopeBreach)
    );
    assert!(executor.is_envelope_hold_active());
    assert_eq!(executor.envelope_breach_count(), 3);
    assert_eq!(executor.dispatcher().count(), 0);

    // 4. Configuração inconsistente do envelope sempre rejeita fail-closed.
    let invalid_zero = DualLatencyEnvelope::new(0, 14_000_000, 25_000_000);
    let invalid_band = DualLatencyEnvelope::new(1_000_000, 26_000_000, 25_000_000);
    let nominal_sample = LatencyTelemetrySample::from_elapsed_ns(
        DEFAULT_MAX_CONTROL_LOOP_NS,
        DEFAULT_MAX_PERCEPTION_AGE_NS,
    );
    assert_eq!(
        invalid_zero.validate_sample(nominal_sample),
        Err(EnvelopeBreachKind::InvalidEnvelopeConfig)
    );
    assert_eq!(
        invalid_band.validate_sample(nominal_sample),
        Err(EnvelopeBreachKind::InvalidEnvelopeConfig)
    );

    // 5. Dentro do envelope nominal (limites inclusivos 1 ms e 25 ms), o MESMO nonce
    //    é aprovado, comprovando que nenhuma rejeição anterior consumiu o nonce.
    let approved_decision =
        executor.execute_within_envelope(&proposal, &token, state_hash, 2_300, nominal_sample);
    assert!(
        approved_decision.is_approved(),
        "amostra dentro do envelope nominal deveria aprovar com o mesmo nonce: {approved_decision:?}"
    );
    assert!(!executor.is_envelope_hold_active());
    assert_eq!(executor.dispatcher().count(), 1);

    // 6. Replay subsequente com o mesmo nonce dentro do envelope nominal deve bloquear por replay.
    let fresh_sample =
        LatencyTelemetrySample::from_elapsed_ns(750_000, DEFAULT_MIN_PERCEPTION_WINDOW_NS);
    let replay_decision =
        executor.execute_within_envelope(&proposal, &token, state_hash, 2_400, fresh_sample);
    assert_eq!(
        replay_decision.blocked_code(),
        Some(BlockedCode::BlockedReplayNonce)
    );
    assert_eq!(executor.dispatcher().count(), 1);

    executor.shutdown().unwrap();
    drop(executor);
    cleanup_db(&db_path);
}
