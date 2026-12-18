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
        journal_path_for_db, kill_switch_shm_path_for_db, sign_authorization_token,
        update_cross_process_kill_switch, ActionProposal, ActuatorDispatcher,
        AuthenticatedOperator, AuthorizedActionExecutor, BlockedCode, BrakeState,
        DualChannelTorqueSample, Ed25519AuthorizationStore, ExecutionDecision,
        McuSafetyPlaneClient, SafeActuatorCommand, SafetyCommand, SafetyDecision, SafetyLimits,
        SafetyPlaneClient, UnixSocketMcuServer, DEFAULT_MAX_TORQUE_DIVERGENCE_NM,
        MAX_SAMPLE_AGE_US,
    };
    use arkhe_safety_mcu::{
        HardwareEStopState, SafetyLayer, SafetyLayerDecision, DOF_COUNT as MCU_DOF_COUNT,
        REJECTED_BRAKE_OR_ESTOP_BLOCKED, REJECTED_TOCTOU_STALE_SAMPLE, REJECTED_TORQUE_CROSS_CHECK,
    };
    use arkhe_safety_transport::PeerUidPolicy;
    use ed25519_dalek::{SigningKey, VerifyingKey};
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
        let _ = std::fs::remove_file(journal_path_for_db(db_path));
        let _ = std::fs::remove_file(kill_switch_shm_path_for_db(db_path));
    }

    fn test_joint_limits() -> [SafetyLimits; MCU_DOF_COUNT] {
        let mut limits = [SafetyLimits::new(50.0, 5.0, -1.5, 1.5); MCU_DOF_COUNT];
        limits[0] = SafetyLimits::new(20.0, 2.0, -0.5, 0.5);
        limits[1] = SafetyLimits::new(35.0, 3.0, -1.0, 1.0);
        limits[32] = SafetyLimits::new(8.0, 1.5, -0.25, 0.25);
        limits
    }

    fn nominal_adr001_samples(sample_now_us: u64) -> [DualChannelTorqueSample; MCU_DOF_COUNT] {
        std::array::from_fn(|i| {
            DualChannelTorqueSample::new_qdd(i as u8, 2.5, 250, 2.6, 260, sample_now_us - 100)
        })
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

        let mcu_sk_hex = hex::encode(mcu_sk.to_bytes());
        let mcu_vk_hex = hex::encode(mcu_sk.verifying_key().to_bytes());
        let gov_sk_hex = hex::encode(gov_sk.to_bytes());
        let gov_vk_hex = hex::encode(gov_sk.verifying_key().to_bytes());

        let exe = std::env::current_exe().expect("falha ao resolver binário de teste");
        let mut child = Command::new(exe)
            .args([
                "--ignored",
                "--exact",
                "cross_process_consumers::cg7_cross_process_uds_mcu_child_helper",
                "--nocapture",
            ])
            .env("ARKHE_TEST_MCU_UDS_SOCKET", &sock_path)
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
            std::thread::sleep(Duration::from_millis(15));
        }

        let mode = std::fs::metadata(&sock_path)
            .expect("falha ao inspecionar metadados do socket Unix")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(
            mode, 0o600,
            "socket Unix do processo MCU isolado deve ter permissão estrita 0o600"
        );

        let client = McuSafetyPlaneClient::connect_unix(
            &sock_path,
            Duration::from_secs(2),
            current_uid_policy(),
            Some(&gov_sk_hex),
            None,
            Some(&mcu_vk_hex),
            None,
            [0x77u8; 32],
            5_000,
        )
        .expect("falha ao conectar cliente UDS ao processo MCU isolado");
        let sample_now_us = 20_000;
        let samples = nominal_adr001_samples(sample_now_us);
        client.update_dual_channel_telemetry(BrakeState::Released, samples, sample_now_us);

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

        let state_hash = Digest32::blake3(b"CG7-STATE\0", &[1]);
        for (idx, (joint_index, requested_torque, expected_clamped)) in [
            (0u8, 45.0f64, 20.0f64),
            (1u8, 45.0f64, 35.0f64),
            (32u8, 45.0f64, 8.0f64),
        ]
        .into_iter()
        .enumerate()
        {
            let nonce = Digest32::blake3(b"CG7-NONCE\0", &(idx as u64).to_le_bytes());
            let proposal = ActionProposal {
                actuator_id: format!("joint_{joint_index}"),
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
            let decision = executor.execute(&proposal, &token, state_hash, 2_000);
            match decision {
                ExecutionDecision::Approved(receipt) => {
                    assert!(
                        (receipt.applied_torque_nm - expected_clamped).abs() < 1e-6,
                        "junta {joint_index}: esperado clamp {expected_clamped}, obtido {}",
                        receipt.applied_torque_nm
                    );
                    assert!(receipt.clamped);
                    let admit = receipt
                        .dual_channel_admit_receipt
                        .expect("recibo ADR-001 deve acompanhar toda atuação via UDS");
                    assert_eq!(admit.decision, SafetyLayerDecision::Admit);
                    assert_eq!(admit.verified_joints, MCU_DOF_COUNT);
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

    fn spawn_isolated_uds_mcu(
        prefix: &str,
        mcu_sk: &SigningKey,
        gov_sk: &SigningKey,
    ) -> (PathBuf, std::process::Child) {
        let sock_path = temp_path(prefix, "sock");
        let _ = std::fs::remove_file(&sock_path);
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
            .env("ARKHE_TEST_MCU_UDS_SOCKET", &sock_path)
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
            std::thread::sleep(Duration::from_millis(15));
        }
        (sock_path, child)
    }

    /// Teste consumidor `CG-7` + `ADR-001`: valida que o transporte UDS exige verificação de canal
    /// duplo e retorna `DualChannelAdmitReceipt` com `receipt_hash` determinístico, propaga
    /// `joint_index` (`0..33`) em `evaluate_control_command`, rejeita requisições UDS incompletas
    /// antes da MCU e falha fechado com desenergização do contator em TOCTOU, divergência de canal
    /// duplo e freio engajado.
    #[test]
    fn cg7_cross_process_uds_mcu_enforces_adr001_dual_channel_and_joint_index() {
        use std::io::{BufRead, BufReader, Write};
        use std::os::unix::net::UnixStream;

        let mcu_sk = SigningKey::from_bytes(&[0x39u8; 32]);
        let gov_sk = SigningKey::from_bytes(&[0x49u8; 32]);
        let mcu_vk_hex = hex::encode(mcu_sk.verifying_key().to_bytes());
        let gov_sk_hex = hex::encode(gov_sk.to_bytes());

        // 1. Cenário nominal: receipt_hash determinístico, joint_index = 32 em evaluate_control_command,
        //    rejeição de joint_index = 33 e rejeição de requisições UDS incompletas / < 33 amostras.
        let (sock_nominal, mut child_nominal) =
            spawn_isolated_uds_mcu("cg7-adr001-nom", &mcu_sk, &gov_sk);
        let client = McuSafetyPlaneClient::connect_unix(
            &sock_nominal,
            Duration::from_secs(2),
            current_uid_policy(),
            Some(&gov_sk_hex),
            None,
            Some(&mcu_vk_hex),
            None,
            [0x79u8; 32],
            5_000,
        )
        .expect("falha ao conectar cliente UDS nominal");

        let sample_now_us = 50_000;
        let samples = nominal_adr001_samples(sample_now_us);
        client.update_dual_channel_telemetry(BrakeState::Released, samples, sample_now_us);

        let expected_receipt = SafetyLayer::with_default_thresholds(test_joint_limits())
            .verify_dual_channel(
                BrakeState::Released,
                HardwareEStopState::Released,
                &samples,
                sample_now_us,
            )
            .expect("recibo ADR-001 esperado");

        // Propaga joint_index = 32 (limite 8.0 N·m) em evaluate_control_command sem joint_index: 0 fixo.
        let decision_j32 = client
            .evaluate_control_command(
                SafetyCommand::Actuate {
                    joint_index: 32,
                    torque_nm: 45.0,
                    velocity_radps: 1.0,
                    position_rad: 0.1,
                },
                2_000,
            )
            .expect("atuação nominal da junta 32 via evaluate_control_command deve ser aprovada");
        match decision_j32 {
            SafetyDecision::Clamped { torque_nm, .. } => {
                assert!(
                    (torque_nm - 8.0).abs() < 1e-6,
                    "junta 32 deve clampear em 8.0 N·m (e não 20.0 N·m da junta 0), obtido {torque_nm}"
                );
            }
            other => panic!("esperado SafetyDecision::Clamped para junta 32, obtido {other:?}"),
        }

        let observed_receipt = client
            .last_dual_channel_admit_receipt()
            .expect("recibo DualChannelAdmitReceipt deve ser retornado via UDS");
        assert_eq!(observed_receipt.decision, SafetyLayerDecision::Admit);
        assert_eq!(observed_receipt.verified_joints, MCU_DOF_COUNT);
        assert_eq!(
            observed_receipt.receipt_hash, expected_receipt.receipt_hash,
            "receipt_hash retornado via UDS deve corresponder ao hash determinístico da MCU"
        );

        // Rejeita joint_index >= 33 em evaluate_control_command.
        let (code_oob, _) = client
            .evaluate_control_command(
                SafetyCommand::Actuate {
                    joint_index: 33,
                    torque_nm: 5.0,
                    velocity_radps: 0.5,
                    position_rad: 0.0,
                },
                3_000,
            )
            .expect_err("joint_index = 33 deve ser rejeitado fail-closed");
        assert_eq!(code_oob, BlockedCode::BlockedSafetyViolation);

        // Rejeita requisição UDS com desserialização incompleta (sem brake_state/torque_samples/sample_now_us)
        // e requisição com menos de 33 amostras antes de acionar a MCU.
        {
            let mut raw_stream =
                UnixStream::connect(&sock_nominal).expect("falha ao conectar socket UDS bruto");
            raw_stream
                .set_read_timeout(Some(Duration::from_secs(2)))
                .unwrap();
            let mut reader = BufReader::new(raw_stream.try_clone().unwrap());

            // 1) Payload legado sem campos ADR-001 -> erro de desserialização.
            let legacy_payload = r#"{"ExecuteActuationCycle":{"frame":{"kind":2,"sequence":99,"intent_digest":[0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0],"proceed_token":null},"requested":[],"now_ns":4000}}"#;
            writeln!(raw_stream, "{legacy_payload}").unwrap();
            raw_stream.flush().unwrap();
            let mut resp_line = String::new();
            reader.read_line(&mut resp_line).unwrap();
            assert!(
                resp_line.contains("\"Err\"") && resp_line.contains("BusError"),
                "requisição UDS sem campos ADR-001 deve ser rejeitada antes da MCU: {resp_line}"
            );

            // 2) Payload com apenas 1 amostra (< 33) -> rejeitado antes de acionar a MCU.
            let short_samples_payload = format!(
                r#"{{"ExecuteFastActuationCycle":{{"session_id":1,"seq":999,"intent_digest":[0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0],"request_mac":[0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0],"requested":{},"brake_state":"Released","torque_samples":[{{"joint_index":0,"topology":"Qdd","primary":{{"kind":"MotorCurrent","torque_nm":1.0,"raw_adc_counts":100,"valid":true}},"secondary":{{"kind":"JointStrainGauge","torque_nm":1.0,"raw_adc_counts":100,"valid":true}},"sampled_at_us":49900}}],"sample_now_us":50000,"now_ns":4000}}}}"#,
                serde_json::to_string(
                    &(0..MCU_DOF_COUNT)
                        .map(|i| serde_json::json!({
                            "joint_index": i,
                            "torque_nm": 0.0,
                            "velocity_radps": 0.0,
                            "position_rad": 0.0
                        }))
                        .collect::<Vec<_>>()
                )
                .unwrap()
            );
            resp_line.clear();
            writeln!(raw_stream, "{short_samples_payload}").unwrap();
            raw_stream.flush().unwrap();
            reader.read_line(&mut resp_line).unwrap();
            assert!(
                resp_line.contains("\"Err\"") && resp_line.contains("amostras ADR-001"),
                "requisição UDS com menos de 33 amostras deve ser rejeitada antes da MCU: {resp_line}"
            );
        }

        let _ = child_nominal.kill();
        let _ = child_nominal.wait();
        let _ = std::fs::remove_file(&sock_nominal);

        // 2. Cenários fail-closed isolados: TOCTOU, divergência de canal duplo e freio engajado.
        //    Cada violação deve retornar BlockedSafetyViolation com código ADR-001 específico e
        //    desenergizar o contator da MCU (bloqueando qualquer atuação nominal subsequente).
        type SampleMutator = fn(&mut [DualChannelTorqueSample; MCU_DOF_COUNT], u64);
        let fault_cases: [(&str, BrakeState, SampleMutator, &str); 3] = [
            (
                "cg7-adr001-toctou",
                BrakeState::Released,
                |samples, now_us| {
                    samples[5].sampled_at_us = now_us - MAX_SAMPLE_AGE_US - 10;
                },
                REJECTED_TOCTOU_STALE_SAMPLE,
            ),
            (
                "cg7-adr001-div",
                BrakeState::Released,
                |samples, _now_us| {
                    samples[11].secondary.torque_nm =
                        samples[11].primary.torque_nm + DEFAULT_MAX_TORQUE_DIVERGENCE_NM + 1.0;
                },
                REJECTED_TORQUE_CROSS_CHECK,
            ),
            (
                "cg7-adr001-brake",
                BrakeState::Engaged,
                |_samples, _now_us| {},
                REJECTED_BRAKE_OR_ESTOP_BLOCKED,
            ),
        ];

        for (prefix, brake_state, mutate_samples, expected_code) in fault_cases {
            let (sock_fault, mut child_fault) = spawn_isolated_uds_mcu(prefix, &mcu_sk, &gov_sk);
            let fault_client = McuSafetyPlaneClient::connect_unix(
                &sock_fault,
                Duration::from_secs(2),
                current_uid_policy(),
                Some(&gov_sk_hex),
                None,
                Some(&mcu_vk_hex),
                None,
                [0x7Au8; 32],
                5_000,
            )
            .expect("falha ao conectar cliente UDS de falha ADR-001");

            let mut bad_samples = nominal_adr001_samples(sample_now_us);
            mutate_samples(&mut bad_samples, sample_now_us);
            fault_client.update_dual_channel_telemetry(brake_state, bad_samples, sample_now_us);

            let (blocked_code, reason) = fault_client
                .evaluate_control_command(
                    SafetyCommand::Actuate {
                        joint_index: 32,
                        torque_nm: 4.0,
                        velocity_radps: 0.5,
                        position_rad: 0.05,
                    },
                    2_000,
                )
                .expect_err("falha física ADR-001 deve ser rejeitada fail-closed via UDS");
            assert_eq!(blocked_code, BlockedCode::BlockedSafetyViolation);
            assert_eq!(
                reason, expected_code,
                "cenário {prefix}: esperado código {expected_code}, obtido {reason}"
            );

            // Mesmo restaurando amostras nominais, o contator da MCU foi desenergizado fail-closed
            // e a atuação subsequente deve permanecer bloqueada.
            let clean_samples = nominal_adr001_samples(sample_now_us);
            fault_client.update_dual_channel_telemetry(
                BrakeState::Released,
                clean_samples,
                sample_now_us,
            );
            let (post_code, _) = fault_client
                .evaluate_control_command(
                    SafetyCommand::Actuate {
                        joint_index: 32,
                        torque_nm: 4.0,
                        velocity_radps: 0.5,
                        position_rad: 0.05,
                    },
                    3_000,
                )
                .expect_err("contator desenergizado após violação ADR-001 deve bloquear atuação subsequente");
            assert_eq!(post_code, BlockedCode::BlockedSafetyViolation);

            let _ = child_fault.kill();
            let _ = child_fault.wait();
            let _ = std::fs::remove_file(&sock_fault);
        }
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

        let mcu_sk_hex = hex::encode(mcu_sk.to_bytes());
        let mcu_vk_hex = hex::encode(mcu_sk.verifying_key().to_bytes());
        let gov_sk_hex = hex::encode(gov_sk.to_bytes());
        let gov_vk_hex = hex::encode(gov_sk.verifying_key().to_bytes());

        let exe = std::env::current_exe().expect("falha ao resolver binário de teste");
        let mut mcu_child = Command::new(&exe)
            .args([
                "--ignored",
                "--exact",
                "cross_process_consumers::cg7_cross_process_uds_mcu_child_helper",
                "--nocapture",
            ])
            .env("ARKHE_TEST_MCU_UDS_SOCKET", &sock_path)
            .env("ARKHE_TEST_MCU_SK_HEX", &mcu_sk_hex)
            .env("ARKHE_TEST_GOV_VK_HEX", &gov_vk_hex)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("falha ao iniciar processo MCU auxiliar");

        let deadline = Instant::now() + Duration::from_secs(5);
        while !sock_path.exists() {
            assert!(
                Instant::now() < deadline,
                "timeout aguardando socket Unix do processo MCU auxiliar"
            );
            std::thread::sleep(Duration::from_millis(15));
        }

        let client = McuSafetyPlaneClient::connect_unix(
            &sock_path,
            Duration::from_secs(2),
            current_uid_policy(),
            Some(&gov_sk_hex),
            None,
            Some(&mcu_vk_hex),
            None,
            [0x88u8; 32],
            5_000,
        )
        .expect("falha ao conectar cliente UDS");
        let sample_now_us = 20_000;
        client.update_dual_channel_telemetry(
            BrakeState::Released,
            nominal_adr001_samples(sample_now_us),
            sample_now_us,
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

        let state_hash = Digest32::blake3(b"KS-STATE\0", &[1]);
        let prop1 = ActionProposal {
            actuator_id: "joint_0".into(),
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
            actuator_id: "joint_0".into(),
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
}

#[cfg(feature = "test-utils")]
use arkhe_core::Digest32;
#[cfg(feature = "test-utils")]
use arkhe_kernel::authorized_action_executor::{
    journal_path_for_db, kill_switch_shm_path_for_db, sign_authorization_token, ActionProposal,
    ActuatorDispatcher, AuthenticatedOperator, AuthorizedActionExecutor, BlockedCode,
    Ed25519AuthorizationStore, ExecutionDecision, HybridNonceWalConfig, InitialKillSwitchMode,
    LoopbackMcuTransport, McuSafetyPlaneClient, SafeActuatorCommand, SafetyCommand, SafetyDecision,
    SafetyLimits, SafetyPlaneClient, SafetyRejection, WatchdogStage, REJECTED_AUTHORITY_VIOLATION,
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
