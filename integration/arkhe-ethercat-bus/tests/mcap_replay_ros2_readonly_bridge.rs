//! Testes de consumidor e integração para gravação/replay determinístico MCAP/Foxglove
//! e ponte ROS 2 estritamente somente-leitura isolada do laço determinístico de 1 kHz.

use arkhe_ethercat_bus::{
    canonical_foxglove_schemas, crc32_ieee, ActuatorGroup, BoundedReadOnlyRos2Bridge,
    BusTelemetrySnapshot, DeterministicMcapReader, DeterministicMcapWriter, GroupRingCycleReport,
    InMemoryRos2ReadOnlySink, JointFeedback, JointId, McapEpisodeReader, McapEpisodeWriter,
    McapReplayError, ProprioceptiveImuSnapshot, ReadOnlyRos2Bridge, RingCycleReport, RingHealth,
    RoboticsTelemetryFrame, Ros2BridgeDirection, Ros2BridgeError, SafetyPlaneTelemetryState,
    TelemetrySampleBundle, TransportMode, DEFAULT_FOXGLOVE_TELEMETRY_TOPIC, EXPECTED_LOWER_WKC,
    EXPECTED_RING_WKC, EXPECTED_UPPER_WKC, MAX_JITTER_BUDGET_NS, MCAP_MAGIC,
    NOMINAL_CYCLE_PERIOD_US, SCHEMA_ARKHE_SAFETY_STATE, SCHEMA_FOXGLOVE_IMU,
    SCHEMA_FOXGLOVE_JOINT_STATES, TOPIC_IMU, TOPIC_JOINT_STATES, TOPIC_SAFETY_STATE,
};
#[cfg(feature = "sim-test-only")]
use arkhe_ethercat_bus::{read_telemetry_frame_from_seqlock, DaemonConfig, EtherCatDaemonHandle};
#[cfg(feature = "sim-test-only")]
use ed25519_dalek::SigningKey;
use std::sync::Arc;
use std::time::{Duration, Instant};

fn sample_frame(episode_id: &str, cycle_seq: u64) -> RoboticsTelemetryFrame {
    let base_ns = 1_000_000_000u64 + cycle_seq * NOMINAL_CYCLE_PERIOD_US * 1_000;
    let mut joints: Vec<JointFeedback> = JointId::ALL
        .iter()
        .map(|&id| {
            let mut fb = JointFeedback::initial(id);
            fb.position_rad = (cycle_seq as f32) * 0.001 + (id.index() as f32) * 0.01;
            fb.velocity_rad_s = 0.05;
            fb.torque_nm = 1.25;
            fb.temperature_c = 34.5;
            fb
        })
        .collect();
    joints[0].position_rad = (cycle_seq as f32) * 0.002;

    let upper_group = GroupRingCycleReport::initial(ActuatorGroup::UpperBody);
    let lower_group = GroupRingCycleReport::initial(ActuatorGroup::LowerBody);

    let ring = RingCycleReport {
        cycle_seq,
        primary_wkc: EXPECTED_RING_WKC,
        secondary_wkc: EXPECTED_RING_WKC,
        reconciled_wkc: EXPECTED_RING_WKC,
        expected_wkc: EXPECTED_RING_WKC,
        health: RingHealth::Healthy,
        bidirectional_active: false,
        dc_offset_ns: 120,
        upper: upper_group,
        lower: lower_group,
    };
    let upper_ring = RingCycleReport {
        expected_wkc: EXPECTED_UPPER_WKC,
        primary_wkc: EXPECTED_UPPER_WKC,
        secondary_wkc: EXPECTED_UPPER_WKC,
        reconciled_wkc: EXPECTED_UPPER_WKC,
        ..ring
    };
    let lower_ring = RingCycleReport {
        expected_wkc: EXPECTED_LOWER_WKC,
        primary_wkc: EXPECTED_LOWER_WKC,
        secondary_wkc: EXPECTED_LOWER_WKC,
        reconciled_wkc: EXPECTED_LOWER_WKC,
        ..ring
    };

    let snapshot = BusTelemetrySnapshot {
        cycle_seq,
        transport_mode: TransportMode::InMemorySimulation,
        upper_dof_count: 18,
        lower_dof_count: 15,
        energized: true,
        barrier_permitted: true,
        transport_kind: "in-memory-simulation".to_string(),
        hardware_connected: false,
        watchdog_stage: "NOMINAL".to_string(),
        ring,
        upper_ring,
        lower_ring,
        last_cycle_duration_ns: 18_500,
        max_jitter_ns: 4_200,
        joints,
        fault_events_recorded: 0,
        pending_reconciliations: 0,
    };

    RoboticsTelemetryFrame::from_snapshot(episode_id, base_ns, base_ns + 5_000, snapshot)
}

#[test]
fn mcap_episode_record_and_offline_replay_are_byte_deterministic() {
    let frames: Vec<RoboticsTelemetryFrame> = (1..=32)
        .map(|seq| sample_frame("ep-humanoid-walk-001", seq))
        .collect();

    // Duas gravações independentes do mesmo episódio devem produzir bytes e digests idênticos.
    let mut writer_a =
        McapEpisodeWriter::new_canonical("ep-humanoid-walk-001").expect("writer A válido");
    let mut writer_b =
        McapEpisodeWriter::new_canonical("ep-humanoid-walk-001").expect("writer B válido");
    for frame in &frames {
        writer_a.record_frame(frame).expect("gravação A");
        writer_b.record_frame(frame).expect("gravação B");
    }

    let (bytes_a, summary_a) = writer_a.finish().expect("finalização A");
    let (bytes_b, summary_b) = writer_b.finish().expect("finalização B");

    assert_eq!(&bytes_a[..8], &MCAP_MAGIC);
    assert_eq!(&bytes_a[bytes_a.len() - 8..], &MCAP_MAGIC);
    assert_eq!(
        bytes_a, bytes_b,
        "container MCAP deve ser determinístico byte a byte"
    );
    assert_eq!(
        summary_a, summary_b,
        "resumo e digests BLAKE3 devem ser idênticos"
    );
    assert_eq!(summary_a.frame_count, 32);
    assert_eq!(summary_a.topic, DEFAULT_FOXGLOVE_TELEMETRY_TOPIC);

    // Replay offline via arquivo em disco valida integridade estrutural, CRC32 e digest.
    let tmp = tempfile::tempdir().expect("diretório temporário");
    let mcap_path = tmp.path().join("episode-001.mcap");
    let mut writer_disk =
        McapEpisodeWriter::new_canonical("ep-humanoid-walk-001").expect("writer disco");
    for frame in &frames {
        writer_disk.record_frame(frame).expect("gravação disco");
    }
    let disk_summary = writer_disk
        .finish_to_path(&mcap_path)
        .expect("gravação em disco");
    assert_eq!(disk_summary, summary_a);

    let reader = McapEpisodeReader::from_path(&mcap_path).expect("leitura MCAP em disco");
    let (replayed_frames, replay_summary) = reader.replay_frames().expect("replay determinístico");
    assert_eq!(replayed_frames, frames);
    assert_eq!(replay_summary, summary_a);

    // Adulteração de 1 bit na seção de dados deve falhar fail-closed na verificação CRC32.
    let mut tampered = bytes_a.clone();
    let mid = tampered.len() / 2;
    tampered[mid] ^= 0x01;
    let err = McapEpisodeReader::from_bytes(tampered)
        .replay_frames()
        .expect_err("adulteração MCAP deve ser rejeitada fail-closed");
    assert!(
        matches!(
            err,
            arkhe_ethercat_bus::McapReplayError::ChecksumMismatch { .. }
                | arkhe_ethercat_bus::McapReplayError::Serialization(_)
                | arkhe_ethercat_bus::McapReplayError::TruncatedRecord
        ),
        "erro inesperado ao detectar adulteração: {err:?}"
    );

    // Timestamp não monotônico deve ser rejeitado fail-closed já na gravação.
    let mut writer_mono =
        McapEpisodeWriter::new_canonical("ep-mono-check").expect("writer monotonicidade");
    let f1 = sample_frame("ep-mono-check", 10);
    let mut f2 = sample_frame("ep-mono-check", 11);
    f2.log_time_ns = f1.log_time_ns - 1;
    writer_mono
        .record_frame(&f1)
        .expect("primeiro quadro válido");
    let mono_err = writer_mono
        .record_frame(&f2)
        .expect_err("timestamp regressivo deve falhar fail-closed");
    assert!(matches!(
        mono_err,
        arkhe_ethercat_bus::McapReplayError::NonMonotonicTimestamp { .. }
    ));
}

#[test]
fn ros2_readonly_bridge_is_non_blocking_under_queue_saturation_at_1khz() {
    // Consumidor deliberadamente lento (5 ms/quadro, 5x mais lento que 1 kHz) + fila pequena (8).
    let slow_sink = Arc::new(InMemoryRos2ReadOnlySink::with_delay(Duration::from_millis(
        5,
    )));
    let bridge = BoundedReadOnlyRos2Bridge::new(
        DEFAULT_FOXGLOVE_TELEMETRY_TOPIC,
        42,
        8,
        Arc::clone(&slow_sink) as Arc<dyn arkhe_ethercat_bus::Ros2ReadOnlySink>,
    )
    .expect("ponte ROS 2 somente-leitura válida");

    let total_frames = 400u64;
    let producer_start = Instant::now();
    let mut max_enqueue_ns = 0u64;

    for seq in 1..=total_frames {
        let frame = sample_frame("ep-saturation-1khz", seq);
        let t0 = Instant::now();
        let _accepted = bridge.try_enqueue_telemetry(frame);
        let elapsed_ns = t0.elapsed().as_nanos() as u64;
        if elapsed_ns > max_enqueue_ns {
            max_enqueue_ns = elapsed_ns;
        }
    }

    let total_enqueue_elapsed = producer_start.elapsed();
    let metrics_mid = bridge.metrics();

    assert_eq!(metrics_mid.queue_capacity, 8);
    assert_eq!(
        metrics_mid.enqueued_frames + metrics_mid.dropped_frames,
        total_frames,
        "cada quadro deve ser contabilizado como enfileirado ou descartado"
    );
    assert!(
        metrics_mid.dropped_frames > 0,
        "sob saturação com consumidor lento, a fila bounded deve descartar quadros em vez de bloquear"
    );
    // Se bloqueasse no sink de 5 ms * 400 quadros, levaria >= 2.000 ms; non-blocking conclui em poucos ms.
    assert!(
        total_enqueue_elapsed < Duration::from_millis(250),
        "produtor de 1 kHz não pode sofrer bloqueio sob saturação (levou {:?})",
        total_enqueue_elapsed
    );
    assert!(
        max_enqueue_ns < NOMINAL_CYCLE_PERIOD_US * 1_000,
        "enfileiramento não-bloqueante excedeu período de 1 kHz: {} ns (orçamento de jitter {} ns)",
        max_enqueue_ns,
        MAX_JITTER_BUDGET_NS
    );

    // Encerramento ordenado drena os quadros já aceitos na fila bounded.
    let expected_enqueued = metrics_mid.enqueued_frames;
    bridge.shutdown();
    let published = slow_sink.published_messages();
    assert_eq!(
        published.len() as u64,
        expected_enqueued,
        "worker isolado deve publicar todos os quadros aceitos sem perder os enfileirados"
    );
}

#[test]
fn ros2_readonly_bridge_rejects_all_actuator_write_paths_fail_closed() {
    let sink = Arc::new(InMemoryRos2ReadOnlySink::new());
    let bridge = BoundedReadOnlyRos2Bridge::new(
        DEFAULT_FOXGLOVE_TELEMETRY_TOPIC,
        7,
        16,
        Arc::clone(&sink) as Arc<dyn arkhe_ethercat_bus::Ros2ReadOnlySink>,
    )
    .expect("ponte ROS 2 válida");

    assert_eq!(
        bridge.direction(),
        Ros2BridgeDirection::ReadOnlyObservability
    );
    assert_eq!(bridge.topic(), DEFAULT_FOXGLOVE_TELEMETRY_TOPIC);
    assert_eq!(bridge.dds_domain_id(), 7);

    let forbidden_topics = [
        "/cmd_vel",
        "/arkhe/actuators/command",
        "/arkhe/ethercat/rx_pdo",
        "/arkhe/safety_mcu/override",
    ];
    for topic in forbidden_topics {
        let err = bridge
            .reject_actuator_write(topic, b"{\"target_torque_nm\": 12.0}")
            .expect_err("qualquer caminho de escrita/comando deve ser rejeitado fail-closed");
        assert!(
            matches!(err, Ros2BridgeError::WritePathForbidden { topic: ref t, .. } if t == topic),
            "erro inesperado para tópico proibido {topic}: {err:?}"
        );
    }

    let metrics = bridge.metrics();
    assert_eq!(
        metrics.rejected_write_attempts,
        forbidden_topics.len() as u64
    );
    assert_eq!(metrics.enqueued_frames, 0);
    assert_eq!(metrics.published_frames, 0);

    // Configurações inválidas também falham fail-closed na construção.
    assert!(matches!(
        BoundedReadOnlyRos2Bridge::new("sem_barra_inicial", 0, 8, Arc::clone(&sink) as _),
        Err(Ros2BridgeError::InvalidTopic { .. })
    ));
    assert!(matches!(
        BoundedReadOnlyRos2Bridge::new(
            DEFAULT_FOXGLOVE_TELEMETRY_TOPIC,
            0,
            0,
            Arc::clone(&sink) as _,
        ),
        Err(Ros2BridgeError::InvalidQueueCapacity)
    ));
}

#[cfg(feature = "sim-test-only")]
#[test]
fn daemon_1khz_seqlock_feeds_mcap_and_readonly_ros2_without_blocking_rt_loop() {
    let tmp = tempfile::tempdir().expect("diretório temporário");
    let socket_path = tmp.path().join("ethercat-mcap-ros2.sock");
    let signing_key = SigningKey::from_bytes(&[0x5Au8; 32]);
    let verifying_key = signing_key.verifying_key().to_bytes();

    let cfg = DaemonConfig::simulation(socket_path, verifying_key);

    let daemon = EtherCatDaemonHandle::spawn(cfg).expect("daemon EtherCAT simulado em 1 kHz");
    let seqlock = daemon.telemetry_seqlock();

    let sink = Arc::new(InMemoryRos2ReadOnlySink::new());
    let ros2_bridge = BoundedReadOnlyRos2Bridge::new(
        DEFAULT_FOXGLOVE_TELEMETRY_TOPIC,
        0,
        32,
        Arc::clone(&sink) as Arc<dyn arkhe_ethercat_bus::Ros2ReadOnlySink>,
    )
    .expect("ponte ROS 2 somente-leitura");

    let mut writer =
        McapEpisodeWriter::new_canonical("ep-daemon-1khz-live").expect("gravador MCAP");

    let mut last_seq = None;
    let mut captured = 0u64;
    let deadline = Instant::now() + Duration::from_secs(2);
    while captured < 12 && Instant::now() < deadline {
        let state = seqlock.read();
        if last_seq.is_none_or(|prev| state.cycle_seq > prev) {
            let ts = 10_000_000_000u64 + captured * NOMINAL_CYCLE_PERIOD_US * 1_000;
            let frame =
                read_telemetry_frame_from_seqlock(&seqlock, "ep-daemon-1khz-live", ts, ts + 2_000);
            if last_seq.is_none_or(|prev| frame.cycle_seq >= prev) {
                writer
                    .record_frame(&frame)
                    .expect("gravação de quadro ao vivo");
                let _ = ros2_bridge.try_enqueue_telemetry(frame.clone());
                last_seq = Some(frame.cycle_seq);
                captured += 1;
            }
        }
        std::thread::sleep(Duration::from_millis(2));
    }

    daemon.shutdown();

    assert_eq!(
        captured, 12,
        "deve capturar 12 quadros reais do seqlock de 1 kHz"
    );
    let (mcap_bytes, write_summary) = writer.finish().expect("finalização MCAP");
    let (replayed, replay_summary) = McapEpisodeReader::from_bytes(mcap_bytes)
        .replay_frames()
        .expect("replay offline dos quadros capturados");
    assert_eq!(replayed.len(), 12);
    assert_eq!(replay_summary, write_summary);

    // Valida que qualquer escrita na ponte ROS 2 permanece bloqueada fail-closed.
    assert!(matches!(
        ros2_bridge.reject_actuator_write("/arkhe/actuators/command", b"stop"),
        Err(Ros2BridgeError::WritePathForbidden { .. })
    ));

    let expected_enqueued = ros2_bridge.metrics().enqueued_frames;
    ros2_bridge.shutdown();
    assert_eq!(sink.published_messages().len() as u64, expected_enqueued);
    assert!(expected_enqueued > 0);
}

#[test]
fn mcap_sample_bundle_roundtrip_and_non_finite_rejection() {
    let frame = sample_frame("ep-bundle-unified", 1);
    let valid_bundle = TelemetrySampleBundle {
        log_time_ns: frame.log_time_ns,
        publish_time_ns: frame.publish_time_ns,
        bus: frame.snapshot.clone(),
        imu: Some(ProprioceptiveImuSnapshot {
            sequence: 1,
            imu_timestamp_ns: frame.publish_time_ns,
            accel_norm_mps2: 9.81,
            ..ProprioceptiveImuSnapshot::default()
        }),
        safety: SafetyPlaneTelemetryState {
            watchdog_stage: "NOMINAL".to_string(),
            estop_active: false,
            de_energized_latched: false,
            audit_ring_full_latched: false,
            authority_violations: 0,
            clamp_activations: 0,
            wkc_errors: 0,
        },
    };

    let mut writer =
        McapEpisodeWriter::new_canonical("ep-bundle-unified").expect("writer unificado válido");
    writer
        .record_sample_bundle(&valid_bundle)
        .expect("gravação de bundle válido deve suceder");
    let (bytes, write_summary) = writer.finish().expect("finalização MCAP");
    let (replayed, replay_summary) = McapEpisodeReader::from_bytes(bytes)
        .replay_frames()
        .expect("replay offline determinístico");
    assert_eq!(replayed.len(), 1);
    assert_eq!(replayed[0], frame);
    assert_eq!(replay_summary, write_summary);

    // Rejeição fail-closed de contagem inválida de juntas (!= 33).
    let mut bad_count = valid_bundle.clone();
    bad_count.bus.joints.pop();
    let mut writer_bad_count =
        McapEpisodeWriter::new_canonical("ep-bundle-bad-count").expect("writer");
    assert!(matches!(
        writer_bad_count.record_sample_bundle(&bad_count),
        Err(arkhe_ethercat_bus::McapReplayError::InvalidSchema(_))
    ));

    // Rejeição fail-closed de telemetria articular não finita (NaN).
    let mut bad_joint = valid_bundle.clone();
    bad_joint.bus.joints[0].torque_nm = f32::NAN;
    let mut writer_bad_joint =
        McapEpisodeWriter::new_canonical("ep-bundle-bad-joint").expect("writer");
    assert!(matches!(
        writer_bad_joint.record_sample_bundle(&bad_joint),
        Err(arkhe_ethercat_bus::McapReplayError::Serialization(_))
    ));

    // Rejeição fail-closed de IMU não finita (NaN).
    let mut bad_imu = valid_bundle;
    bad_imu.imu.as_mut().expect("imu presente").roll_rad = f64::NAN;
    let mut writer_bad_imu = McapEpisodeWriter::new_canonical("ep-bundle-bad-imu").expect("writer");
    assert!(matches!(
        writer_bad_imu.record_sample_bundle(&bad_imu),
        Err(arkhe_ethercat_bus::McapReplayError::Serialization(_))
    ));
}

#[cfg(feature = "ros2-signed-commands")]
#[test]
fn ros2_signed_commands_bridge_rejects_unsigned_and_stale_fail_closed() {
    use arkhe_ethercat_bus::{
        compute_ros2_command_intent_digest, safety_limits_from_actuator_map, ActuatorMap,
        BridgeRejectReason, FailClosedRos2Bridge, IncomingRos2Command, JointCommand, OperationMode,
        Ros2BridgeBoundary, DOF_COUNT, MAX_ROS2_COMMAND_AGE_NS,
    };
    use arkhe_safety_core::SafetyPlane33Dof;
    use arkhe_safety_mcu::ProceedToken;
    use ed25519_dalek::SigningKey;

    let gov_key = SigningKey::from_bytes(&[0x71; 32]);
    let map = ActuatorMap::humanoid_33dof();
    let safety_plane = SafetyPlane33Dof::new(safety_limits_from_actuator_map(&map));
    let mut bridge = FailClosedRos2Bridge::new(gov_key.verifying_key(), safety_plane);

    let now_ns = 9_000_000_000u64;
    let fresh_ts_ns = now_ns - 1_000_000;
    let commands = vec![
        JointCommand {
            target_position_rad: 0.0,
            target_velocity_rad_s: 0.0,
            target_torque_nm: 1.0,
            mode: OperationMode::CyclicSynchronousTorque,
        };
        DOF_COUNT
    ];

    // Sem assinatura Ed25519 -> rejeitado fail-closed.
    let unsigned = IncomingRos2Command {
        source_topic: "/joint_trajectory_controller/commands".to_string(),
        sequence: 1,
        timestamp_ns: fresh_ts_ns,
        elapsed_since_heartbeat_ms: 1,
        proceed_token: None,
        commands: commands.clone(),
    };
    assert_eq!(
        bridge.ingest_external_command(&unsigned, now_ns),
        Err(BridgeRejectReason::MissingAuthorizationToken)
    );

    // Timestamp obsoleto (> 10 ms) mesmo assinado -> rejeitado fail-closed.
    let stale_ts_ns = now_ns - MAX_ROS2_COMMAND_AGE_NS - 1;
    let digest = compute_ros2_command_intent_digest(
        "/joint_trajectory_controller/commands",
        2,
        stale_ts_ns,
        &commands,
    );
    let token = ProceedToken::sign(
        &gov_key,
        digest,
        [0x11; 32],
        42,
        stale_ts_ns / 1_000_000,
        (now_ns / 1_000_000) + 1_000,
    );
    let stale = IncomingRos2Command {
        source_topic: "/joint_trajectory_controller/commands".to_string(),
        sequence: 2,
        timestamp_ns: stale_ts_ns,
        elapsed_since_heartbeat_ms: 1,
        proceed_token: Some(token),
        commands,
    };
    assert!(matches!(
        bridge.ingest_external_command(&stale, now_ns),
        Err(BridgeRejectReason::StaleTimestamp { .. })
    ));
}

#[cfg(feature = "ros2-signed-commands")]
fn signed_ros2_command(
    gov_key: &ed25519_dalek::SigningKey,
    sequence: u64,
    timestamp_ns: u64,
    nonce: u64,
    expires_at_ms: u64,
) -> arkhe_ethercat_bus::IncomingRos2Command {
    use arkhe_ethercat_bus::{
        compute_ros2_command_intent_digest, IncomingRos2Command, JointCommand, OperationMode,
        DOF_COUNT,
    };
    use arkhe_safety_mcu::ProceedToken;

    let topic = "/joint_trajectory_controller/commands";
    let commands = vec![
        JointCommand {
            target_position_rad: 0.0,
            target_velocity_rad_s: 0.0,
            target_torque_nm: 1.0,
            mode: OperationMode::CyclicSynchronousTorque,
        };
        DOF_COUNT
    ];
    let digest = compute_ros2_command_intent_digest(topic, sequence, timestamp_ns, &commands);
    let token = ProceedToken::sign(
        gov_key,
        digest,
        [0x22; 32],
        nonce,
        timestamp_ns / 1_000_000,
        expires_at_ms,
    );
    IncomingRos2Command {
        source_topic: topic.to_string(),
        sequence,
        timestamp_ns,
        elapsed_since_heartbeat_ms: 1,
        proceed_token: Some(token),
        commands,
    }
}

#[cfg(feature = "ros2-signed-commands")]
#[test]
fn ros2_signed_commands_bridge_prunes_expired_nonces_fifo_in_bounded_memory() {
    use arkhe_ethercat_bus::{
        safety_limits_from_actuator_map, ActuatorMap, BridgeRejectReason, FailClosedRos2Bridge,
        Ros2BridgeBoundary,
    };
    use arkhe_safety_core::SafetyPlane33Dof;
    use ed25519_dalek::SigningKey;

    let gov_key = SigningKey::from_bytes(&[0x72; 32]);
    let map = ActuatorMap::humanoid_33dof();
    let safety_plane = SafetyPlane33Dof::new(safety_limits_from_actuator_map(&map));
    let ttl_ms = 100u64;
    let max_entries = 4usize;
    let mut bridge = FailClosedRos2Bridge::new(gov_key.verifying_key(), safety_plane)
        .with_nonce_ttl_ms(ttl_ms)
        .with_max_active_nonces(max_entries);

    assert_eq!(bridge.nonce_ttl_ms(), ttl_ms);
    assert_eq!(bridge.max_active_nonces(), max_entries);
    assert_eq!(bridge.active_nonces_count(), 0);

    // Preenche a janela com 4 nonces em t = 1000, 1010, 1020, 1030 ms (expirações: 1100..1130 ms).
    let mut first_four = Vec::new();
    for i in 0..4u64 {
        let now_ms = 1_000 + i * 10;
        let now_ns = now_ms * 1_000_000;
        let cmd = signed_ros2_command(&gov_key, i + 1, now_ns - 1_000_000, i + 1, now_ms + ttl_ms);
        bridge
            .ingest_external_command(&cmd, now_ns)
            .expect("comando válido dentro do limite deve ser aceito");
        first_four.push(cmd);
    }
    assert_eq!(bridge.active_nonces_count(), 4);

    // Em t = 1110 ms, os dois primeiros nonces (expires_at_ms = 1100 e 1110) são podados pela frente.
    let now_ms = 1_110u64;
    let now_ns = now_ms * 1_000_000;
    let fifth = signed_ros2_command(&gov_key, 5, now_ns - 1_000_000, 5, now_ms + ttl_ms);
    bridge
        .ingest_external_command(&fifth, now_ns)
        .expect("poda FIFO deve liberar slots expirados antes de admitir novo nonce");
    assert_eq!(
        bridge.active_nonces_count(),
        3,
        "2 nonces expirados podados + 1 inserido => 3 ativos"
    );

    // Nonce 3 ainda não expirou (expires_at_ms = 1120 > 1110): replay deve continuar rejeitado.
    let replay_active = signed_ros2_command(&gov_key, 6, now_ns - 1_000_000, 3, now_ms + 10);
    assert_eq!(
        bridge.ingest_external_command(&replay_active, now_ns),
        Err(BridgeRejectReason::ReplayedAuthorizationNonce { nonce: 3 })
    );

    // Nonce 1 já foi podado (expires_at_ms = 1100 <= 1110): mesmo com timestamp fresco no frame,
    // qualquer token com expires_at_ms = 1100 falha fail-closed por ExpiredAuthorizationToken.
    let replayed_expired = signed_ros2_command(&gov_key, 7, now_ns - 1_000_000, 1, 1_100);
    assert_eq!(
        bridge.ingest_external_command(&replayed_expired, now_ns),
        Err(BridgeRejectReason::ExpiredAuthorizationToken {
            now_ms,
            expires_at_ms: 1_100,
        })
    );
    assert!(matches!(
        bridge.ingest_external_command(&first_four[0], now_ns),
        Err(BridgeRejectReason::StaleTimestamp { .. })
    ));

    // Fluxo contínuo de 60 quadros avançando 50 ms por quadro mantém cardinalidade estritamente limitada.
    for step in 0..60u64 {
        let step_ms = 1_200 + step * 50;
        let step_ns = step_ms * 1_000_000;
        let nonce = 100 + step;
        let cmd = signed_ros2_command(
            &gov_key,
            nonce,
            step_ns - 1_000_000,
            nonce,
            step_ms + ttl_ms,
        );
        bridge
            .ingest_external_command(&cmd, step_ns)
            .expect("fluxo contínuo com poda FIFO não deve saturar");
        assert!(
            bridge.active_nonces_count() <= max_entries,
            "cache anti-replay excedeu o teto configurado: {} > {}",
            bridge.active_nonces_count(),
            max_entries
        );
    }
}

#[cfg(feature = "ros2-signed-commands")]
#[test]
fn ros2_signed_commands_bridge_rejects_fail_closed_on_nonce_saturation_and_ttl_violation() {
    use arkhe_ethercat_bus::{
        safety_limits_from_actuator_map, ActuatorMap, BridgeRejectReason, FailClosedRos2Bridge,
        Ros2BridgeBoundary, MAX_ACTIVE_ROS2_NONCES,
    };
    use arkhe_safety_core::SafetyPlane33Dof;
    use ed25519_dalek::SigningKey;

    let gov_key = SigningKey::from_bytes(&[0x73; 32]);
    let map = ActuatorMap::humanoid_33dof();
    let safety_plane = SafetyPlane33Dof::new(safety_limits_from_actuator_map(&map));
    let ttl_ms = 200u64;
    let max_entries = 3usize;

    // Confirma clamp de segurança contra configuração acima de MAX_ACTIVE_ROS2_NONCES.
    let clamped_bridge = FailClosedRos2Bridge::new(gov_key.verifying_key(), safety_plane.clone())
        .with_max_active_nonces(MAX_ACTIVE_ROS2_NONCES + 1_000);
    assert_eq!(clamped_bridge.max_active_nonces(), MAX_ACTIVE_ROS2_NONCES);

    let mut bridge = FailClosedRos2Bridge::new(gov_key.verifying_key(), safety_plane)
        .with_nonce_ttl_ms(ttl_ms)
        .with_max_active_nonces(max_entries);

    let base_ms = 5_000u64;
    let base_ns = base_ms * 1_000_000;

    // 1. Token com TTL maior que o TTL uniforme da ponte -> rejeitado fail-closed sem consumir slot.
    let over_ttl_cmd =
        signed_ros2_command(&gov_key, 1, base_ns - 1_000_000, 1, base_ms + ttl_ms + 1);
    assert_eq!(
        bridge.ingest_external_command(&over_ttl_cmd, base_ns),
        Err(BridgeRejectReason::AuthorizationTokenTtlExceeded {
            now_ms: base_ms,
            expires_at_ms: base_ms + ttl_ms + 1,
            max_ttl_ms: ttl_ms,
        })
    );
    assert_eq!(bridge.active_nonces_count(), 0);

    // 2. Preenche os 3 slots disponíveis dentro da janela ativa (t = 5000, 5001, 5002 ms).
    for i in 0..3u64 {
        let now_ms = base_ms + i;
        let now_ns = now_ms * 1_000_000;
        let cmd = signed_ros2_command(
            &gov_key,
            i + 10,
            now_ns - 1_000_000,
            i + 10,
            now_ms + ttl_ms,
        );
        bridge
            .ingest_external_command(&cmd, now_ns)
            .expect("slots livres devem ser aceitos");
    }
    assert_eq!(bridge.active_nonces_count(), max_entries);

    // 3. Novo nonce com cache saturado e nenhum item expirado -> rejeição fail-closed por saturação.
    let sat_ms = base_ms + 3;
    let sat_ns = sat_ms * 1_000_000;
    let saturated_cmd = signed_ros2_command(&gov_key, 20, sat_ns - 1_000_000, 20, sat_ms + ttl_ms);
    assert_eq!(
        bridge.ingest_external_command(&saturated_cmd, sat_ns),
        Err(BridgeRejectReason::NonceCacheSaturated {
            active: max_entries,
            max_entries,
        })
    );
    assert_eq!(bridge.active_nonces_count(), max_entries);
    assert_eq!(bridge.accepted_commands_count(), 3);

    // 4. Replay de nonce ativo mesmo sob saturação continua classificado como replay.
    let replay_cmd = signed_ros2_command(&gov_key, 21, sat_ns - 1_000_000, 10, sat_ms + ttl_ms);
    assert_eq!(
        bridge.ingest_external_command(&replay_cmd, sat_ns),
        Err(BridgeRejectReason::ReplayedAuthorizationNonce { nonce: 10 })
    );

    // 5. Quando o primeiro nonce expira (t = base_ms + ttl_ms = 5200 ms), a poda FIFO libera 1 slot.
    let recover_ms = base_ms + ttl_ms;
    let recover_ns = recover_ms * 1_000_000;
    let recovered_cmd = signed_ros2_command(
        &gov_key,
        22,
        recover_ns - 1_000_000,
        22,
        recover_ms + ttl_ms,
    );
    let auth = bridge
        .ingest_external_command(&recovered_cmd, recover_ns)
        .expect(
            "poda FIFO deve permitir recuperação automática após expiração do elemento da frente",
        );
    assert_eq!(auth.token_nonce, 22);
    assert_eq!(bridge.active_nonces_count(), max_entries);
    assert_eq!(bridge.accepted_commands_count(), 4);
}

#[test]
fn crc32_ieee_matches_standard_check_vector_and_rejects_data_and_summary_crc_corruption() {
    assert_eq!(crc32_ieee(b"123456789"), 0xCBF4_3926);
    assert_eq!(crc32_ieee(b""), 0x0000_0000);

    let mut writer = McapEpisodeWriter::new_canonical("ep-crc-neg").expect("writer válido");
    writer
        .record_frame(&sample_frame("ep-crc-neg", 1))
        .expect("gravação válida");
    let (valid_bytes, _) = writer.finish().expect("finalização válida");

    // 1. Corrompe um byte no início da seção de dados (Header/Schema) -> deve falhar fail-closed.
    let mut bad_data = valid_bytes.clone();
    bad_data[MCAP_MAGIC.len() + 12] ^= 0xFF;
    let err_data = McapEpisodeReader::from_bytes(bad_data)
        .replay_frames()
        .expect_err("corrupção na seção de dados deve falhar fail-closed");
    assert!(
        matches!(
            err_data,
            McapReplayError::ChecksumMismatch { .. }
                | McapReplayError::TruncatedRecord
                | McapReplayError::Serialization(_)
        ),
        "erro inesperado ao corromper seção de dados: {err_data:?}"
    );

    // 2. Corrompe o byte do summary_crc no Footer (imediatamente antes do magic final de 8 bytes).
    let mut bad_summary = valid_bytes;
    let crc_idx = bad_summary.len() - MCAP_MAGIC.len() - 1;
    bad_summary[crc_idx] ^= 0x01;
    let err_summary = McapEpisodeReader::from_bytes(bad_summary)
        .replay_frames()
        .expect_err("corrupção de summary_crc no Footer deve falhar fail-closed");
    assert!(
        matches!(err_summary, McapReplayError::ChecksumMismatch { .. }),
        "corrupção do summary_crc deve retornar ChecksumMismatch, obtido: {err_summary:?}"
    );
}

#[test]
fn mcap_writer_rejects_non_finite_telemetry_fail_closed() {
    let mut writer = McapEpisodeWriter::new_canonical("ep-nan-neg").expect("writer válido");

    let mut nan_pos = sample_frame("ep-nan-neg", 1);
    nan_pos.snapshot.joints[4].position_rad = f32::NAN;
    assert_eq!(
        writer.record_frame(&nan_pos),
        Err(McapReplayError::NonFiniteTelemetry {
            field: "joints[].position_rad"
        })
    );

    let mut nan_torque = sample_frame("ep-nan-neg", 2);
    nan_torque.snapshot.joints[0].torque_nm = f32::NAN;
    assert_eq!(
        writer.record_frame(&nan_torque),
        Err(McapReplayError::NonFiniteTelemetry {
            field: "joints[].torque_nm"
        })
    );

    let mut inf_vel = sample_frame("ep-nan-neg", 3);
    inf_vel.snapshot.joints[17].velocity_rad_s = f32::INFINITY;
    assert_eq!(
        writer.record_frame(&inf_vel),
        Err(McapReplayError::NonFiniteTelemetry {
            field: "joints[].velocity_rad_s"
        })
    );

    let mut neg_inf_temp = sample_frame("ep-nan-neg", 4);
    neg_inf_temp.snapshot.joints[32].temperature_c = f32::NEG_INFINITY;
    assert_eq!(
        writer.record_frame(&neg_inf_temp),
        Err(McapReplayError::NonFiniteTelemetry {
            field: "joints[].temperature_c"
        })
    );
}

#[test]
fn mcap_ros2_exposes_canonical_foxglove_schemas_for_joint_states_imu_and_safety_state() {
    let schemas = canonical_foxglove_schemas();
    assert_eq!(schemas.len(), 3);
    assert_eq!(schemas[0].topic, TOPIC_JOINT_STATES);
    assert_eq!(schemas[0].schema_name, SCHEMA_FOXGLOVE_JOINT_STATES);
    assert_eq!(schemas[1].topic, TOPIC_IMU);
    assert_eq!(schemas[1].schema_name, SCHEMA_FOXGLOVE_IMU);
    assert_eq!(schemas[2].topic, TOPIC_SAFETY_STATE);
    assert_eq!(schemas[2].schema_name, SCHEMA_ARKHE_SAFETY_STATE);

    // Cada schema Foxglove canônico pode instanciar o gravador MCAP único e reproduzir offline.
    for schema in schemas {
        let topic = schema.topic.clone();
        let mut writer =
            McapEpisodeWriter::with_schema("ep-foxglove-schema", schema).expect("writer válido");
        writer
            .record_frame(&sample_frame("ep-foxglove-schema", 1))
            .expect("gravação válida");
        let (bytes, summary) = writer.finish().expect("finalização válida");
        assert_eq!(summary.topic, topic);

        let (frames, replay_summary) = McapEpisodeReader::from_bytes(bytes)
            .replay_frames()
            .expect("replay válido");
        assert_eq!(frames.len(), 1);
        assert_eq!(replay_summary, summary);
    }
}
